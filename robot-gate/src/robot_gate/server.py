"""Offline on-robot production harness server with HARD RECEIPT LATCH.

Key properties:
  - Runs 100% locally with zero internet dependency.
  - Boots safely in `sim` mode; `POST /v1/arm` refuses (HTTP 412) unless a valid, fresh,
    cryptographically verified `gate_receipt.json` matches the LIVE workspace fingerprint.
  - Every `/v1/invoke` checks ROBOT.md bounds, force, velocity, tool allowlist, and
    software gateway hold (`estop`), recording every decision to the SHA-256 audit log
    BEFORE dispatching.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import functools
from urllib.parse import urlparse
import hashlib
import hmac
import io
import json
import math
import os
import re
import secrets
import select
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.parse
import urllib.request
from contextlib import asynccontextmanager

try:  # POSIX: the check lock taken while the motors are armed
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]
from dataclasses import asdict, dataclass, is_dataclass
from pathlib import Path
from typing import Any

try:
    import termios
except ImportError:  # pragma: no cover - non-POSIX fallback
    termios = None  # type: ignore[assignment]

try:
    from fastapi import Request
except ImportError:  # pragma: no cover - optional server extra
    Request = Any  # type: ignore[misc,assignment]

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .audit import (
    AuditChainCheck,
    RefusalRowLimiter,
    check_audit_chain_cached,
    read_audit_tail_records,
    read_rows_skipping_damage,
    verify_audit_chain,
)
from .audit import append_audit_record as _append_audit_record
from .autonomy_runner import LocalAutonomyRunner
from .device_auth import (
    DEVICE_BEARERS_REL,
    ERR_REMOTE_ACTUATION_DENIED,
    PAIRING_COMPLETE_ROUTE,
    REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES,
    REMOTE_NOC_NEVER_ALLOWED_ROUTES,
    SCOPE_AUTHORIZE,
    SESSION_MODE_HEADER,
    SESSION_MODE_LOCAL_LAN,
    SESSION_MODE_REMOTE_NOC_OBSERVE,
    STOP_ROUTES,
    DeviceBearerStore,
    HoldRateLimiter,
    normalize_session_mode,
    provisional_allows,
    required_scope,
)
from .device_auth import format_fingerprint as format_tls_fingerprint
from .full_auto import FullAutoController
from .pairing import (
    MATCH_DIGITS,
    EnrollmentLocked,
    PairingError,
    PairingManager,
    add_approver_to_manifest_text,
    approver_fingerprint,
    cell_pin_text,
    decode_enrollment,
    entry_from_enrollment,
    format_fingerprint as format_approver_fingerprint,
    link_host_port,
    pairing_link,
    secret_text,
)
from .bounded_bridge import (
    bounded_embodiment_version,
    build_envelope_doc,
    check_swept_path_fast,
    graft_core_version,
    keyring_from_public_pem,
    rust_kernel_active,
    sha256_canonical,
    verify_envelope_signature,
)
from .fingerprint import compute_fingerprint
from . import sequence as bob_sequence
from . import bringup as _bringup
from . import glance as _glance
from . import stop_means as _stop_means
from . import watch_origin as _watch_origin
from .cameras import camera_on_in_gate_yaml
from .gate_decisions import ALLOW as _GD_ALLOW
from .hitl import (
    CODE_CELL_CHANGE_HOLD,
    CODE_PLAN_MISMATCH,
    CODE_REQUIRED,
    CODE_SKILL_FREEZE_MISMATCH,
    CODE_SKILL_FREEZE_REQUIRED,
    TOOL_SKILL_FREEZE,
    DEFAULT_PROPOSER,
    PLAN_KIND_BOB_MOVE,
    PLAN_KIND_GRIPPER,
    PLAN_KIND_INTENT,
    HitlBusGuardError,
    HitlDenied,
    HitlGate,
    bob_move_kwargs,
    canonical_bob_move,
    canonical_bytes,
    canonical_gripper_command,
    deny_body,
    gripper_kwargs,
    plan_hash_of,
)
from .gate import resolve_key_file as _rkf
from .gate import (
    CHECK_LOCK_REL,
    CODE_GATE_ALREADY_SERVING,
    SERVE_LOCK_REL,
    CODE_CHECK_LOCK_UNAVAILABLE,
    CheckBusy,
    CheckLockUnavailable,
    CHECK_LOCK_BUSY,
    CHECK_LOCK_UNUSABLE,
    check_lock_state,
    note_armed_check_lock,
    GateAlreadyServing,
    GateConfig,
    GateReceipt,
    ServeLock,
    acquire_serve_lock,
    atomic_write_text,
    check_single_flight,
    evaluate_fabric_and_zone_gates,
    run_gate_check,
    serving_gate_info,
    verify_receipt_signature,
)
from .interop import (
    DEFAULT_TRUSTED_PEER_ACTIONS,
    DEFAULT_ZONE_LEASE_TTL_MS,
    ERR_LOCAL_GATE_DENIED,
    ERR_ZONE_LEASE_CONFLICT,
    ERR_ZONE_LEASE_EXPIRED,
    ERR_ZONE_LEASE_NOT_FOUND,
    ERR_ZONE_LEASE_REVOKED,
    ERR_ZONE_LEASE_UNAUTHORIZED,
    ISO_13850_INTEROP_SAFETY_BOUNDARY,
    TRUSTED_PEERS_FILENAME,
    ZONE_LEASE_JOURNAL_FILENAME,
    DelegationGate,
    IntentProposal,
    TrustedPeer,
    ZoneLeaseManager,
    generate_ed25519_keypair_pem,
    load_trusted_peers_file,
    load_trusted_peers_from_manifest_data,
    parse_trusted_peer,
    upsert_trusted_peer_file,
)
from .manifest import (
    EmbodimentSpec,
    ManifestLockBusy,
    ManifestWriteError,
    load_manifest,
    manifest_lock,
    sign_manifest,
    sign_manifest_text,
    verify_manifest_signature,
    write_manifest_text,
)
from .mechanics import EndEffectorConfig, GraspIntent, evaluate_grasp_intent
from . import microduck_facts
from .microduck_bridge_client import (
    MAX_MICRODUCK_DURATION_S,
    MAX_VX_MPS as MICRODUCK_MAX_VX_MPS,
    MAX_VY_MPS as MICRODUCK_MAX_VY_MPS,
    MAX_VYAW_RPS as MICRODUCK_MAX_VYAW_RPS,
    MicroDuckBridgeError,
    clamp_microduck_twist,
)
from .microduck_thermal import (
    DEFAULT_THERMAL_TTL_S,
    MicroDuckThermalStore,
)
from .spoc import check_spoc_authority
from .semantic_guard import (
    RuleBasedVLMStubCritic,
    SemanticActionProposal,
    SemanticWorldRegistry,
)
from .serial_port import choose_servo_port
from .sensor_fabric import (
    ISO_13850_SAFETY_BOUNDARY as SENSOR_FABRIC_ISO_13850_BOUNDARY,
    SensorFabric,
    propose_robot_md_stanza,
)
from .shop_swarm import (
    GLOBAL_HOLD_SCOPE,
    ISO_13850_SAFETY_BOUNDARY as SWARM_ISO_13850_BOUNDARY,
    ShopSwarmBoard,
    normalize_scope_uri,
    scope_matches,
)
from .sts3215 import (
    BOB_JOINT_LIMITS_DEG,
    BOB_STEP_GUARD,
    BOB_STS3215_JOINTS,
    GRIPPER_CLOSE_STEPS,
    GRIPPER_DEFAULT_SPEED_STEPS_S,
    GRIPPER_MAX_SPEED_PCT,
    GRIPPER_MAX_SPEED_STEPS_S,
    GRIPPER_OPEN_STEPS,
    GRIPPER_SERVO_ID,
    GRIPPER_TORQUE_CAP_PCT,
    GRIPPER_TORQUE_LIMIT_RAW,
)
from .telemetry import ActuatorReading, HardwareSnapshot, StaticBaselineProvider
from .trust import TRUST_POLICIES, TrustLadder, TrustLevel

# ==============================================================================
# Bob (SO-ARM101) IK Safe Ranges, Named Poses, & Contact-Resistance Constants
# (Single source of truth for BOB_STS3215_JOINTS / BOB_JOINT_LIMITS_DEG / GRIPPER_*
#  is imported from .sts3215 above.)
# ==============================================================================
BOB_JOINT_ZERO_STEPS: dict[str, int] = {jn: z for _, jn, z in BOB_STS3215_JOINTS}
CONTACT_RESISTANCE_LOAD_THRESHOLD_PCT = 35.0
CONTACT_RESISTANCE_FOLLOWING_ERR_DEG = 8.0
GRIPPER_OBJECT_LOAD_THRESHOLD_PCT = 20.0
GRIPPER_OBJECT_MIN_CLOSED_MARGIN_STEPS = 45
GRIPPER_OBJECT_CMD_CLOSED_MAX_PCT = 20.0
CONTACT_RESISTANCE_SAFETY_NOTICE = (
    "0 PL/SIL software load sensing only; never replaces hardware torque limits, "
    "mechanical stops, or a hardwired ISO 13850 E-stop."
)

# Bob (SO-ARM101) IK safe ranges, in gate joint degrees (the frame every joint command and
# BOB_JOINT_LIMITS_DEG use). The IK computes in the URDF frame and converts to gate degrees before
# it checks these (robot-gate 0.10.0), so the joints and the limits are in one frame.
# Provenance: so-arm101-actuator SAFE_RANGE_RAD (2026-05-10), possibly measured with zero at tick
# 2048 rather than Bob's zero steps; the shoulder_lift +70 was re-verified on Bob in gate degrees.
# The stage 1 servo survey reads the EEPROM limits that settle it. Unchanged here; never widened.
BOB_IK_SAFE_LIMITS_DEG: dict[str, tuple[float, float]] = {
    "shoulder_pan": (-80.0, 80.0),
    "shoulder_lift": (-51.0, 70.0),
    "elbow_flex": (-10.0, 53.0),
    "wrist_flex": (-53.0, 23.5),
    "wrist_roll": (-110.0, 85.0),
}
#: The frame BOB_IK_SAFE_LIMITS_DEG are applied in.
BOB_IK_SAFE_LIMITS_FRAME = "gate_deg"

# One arm model for every caller (robot-gate 0.10.0): the official SO-101 URDF (arm_model.py).
# The 0.9.1 link lengths (d1 60, 125, 125, 120 mm, zero = arm straight out) are gone.
from . import arm_model as bob_arm_model  # noqa: E402


def bob_ik_limits_deg() -> dict[str, tuple[float, float]]:
    """IK limits in gate degrees: the IK safe ranges inside the hard joint limits (never wider)."""
    out: dict[str, tuple[float, float]] = {}
    for jn, (lo, hi) in BOB_IK_SAFE_LIMITS_DEG.items():
        hlo, hhi = BOB_JOINT_LIMITS_DEG[jn]
        out[jn] = (max(lo, hlo), min(hi, hhi))
    return out


def bob_named_pose_xyz_m(name: str) -> tuple[float, float, float]:
    """A named pose's tool point, computed by FK from its joints (never the typed tcp_xyz_m)."""
    return bob_arm_model.fk_gate_xyz_m(BOB_NAMED_POSES[name]["joints_deg"])


def bob_named_pose_report() -> dict[str, dict[str, Any]]:
    """Per named pose: the FK point, the typed point, and whether they disagree (by more than
    arm_model.NAMED_POSE_TOLERANCE_M). The typed point is reported, never used for a check."""
    out: dict[str, dict[str, Any]] = {}
    for name, spec in BOB_NAMED_POSES.items():
        fk = bob_named_pose_xyz_m(name)
        typed = spec.get("tcp_xyz_m")
        diff = math.dist(fk, [float(v) for v in typed]) if isinstance(typed, (list, tuple)) and len(typed) == 3 else None
        out[name] = {
            "fk_xyz_m": list(fk),
            "typed_tcp_xyz_m": list(typed) if typed is not None else None,
            "typed_off_by_mm": round(diff * 1000.0, 1) if diff is not None else None,
            "typed_disagrees": bool(diff is not None and diff > bob_arm_model.NAMED_POSE_TOLERANCE_M),
        }
    return out


#: Largest base_to_surface_m the gate accepts (a declared height beyond this is a typo).
BOB_BASE_TO_SURFACE_MAX_M = 2.0


def base_to_surface_from_manifest(manifest: Any, embodiment: str | None = None) -> tuple[float | None, str | None]:
    """The optional ``kinematics: {base_to_surface_m: H}`` in the signed ROBOT.md: how far the arm's
    base (URDF base_link, its bottom face) sits above the surface it works on, metres. Read from
    the embodiment's own ``kinematics`` first, then the top level. No default: absent is None."""
    data = getattr(manifest, "data", None)
    data = data if isinstance(data, dict) else {}
    blocks: list[Any] = []
    embs = data.get("embodiments")
    if isinstance(embs, dict) and embodiment and isinstance(embs.get(embodiment), dict):
        blocks.append(embs[embodiment].get("kinematics"))
    blocks.append(data.get("kinematics"))
    for blk in blocks:
        if isinstance(blk, dict) and "base_to_surface_m" in blk:
            v = blk.get("base_to_surface_m")
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                return None, f"kinematics.base_to_surface_m must be a number of metres, got {v!r}"
            if not 0.0 <= float(v) <= BOB_BASE_TO_SURFACE_MAX_M:
                return None, f"kinematics.base_to_surface_m must be in [0, {BOB_BASE_TO_SURFACE_MAX_M}] m, got {v!r}"
            return float(v), None
    return None, None


def bob_surface_facts(base_to_surface_m: float | None, problem: str | None) -> dict[str, Any]:
    """The surface block of arm status: declared or not, its z in the base frame, and the named
    poses' heights above it (only when declared)."""
    if base_to_surface_m is None:
        return {
            "declared": False,
            "base_to_surface_m": None,
            "surface_z_m": None,
            "problem": problem,
            "note": "No kinematics.base_to_surface_m in ROBOT.md: the gate assumes no surface height.",
        }
    surface_z = -base_to_surface_m
    return {
        "declared": True,
        "base_to_surface_m": base_to_surface_m,
        "surface_z_m": round(surface_z, 4),
        "problem": None,
        "named_pose_height_above_surface_m": {
            k: round(bob_named_pose_xyz_m(k)[2] - surface_z, 4) for k in BOB_NAMED_POSES
        },
        # The chess plan gives heights above the board: base-frame z = height - base_to_surface_m.
        "chess_z_rule": "z_base = height_above_surface - base_to_surface_m",
    }


# Named poses for Bob (SO-ARM101). Each pose is checked at the point its joints reach by FK
# (bob_named_pose_xyz_m). ``tcp_xyz_m`` is a typed point: kept as data and reported
# (bob_named_pose_report) when it disagrees with FK, never used for a check. 0.10.0 retuned the
# joints of ``home`` and ``ready`` so their FK point sits inside the so-arm101 preset keep-in with
# at least 15 mm to spare (x <= 0.32 m), and typed their FK point; they have not yet been run on
# Bob. ``inspect_mat`` and ``retract`` keep their 0.9.1 joints and typed points.
BOB_NAMED_POSES: dict[str, dict[str, Any]] = {
    "home": {
        "label": "Home (Neutral Upright)",
        "description": "Centered upright neutral pose well clear of the workbench surface.",
        "joints_deg": {
            "shoulder_pan": 0.0,
            "shoulder_lift": -40.0,
            "elbow_flex": 40.0,
            "wrist_flex": 12.0,
            "wrist_roll": 0.0,
        },
        "gripper_pct": 50.0,
        # FK of the joints above (0.10.0 retune: was lift -25, elbow 30, wrist 0 at x 0.341 m,
        # past the so-arm101 preset keep-in x 0.34 m).
        "tcp_xyz_m": [0.308, 0.012, 0.180],
    },
    "ready": {
        "label": "Ready (Bench Task Pose)",
        "description": "Balanced forward work-ready pose above center of inspection mat.",
        "joints_deg": {
            "shoulder_pan": 0.0,
            "shoulder_lift": -32.0,
            "elbow_flex": 45.0,
            "wrist_flex": 15.0,
            "wrist_roll": 0.0,
        },
        "gripper_pct": 60.0,
        # FK of the joints above (0.10.0 retune: was lift -10, elbow 40, wrist -20 at x 0.352 m,
        # past the so-arm101 preset keep-in x 0.34 m).
        "tcp_xyz_m": [0.303, 0.012, 0.115],
    },
    "inspect_mat": {
        "label": "Inspect Mat (Camera Down)",
        "description": "Pitches the USB gripper camera downward over the desk inspection mat (+40 deg total pitch within physical stops).",
        "joints_deg": {
            "shoulder_pan": 0.0,
            "shoulder_lift": -35.0,
            "elbow_flex": 52.0,
            "wrist_flex": 23.0,
            "wrist_roll": 0.0,
        },
        "gripper_pct": 50.0,
        "tcp_xyz_m": [0.18, 0.00, 0.11],
    },
    "retract": {
        "label": "Retract (Safe Park)",
        "description": "Tucks the arm cleanly back toward base away from the front workspace.",
        "joints_deg": {
            "shoulder_pan": 0.0,
            "shoulder_lift": -45.0,
            "elbow_flex": 55.0,
            "wrist_flex": 10.0,
            "wrist_roll": 0.0,
        },
        "gripper_pct": 25.0,
        "tcp_xyz_m": [0.04, 0.00, 0.18],
    },
}

# Trust-level hardware speed & torque ceilings for live STS3215 writes
BOB_TRUST_CAPS: dict[int, dict[str, int]] = {
    0: {"speed_cap_pct": 0, "max_speed_steps_s": 0, "torque_cap_pct": 0, "torque_limit_raw": 0},
    1: {"speed_cap_pct": 30, "max_speed_steps_s": 320, "torque_cap_pct": 45, "torque_limit_raw": 450},
    2: {"speed_cap_pct": 60, "max_speed_steps_s": 640, "torque_cap_pct": 65, "torque_limit_raw": 650},
    3: {"speed_cap_pct": 100, "max_speed_steps_s": 1000, "torque_cap_pct": 80, "torque_limit_raw": 800},
}

#: A point the IK's joints miss (by their forward kinematics) by more than this is refused.
BOB_IK_REACH_TOLERANCE_M = 0.005

#: When a move names a pose or a point together with joints, the joints are what move: the gate
#: checks their FK point, and refuses (TARGET_MISMATCH) a named pose or xyz_m farther than this
#: from it. The same 5 mm rule as the IK.
BOB_TARGET_MATCH_TOLERANCE_M = BOB_IK_REACH_TOLERANCE_M

BOB_LIVE_PREFLIGHT_MIN_V = 10.5
BOB_LIVE_PREFLIGHT_MAX_TEMP_C = 60.0

PREFERRED_OLLAMA_MODELS: tuple[str, ...] = (
    "gemma4:e4b-it-qat",
    "qwen3.5:4b",
    "qwen2.5:3b",
    "llama3.2:3b",
    "gemma3:4b",
)


def _is_finite_float(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _read_exact_nonblocking(fd: int, max_bytes: int, timeout_s: float) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while len(buf) < max_bytes:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        rlist, _, _ = select.select([fd], [], [], rem)
        if not rlist:
            break
        chunk = os.read(fd, max_bytes - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _sts3215_checksum(payload: list[int]) -> int:
    return (~sum(payload)) & 0xFF


PORT_NOT_CONFIGURED = "PORT_NOT_CONFIGURED"

# Refusal codes for promotion and arming (SPEC-PAIRING v2 section 4). Request-promotion
# answers them before any approval card is drawn; promote and arm carry them at approval.
CODE_SOFTWARE_HOLD_LATCHED = "SOFTWARE_HOLD_LATCHED"
#: A stop route latches at once, then waits at most this long for the caller's optional body
#: before it runs the rest of the HOLD with the default reason.
STOP_BODY_WAIT_S = 1.0
CODE_LIVE_CHECK_INVALID = "LIVE_CHECK_INVALID"
CODE_EVIDENCE_INCOMPLETE = "EVIDENCE_INCOMPLETE"
CODE_WATCHDOG_BLOCKED = "WATCHDOG_BLOCKED"
#: The margin over the jaw's travel estimate a sequence step that changes the gripper waits.
SEQUENCE_JAW_MARGIN_S = 0.1
#: The live check (or the baseline capture) cannot run now: armed, full auto, the autonomy
#: runner on, a move in flight, or another check running.
CODE_CHECK_NOT_NOW = "CHECK_NOT_NOW"
#: The state an evidence dry run named (``expect_tier``, ``expect_no_card``) changed before
#: its card was drawn: nothing was recorded and no card was drawn.
CODE_DRY_RUN_STATE_CHANGED = "DRY_RUN_STATE_CHANGED"
#: ROBOT.md is not signed or its signature does not verify: the gate changes and signs nothing
#: until a person checks the change and runs ``robot-gate sign``.
CODE_MANIFEST_SIGNATURE_INVALID = "MANIFEST_SIGNATURE_INVALID"
#: A live snapshot where a servo did not answer or reports a fault: no baseline is recorded.
CODE_SNAPSHOT_INCOMPLETE = "SNAPSHOT_INCOMPLETE"
CHECK_LOCK_UNAVAILABLE_REASON = (
    "the robot cannot open the lock file that keeps live checks one at a time, so nothing was "
    "checked or recorded. At the robot, make the cell folder's files belong to the user that "
    "runs the gate."
)
#: Why the motors are not armed when the check lock file cannot be used (same words as above).
CHECK_LOCK_UNUSABLE_ARM_REASON = (
    "the robot cannot open the lock file that keeps live checks one at a time, so the motors stay "
    "disarmed. At the robot, make the cell folder's files belong to the user that runs the gate"
)
#: The gate cannot read its approvers or its spent approvals: no approval could be accepted.
CODE_APPROVALS_UNAVAILABLE = "APPROVALS_UNAVAILABLE"

#: How long /v1/ready (and the request-time refusals) reuse a signature or receipt result
#: whose files have not changed.
READY_CACHE_MAX_AGE_S = 2.0
READY_SCHEMA = "robot-gate.ready/0.1"

#: The software HOLD as a file, so it survives a restart (see RobotGateRuntime.latch_hold_flags).
HOLD_FILE_REL = ".robot-gate/hold.json"


class _RequestRefusal(tuple):
    """``(code, reason)`` of a request-time refusal, with the full ``detail`` for the audit row
    (the reason is fixed words; the detail may name files)."""

    detail: str

    def __new__(cls, code: str, reason: str, *, detail: str | None = None) -> "_RequestRefusal":
        obj = super().__new__(cls, (code, reason))
        obj.detail = reason if detail is None else str(detail)
        return obj


#: One plain sentence per live check word, for replies that reach a phone.
LIVE_CHECK_WORD_SENTENCES = {
    "missing": "there is no live check yet. Run the live check.",
    "expired": "the live check has expired. Run the live check again.",
    "failed": "the last live check did not pass, or cannot be read. Put the arm at rest and run the live check again.",
    "workspace_changed": "the cell's files changed after the live check. Run the live check again.",
    "not_measured": "the last check did not read the servos. Run the live check.",
}


class ReadyBearerInvalid(Exception):
    """GET /v1/ready was sent a device bearer the gate does not know, has revoked, or revoked
    during this request (its enrollment ran out). Answered 401 ``DEVICE_BEARER_INVALID``."""


def _device_is_pinned_approver(device: Any, approvers: dict[str, Any]) -> bool:
    """True when the key the gate confirmed for ``device`` is pinned now under its principal.
    A device with no confirmed key is never one: a record made by 0.8.0 (no pairing id, no
    recorded key) included. Such a phone keeps its bearer for reads and for HOLD; it becomes an
    approver's phone when it pairs again with its key."""
    principal = getattr(device, "principal_id", None)
    if principal is None:
        return False
    fp = getattr(device, "approver_fingerprint", None)
    if fp:
        return (str(principal), str(fp)) in approvers.get("keys", frozenset())
    return False


class HoldFileError(OSError):
    """The HOLD file could not be written or removed. The message names no path."""


#: The HOLD file the gate writes is a few hundred bytes; a larger one is not read.
HOLD_FILE_MAX_BYTES = 64 * 1024


def read_hold_file(root: Path) -> tuple[bool, str | None]:
    """``(latched, reason)`` from ``<cell>/.robot-gate/hold.json``. No file: not latched (a cell
    made before 0.9.0 has none). Anything else there that is not a readable regular file of at
    most 64 KiB holding a HOLD record (a FIFO, a device, a link, a folder, a huge or torn file):
    latched. Only reads, and never waits: the file is opened without blocking and without
    following a link."""
    from .state_files import read_state_file

    path = Path(root) / HOLD_FILE_REL
    try:
        raw = read_state_file(path, HOLD_FILE_MAX_BYTES)
    except FileNotFoundError:
        return False, None
    except OSError:
        return True, "hold_file_unreadable"
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError):
        return True, "hold_file_unreadable"
    if not isinstance(doc, dict):
        return True, "hold_file_unreadable"
    reason = doc.get("reason")
    return True, clean_hold_reason(reason, "hold_restored") if isinstance(reason, str) else "hold_restored"


def hold_file_time(root: Path) -> str | None:
    """When the HOLD in hold.json was latched (UTC, as written), or None. Only for the words a
    screen shows; :func:`read_hold_file` alone decides whether a HOLD is latched."""
    from .state_files import read_state_file

    try:
        doc = json.loads(read_state_file(Path(root) / HOLD_FILE_REL, HOLD_FILE_MAX_BYTES).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return None
    at = doc.get("at") if isinstance(doc, dict) else None
    return at if isinstance(at, str) and len(at) <= 32 else None


def write_hold_file(root: Path, reason: str) -> None:
    """Write the HOLD record atomically. Raises :class:`HoldFileError` (no path in it)."""
    doc = {
        "latched": True,
        "reason": reason,
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "note": "Software HOLD (0 PL/SIL). Removed only by the console release.",
    }
    try:
        atomic_write_text(Path(root) / HOLD_FILE_REL, json.dumps(doc, sort_keys=True) + "\n")
    except OSError as exc:
        raise HoldFileError(f"the HOLD record {HOLD_FILE_REL} could not be written ({type(exc).__name__})") from None


def remove_hold_file(root: Path) -> None:
    """Remove the HOLD record (no file is fine). Raises :class:`HoldFileError` (no path in it)."""
    try:
        os.unlink(Path(root) / HOLD_FILE_REL)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise HoldFileError(f"the HOLD record {HOLD_FILE_REL} could not be removed ({type(exc).__name__})") from None
#: The checklist steps, in their fixed order, and where a person does each.
READY_STEPS: tuple[tuple[str, str], ...] = (
    ("pair", "robot"),
    ("enroll", "robot"),
    ("estop_declare", "robot"),
    ("baseline", "robot"),
    ("live_check", "either"),
    ("estop_statement", "phone"),
    ("evidence", "robot"),
    ("arm", "phone"),
)
#: hardware_profile.json ``source`` written by ``robot-gate init`` (StaticBaselineProvider).
SYNTHETIC_BASELINE_SOURCE = "offline_synthetic_baseline"


def _servo_word(s: dict[str, Any]) -> str:
    raw = str(s.get("name") or s.get("id") or "servo")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:32] or "servo"


def snapshot_problem(read_res: dict[str, Any]) -> str | None:
    """Why a live servo read cannot be a baseline (None when it can): a servo that did not
    answer, or one that reports a fault (status, checksum or hardware error byte)."""
    servos = [s for s in (read_res.get("servos") or []) if isinstance(s, dict)]
    raw_expected = read_res.get("expected_servos")
    expected = raw_expected if isinstance(raw_expected, int) and not isinstance(raw_expected, bool) else len(servos)
    expected = max(expected, len(servos))
    silent = [_servo_word(s) for s in servos if not s.get("online")]
    answered = len(servos) - len(silent)
    if answered < expected:
        names = f" (no answer from: {', '.join(silent)})" if silent else ""
        return (
            f"the baseline was not recorded: {answered} of {expected} servos answered{names}. "
            "Check the servo cables and power, then record it again."
        )
    faulted = [
        _servo_word(s)
        for s in servos
        if str(s.get("status") or "OK").upper() in ("FAULT", "CHECKSUM_FAULT")
        or s.get("checksum_valid") is False
        or int(s.get("hardware_error") or 0) != 0
    ]
    if faulted:
        return (
            f"the baseline was not recorded: servo {', '.join(faulted)} reports a fault. "
            "Clear the fault, then record it again."
        )
    return None


def baseline_state(profile_path: Path) -> dict[str, Any]:
    """Whether hardware_profile.json is a recorded baseline, from the file itself.

    ``{"recorded": bool, "source": word}`` with word ``live`` (a baseline read from hardware),
    ``synthetic`` (the all-zero placeholder ``robot-gate init`` writes, source
    ``offline_synthetic_baseline``), ``missing`` or ``unreadable``. A live baseline with an
    actuator that was offline is not recorded (``live``, recorded false): it must be redone."""
    try:
        doc = json.loads(Path(profile_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"recorded": False, "source": "missing"}
    except (OSError, ValueError):
        return {"recorded": False, "source": "unreadable"}
    if not isinstance(doc, dict) or not isinstance(doc.get("actuators"), list):
        return {"recorded": False, "source": "unreadable"}
    if str(doc.get("source") or "") == SYNTHETIC_BASELINE_SOURCE:
        return {"recorded": False, "source": "synthetic"}
    if any(isinstance(a, dict) and a.get("online") is False for a in doc["actuators"]):
        return {"recorded": False, "source": "live"}
    return {"recorded": True, "source": "live"}


class _StatKeyedCache:
    """Results reused for up to ``max_age_s`` while the files they depend on keep the same
    (inode, size, mtime_ns). Thread-safe; never holds its lock while computing."""

    def __init__(self, max_age_s: float = READY_CACHE_MAX_AGE_S) -> None:
        self.max_age_s = float(max_age_s)
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[Any, float, Any]] = {}
        self.computed: dict[str, int] = {}

    @staticmethod
    def stat_key(paths: Any) -> tuple[Any, ...]:
        out: list[Any] = []
        for p in paths:
            try:
                st = os.stat(p)
            except OSError:
                out.append((str(p), None))
                continue
            out.append((str(p), st.st_ino, st.st_size, st.st_mtime_ns))
        return tuple(out)

    def get(self, name: str, key: Any, compute: Any) -> Any:
        now = time.monotonic()
        with self._lock:
            hit = self._entries.get(name)
        if hit is not None and hit[0] == key and now - hit[1] <= self.max_age_s:
            return hit[2]
        value = compute()
        with self._lock:
            self._entries[name] = (key, now, value)
            self.computed[name] = self.computed.get(name, 0) + 1
        return value

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def drop(self, name: str) -> None:
        """Forget one result, so the next read computes it again."""
        with self._lock:
            self._entries.pop(name, None)


class PortNotConfigured(ValueError):
    """A caller named a serial port that is not the one this gate was started with."""

    code = PORT_NOT_CONFIGURED


class FeetechSTS3215Bus:
    """Thread-safe Feetech STS3215 serial manager for Bob (SO-ARM101).

    - Drives one port, fixed when the gate starts (``default_port``). Every method that takes a
      ``port`` goes through :meth:`resolve_port`, which accepts only that port or a name it had
      at start (``port_aliases``) and refuses anything else before any file is looked at.

    - Serializes ALL `/dev/ttyACM0` operations behind a `threading.Lock` so concurrent
      console requests never collide on the half-duplex TTL bus.
    - `read_all_servos()` is 100% READ-ONLY (`PING 0x01` + `READ_DATA 0x02` regs `0x38..0x3F`).
    - `write_gripper_goal_position()` ONLY ever addresses Servo ID 6 (`gripper`), enforces
      calibrated `[close_steps, open_steps]` clamps, caps speed <= 30%, caps torque <= 40%,
      and reads back actual ID-6 position/load immediately after.
    """

    def __init__(
        self,
        *,
        default_port: str = "/dev/ttyACM0",
        baud: int = 1_000_000,
        close_steps: int = GRIPPER_CLOSE_STEPS,
        open_steps: int = GRIPPER_OPEN_STEPS,
        port_aliases: tuple[str, ...] | list[str] = (),
        port_source: str | None = None,
    ) -> None:
        self.default_port = default_port
        self.port_source = port_source
        # Names accepted for the configured port: computed once here, never from a caller.
        self._port_names = frozenset({default_port, *(str(a) for a in port_aliases if a)})
        self.baud = baud
        self.close_steps = int(close_steps)
        self.open_steps = int(open_steps)
        self._bus_lock = threading.Lock()
        #: The bus-level HOLD flag, set by the gate's latch (``latch_hold_flags``) and cleared only
        #: when the HOLD is released. The goal-position writers check it right after taking the bus
        #: lock, so a write that passed the guard before a HOLD latched never lands after it. The
        #: HOLD's own gripper open (:meth:`open_gripper_bounded`) ignores it.
        self.hold_latched = False
        #: How many writes have sent a packet to the gripper (Servo ID 6), counted under the bus
        #: lock. The HOLD reply says the gripper was released only when its open is still the last.
        self.gripper_writes = 0
        #: ``gripper_writes`` right after the last HOLD gripper open (None: none yet).
        self.release_mark: int | None = None

    def _refuse_on_hold(self, name: str) -> None:
        """Called with the bus lock held, before the first packet of a goal-position write."""
        if self.hold_latched:
            raise HitlBusGuardError(
                f"BUS_GUARD_REFUSED: {name} refused at the bus: Software HOLD latched; nothing was written"
            )

    def port_refusal_message(self) -> str:
        return (
            f"{PORT_NOT_CONFIGURED}: this gate drives only its configured servo port "
            f"({self.default_port}). Set it with \"serial_port\" in gate.yaml (or BOB_SERIAL_PORT) "
            "and restart the gate; a request cannot choose another port."
        )

    def resolve_port(self, port: Any = None) -> str:
        """The port to open for a request that named ``port`` (or none).

        Returns the configured port when ``port`` is empty or names it; raises
        :class:`PortNotConfigured` for anything else. String compare only: the caller's text is
        never looked up on disk.
        """
        if port is None:
            return self.default_port
        if isinstance(port, str):
            text = port.strip()
            if not text or text in self._port_names:
                return self.default_port
        raise PortNotConfigured(self.port_refusal_message())

    def _open_port(self, port: str) -> int:
        if termios is None:
            raise RuntimeError("POSIX termios unavailable on this platform")
        baud_const = getattr(termios, "B1000000", None)
        if baud_const is None:
            raise RuntimeError("termios.B1000000 unsupported on this platform")
        fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[3] = 0
            attrs[4] = baud_const
            attrs[5] = baud_const
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        except Exception:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def _offline_servo_row(sid: int, jname: str, status: str, *, error: str | None = None) -> dict[str, Any]:
        row: dict[str, Any] = {
            "id": sid,
            "name": jname,
            "online": False,
            "status": status,
            "position_steps": 0,
            "position_rad": 0.0,
            "voltage_v": 0.0,
            "temp_c": 0.0,
            "load_ratio": 0.0,
            "load_pct": 0.0,
            "measured_damping": 1.5,
            "measured_frictionloss": 0.08,
        }
        if error is not None:
            row["error"] = error
        return row

    def _ping_and_read_one(self, fd: int, sid: int, jname: str, zero_steps: int) -> dict[str, Any]:
        assert termios is not None
        termios.tcflush(fd, termios.TCIOFLUSH)
        p_body = [sid, 0x02, 0x01]
        os.write(fd, bytes([0xFF, 0xFF, *p_body, _sts3215_checksum(p_body)]))
        ping_resp = _read_exact_nonblocking(fd, 8, 0.05)

        ping_ok = (
            len(ping_resp) >= 6
            and ping_resp[0] == 0xFF
            and ping_resp[1] == 0xFF
            and ping_resp[2] == sid
        )
        if not ping_ok:
            return self._offline_servo_row(sid, jname, "OFFLINE")

        termios.tcflush(fd, termios.TCIOFLUSH)
        r_body = [sid, 0x04, 0x02, 0x38, 0x08]
        os.write(fd, bytes([0xFF, 0xFF, *r_body, _sts3215_checksum(r_body)]))
        rresp = _read_exact_nonblocking(fd, 16, 0.06)

        if len(rresp) >= 14 and rresp[0] == 0xFF and rresp[1] == 0xFF and rresp[2] == sid:
            data = rresp[5:13]
            pos_steps = data[0] | (data[1] << 8)
            raw_load = (data[4] | (data[5] << 8)) & 0x03FF
            load_ratio = round(min(1.0, raw_load / 1000.0), 4)
            volt_v = round(data[6] / 10.0, 2)
            temp_c = float(data[7])
            pos_rad = round(((pos_steps - zero_steps) / 4096.0) * (2.0 * math.pi), 4)
            return {
                "id": sid,
                "name": jname,
                "online": True,
                "status": "OK",
                "position_steps": pos_steps,
                "position_rad": pos_rad,
                "voltage_v": volt_v,
                "temp_c": temp_c,
                "load_ratio": load_ratio,
                "load_pct": round(load_ratio * 100.0, 1),
                "measured_damping": round(1.4 + 0.8 * load_ratio, 3),
                "measured_frictionloss": round(0.06 + 0.12 * load_ratio, 4),
            }

        # Fail closed: responded to PING but READ_DATA timed out or returned a malformed frame
        return self._offline_servo_row(
            sid, jname, "FAULT", error="READ_DATA timeout or malformed frame after PING"
        )

    def _survey_port_present(self, port: str) -> bool:
        return os.path.exists(port)

    def _survey_open(self, port: str) -> int:
        return self._open_port(port)

    def _survey_close(self, handle: Any) -> None:
        os.close(handle)

    def _survey_exchange(self, handle: Any, tx: bytes, rx_len: int) -> bytes:
        """One read-only packet out, its answer in (the survey builds only PING and READ)."""
        assert termios is not None
        termios.tcflush(handle, termios.TCIOFLUSH)
        os.write(handle, tx)
        return _read_exact_nonblocking(handle, rx_len, 0.06)

    def survey_servos(self, *, sim_positions_deg: dict[str, float] | None = None) -> dict[str, Any]:
        """Read-only servo survey (stage 1): position, load, current (0x45), voltage, temperature,
        EEPROM angle limits and offset, per servo, on the configured port under the bus lock.
        With no servo port present, plain sim values marked ``sim``."""
        from . import servo_survey

        port = self.default_port
        joints = list(BOB_STS3215_JOINTS)
        if not self._survey_port_present(port):
            return servo_survey.sim_survey(joints, sim_positions_deg or {}, port=port,
                                           why=f"{port} not present")
        with self._bus_lock:
            handle = self._survey_open(port)
            try:
                def exchange(tx: bytes, rx_len: int) -> bytes:
                    return self._survey_exchange(handle, tx, rx_len)

                return servo_survey.run_survey(exchange, joints, port=port)
            finally:
                self._survey_close(handle)

    def steps_to_gripper_pct(self, steps: int) -> float:
        span = max(1, self.open_steps - self.close_steps)
        pct = ((float(steps) - float(self.close_steps)) / float(span)) * 100.0
        return round(max(0.0, min(100.0, pct)), 1)

    def pct_to_gripper_steps(self, pct: float) -> int:
        clamped_pct = max(0.0, min(100.0, float(pct)))
        raw = int(round(self.close_steps + (clamped_pct / 100.0) * (self.open_steps - self.close_steps)))
        return max(self.close_steps, min(self.open_steps, raw))

    def read_all_servos(
        self,
        *,
        port: str | None = None,
        min_voltage_v: float = 10.5,
        max_temp_c: float = 65.0,
    ) -> dict[str, Any]:
        """Thread-safe, 100% read-only PING + READ telemetry sweep across Servo IDs 1..6."""
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            target_port = self.resolve_port(port)
        except PortNotConfigured as exc:
            return {
                "ok": False,
                "connected": False,
                "port": self.default_port,
                "port_exists": None,
                "source": f"bob_sts3215_readonly:{self.default_port}",
                "captured_at": now_iso,
                "online_servos": 0,
                "expected_servos": len(BOB_STS3215_JOINTS),
                "all_healthy": False,
                "min_voltage_v": 0.0,
                "max_temp_c": 0.0,
                "gripper_position_pct": None,
                "servos": [],
                "error": str(exc),
                "code": PORT_NOT_CONFIGURED,
            }
        base: dict[str, Any] = {
            "ok": False,
            "connected": False,
            "port": target_port,
            "port_exists": Path(target_port).exists(),
            "source": f"bob_sts3215_readonly:{target_port}",
            "captured_at": now_iso,
            "online_servos": 0,
            "expected_servos": len(BOB_STS3215_JOINTS),
            "all_healthy": False,
            "min_voltage_v": 0.0,
            "max_temp_c": 0.0,
            "gripper_position_pct": None,
            "servos": [],
            "error": None,
        }
        if not base["port_exists"]:
            base["error"] = f"{target_port} not present"
            return base

        with self._bus_lock:
            fd: int | None = None
            try:
                fd = self._open_port(target_port)
                servos: list[dict[str, Any]] = []
                for sid, jname, zero_steps in BOB_STS3215_JOINTS:
                    row = self._ping_and_read_one(fd, sid, jname, zero_steps)
                    if row["online"]:
                        if row["voltage_v"] < min_voltage_v or row["temp_c"] >= max_temp_c:
                            row["status"] = "FAULT"
                        elif row["voltage_v"] < (min_voltage_v + 0.5) or row["temp_c"] > (max_temp_c - 10.0):
                            row["status"] = "WARN"
                    servos.append(row)
            except Exception as exc:
                base["error"] = f"{type(exc).__name__}: {exc}"
                return base
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        online_rows = [s for s in servos if s["online"]]
        online_count = len(online_rows)
        min_v = round(min((s["voltage_v"] for s in online_rows), default=0.0), 2)
        max_t = round(max((s["temp_c"] for s in online_rows), default=0.0), 2)
        all_healthy = (
            online_count == len(BOB_STS3215_JOINTS)
            and all(s["voltage_v"] >= min_voltage_v and s["temp_c"] < max_temp_c for s in online_rows)
        )
        grip_row = next((s for s in servos if s["id"] == GRIPPER_SERVO_ID and s["online"]), None)
        grip_pct = self.steps_to_gripper_pct(grip_row["position_steps"]) if grip_row else None

        base.update(
            {
                "ok": online_count > 0,
                "connected": online_count > 0,
                "online_servos": online_count,
                "all_healthy": all_healthy,
                "min_voltage_v": min_v,
                "max_temp_c": max_t,
                "gripper_position_pct": grip_pct,
                "servos": servos,
                "error": None if online_count > 0 else f"no STS3215 servos responded on {target_port}",
            }
        )
        return base

    def to_hardware_snapshot(self, emb_name: str, read_res: dict[str, Any]) -> HardwareSnapshot:
        actuators = [
            ActuatorReading(
                name=str(s["name"]),
                online=bool(s["online"]),
                position_rad=float(s["position_rad"]),
                voltage_v=float(s["voltage_v"]),
                temp_c=float(s["temp_c"]),
                load_ratio=float(s["load_ratio"]),
                measured_damping=float(s["measured_damping"]),
                measured_frictionloss=float(s["measured_frictionloss"]),
            )
            for s in read_res.get("servos", [])
        ]
        return HardwareSnapshot(
            embodiment=emb_name,
            source=str(read_res.get("source") or f"bob_sts3215_readonly:{self.default_port}"),
            captured_at=str(read_res.get("captured_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            actuators=actuators,
            tcp_mm=(70.0, 0.0, 125.0),
            notes="Thread-safe read-only Feetech STS3215 telemetry snapshot (zero motion commanded).",
        )

    def write_gripper_goal_position(
        self,
        *,
        target_steps: int,
        port: str | None = None,
        speed_steps_s: int = GRIPPER_DEFAULT_SPEED_STEPS_S,
        torque_limit: int = GRIPPER_TORQUE_LIMIT_RAW,
    ) -> dict[str, Any]:
        """Slow, torque-capped, strictly clamped STS3215 Goal Position write to ONLY Servo ID 6."""
        sid = GRIPPER_SERVO_ID
        clamped_steps = max(self.close_steps, min(self.open_steps, int(target_steps)))
        clamped_speed = max(50, min(GRIPPER_MAX_SPEED_STEPS_S, int(speed_steps_s)))
        clamped_torque = max(100, min(450, int(torque_limit)))
        target_port = self.resolve_port(port)

        if not Path(target_port).exists():
            raise RuntimeError(f"serial port {target_port} not present")

        with self._bus_lock:
            self._refuse_on_hold("write_gripper_goal_position")
            self.gripper_writes += 1
            fd: int | None = None
            try:
                fd = self._open_port(target_port)
                assert termios is not None

                # 1) Cap Torque Limit (reg 0x30, 2 bytes LE)
                termios.tcflush(fd, termios.TCIOFLUSH)
                t_body = [sid, 0x05, 0x03, 0x30, clamped_torque & 0xFF, (clamped_torque >> 8) & 0xFF]
                os.write(fd, bytes([0xFF, 0xFF, *t_body, _sts3215_checksum(t_body)]))
                _read_exact_nonblocking(fd, 8, 0.04)

                # 2) Torque Enable (reg 0x28 = 1)
                termios.tcflush(fd, termios.TCIOFLUSH)
                e_body = [sid, 0x04, 0x03, 0x28, 0x01]
                os.write(fd, bytes([0xFF, 0xFF, *e_body, _sts3215_checksum(e_body)]))
                _read_exact_nonblocking(fd, 8, 0.04)

                # 3) Write Goal Position (0x2A: pos 2B, time 2B = 0, speed 2B <= 30% cap)
                termios.tcflush(fd, termios.TCIOFLUSH)
                g_body = [
                    sid,
                    0x09,
                    0x03,
                    0x2A,
                    clamped_steps & 0xFF,
                    (clamped_steps >> 8) & 0xFF,
                    0x00,
                    0x00,
                    clamped_speed & 0xFF,
                    (clamped_speed >> 8) & 0xFF,
                ]
                os.write(fd, bytes([0xFF, 0xFF, *g_body, _sts3215_checksum(g_body)]))
                _read_exact_nonblocking(fd, 8, 0.05)

                # Allow slow jaw motion to start/settle and read back Servo ID 6 telemetry
                time.sleep(0.25)
                zero_steps = next(z for i, _, z in BOB_STS3215_JOINTS if i == sid)
                readback = self._ping_and_read_one(fd, sid, "gripper", zero_steps)
                readback["position_pct"] = self.steps_to_gripper_pct(readback["position_steps"])
                return {
                    "servo_id": sid,
                    "port": target_port,
                    "commanded_steps": clamped_steps,
                    "speed_steps_s": clamped_speed,
                    "speed_cap_pct": GRIPPER_MAX_SPEED_PCT,
                    "torque_limit_raw": clamped_torque,
                    "torque_cap_pct": GRIPPER_TORQUE_CAP_PCT,
                    "readback": readback,
                }
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def open_gripper_bounded(
        self,
        *,
        target_steps: int,
        port: str | None = None,
        lock_timeout_s: float = 0.5,
    ) -> bool:
        """The HOLD path's one gripper-open write (decision 2 of 2026-12-12): Servo ID 6 only.

        Called only by :meth:`RobotGateRuntime.hold_gripper_release`, after the HOLD latch is
        set, while a ``bob.sequence`` runs and holds a piece. Bounded in time: it waits at most
        ``lock_timeout_s`` for the bus, sends the goal-position packets with no settle sleep and
        no readback, and gives up (False) on any error. It is not one of the guarded write
        methods; nothing else calls it."""
        sid = GRIPPER_SERVO_ID
        clamped_steps = max(self.close_steps, min(self.open_steps, int(target_steps)))
        speed = GRIPPER_DEFAULT_SPEED_STEPS_S
        torque = max(100, min(450, int(GRIPPER_TORQUE_LIMIT_RAW)))
        try:
            target_port = self.resolve_port(port)
        except Exception:  # noqa: BLE001 - a HOLD never fails on this step
            return False
        if not Path(target_port).exists():
            return False
        if not self._bus_lock.acquire(timeout=max(0.0, float(lock_timeout_s))):
            return False
        self.gripper_writes += 1
        self.release_mark = self.gripper_writes
        fd: int | None = None
        try:
            fd = self._open_port(target_port)
            assert termios is not None
            for body in (
                [sid, 0x05, 0x03, 0x30, torque & 0xFF, (torque >> 8) & 0xFF],
                [sid, 0x04, 0x03, 0x28, 0x01],
                [sid, 0x09, 0x03, 0x2A, clamped_steps & 0xFF, (clamped_steps >> 8) & 0xFF, 0x00, 0x00,
                 speed & 0xFF, (speed >> 8) & 0xFF],
            ):
                termios.tcflush(fd, termios.TCIOFLUSH)
                os.write(fd, bytes([0xFF, 0xFF, *body, _sts3215_checksum(body)]))
                _read_exact_nonblocking(fd, 8, 0.04)
            return True
        except Exception:  # noqa: BLE001 - a HOLD never fails on this step
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            self._bus_lock.release()

    def joint_deg_to_steps(self, joint_name: str, deg: float) -> tuple[int, float]:
        """Convert joint angle in degrees to strictly clamped STS3215 steps (0..4095)."""
        row = next(((sid, jn, z) for sid, jn, z in BOB_STS3215_JOINTS if jn == joint_name), None)
        if row is None:
            raise ValueError(f"unknown Bob joint '{joint_name}'")
        sid, _, zero_steps = row
        lo_deg, hi_deg = BOB_JOINT_LIMITS_DEG[joint_name]
        clamped_deg = max(lo_deg, min(hi_deg, float(deg)))
        raw_steps = int(round(zero_steps + (clamped_deg / 360.0) * 4096.0))
        if sid == GRIPPER_SERVO_ID:
            clamped_steps = max(self.close_steps, min(self.open_steps, raw_steps))
        else:
            step_lo, step_hi = BOB_STEP_GUARD.get(joint_name, (512, 3584))
            clamped_steps = max(step_lo, min(step_hi, raw_steps))
        return clamped_steps, round(clamped_deg, 2)

    def write_arm_goal_positions(
        self,
        *,
        joints_deg: dict[str, float],
        gripper_pct: float | None = None,
        speed_cap_pct: int = 30,
        torque_cap_pct: int = 45,
        speed_steps_s: int | None = None,
        torque_limit_raw: int | None = None,
        port: str | None = None,
    ) -> dict[str, Any]:
        """Thread-safe, speed/torque-clamped STS3215 Goal Position write across Bob's arm joints."""
        target_port = self.resolve_port(port)
        if not Path(target_port).exists():
            raise RuntimeError(f"serial port {target_port} not present")

        eff_speed_cap_pct = max(5, min(100, int(speed_cap_pct)))
        eff_torque_cap_pct = max(10, min(80, int(torque_cap_pct)))
        # STS3215 max speed ~3400 steps/s; keep smooth conservative scaling
        max_allowed_steps_s = max(60, min(1000, int(round(10.0 * eff_speed_cap_pct))))
        clamped_speed = (
            max(50, min(max_allowed_steps_s, int(speed_steps_s)))
            if speed_steps_s is not None
            else max_allowed_steps_s
        )
        max_allowed_torque = max(100, min(800, int(round(eff_torque_cap_pct * 10))))
        clamped_torque = (
            max(100, min(max_allowed_torque, int(torque_limit_raw)))
            if torque_limit_raw is not None
            else max_allowed_torque
        )

        plan: list[tuple[int, str, int, int, float]] = []
        for sid, jname, zero_steps in BOB_STS3215_JOINTS:
            if sid == GRIPPER_SERVO_ID:
                if gripper_pct is not None:
                    steps = self.pct_to_gripper_steps(float(gripper_pct))
                    deg = round(((steps - zero_steps) / 4096.0) * 360.0, 2)
                    plan.append((sid, jname, zero_steps, steps, deg))
                elif jname in joints_deg:
                    steps, deg = self.joint_deg_to_steps(jname, float(joints_deg[jname]))
                    plan.append((sid, jname, zero_steps, steps, deg))
            elif jname in joints_deg:
                steps, deg = self.joint_deg_to_steps(jname, float(joints_deg[jname]))
                plan.append((sid, jname, zero_steps, steps, deg))

        if not plan:
            raise ValueError("no valid Bob joints specified for goal position write")

        with self._bus_lock:
            self._refuse_on_hold("write_arm_goal_positions")
            if any(sid == GRIPPER_SERVO_ID for sid, *_rest in plan):
                self.gripper_writes += 1
            fd: int | None = None
            try:
                fd = self._open_port(target_port)
                assert termios is not None
                commanded: list[dict[str, Any]] = []
                for sid, jname, _zero, c_steps, c_deg in plan:
                    # Gripper keeps extra conservative torque ceiling <= 450
                    j_torque = min(clamped_torque, 450) if sid == GRIPPER_SERVO_ID else clamped_torque
                    j_speed = min(clamped_speed, GRIPPER_MAX_SPEED_STEPS_S) if sid == GRIPPER_SERVO_ID else clamped_speed

                    # 1) Cap Torque Limit (reg 0x30, 2B LE)
                    termios.tcflush(fd, termios.TCIOFLUSH)
                    t_body = [sid, 0x05, 0x03, 0x30, j_torque & 0xFF, (j_torque >> 8) & 0xFF]
                    os.write(fd, bytes([0xFF, 0xFF, *t_body, _sts3215_checksum(t_body)]))
                    _read_exact_nonblocking(fd, 8, 0.04)

                    # 2) Torque Enable (reg 0x28 = 1)
                    termios.tcflush(fd, termios.TCIOFLUSH)
                    e_body = [sid, 0x04, 0x03, 0x28, 0x01]
                    os.write(fd, bytes([0xFF, 0xFF, *e_body, _sts3215_checksum(e_body)]))
                    _read_exact_nonblocking(fd, 8, 0.04)

                    # 3) Write Goal Position (reg 0x2A: pos 2B, time 2B=0, speed 2B)
                    termios.tcflush(fd, termios.TCIOFLUSH)
                    g_body = [
                        sid,
                        0x09,
                        0x03,
                        0x2A,
                        c_steps & 0xFF,
                        (c_steps >> 8) & 0xFF,
                        0x00,
                        0x00,
                        j_speed & 0xFF,
                        (j_speed >> 8) & 0xFF,
                    ]
                    os.write(fd, bytes([0xFF, 0xFF, *g_body, _sts3215_checksum(g_body)]))
                    _read_exact_nonblocking(fd, 8, 0.05)

                    commanded.append(
                        {
                            "id": sid,
                            "name": jname,
                            "commanded_steps": c_steps,
                            "commanded_deg": c_deg,
                            "speed_steps_s": j_speed,
                            "torque_limit_raw": j_torque,
                        }
                    )

                # Allow slow bounded motion to start and read back all 6 servos
                time.sleep(0.25)
                readback_servos: list[dict[str, Any]] = []
                for sid, jname, zero_steps in BOB_STS3215_JOINTS:
                    row = self._ping_and_read_one(fd, sid, jname, zero_steps)
                    row["position_deg"] = round(math.degrees(float(row["position_rad"])), 1)
                    if sid == GRIPPER_SERVO_ID and row["online"]:
                        row["position_pct"] = self.steps_to_gripper_pct(row["position_steps"])
                    readback_servos.append(row)

                return {
                    "port": target_port,
                    "commanded_joints": commanded,
                    "speed_steps_s": clamped_speed,
                    "speed_cap_pct": eff_speed_cap_pct,
                    "torque_limit_raw": clamped_torque,
                    "torque_cap_pct": eff_torque_cap_pct,
                    "readback_servos": readback_servos,
                }
            finally:
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass


class FeetechDirectTelemetryProvider:
    """Zero-dependency, thread-safe read-only TelemetryProvider backed by `FeetechSTS3215Bus`."""

    def __init__(self, bus: FeetechSTS3215Bus, port: str | None = None) -> None:
        self.bus = bus
        self.port = port

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        res = self.bus.read_all_servos(
            port=self.port,
            min_voltage_v=embodiment.min_bus_voltage_v,
            max_temp_c=embodiment.max_temp_c,
        )
        if not res["connected"]:
            raise RuntimeError(res.get("error") or f"unable to read STS3215 servos on {res['port']}")
        return self.bus.to_hardware_snapshot(embodiment.name, res)


# ==============================================================================
# Thread-Safe Gripper Camera Manager (USB V4L2 MJPEG via ffmpeg / cv2 + Pillow)
# ==============================================================================
class GripperCameraManager:
    """Single-owner background frame cache for Bob's USB gripper camera (`/dev/video*`).

    - Multiple browser clients read cached JPEG bytes under a lock, NEVER fighting over `/dev/videoX`.
    - Auto-detects connected USB/UVC capture devices on Raspberry Pi 5 (skipping `pispbe` ISP
      and `rpi-hevc-dec` codec nodes).
    - Uses zero-CPU `ffmpeg -c:v copy -f mjpeg pipe:1` (or `cv2.VideoCapture` fallback).
    - Lazy-starts on first request and auto-stops after idle timeout so no stale process lingers.
    - Always returns a crisp Pillow Warm Workshop status JPEG (HTTP 200) if offline, NEVER 500.
    """

    def __init__(
        self,
        *,
        preferred_device: str | None = None,
        width: int = 640,
        height: int = 480,
        target_fps: int = 10,
        idle_timeout_s: float = 60.0,
    ) -> None:
        self._preferred_device = preferred_device
        self._width = width
        self._height = height
        self._target_fps = target_fps
        self._idle_timeout_s = idle_timeout_s
        self._lock = threading.RLock()
        self._latest_jpeg: bytes | None = None
        self._latest_monotonic: float = 0.0
        self._last_access_monotonic: float = 0.0
        self._frame_count: int = 0
        self._fps_ema: float = 0.0
        self._resolution: tuple[int, int] = (width, height)
        self._device: str | None = None
        self._device_name: str | None = None
        self._backend: str = "none"
        self._connected: bool = False
        self._error: str | None = None
        self._worker: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._proc: subprocess.Popen[bytes] | None = None
        self._last_retry_monotonic: float = 0.0

    def _disabled(self) -> bool:
        flag = (os.environ.get("BOB_CAMERA_DISABLED") or "").strip().lower()
        return flag in ("1", "true", "yes")

    def detect_candidates(self) -> list[tuple[str, str]]:
        """Return ordered list of `(device_path, human_name)` prioritizing USB gripper cameras."""
        if self._disabled():
            return []
        env_dev = (os.environ.get("BOB_CAMERA_DEVICE") or "").strip()
        if env_dev.lower() in ("none", "off", "disabled"):
            return []
        if env_dev and Path(env_dev).exists():
            return [(env_dev, f"configured:{Path(env_dev).name}")]
        if self._preferred_device and Path(self._preferred_device).exists():
            return [(self._preferred_device, f"configured:{Path(self._preferred_device).name}")]

        sys_v4l = Path("/sys/class/video4linux")
        usb_nodes: list[tuple[int, str, str]] = []
        other_nodes: list[tuple[int, str, str]] = []
        skip_keywords = ("pispbe", "hevc", "bcm2835", "unicam", "rp1-cfe", "isp", "codec", "dec", "enc")

        if sys_v4l.is_dir():
            for entry in sys_v4l.iterdir():
                m = re.fullmatch(r"video(\d+)", entry.name)
                if not m:
                    continue
                idx = int(m.group(1))
                dev_path = f"/dev/{entry.name}"
                if not Path(dev_path).exists():
                    continue
                try:
                    name = (entry / "name").read_text(encoding="utf-8", errors="ignore").strip()
                except Exception:
                    name = entry.name
                low = name.lower()
                if any(sk in low for sk in skip_keywords):
                    continue
                is_usb = any(k in low for k in ("usb", "cam", "uvc", "webcam", "hd", "gripper", "oak"))
                if is_usb:
                    usb_nodes.append((idx, dev_path, name))
                else:
                    other_nodes.append((idx, dev_path, name))

        usb_nodes.sort(key=lambda t: t[0])
        other_nodes.sort(key=lambda t: t[0])
        out = [(p, n) for _, p, n in usb_nodes] + [(p, n) for _, p, n in other_nodes]
        if not out and Path("/dev/video0").exists():
            out.append(("/dev/video0", "video0"))
        return out

    def _probe_dimensions(self, jpeg_bytes: bytes) -> tuple[int, int]:
        try:
            from PIL import Image

            with Image.open(io.BytesIO(jpeg_bytes)) as im:
                return (int(im.width), int(im.height))
        except Exception:
            return (self._width, self._height)

    def _record_frame(self, jpeg_bytes: bytes, device: str, dev_name: str, backend: str) -> None:
        now = time.monotonic()
        with self._lock:
            if self._latest_monotonic > 0.0:
                dt = max(1e-3, now - self._latest_monotonic)
                inst_fps = min(60.0, 1.0 / dt)
                self._fps_ema = inst_fps if self._fps_ema <= 0.0 else (0.75 * self._fps_ema + 0.25 * inst_fps)
            if self._frame_count == 0:
                self._resolution = self._probe_dimensions(jpeg_bytes)
            self._latest_jpeg = jpeg_bytes
            self._latest_monotonic = now
            self._frame_count += 1
            self._device = device
            self._device_name = dev_name
            self._backend = backend
            self._connected = True
            self._error = None

    def _run_ffmpeg_device(self, device: str, dev_name: str) -> bool:
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            return False
        cmd = [
            ffmpeg_bin,
            "-loglevel",
            "error",
            "-f",
            "v4l2",
            "-input_format",
            "mjpeg",
            "-video_size",
            f"{self._width}x{self._height}",
            "-framerate",
            str(self._target_fps),
            "-i",
            device,
            "-c:v",
            "copy",
            "-f",
            "mjpeg",
            "pipe:1",
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with self._lock:
            self._proc = proc

        buf = bytearray()
        got_any_frame = False
        start_t = time.monotonic()
        try:
            assert proc.stdout is not None
            fd = proc.stdout.fileno()
            while not self._stop_event.is_set():
                with self._lock:
                    idle_s = time.monotonic() - self._last_access_monotonic
                if idle_s > self._idle_timeout_s:
                    break
                rlist, _, _ = select.select([fd], [], [], 0.25)
                if not rlist:
                    if proc.poll() is not None:
                        break
                    if not got_any_frame and (time.monotonic() - start_t) > 3.0:
                        break
                    continue
                chunk = os.read(fd, 8192)
                if not chunk:
                    break
                buf.extend(chunk)
                if len(buf) > 2_000_000:
                    del buf[:-262_144]
                while True:
                    soi = buf.find(b"\xff\xd8")
                    if soi == -1:
                        buf.clear()
                        break
                    eoi = buf.find(b"\xff\xd9", soi + 2)
                    if eoi == -1:
                        if soi > 0:
                            del buf[:soi]
                        break
                    frame = bytes(buf[soi : eoi + 2])
                    del buf[: eoi + 2]
                    if len(frame) >= 512:
                        got_any_frame = True
                        self._record_frame(frame, device, dev_name, "ffmpeg_v4l2_mjpeg")
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            with self._lock:
                if self._proc is proc:
                    self._proc = None
        return got_any_frame

    def _run_cv2_device(self, device: str, dev_name: str) -> bool:
        try:
            import cv2  # type: ignore[import-not-found]
        except Exception:
            return False
        cap = cv2.VideoCapture(device)
        if not cap.isOpened():
            return False
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, float(self._width))
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, float(self._height))
        cap.set(cv2.CAP_PROP_FPS, float(self._target_fps))
        got_any = False
        try:
            interval = 1.0 / max(1, self._target_fps)
            while not self._stop_event.is_set():
                with self._lock:
                    if (time.monotonic() - self._last_access_monotonic) > self._idle_timeout_s:
                        break
                ok, frame = cap.read()
                if not ok or frame is None:
                    break
                enc_ok, encoded = cv2.imencode(".jpg", frame, [int(cv2.IMWRITE_JPEG_QUALITY), 82])
                if enc_ok:
                    got_any = True
                    self._record_frame(encoded.tobytes(), device, dev_name, "opencv_v4l2")
                time.sleep(interval)
        finally:
            cap.release()
        return got_any

    def _capture_loop(self) -> None:
        candidates = self.detect_candidates()
        if not candidates:
            with self._lock:
                self._connected = False
                self._error = "no USB gripper camera detected on /dev/video*"
            return

        any_succeeded = False
        for device, dev_name in candidates:
            if self._stop_event.is_set():
                break
            if self._run_ffmpeg_device(device, dev_name):
                any_succeeded = True
                break
            if self._run_cv2_device(device, dev_name):
                any_succeeded = True
                break

        with self._lock:
            if not any_succeeded:
                self._connected = False
                self._error = f"unable to read frames from candidates: {[c[0] for c in candidates]}"
            else:
                # Worker exited due to idle timeout or stop; preserve last frame info cleanly
                self._connected = (time.monotonic() - self._latest_monotonic) < 5.0

    def ensure_started(self, *, wait_s: float = 0.0) -> None:
        now = time.monotonic()
        with self._lock:
            self._last_access_monotonic = now
            if self._disabled():
                if self._latest_jpeg is None:
                    self._connected = False
                    self._error = "camera disabled via BOB_CAMERA_DISABLED"
                return
            alive = self._worker is not None and self._worker.is_alive()
            if not alive and (now - self._last_retry_monotonic) >= 3.0:
                self._stop_event.clear()
                self._last_retry_monotonic = now
                t = threading.Thread(target=self._capture_loop, name="bob-gripper-cam", daemon=True)
                self._worker = t
                t.start()
        if wait_s > 0.0:
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                with self._lock:
                    if self._latest_jpeg is not None and (time.monotonic() - self._latest_monotonic) < 4.0:
                        return
                    if self._worker is None or not self._worker.is_alive():
                        return
                time.sleep(0.08)

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            proc = self._proc
        if proc is not None:
            try:
                proc.terminate()
            except Exception:
                pass

    @staticmethod
    def placeholder_lines(subtitle: str) -> list[str]:
        """Every line of text the offline placeholder JPEG prints. Fixed words only: never a
        device path, a by-id name or a URL (the picture goes to paired phones; D2). A subtitle
        that names one is replaced."""
        from .cameras import DEVICE_LEAK

        sub = str(subtitle or "").strip() or "Gripper camera offline"
        if DEVICE_LEAK.search(sub) or "/" in sub:
            sub = "Camera offline"
        return [
            "GRAFT ROBOTICS  |  BOB GRIPPER CAMERA",
            "CAMERA OFFLINE / NO SIGNAL",
            sub[:72],
            "Plug the USB camera into the robot computer and refresh.",
            f"Timestamp (UTC): {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
            "Deterministic L0 OBSERVE telemetry - zero actuator motion commanded.",
        ]

    def render_placeholder_jpeg(self, subtitle: str = "Gripper camera offline") -> bytes:
        """Render a crisp Warm Workshop status JPEG using Pillow (always valid JPEG, never 500).
        Its text is :meth:`placeholder_lines`."""
        from PIL import Image, ImageDraw

        lines = self.placeholder_lines(subtitle)

        w, h = self._width, self._height
        img = Image.new("RGB", (w, h), (245, 242, 235))  # #F5F2EB Warm Workshop paper
        draw = ImageDraw.Draw(img)
        draw.rectangle([20, 20, w - 20, h - 20], fill=(255, 253, 249), outline=(218, 210, 195), width=2)
        draw.rectangle([20, 20, w - 20, 74], fill=(31, 111, 74))  # #1F6F4A moss header
        draw.text((38, 38), lines[0], fill=(255, 253, 249))
        draw.rounded_rectangle([38, 102, 226, 134], radius=12, fill=(253, 235, 228), outline=(232, 93, 42), width=2)
        draw.text((54, 112), lines[1], fill=(194, 65, 12))
        draw.text((38, 160), lines[2], fill=(24, 23, 21))
        draw.text((38, 192), lines[3], fill=(87, 82, 74))
        draw.text((38, 224), lines[4], fill=(87, 82, 74))
        draw.text((38, h - 54), lines[5], fill=(31, 111, 74))
        out = io.BytesIO()
        img.save(out, format="JPEG", quality=85)
        return out.getvalue()

    def status_snapshot(self, *, trigger_start: bool = True, wait_s: float = 1.6) -> dict[str, Any]:
        if trigger_start:
            self.ensure_started(wait_s=wait_s)
        with self._lock:
            now = time.monotonic()
            has_frame = self._latest_jpeg is not None and self._latest_monotonic > 0.0
            age_s = round(max(0.0, now - self._latest_monotonic), 3) if has_frame else None
            connected = bool(self._connected and has_frame and age_s is not None and age_s < 5.0)
            return {
                "connected": connected,
                "device": self._device,
                "device_name": self._device_name,
                "backend": self._backend if connected else "placeholder_pillow",
                "resolution": [self._resolution[0], self._resolution[1]],
                "width": self._resolution[0],
                "height": self._resolution[1],
                "fps": round(self._fps_ema, 1) if connected else 0.0,
                "frame_count": self._frame_count,
                "last_frame_age_s": age_s,
                "frame_url": "/v1/camera/frame.jpg",
                "stream_url": "/v1/camera/stream.mjpg",
                "error": None if connected else (self._error or "camera offline"),
            }

    def get_frame_with_age(self, *, wait_s: float = 1.8) -> tuple[bytes, bool, str | None, int | None]:
        """Like :meth:`get_frame_jpeg`, plus the age of the newest frame in ms (None when there
        has been none). ``wait_s`` 0 answers from the cache at once (and starts the camera)."""
        self.ensure_started(wait_s=wait_s)
        with self._lock:
            now = time.monotonic()
            age_ms = int((now - self._latest_monotonic) * 1000) if self._latest_jpeg is not None else None
            if self._latest_jpeg is not None and (now - self._latest_monotonic) < 5.0:
                return self._latest_jpeg, True, self._device, age_ms
        # Fixed words: the error text can list candidate device paths (D2).
        return self.render_placeholder_jpeg("Gripper camera offline"), False, None, age_ms

    def get_frame_jpeg(self, *, wait_s: float = 1.8) -> tuple[bytes, bool, str | None]:
        self.ensure_started(wait_s=wait_s)
        with self._lock:
            now = time.monotonic()
            if self._latest_jpeg is not None and (now - self._latest_monotonic) < 5.0:
                return self._latest_jpeg, True, self._device
        return self.render_placeholder_jpeg("Gripper camera offline"), False, None


def _serialize_any(obj: Any) -> Any:
    """Safely convert dataclasses / mappings / tuples into JSON-friendly structures."""
    if obj is None or isinstance(obj, (str, int, float, bool)):
        return obj
    if is_dataclass(obj) and not isinstance(obj, type):
        return _serialize_any(asdict(obj))
    if isinstance(obj, dict):
        return {str(k): _serialize_any(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [_serialize_any(v) for v in obj]
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        return _serialize_any(obj.to_dict())
    if hasattr(obj, "__dict__"):
        return {str(k): _serialize_any(v) for k, v in vars(obj).items() if not str(k).startswith("_")}
    return str(obj)


def _extract_end_effectors_summary(manifest: Any, emb: Any) -> list[dict[str, Any]]:
    """Read end-effector HAL metadata safely without tight coupling to manifest/mechanics internals."""
    raw_items: list[dict[str, Any]] = []

    emb_ee_multi = getattr(emb, "end_effectors", None)
    emb_ee_single = getattr(emb, "end_effector", None)
    manifest_ees = getattr(manifest, "end_effectors", None)

    def _push_entry(key: str, val: Any) -> None:
        ser = _serialize_any(val)
        if isinstance(ser, dict):
            entry = dict(ser)
            entry.setdefault("id", key)
            entry.setdefault("family", entry.get("kind") or "parallel_2f")
            entry.setdefault("driver", getattr(emb, "hal_driver", "castor_hal"))
            entry.setdefault("fail_safe_on_software_hold", "maintain_grasp")
            entry["configured_in_manifest"] = True
            raw_items.append(entry)
        elif ser:
            raw_items.append(
                {
                    "id": key,
                    "family": str(ser),
                    "driver": getattr(emb, "hal_driver", "castor_hal"),
                    "fail_safe_on_software_hold": "maintain_grasp",
                    "configured_in_manifest": True,
                }
            )

    if isinstance(emb_ee_multi, dict) and emb_ee_multi:
        for k, v in emb_ee_multi.items():
            _push_entry(str(k), v)
    elif isinstance(emb_ee_multi, (list, tuple)) and emb_ee_multi:
        for idx, v in enumerate(emb_ee_multi):
            _push_entry(f"ee_{idx}", v)

    if emb_ee_single is not None and not raw_items:
        _push_entry("primary_end_effector", emb_ee_single)

    if not raw_items and manifest_ees:
        if isinstance(manifest_ees, dict):
            for k, v in manifest_ees.items():
                _push_entry(str(k), v)
        elif isinstance(manifest_ees, (list, tuple)):
            for idx, v in enumerate(manifest_ees):
                _push_entry(f"ee_{idx}", v)

    if raw_items:
        return raw_items

    # Graceful default derived from EmbodimentSpec when manifest has no v1.1 end_effector block yet
    hal_lower = str(getattr(emb, "hal_driver", "")).lower()
    emb_lower = str(getattr(emb, "name", "")).lower()
    if "asimov" in emb_lower or "humanoid" in emb_lower:
        family = "dexterous_5f"
    elif "vac" in hal_lower or "piab" in hal_lower:
        family = "vacuum_suction"
    elif "chuck" in hal_lower:
        family = "concentric_3f"
    elif "atc" in hal_lower or "mag" in hal_lower:
        family = "magnetic_atc"
    else:
        family = "parallel_2f"

    return [
        {
            "id": f"{getattr(emb, 'name', 'robot')}_primary_tool",
            "family": family,
            "driver": getattr(emb, "hal_driver", "castor_hal"),
            "max_contact_force_n": getattr(emb, "max_contact_force_n", 60.0),
            "allowed_tools": list(getattr(emb, "allowed_tools", ())),
            "fail_safe_on_software_hold": "maintain_grasp",
            "configured_in_manifest": False,
        }
    ]


def _default_ratchet_inbox() -> list[dict[str, Any]]:
    """Two made-up hazard notes for a practice cell, so its inbox has something to try."""
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return [
        {
            "item_id": "ratchet-001",
            "created_at": now_iso,
            "status": "pending",
            "tier_triggered": "tier3_semantic_critic",
            "decision": "DENY",
            "verb": "pour",
            "source_object_id": "unlabeled_shop_jug_01",
            "target_object_id": "degreaser_basin_ammonia",
            "camera_caption": "Overhead OAK-D Pro: white HDPE jug with partial 'BLEACH' label positioned over ammonia wash basin.",
            "critic_id": "vlm-visual-cue-critic/0.1",
            "reason": "VLM caption detects bleach + ammonia mixing hazard (GHS chloramine toxic gas).",
            "suggested_tags": {
                "unlabeled_shop_jug_01": ["oxidizer_bleach"],
                "degreaser_basin_ammonia": ["ammonia_base"],
            },
            "confidence": 0.92,
        },
        {
            "item_id": "ratchet-002",
            "created_at": now_iso,
            "status": "pending",
            "tier_triggered": "tier2_provenance_gate",
            "decision": "ESCALATE_L1_HUMAN",
            "verb": "insert",
            "source_object_id": "coolant_bottle_hairline_02",
            "target_object_id": "fixture_nest_b",
            "camera_caption": "Wrist cam: translucent vessel shows visible hairline crack along lower seam.",
            "critic_id": "vlm-visual-cue-critic/0.1",
            "reason": "VLM visual inspection detects structural hairline crack on vessel -> inspect & ratchet fragile_cracked.",
            "suggested_tags": {
                "coolant_bottle_hairline_02": ["fragile_cracked"],
            },
            "confidence": 0.89,
        },
    ]


def _authority_details(approval: Any, lease_ticket: Any, plan_hash: str) -> dict[str, Any]:
    """Who authorized a live write: a per-move AUTHORIZE, or the AUTHORIZE that issued the
    full-auto lease the move ran inside."""
    if approval is not None:
        return {
            "principal": approval.principal_id,
            "authority": approval.message_id,
            "plan_hash": approval.pending.plan_hash,
            "model_id": approval.pending.model_id,
            "estop_attest_id": approval.pending.tool_args.get("estop_attest_id"),
        }
    sess = lease_ticket.session
    return {
        "principal": sess.principal_id,
        "authority": sess.authority,
        "plan_hash": plan_hash,
        "model_id": "none",
        "estop_attest_id": None,
        "full_auto_lease_id": sess.lease_id,
        "skill_hash": lease_ticket.skill_hash,
    }


def _write_ephemeral_clear_token(token: str) -> Path | None:
    """Persist ephemeral clear token with 0600 mode outside the workspace (NEVER inside .robot-gate/).

    Written to the first path of ``device_auth.clear_token_paths()`` that can be created: the
    same list the secret-mode check and the console commands use."""
    from .device_auth import clear_token_paths

    for path in clear_token_paths():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, (token + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            return path
        except OSError:
            continue
    return None


#: The console's own steps. Each route answers only a caller on this computer and checks the clear
#: token itself, so on this computer they need no GRAFT_API_TOKEN beside it.
CONSOLE_CLEAR_TOKEN_ROUTES = frozenset({
    "/v1/release",
    "/v1/estop/clear",
    "/v1/pair/begin",
    "/v1/pair/cancel",
    "/v1/pair/revoke",
    "/v1/approvers/enroll",
})


def _resolve_clear_token(state: Any) -> str:
    """Always return a non-empty clear token.

    Priority:
      1. GRAFT_CLEAR_TOKEN env var
      2. Per-boot ephemeral `secrets.token_urlsafe(32)` cached on state/runtime

    GRAFT_API_TOKEN is never the clear token: agents and glasses hold that one, and only a person
    at the robot releases a HOLD.
    """
    env_clear = (os.environ.get("GRAFT_CLEAR_TOKEN") or "").strip()
    if env_clear:
        return env_clear

    runtime_obj = getattr(state, "runtime", None)
    for holder in (state, runtime_obj):
        if holder is None:
            continue
        eph = getattr(holder, "_ephemeral_clear_token", None)
        if isinstance(eph, str) and eph.strip():
            return eph.strip()

    tok = secrets.token_urlsafe(32)
    token_file = _write_ephemeral_clear_token(tok)
    for holder in (state, runtime_obj):
        if holder is None:
            continue
        try:
            setattr(holder, "_ephemeral_clear_token", tok)
            setattr(holder, "_clear_token_file", token_file)
        except Exception:
            pass
    return tok


def _extract_clear_token(headers: Any) -> str:
    """Extract clear token from `X-Graft-Clear-Token` (preferred) or `Authorization: Bearer <token>`."""
    hdr_clear = (headers.get("x-graft-clear-token") or "").strip()
    if hdr_clear:
        return hdr_clear
    auth_header = (headers.get("authorization") or "").strip()
    scheme, _, provided = auth_header.partition(" ")
    if scheme.lower() == "bearer" and provided.strip():
        return provided.strip()
    return ""


def _stage_status(stage: Any) -> str:
    raw = getattr(stage, "status", None)
    if isinstance(raw, str) and raw.strip():
        return raw.strip().upper()
    return "PASS" if getattr(stage, "passed", False) else "FAIL"


def _hardware_drift_status(receipt: GateReceipt) -> str | None:
    for stage in receipt.stages:
        if getattr(stage, "name", "") == "hardware_drift":
            return _stage_status(stage)
    return None


class WatchdogHeartbeatPusher:
    """Opt-in background daemon thread sending authenticated heartbeats to `graft-watchdog`.

    - Periodically (`interval_s = 0.1`, monotonic clock) dispatches authenticated
      `POST {GRAFT_WATCHDOG_URL}/heartbeat` with `Authorization: Bearer <GRAFT_WATCHDOG_TOKEN>`
      ONLY while `estop` is NOT latched AND `hold` is NOT active.
    - The instant `estop` or `hold` engages, heartbeating stops immediately and a fail-safe
      `POST {GRAFT_WATCHDOG_URL}/stop` is dispatched so the Rust watchdog trips deterministically
      even if Python freezes.
    """

    def __init__(
        self,
        runtime: "RobotGateRuntime",
        *,
        interval_s: float = 0.1,
    ) -> None:
        self._runtime = runtime
        self.interval_s: float = max(0.01, float(interval_s))
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._stop_sent_for_hold: bool = False
        # Held by whoever sends the stop for the current hold (this loop or notify_hold_engaged),
        # so a caller that finds the stop already sent sees the finished result.
        self._stop_send_lock = threading.Lock()
        self.last_hold_stop_ok: bool = False
        self.heartbeats_sent: int = 0
        self.heartbeats_failed: int = 0
        self.stops_sent: int = 0
        self.last_heartbeat_monotonic: float | None = None

    @property
    def is_running(self) -> bool:
        t = self._thread
        return bool(t is not None and t.is_alive() and not self._stop_event.is_set())

    def _is_hold_or_estop_active(self) -> bool:
        return bool(self._runtime.estop_latched or getattr(self._runtime, "hold_latched", False))

    def start(self) -> bool:
        """Start the daemon pusher thread cleanly ONLY when `watchdog_url` is configured."""
        with self._lock:
            if not self._runtime.watchdog_url:
                return False
            if self._thread is not None and self._thread.is_alive():
                return True
            self._stop_event.clear()
            self._wake_event.clear()
            self._stop_sent_for_hold = False
            t = threading.Thread(
                target=self._run_loop,
                name="graft-watchdog-heartbeat-pusher",
                daemon=True,
            )
            self._thread = t
            t.start()
            return True

    def stop(self, timeout_s: float = 2.0) -> None:
        """Stop the background heartbeat thread cleanly and wait for exit."""
        self._stop_event.set()
        self._wake_event.set()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.0, float(timeout_s)))

    def notify_hold_engaged(self, reason: str = "estop_latched") -> bool:
        """Immediately halt heartbeating and dispatch fail-safe `POST /stop`.

        Returns False when a stop was already sent for this hold (``last_hold_stop_ok`` then says
        whether that one reached the watchdog)."""
        with self._stop_send_lock:
            with self._lock:
                already_sent = self._stop_sent_for_hold
                self._stop_sent_for_hold = True
            self._wake_event.set()
            if already_sent or not self._runtime.watchdog_url:
                return False
            ok = self._runtime._notify_watchdog_stop(reason)
            with self._lock:
                self.last_hold_stop_ok = ok
                if ok:
                    self.stops_sent += 1
            return ok

    def notify_stop(self, reason: str = "estop_latched") -> bool:
        """Alias for `notify_hold_engaged(reason)` halting heartbeats and posting `/stop`."""
        return self.notify_hold_engaged(reason)

    def notify_hold_cleared(self) -> None:
        """Reset fail-safe stop latch once hold/estop is cleared so heartbeating may resume."""
        with self._lock:
            self._stop_sent_for_hold = False
        self._wake_event.set()

    def _run_loop(self) -> None:
        next_tick = time.monotonic()
        while not self._stop_event.is_set():
            now = time.monotonic()
            if now < next_tick:
                wait_s = min(next_tick - now, self.interval_s)
                self._wake_event.wait(timeout=wait_s)
                self._wake_event.clear()
                if self._stop_event.is_set():
                    break

            if not self._runtime.watchdog_url:
                next_tick = time.monotonic() + self.interval_s
                continue

            if self._is_hold_or_estop_active():
                with self._stop_send_lock:
                    should_send_stop = False
                    with self._lock:
                        if not self._stop_sent_for_hold:
                            self._stop_sent_for_hold = True
                            should_send_stop = True
                    if should_send_stop:
                        reason = self._runtime.estop_reason or "software_hold_latched"
                        ok = self._runtime._notify_watchdog_stop(reason)
                        with self._lock:
                            self.last_hold_stop_ok = ok
                            if ok:
                                self.stops_sent += 1
                next_tick = time.monotonic() + self.interval_s
                continue

            with self._lock:
                self._stop_sent_for_hold = False

            # Re-check immediately before network I/O to eliminate race with latch_estop()
            if self._is_hold_or_estop_active() or self._stop_event.is_set():
                continue

            ok = self._runtime._notify_watchdog_heartbeat()
            with self._lock:
                if ok:
                    self.heartbeats_sent += 1
                    self.last_heartbeat_monotonic = time.monotonic()
                else:
                    self.heartbeats_failed += 1
            next_tick = max(next_tick + self.interval_s, time.monotonic())

    def __enter__(self) -> "WatchdogHeartbeatPusher":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


@dataclass(frozen=True)
class HardwareInterlockAttestation:
    """Cryptographically verified ISO 13849-1 safety-PLC / caged-aisle interlock attestation.

    Bound to cell_id + current ROBOT.md SHA-256 with monotonic TTL and automatically voided
    on software HOLD/E-stop. Carries 0 PL/SIL software credit itself; it attests to an external
    ISO 13849-1 hardware interlock.
    """

    interlock_id: str
    safety_plc_id: str
    cell_id: str
    robot_md_sha256: str
    issued_at_utc: str
    expires_monotonic_s: float
    signature_sha256: str
    standard: str = "ISO 13849-1"

    def is_valid(self, now_monotonic: float, *, cell_id: str, robot_md_sha256: str) -> bool:
        return (
            now_monotonic < self.expires_monotonic_s
            and self.cell_id == cell_id
            and self.robot_md_sha256 == robot_md_sha256
        )

    def public_view(self) -> dict[str, Any]:
        remaining_s = max(0.0, round(self.expires_monotonic_s - time.monotonic(), 2))
        return {
            "interlock_id": self.interlock_id,
            "safety_plc_id": self.safety_plc_id,
            "cell_id": self.cell_id,
            "robot_md_sha256": self.robot_md_sha256,
            "issued_at_utc": self.issued_at_utc,
            "remaining_s": remaining_s,
            "signature_sha256": self.signature_sha256,
            "standard": self.standard,
            "software_pl_sil_credit": 0,
        }


class RobotGateRuntime:
    """Stateful, thread-safe deterministic runtime backing the HTTP/MCP harness & Cell Console."""

    def __init__(
        self,
        workspace_root: Path,
        config: GateConfig,
        *,
        watchdog_url: str | None = None,
        enable_watchdog_pusher: bool = False,
        watchdog_heartbeat_interval_s: float = 0.1,
        serving: bool = False,
        cell_scope_uri: str | None = None,
        session_mode: str = SESSION_MODE_LOCAL_LAN,
        microduck_client: Any = None,
    ) -> None:
        """``serving=True`` only for the gate that ``robot-gate serve`` runs (``create_app``).
        Only that runtime does start-of-gate work: it writes the clear token file, revokes
        provisional devices left from an earlier run, retires a full-auto lease and writes the
        rows that say so. Any other runtime on the cell (the MCP server's, a command's) reads
        the bearer file but never writes it, and changes none of those files."""
        self.root = workspace_root.resolve()
        self.config = config
        self.serving: bool = bool(serving)
        try:
            # .robot-gate without group or other write, whatever the umask (an existing one is
            # left as it is and reported).
            from .secret_modes import make_state_dir

            if self.root.is_dir():
                make_state_dir(self.root)
        except OSError:
            pass
        self._lock = threading.RLock()
        self._mode: str = "sim"  # "sim" | "armed" (see the `mode` property)
        # A HOLD survives a restart: hold.json latched means latched now (any runtime, read only).
        self.estop_latched: bool = False
        self.estop_reason: str | None = None
        #: Counts HOLDs (each latch from clear). A HOLD's gripper reply is about its own epoch only.
        self._hold_epoch: int = 0
        restored, restored_reason = read_hold_file(self.root)
        if restored:
            self.estop_latched = True
            self.estop_reason = restored_reason
        # For the words of a HOLD kept over a restart (``last_hold`` is about this run only).
        self._restored_hold_at: str | None = hold_file_time(self.root) if restored else None
        self._hold_file_error: str | None = None
        # The reason this runtime last wrote to hold.json with success (None: not written by it).
        self._hold_file_reason: str | None = None
        resolved_wd_url = (
            watchdog_url if watchdog_url is not None else (os.environ.get("GRAFT_WATCHDOG_URL") or "")
        ).strip()
        self.watchdog_url: str | None = resolved_wd_url or None
        self.watchdog_token: str | None = (os.environ.get("GRAFT_WATCHDOG_TOKEN") or "").strip() or None
        self.enable_watchdog_pusher: bool = bool(enable_watchdog_pusher)
        self.watchdog_pusher: WatchdogHeartbeatPusher | None = None
        self._trusted_peer_load_errors: list[str] = []
        self._ephemeral_clear_token: str = secrets.token_urlsafe(32)
        self._clear_token_file: Path | None = None
        if self.serving and not (os.environ.get("GRAFT_CLEAR_TOKEN") or "").strip():
            # Only the serving gate writes the clear token file: the commands read it to prove
            # a person at the robot, and it must hold the token that gate answers to.
            self._clear_token_file = _write_ephemeral_clear_token(self._ephemeral_clear_token)

        # Persistent Cell Console state kept under `.robot-gate/` (outside watched_paths)
        state_dir = self.root / ".robot-gate"
        trust_path = state_dir / "trust_ladder.json"
        legacy_trust_path = state_dir / "trust_state.json"
        if not trust_path.exists() and legacy_trust_path.exists():
            self.trust_ladder = TrustLadder(state_path=legacy_trust_path)
            self.trust_ladder.state_path = trust_path
        else:
            self.trust_ladder = TrustLadder(state_path=trust_path)
        # The server ladder is the one authoritative trust store (RG-6); its record for this cell
        # is mirrored at the top of trust_ladder.json for the Workbench and hooks to read.
        self.trust_ladder.primary_robot_id = self._active_robot_id()
        # Any demote disarms (the route, a HOLD, a fault, full auto ending, a lower tier on disk).
        self.trust_ladder.on_demote = self._disarm_on_demote
        self.semantic_registry = SemanticWorldRegistry()
        # One servo port, chosen here at start: gate.yaml serial_port, then BOB_SERIAL_PORT, then
        # the only /dev/serial/by-id device, then /dev/ttyACM0 (by-id name preferred).
        self.servo_port_choice = choose_servo_port(getattr(self.config, "serial_port", None))
        practice = self.cell_kind() == "practice"
        self._inbox_path = state_dir / "ratchet_inbox.json"
        self.ratchet_inbox: list[dict[str, Any]] = self._load_or_init_inbox()

        # Sensor freshness and LAN LiDAR obstacle boxes. Only a practice cell starts with made-up
        # sensors: a real cell lists nothing that it does not have.
        now = time.time()
        self.sensors: dict[str, dict[str, Any]] = {} if not practice else {
            "oakd_pro_rgb_d": {
                "sensor_id": "oakd_pro_rgb_d",
                "kind": "rgbd_camera",
                "transport": "usb3_local",
                "endpoint": "usb://oakd-pro-0",
                "ttl_s": 1.5,
                "last_seen_epoch": now,
                "frames_ingested": 120,
            },
            "lan_lidar_3d": {
                "sensor_id": "lan_lidar_3d",
                "kind": "lidar_3d",
                "transport": "lan_udp",
                "endpoint": "udp://192.168.10.42:7502",
                "ttl_s": 2.0,
                "last_seen_epoch": now,
                "frames_ingested": 303,
            },
            "wrist_ft_6dof": {
                "sensor_id": "wrist_ft_6dof",
                "kind": "force_torque",
                "transport": "ethercat",
                "endpoint": "ecat://slave-02",
                "ttl_s": 0.5,
                "last_seen_epoch": now,
                "frames_ingested": 1000,
            },
            "shop_plc_door_reed": {
                "sensor_id": "shop_plc_door_reed",
                "kind": "plc_interlock",
                "transport": "modbus_tcp",
                "endpoint": "tcp://192.168.10.20:502",
                "ttl_s": 2.0,
                "last_seen_epoch": now,
                "frames_ingested": 48,
            },
        }
        self.live_meshes: dict[str, dict[str, Any]] = {}

        # Bob hardware live bus, gripper camera cache, simulated arm/gripper state, & local Ollama URL
        # Human approvals (RCAN AUTHORIZE) checked at the bus choke point. The bus write
        # methods are wrapped so they refuse unless an accepted approval is being dispatched.
        self.hitl = HitlGate(self)
        # The change hold (gate.yaml hold_motion_on_open_changes): the last read of
        # `robot-gate change status`, as (time.monotonic() of the read, state).
        self._change_hold_lock = threading.Lock()
        self._change_hold_cache: tuple[float, dict[str, Any]] | None = None
        self.servo_bus = FeetechSTS3215Bus(
            default_port=self.servo_port_choice.port,
            port_aliases=self.servo_port_choice.aliases,
            port_source=self.servo_port_choice.source,
        )
        self.camera = GripperCameraManager()
        # Named camera sources (wrist, oakd, and any gate.yaml ``cameras`` entry), 0.9.1.
        from .cameras import CameraSources

        self.cameras = CameraSources(self.config, self.camera)
        self.ollama_url: str = (os.environ.get("GRAFT_OLLAMA_URL") or "http://127.0.0.1:11434").rstrip("/")
        self.latest_servo_telemetry: dict[str, Any] | None = None
        self.simulated_gripper_pct: float = 50.0
        self.last_gripper_command: dict[str, Any] | None = None
        self.simulated_arm_pose: str = "home"
        self.simulated_arm_joints_deg: dict[str, float] = dict(BOB_NAMED_POSES["home"]["joints_deg"])
        self._last_bob_pose: tuple[float, float, float] | None = None
        self.last_arm_move: dict[str, Any] | None = None
        self._last_commanded_joints_deg: dict[str, float] = {}
        self._last_commanded_gripper_pct: float | None = None
        self.active_frozen_skill_hash: str | None = None
        self.active_frozen_skill_name: str | None = None
        # bob.sequence: what Bob is doing (GET /v1/activity) and the one sequence running now.
        self.activity = bob_sequence.Activity()
        self._sequence_run: bob_sequence.SequenceRun | None = None
        self._sequence_start_lock = threading.Lock()
        #: Kept for callers; no longer used. A step's wait now ends when the servos read its
        #: joints (``sequence_arrive_tolerance_deg``), bounded by its travel estimate plus
        #: ``sequence_arrive_margin_s``.
        self.sequence_settle_max_s: float = 10.0
        #: How close (degrees, each arm joint) the servos must read a step's commanded joints.
        self.sequence_arrive_tolerance_deg: float = 5.0
        #: Time allowed past a step's travel estimate before "did not arrive" stops the chain (s).
        self.sequence_arrive_margin_s: float = 2.0
        #: How long the HOLD path's one gripper-open write may wait for the servo bus (seconds).
        self.hold_gripper_lock_timeout_s: float = 0.5

        # Envelope 0.3 Universal Dual-Projection Sensor Fabric & Multi-Robot Interop Gate
        self.sensor_fabric = SensorFabric()
        self.zone_lease_manager = ZoneLeaseManager(
            audit_chain=self.root / self.config.audit_path,
            journal_path=(self.root / ".robot-gate" / ZONE_LEASE_JOURNAL_FILENAME) if self.serving else None,
        )
        self.microduck_client: Any = microduck_client
        self.microduck_thermal = MicroDuckThermalStore()
        self._microduck_lock = threading.RLock()
        self._microduck_proposals: dict[str, dict[str, Any]] = {}
        self._microduck_proposal_ttl_s: float = 30.0
        self.cell_scope_uri: str | None = normalize_scope_uri(cell_scope_uri)
        self.session_mode: str = normalize_session_mode(session_mode)
        self._hardware_interlock_attestation: HardwareInterlockAttestation | None = None
        self.swarm_board = ShopSwarmBoard(board_id=f"{self._active_robot_id()}-swarm")
        self.delegation_gate = self._init_delegation_gate()
        self.autonomy_runner = LocalAutonomyRunner(self)
        # Full auto: the existing autonomy lease, issued only on a fresh signed AUTHORIZE and kept
        # alive only by the phone's signed heartbeat. A lease from an earlier run never resumes.
        self.full_auto = FullAutoController(self)
        if self.serving:
            # A lease from an earlier run of this gate never resumes. Another runtime on the
            # cell leaves the serving gate's lease alone.
            self.full_auto.retire_stale_lease()
        # RG-4 / RG-5: per-device bearers (transport only, never authority), console pairing.
        # Only the serving gate writes the bearer file; any other runtime only reads it.
        self.device_bearers = DeviceBearerStore(self.root / DEVICE_BEARERS_REL, read_only=not self.serving)
        self.pairing = PairingManager()
        self.hold_limiter = HoldRateLimiter()
        # Refusals that need no credentials (unknown device bearer, wrong pairing code, wrong
        # clear token, console call from another host) write coalesced rows, never one each.
        self.refusal_rows = RefusalRowLimiter(self.root / self.config.audit_path)
        # Held-back refusal counts are also written on this timer (started with the app) and at
        # shutdown, not only when the next refusal or status read comes.
        self.refusal_flush_interval_s: float = 10.0
        self._refusal_flusher: threading.Thread | None = None
        self._refusal_flusher_stop = threading.Event()
        # Outcome of the most recent HOLD (see _record_last_hold); None until the first one.
        self.last_hold: dict[str, Any] | None = None
        # The newest HOLD a paired phone sent with its name, and when (see _hold_name).
        self._hold_named: tuple[str, float] | None = None
        self._hold_steps_running: bool = False
        # One live check (or baseline capture) at a time in this gate. A HOLD never takes it.
        self._check_lock = threading.Lock()
        # While the motors are armed this gate holds the cell's check lock (an flock on its own
        # open file), so no check in any process can replace the receipt mid-task.
        self._armed_lock_fd: int | None = None
        # pair/begin, pair/complete, pair/revoke and enrollment run one at a time, so a new
        # begin can never revoke a device in the middle of its completion or its enrollment.
        self._pairing_flow_lock = threading.RLock()
        self._armed_lock_guard = threading.Lock()
        self._armed_lock_unusable = False
        self._last_commit_refusal: str | None = None
        # Signature and receipt results for GET /v1/ready and the request-time refusals.
        self._ready_cache = _StatKeyedCache()
        # Enrollments live in memory: a provisional bearer left from an earlier run can never be
        # confirmed, so the serving gate revokes it now. Another runtime never does: it would
        # knock off a phone the serving gate is waiting for.
        if self.serving:
            self.revoke_provisional_devices("gate_restarted")

        # Optional background WatchdogHeartbeatPusher daemon (ONLY when configured + opted in)
        if self.enable_watchdog_pusher and self.watchdog_url:
            self.watchdog_pusher = WatchdogHeartbeatPusher(
                self,
                interval_s=watchdog_heartbeat_interval_s,
            )
            self.watchdog_pusher.start()

    @property
    def mode(self) -> str:
        return self._mode

    @mode.setter
    def mode(self, value: str) -> None:
        prev = getattr(self, "_mode", "sim")
        # The HOLD latch wins: the mode never becomes "armed" while it is set.
        if value == "armed" and getattr(self, "estop_latched", False):
            value = "sim"
        self._mode = value
        if value == "armed" and getattr(self, "estop_latched", False):
            # latch_hold_flags takes no lock, so a HOLD can latch between the check above and
            # the write. Reading the flag again after the write closes that gap: either the
            # HOLD's own `_mode = "sim"` comes after ours, or we see its flag here.
            self._mode = value = "sim"
        if value != "armed":
            self._drop_armed_check_lock()
        # Leaving armed mode for any reason (disarm, hold, fault, latch failure) voids the
        # E-stop attestation: the person must attest again before the next arm.
        if prev == "armed" and value != "armed":
            hitl = getattr(self, "hitl", None)
            if hitl is not None:
                hitl.void_attestation(f"left_armed_mode:{value}")

    def _disarm_on_demote(self, robot_id: str, reason: str) -> None:
        """Called by the trust ladder after every demotion: the motors are disarmed. Leaving
        armed voids the E-stop statement (the mode setter does it), so the next arm needs a new
        statement and a new approval."""
        try:
            self.mode = "sim"
        finally:
            self._mode = "sim"

    def _take_armed_check_lock(self) -> bool:
        """Take the cell's check lock for as long as the motors are armed. False when a check
        holds it now (in this gate or another process), and False when the lock file cannot be
        used (not a regular file, a link, or not openable or lockable by this user):
        ``_armed_lock_unusable`` then says so. Never waits."""
        self._armed_lock_unusable = False
        if fcntl is None:  # pragma: no cover - non-POSIX
            return not self._check_lock.locked()
        with self._armed_lock_guard:
            if self._armed_lock_fd is not None:
                return True
            try:
                from .secret_modes import make_private_dir
                from .state_files import open_state_file

                make_private_dir((self.root / CHECK_LOCK_REL).parent)
                fd = open_state_file(self.root / CHECK_LOCK_REL, os.O_RDWR | os.O_CREAT, 0o600)
            except OSError:
                self._armed_lock_unusable = True
                return False
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                os.close(fd)
                return False
            except OSError:
                os.close(fd)
                self._armed_lock_unusable = True
                return False
            self._armed_lock_fd = fd
            note_armed_check_lock(self.root, True)
            return True

    def _drop_armed_check_lock(self) -> None:
        """Let go of the check lock taken for arming. Never raises, never waits long."""
        guard = getattr(self, "_armed_lock_guard", None)
        if guard is None or not guard.acquire(timeout=1.0):
            return
        try:
            fd, self._armed_lock_fd = self._armed_lock_fd, None
        finally:
            guard.release()
        if fd is None:
            return
        note_armed_check_lock(self.root, False)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def check_running_reason(self) -> str | None:
        """Why the motors cannot be armed now because of the check lock (None when nothing
        stops it): a check or a baseline in this gate, a check of this cell in another process,
        or a check lock file that cannot be used (it is never taken as free). Never waits."""
        if self._check_lock.locked():
            return "a live check is running; arm after it"
        if self._armed_lock_fd is None:
            state = check_lock_state(self.root)
            if state == CHECK_LOCK_BUSY:
                return "a check of this cell is running on this computer; arm after it"
            if state == CHECK_LOCK_UNUSABLE:
                return CHECK_LOCK_UNUSABLE_ARM_REASON
        return None

    def _commit_check_words(self) -> str:
        """Why :meth:`_commit_armed` refused with ``CHECK_NOT_NOW``, in plain words."""
        if self._armed_lock_unusable:
            return CHECK_LOCK_UNUSABLE_ARM_REASON
        return "a check started just before the motors were armed; the motors stay disarmed"

    def _commit_armed(self) -> bool:
        """Set the mode to armed unless a HOLD is latched or a check runs (the caller holds the
        lock). Returns True only when the motors are armed, this gate holds the check lock, and
        no HOLD is latched after the write. ``_last_commit_refusal`` says why it was not."""
        self._last_commit_refusal = None
        self._armed_lock_unusable = False
        if self.estop_latched:
            self._last_commit_refusal = CODE_SOFTWARE_HOLD_LATCHED
            return False
        if self._check_lock.locked() or not self._take_armed_check_lock():
            self._last_commit_refusal = CODE_CHECK_NOT_NOW
            return False
        self.mode = "armed"
        if self._mode == "armed" and fcntl is not None and self._armed_lock_fd is None:
            # Armed without this gate holding the check lock: never left so.
            self.mode = "sim"
            self._last_commit_refusal = CODE_CHECK_NOT_NOW
            return False
        if self._mode == "armed" and not self.estop_latched:
            return True
        self.mode = "sim"  # a HOLD latched during the write: it wins (and the lock is let go)
        self._last_commit_refusal = CODE_SOFTWARE_HOLD_LATCHED
        return False

    @property
    def servo_bus(self) -> Any:
        return self._servo_bus

    @servo_bus.setter
    def servo_bus(self, bus: Any) -> None:
        # Whatever bus object is installed, its write methods only run inside an approved dispatch.
        self.hitl.guard_bus(bus)
        self._servo_bus = bus
        # ... and its bus-level HOLD flag follows the latch (a HOLD restored from hold.json too).
        self._set_bus_hold(bool(getattr(self, "estop_latched", False)))

    def _set_bus_hold(self, latched: bool) -> None:
        """Set the servo bus's own HOLD flag (a plain attribute; never raises, never waits)."""
        try:
            bus = getattr(self, "_servo_bus", None)
            if bus is not None:
                bus.hold_latched = latched
        except Exception:  # noqa: BLE001 - the runtime latch stands; the guard still refuses
            pass

    def shutdown(self) -> None:
        """Cleanly stop background daemon helpers (e.g., WatchdogHeartbeatPusher) and write the
        held-back refusal counts."""
        self._drop_armed_check_lock()
        pusher = self.watchdog_pusher
        if pusher is not None:
            pusher.stop()
        self._refusal_flusher_stop.set()
        t = self._refusal_flusher
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        self._refusal_flusher = None
        try:
            self.refusal_rows.flush(force=True)
        except Exception:  # noqa: BLE001 - shutdown goes on without the count
            pass

    def start_refusal_flusher(self) -> None:
        """Write held-back refusal counts every ``refusal_flush_interval_s`` (until shutdown)."""
        if self._refusal_flusher is not None and self._refusal_flusher.is_alive():
            return
        self._refusal_flusher_stop.clear()

        def _loop() -> None:
            while not self._refusal_flusher_stop.wait(max(0.01, float(self.refusal_flush_interval_s))):
                try:
                    self.refusal_rows.flush()
                except Exception:  # noqa: BLE001 - try again on the next tick
                    pass

        t = threading.Thread(target=_loop, name="robot-gate-refusal-counts", daemon=True)
        self._refusal_flusher = t
        t.start()

    def close(self) -> None:
        """Alias for `shutdown()`."""
        self.shutdown()

    def __enter__(self) -> "RobotGateRuntime":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.shutdown()

    def _load_startup_trusted_peers(self, audit_path: Path) -> dict[str, TrustedPeer]:
        """Load and validate trusted peers from ROBOT.md frontmatter + `.robot-gate/trusted_peers.json`.

        Strictly fail-closed: every entry's public key and fields are validated;
        malformed entries are never registered and are audited as `interop.peer.load_denied`.
        """
        peers: dict[str, TrustedPeer] = {}
        load_errors: list[str] = []

        # 1. Optional `trusted_peers:` list in ROBOT.md frontmatter
        manifest_path = self.root / self.config.manifest_path
        if manifest_path.is_file():
            try:
                manifest = load_manifest(manifest_path)
                md_peers, md_errors = load_trusted_peers_from_manifest_data(
                    manifest.data,
                    base_dir=self.root,
                )
                peers.update(md_peers)
                load_errors.extend(md_errors)
            except Exception as exc:
                load_errors.append(f"ROBOT.md: failed to inspect trusted_peers ({exc})")

        # 2. Optional `.robot-gate/trusted_peers.json` (extends/overrides manifest peers by peer_id)
        peers_file = self.root / ".robot-gate" / TRUSTED_PEERS_FILENAME
        if peers_file.exists():
            file_peers, file_errors = load_trusted_peers_file(peers_file, base_dir=self.root)
            peers.update(file_peers)
            load_errors.extend(file_errors)

        self._trusted_peer_load_errors = list(load_errors)
        # The rows are the serving gate's start-of-gate record; another runtime keeps the
        # errors in memory only.
        for err in load_errors if self.serving else []:
            append_audit_record(
                audit_path,
                event="interop.peer.load_denied",
                decision="DENY",
                details={"reason": err},
            )
        return peers

    def _init_delegation_gate(self) -> DelegationGate:
        robot_id = self._active_robot_id()
        audit_path = self.root / self.config.audit_path
        trusted_peers = self._load_startup_trusted_peers(audit_path)
        priv_candidate: Path | None = None
        if self.config.private_key_path:
            candidate = _rkf(self.root / self.config.private_key_path)
            if candidate.is_file():
                priv_candidate = candidate
        if priv_candidate is not None:
            try:
                return DelegationGate(
                    follower_id=robot_id,
                    follower_key_id=str(self.config.signing_kid or f"{robot_id}-ed25519"),
                    follower_private_key_pem=priv_candidate,
                    trusted_peers=trusted_peers,
                    local_evaluator=self._evaluate_delegation_local,
                    audit_chain=audit_path,
                    world_model_provider=self._follower_world_model_sha256,
                )
            except Exception:
                pass
        ephemeral_priv_pem, _ = generate_ed25519_keypair_pem()
        return DelegationGate(
            follower_id=robot_id,
            follower_key_id=f"{robot_id}-ephemeral",
            follower_private_key_pem=ephemeral_priv_pem,
            trusted_peers=trusted_peers,
            local_evaluator=self._evaluate_delegation_local,
            audit_chain=audit_path,
            world_model_provider=self._follower_world_model_sha256,
        )

    def _follower_world_model_sha256(self) -> str:
        return sha256_canonical(
            {
                "robot_id": self._active_robot_id(),
                "mode": self.mode,
                "estop_latched": self.estop_latched,
                "sensor_fabric_manifest_sha256": self.sensor_fabric.manifest_sha256(),
                "zones": self.zone_lease_manager.snapshot()["zones"],
            }
        )

    def evaluate_local_fabric_and_zone_gates(
        self,
        *,
        actor_id: str | None = None,
        zone_id: str | None = None,
    ) -> tuple[bool, str, str, dict[str, Any]]:
        """Fail-closed local evaluation of SensorFabric hard gates and ZoneLease keep-outs.

        100% backward-compatible with single-robot cells where no hard-gate sensor violation
        and no conflicting/requested zone lease keep-out applies.
        """
        effective_actor = (
            str(actor_id).strip()
            if isinstance(actor_id, str) and actor_id.strip()
            else self._active_robot_id()
        )
        return evaluate_fabric_and_zone_gates(
            sensor_fabric=self.sensor_fabric,
            zone_lease_manager=self.zone_lease_manager,
            actor_id=effective_actor,
            zone_id=zone_id,
        )

    def _evaluate_delegation_local(self, proposal: IntentProposal) -> tuple[bool, str, str]:
        if self.estop_latched:
            return (
                False,
                ERR_LOCAL_GATE_DENIED,
                f"follower software hold/estop latched: {self.estop_reason or 'estop'}",
            )
        hard_gates = self.sensor_fabric.evaluate_hard_gates()
        if not hard_gates["passed"]:
            codes = hard_gates.get("reason_codes") or [ERR_LOCAL_GATE_DENIED]
            msgs = "; ".join(str(v.get("message", v.get("code", ""))) for v in hard_gates.get("violations", []))
            return (
                False,
                str(codes[0]),
                msgs or f"sensor fabric hard gate denied proposal ({codes[0]})",
            )
        req_zone = proposal.payload.get("require_zone_lease")
        if isinstance(req_zone, str) and req_zone.strip():
            zid = req_zone.strip()
            if self.zone_lease_manager.is_zone_keepout_for(zid, proposal.leader_id):
                return (
                    False,
                    ERR_ZONE_LEASE_CONFLICT,
                    f"leader '{proposal.leader_id}' does not hold active lease on zone '{zid}'",
                )
        return True, "OK", "follower local gate and sensor fabric checks passed"

    def interop_status(self, *, recent_limit: int = 20) -> dict[str, Any]:
        gate_snap = self.delegation_gate.status_snapshot(recent_limit=recent_limit)
        lease_snap = self.zone_lease_manager.snapshot()
        return {
            "ok": True,
            "follower_id": gate_snap["follower_id"],
            "follower_key_id": gate_snap["follower_key_id"],
            "follower_public_key_pem": self.delegation_gate.follower_public_key_pem,
            "trusted_peers_count": gate_snap["trusted_peers_count"],
            "active_peers_count": gate_snap["active_peers_count"],
            "revoked_peers_count": gate_snap["revoked_peers_count"],
            "trusted_peers": gate_snap["trusted_peers"],
            "trusted_peer_load_errors": list(self._trusted_peer_load_errors),
            "demoted_leaders": gate_snap["demoted_leaders"],
            "recent_receipts": gate_snap["recent_receipts"],
            "zone_leases": lease_snap,
            "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
        }

    def register_interop_peer(
        self,
        payload: dict[str, Any],
        *,
        persist: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        """Validate, register, audit, and optionally persist a TrustedPeer on the delegation gate."""
        audit_path = self.root / self.config.audit_path
        try:
            peer = parse_trusted_peer(
                payload,
                default_actions=DEFAULT_TRUSTED_PEER_ACTIONS,
                base_dir=self.root,
            )
        except Exception as exc:
            append_audit_record(
                audit_path,
                event="interop.peer.denied",
                decision="DENY",
                details={
                    "endpoint": "/v1/interop/peers",
                    "peer_id": str(payload.get("peer_id", "")) if isinstance(payload, dict) else "",
                    "reason": str(exc),
                },
            )
            return 422, {
                "ok": False,
                "error": str(exc),
                "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
            }

        with self._lock:
            persisted_path: Path | None = None
            if persist:
                peers_file = self.root / ".robot-gate" / TRUSTED_PEERS_FILENAME
                try:
                    persisted_path, _ = upsert_trusted_peer_file(
                        peers_file,
                        peer,
                        base_dir=self.root,
                    )
                except Exception as exc:
                    append_audit_record(
                        audit_path,
                        event="interop.peer.denied",
                        decision="DENY",
                        details={
                            "endpoint": "/v1/interop/peers",
                            "peer_id": peer.peer_id,
                            "reason": f"persist failed: {exc}",
                        },
                    )
                    return 500, {
                        "ok": False,
                        "error": f"Failed to persist trusted_peers.json: {exc}",
                        "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
                    }

            self.delegation_gate.register_peer(peer)
            rec = append_audit_record(
                audit_path,
                event="interop.peer.registered",
                decision="ALLOW",
                details={
                    "peer_id": peer.peer_id,
                    "key_id": peer.key_id,
                    "role": peer.role,
                    "allowed_actions": list(peer.allowed_actions),
                    "max_trust_level": peer.max_trust_level,
                    "revoked": peer.revoked,
                    "persisted": bool(persist),
                },
            )
            return 200, {
                "ok": True,
                "peer": peer.to_dict(),
                "persisted": bool(persist),
                "trusted_peers_path": str(persisted_path) if persisted_path is not None else None,
                "trusted_peers_count": len(self.delegation_gate.trusted_peers),
                "audit_hash": rec["hash"],
                "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
            }

    def interop_propose(self, proposal_payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        receipt = self.delegation_gate.evaluate(proposal_payload)
        status_code = 200 if receipt.decision == "ALLOW" else 403
        return status_code, receipt.to_dict()

    def interop_lease(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = str(payload.get("action") or "").strip().lower()
        zone_id = str(payload.get("zone_id") or "").strip()
        holder_robot_id = str(payload.get("holder_robot_id") or payload.get("robot_id") or "").strip()
        lease_id = str(payload.get("lease_id") or "").strip()
        raw_ttl = payload.get("ttl_ms", DEFAULT_ZONE_LEASE_TTL_MS)

        if action in ("acquire", "renew"):
            if isinstance(raw_ttl, bool):
                return 422, {
                    "ok": False,
                    "action": action,
                    "reason_code": "ERR_INVALID_TTL",
                    "detail": "ttl_ms must be an integer",
                    "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
                }
            try:
                ttl_ms = int(raw_ttl)
            except (TypeError, ValueError):
                return 422, {
                    "ok": False,
                    "action": action,
                    "reason_code": "ERR_INVALID_TTL",
                    "detail": f"ttl_ms must be an integer (got {raw_ttl!r})",
                    "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
                }
        else:
            ttl_ms = DEFAULT_ZONE_LEASE_TTL_MS

        if action == "acquire":
            res = self.zone_lease_manager.acquire(zone_id, holder_robot_id, ttl_ms=ttl_ms)
            if res.ok:
                code = 200
            elif res.reason_code == ERR_ZONE_LEASE_CONFLICT:
                code = 409
            else:
                code = 400
        elif action == "renew":
            res = self.zone_lease_manager.renew(zone_id, lease_id, holder_robot_id, ttl_ms=ttl_ms)
            if res.ok:
                code = 200
            elif res.reason_code == ERR_ZONE_LEASE_NOT_FOUND:
                code = 404
            elif res.reason_code == ERR_ZONE_LEASE_UNAUTHORIZED:
                code = 403
            elif res.reason_code in (ERR_ZONE_LEASE_EXPIRED, ERR_ZONE_LEASE_REVOKED):
                code = 409
            else:
                code = 400
        elif action == "release":
            res = self.zone_lease_manager.release(zone_id, lease_id, holder_robot_id)
            if res.ok:
                code = 200
            elif res.reason_code == ERR_ZONE_LEASE_NOT_FOUND:
                code = 404
            elif res.reason_code == ERR_ZONE_LEASE_UNAUTHORIZED:
                code = 403
            elif res.reason_code == ERR_ZONE_LEASE_REVOKED:
                code = 409
            else:
                code = 400
        else:
            return 400, {
                "ok": False,
                "action": action,
                "reason_code": "ERR_INVALID_LEASE_ACTION",
                "detail": "action must be one of: acquire, renew, release",
                "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
            }

        return code, {
            **res.to_dict(),
            "action": action,
            "iso_13850_safety_boundary": ISO_13850_INTEROP_SAFETY_BOUNDARY,
        }

    def sensor_fabric_status(self, *, max_bytes: int = 4096) -> dict[str, Any]:
        hard_gates = self.sensor_fabric.evaluate_hard_gates()
        ai_context = self.sensor_fabric.to_ai_context(max_bytes=max_bytes)
        sensors = [s.to_dict() for s in self.sensor_fabric.list_sensors()]
        return {
            "ok": bool(hard_gates["passed"]),
            "registered_sensors_count": len(sensors),
            "sensors": sensors,
            "manifest_sha256": hard_gates["manifest_sha256"],
            "hard_gates": hard_gates,
            "ai_context": ai_context,
            "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850_BOUNDARY,
        }

    def register_fabric_sensor(self, payload: dict[str, Any]) -> dict[str, Any]:
        spec = self.sensor_fabric.register_sensor(payload)
        stanza = propose_robot_md_stanza(spec)
        manifest_sha = self.sensor_fabric.manifest_sha256()
        append_audit_record(
            self.root / self.config.audit_path,
            event="sensor_fabric.register",
            decision="ALLOW",
            details={
                "sensor_id": spec.sensor_id,
                "modality": spec.modality,
                "criticality": spec.criticality,
                "freshness_ttl_ms": spec.freshness_ttl_ms,
                "manifest_sha256": manifest_sha,
            },
        )
        return {
            "ok": True,
            "sensor": spec.to_dict(),
            "manifest_sha256": manifest_sha,
            "proposed_robot_md_stanza": stanza,
            "art_3_16_resign_warning": (
                "EU Machinery Regulation (EU) 2023/1230 Art. 3(16): Registering, swapping, or "
                "recalibrating a sensor may constitute a substantial modification. Review the "
                "proposed ROBOT.md sensors: stanza and re-sign ROBOT.md (ML-DSA-65 + Ed25519) "
                "before arming actuators."
            ),
            "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850_BOUNDARY,
        }

    def ingest_fabric_sensor(self, payload: dict[str, Any]) -> dict[str, Any]:
        sensor_id = str(payload.get("sensor_id") or "").strip()
        if not sensor_id:
            raise ValueError("sensor_id is required")
        if isinstance(payload.get("payload"), dict):
            reading_payload = dict(payload["payload"])
        elif isinstance(payload.get("reading"), dict):
            reading_payload = dict(payload["reading"])
        elif "payload" in payload or "reading" in payload:
            raise ValueError("sensor reading payload must be a JSON object")
        else:
            reading_payload = {k: v for k, v in payload.items() if k != "sensor_id"}
        reading = self.sensor_fabric.ingest(sensor_id, reading_payload)
        hard_gates = self.sensor_fabric.evaluate_hard_gates()
        ai_context = self.sensor_fabric.to_ai_context()
        return {
            "ok": bool(hard_gates["passed"]),
            "sensor_id": reading.sensor_id,
            "sequence": reading.sequence,
            "received_utc": reading.received_utc,
            "hard_gates": hard_gates,
            "ai_context": ai_context,
            "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850_BOUNDARY,
        }

    def swarm_board_snapshot(
        self,
        *,
        scope_uri: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        return self.swarm_board.board_snapshot(scope_uri=scope_uri, limit=limit)

    def swarm_create_task(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        audit_path = self.root / self.config.audit_path
        if not isinstance(payload, dict):
            return 422, {
                "ok": False,
                "decision": "DENY",
                "allowed": False,
                "code": "INVALID_TASK",
                "reason": "request body must be a JSON object",
                "software_pl_sil_credit": 0,
                "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
            }
        raw_title = payload.get("title") if payload.get("title") is not None else payload.get("summary")
        try:
            task, entry, scope_held = self.swarm_board.create_task(
                title=str(raw_title or ""),
                summary=str(payload["summary"]) if payload.get("summary") is not None else None,
                role=str(payload.get("role") or ""),
                scope_uri=payload.get("scope_uri"),
                priority=str(payload.get("priority") or "normal"),
                payload=payload.get("payload"),
                created_by=str(payload.get("created_by") or "operator"),
                task_id=payload.get("task_id"),
            )
        except ValueError as exc:
            err_code = str(exc).split(":", 1)[0].strip() or "INVALID_TASK"
            append_audit_record(
                audit_path,
                event="swarm.task.create",
                decision="DENY",
                details={"code": err_code, "reason": str(exc)[:240]},
            )
            return 422, {
                "ok": False,
                "decision": "DENY",
                "allowed": False,
                "code": err_code,
                "reason": str(exc),
                "software_pl_sil_credit": 0,
                "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
            }
        append_audit_record(
            audit_path,
            event="swarm.task.create",
            decision="ALLOW",
            details={
                "task_id": task.task_id,
                "role": task.role,
                "scope_uri": task.scope_uri,
                "priority": task.priority,
                "scope_held": scope_held,
            },
        )
        return 200, {
            "ok": True,
            "task": task.to_dict(),
            "entry": entry.to_dict(),
            "scope_held": scope_held,
            "software_pl_sil_credit": 0,
            "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
        }

    def swarm_claim_task(self, task_id: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        audit_path = self.root / self.config.audit_path
        if not isinstance(payload, dict):
            payload = {}
        agent_id = str(payload.get("agent_id") or payload.get("claimer") or "").strip()
        role = payload.get("role")
        ok, code, reason, task, entry = self.swarm_board.claim_task(
            task_id,
            agent_id=agent_id,
            role=str(role).strip() if isinstance(role, str) and role.strip() else None,
        )
        append_audit_record(
            audit_path,
            event="swarm.task.claim",
            decision="ALLOW" if ok else "DENY",
            details={
                "task_id": task_id,
                "agent_id": agent_id,
                "code": code,
                "reason": reason[:240],
            },
        )
        if not ok:
            status_map = {
                "ERR_TASK_NOT_FOUND": 404,
                "ERR_SEGMENT_HOLD_ACTIVE": 409,
                "ERR_TASK_NOT_CLAIMABLE": 409,
                "ERR_ROLE_MISMATCH": 422,
                "INVALID_AGENT_ID": 422,
            }
            return status_map.get(code, 400), {
                "ok": False,
                "decision": "DENY",
                "allowed": False,
                "code": code,
                "reason": reason,
                "task": task.to_dict() if task is not None else None,
                "entry": entry.to_dict() if entry is not None else None,
                "software_pl_sil_credit": 0,
                "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
            }
        assert task is not None and entry is not None
        return 200, {
            "ok": True,
            "task": task.to_dict(),
            "entry": entry.to_dict(),
            "software_pl_sil_credit": 0,
            "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
        }

    def swarm_complete_task(self, task_id: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        audit_path = self.root / self.config.audit_path
        if not isinstance(payload, dict):
            payload = {}
        agent_id = str(payload.get("agent_id") or payload.get("claimer") or "").strip()
        outcome = str(payload.get("outcome") or payload.get("verdict") or "completed").strip()
        evidence = payload.get("evidence")
        note = str(payload.get("note") or "")
        ok, code, reason, task, entry = self.swarm_board.complete_task(
            task_id,
            agent_id=agent_id,
            outcome=outcome,
            evidence=evidence,
            note=note,
        )
        append_audit_record(
            audit_path,
            event="swarm.task.complete",
            decision="ALLOW" if ok else "DENY",
            details={
                "task_id": task_id,
                "agent_id": agent_id,
                "outcome": outcome,
                "code": code,
                "reason": reason[:240],
            },
        )
        if not ok:
            status_map = {
                "ERR_TASK_NOT_FOUND": 404,
                "ERR_TASK_NOT_OWNER": 403,
                "ERR_TASK_NOT_CLAIMED": 409,
                "ERR_SEGMENT_HOLD_ACTIVE": 409,
                "INVALID_AGENT_ID": 422,
                "INVALID_OUTCOME": 422,
                "INVALID_EVIDENCE": 422,
            }
            return status_map.get(code, 400), {
                "ok": False,
                "decision": "DENY",
                "allowed": False,
                "code": code,
                "reason": reason,
                "task": task.to_dict() if task is not None else None,
                "entry": entry.to_dict() if entry is not None else None,
                "software_pl_sil_credit": 0,
                "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
            }
        assert task is not None and entry is not None
        return 200, {
            "ok": True,
            "task": task.to_dict(),
            "entry": entry.to_dict(),
            "software_pl_sil_credit": 0,
            "iso_13850_safety_boundary": dict(SWARM_ISO_13850_BOUNDARY),
        }

    def swarm_engage_hold(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Engage a fail-closed scoped segment HOLD on ShopSwarmBoard (+ matching ZoneLeases / local cell)."""
        body = payload if isinstance(payload, dict) else {}
        scope_uri = body.get("scope_uri")
        reason = str(body.get("reason") or "swarm_segment_hold")
        source = str(body.get("source") or "operator")
        res = self.swarm_board.engage_segment_hold(
            scope_uri=scope_uri,
            reason=reason,
            source=source,
        )
        hold_scope = res["scope_uri"]

        # Revoke active ZoneLeases covered by this segment HOLD (or all active leases on global '*')
        revoked_zone_leases: list[str] = []
        lease_snap = self.zone_lease_manager.snapshot()
        zones = lease_snap.get("zones") if isinstance(lease_snap, dict) else {}
        if isinstance(zones, dict):
            holders_to_revoke: set[str] = set()
            for zid, zinfo in zones.items():
                if not isinstance(zinfo, dict) or zinfo.get("status") != "HELD":
                    continue
                holder = zinfo.get("holder_robot_id")
                meta = zinfo.get("metadata") if isinstance(zinfo.get("metadata"), dict) else {}
                z_scope = meta.get("scope_uri") if isinstance(meta.get("scope_uri"), str) else None
                matches_zone = (
                    hold_scope == GLOBAL_HOLD_SCOPE
                    or (z_scope is not None and scope_matches(z_scope, hold_scope))
                    or (isinstance(zid, str) and zid.startswith("scope://") and scope_matches(zid, hold_scope))
                )
                if matches_zone and isinstance(holder, str) and holder:
                    holders_to_revoke.add(holder)
            for holder in sorted(holders_to_revoke):
                for rev in self.zone_lease_manager.revoke_holder(
                    holder,
                    reason=f"swarm_segment_hold:{hold_scope}:{res['reason']}",
                ):
                    revoked_zone_leases.append(rev.lease_id)

        should_latch_local = (
            hold_scope == GLOBAL_HOLD_SCOPE
            or body.get("latch_local_cell") is True
            or (self.cell_scope_uri is not None and scope_matches(self.cell_scope_uri, hold_scope))
        )
        local_cell_latched = False
        if should_latch_local:
            self.engage_hold(reason=f"swarm_segment_hold:{hold_scope}:{res['reason']}")
            local_cell_latched = True

        append_audit_record(
            self.root / self.config.audit_path,
            event="swarm.hold",
            decision="HOLD",
            details={
                "scope_uri": hold_scope,
                "reason": res["reason"][:200],
                "source": res["source"],
                "local_cell_latched": local_cell_latched,
                "affected_task_count": len(res["affected_task_ids"]),
                "revoked_zone_leases": revoked_zone_leases,
                "software_pl_sil_credit": 0,
            },
        )
        return {
            **res,
            "local_cell_latched": local_cell_latched,
            "revoked_zone_leases": revoked_zone_leases,
        }

    # --- P1 MicroDuck Single-Bus-Owner Governance (0 PL/SIL) ---

    def _microduck_limits(self) -> dict[str, float]:
        return {
            "max_vx": float(MICRODUCK_MAX_VX_MPS),
            "max_vy": float(MICRODUCK_MAX_VY_MPS),
            "max_vyaw": float(MICRODUCK_MAX_VYAW_RPS),
            "max_duration_s": float(MAX_MICRODUCK_DURATION_S),
            "battery_floor_v": float(microduck_facts.MIN_BATTERY_V),
        }

    def _microduck_base_fields(self) -> dict[str, Any]:
        return {
            "software_pl_sil_credit": 0,
            "is_hardware_estop": False,
            "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
        }

    def _prune_microduck_proposals_locked(self, now_mono: float) -> None:
        expired_ids = [
            pid
            for pid, prop in self._microduck_proposals.items()
            if now_mono > float(prop.get("expires_mono", 0.0)) or (prop.get("consumed") and len(self._microduck_proposals) > 128)
        ]
        for pid in expired_ids:
            self._microduck_proposals.pop(pid, None)

    def microduck_status(self, *, session_mode: str | None = None) -> dict[str, Any]:
        """Read-only status for the single-bus-owner MicroDuck bridge (0 PL/SIL)."""
        eff_mode = session_mode or self.session_mode
        rid = self._active_robot_id()
        trust_rec = self.trust_ladder.get(rid)
        hard_gates = self.sensor_fabric.evaluate_hard_gates()
        client = self.microduck_client
        connected = False
        health_doc: dict[str, Any] | None = None
        bridge_error: str | None = None
        if client is not None:
            if getattr(client, "is_connected", True):
                try:
                    raw_health = client.health()
                    if isinstance(raw_health, dict):
                        health_doc = dict(raw_health)
                        connected = bool(raw_health.get("ok", True))
                    else:
                        connected = True
                except Exception as exc:  # noqa: BLE001 - fail closed status probe
                    connected = False
                    bridge_error = f"{type(exc).__name__}: {exc}"[:200]
        if self.estop_latched:
            state = "held"
        elif connected:
            state = "idle"
        else:
            state = "disconnected"
        out: dict[str, Any] = {
            "ok": True,
            "connected": connected,
            "state": state,
            "held": bool(self.estop_latched),
            "trust_level": trust_rec.level.name,
            "session_mode": eff_mode,
            "limits": self._microduck_limits(),
            "health": health_doc,
            "thermal": self.microduck_thermal.summary(),
            "hard_gates": {
                "passed": bool(hard_gates.get("passed", False)),
                "violations": list(hard_gates.get("violations") or []),
            },
            **self._microduck_base_fields(),
        }
        if bridge_error:
            out["bridge_error"] = bridge_error
        return out

    def microduck_thermal_ingest(
        self,
        payload: dict[str, Any],
        *,
        session_mode: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Ingest a live Qwiic MLX90640/AMG8833 thermal frame into RAM (0 PL/SIL; never widens bounds)."""
        eff_mode = session_mode or self.session_mode
        base = self._microduck_base_fields()
        if eff_mode != SESSION_MODE_LOCAL_LAN:
            return 403, {
                "ok": False,
                "code": ERR_REMOTE_ACTUATION_DENIED,
                "reason": "Remote-NOC L0_OBSERVE sessions are read-only and may not push thermal ingest frames",
                "session_mode": eff_mode,
                **base,
            }
        if not isinstance(payload, dict):
            return 422, {
                "ok": False,
                "code": "ERR_INVALID_THERMAL_PAYLOAD",
                "reason": "thermal ingest payload must be a JSON object",
                **base,
            }
        try:
            res = self.microduck_thermal.ingest(payload)
        except ValueError as exc:
            return 422, {
                "ok": False,
                "code": "ERR_INVALID_THERMAL_PAYLOAD",
                "reason": str(exc)[:240],
                **base,
            }
        return 200, {**res, "session_mode": eff_mode}

    def microduck_thermal_latest(
        self,
        *,
        include_grid: bool = True,
        max_age_s: float = DEFAULT_THERMAL_TTL_S,
        session_mode: str | None = None,
    ) -> dict[str, Any]:
        """Read-only latest MicroDuck Qwiic MLX90640/AMG8833 thermal frame and staleness state (0 PL/SIL)."""
        eff_mode = session_mode or self.session_mode
        out = self.microduck_thermal.latest(include_grid=include_grid, max_age_s=max_age_s)
        out["session_mode"] = eff_mode
        return out

    def microduck_thermal_history(
        self,
        *,
        limit: int = 20,
        session_mode: str | None = None,
    ) -> dict[str, Any]:
        """Read-only bounded ring of compact zero-pixel thermal summaries (0 PL/SIL)."""
        eff_mode = session_mode or self.session_mode
        return {
            "ok": True,
            "session_mode": eff_mode,
            "frames": self.microduck_thermal.history(limit=limit),
            **self._microduck_base_fields(),
        }

    def microduck_propose(
        self,
        payload: dict[str, Any],
        *,
        session_mode: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Validate, monotonically clamp, and gate a MicroDuck command without actuating hardware."""
        audit_path = self.root / self.config.audit_path
        base = self._microduck_base_fields()
        if not isinstance(payload, dict):
            return 422, {
                "ok": False,
                "decision": "DENY",
                "proposal_id": None,
                "code": "ERR_INVALID_PAYLOAD",
                "reason": "request body must be a JSON object",
                **base,
            }

        action = str(payload.get("action") or "move").strip().lower()
        if action not in ("move", "stop"):
            return 422, {
                "ok": False,
                "decision": "DENY",
                "proposal_id": None,
                "code": "ERR_INVALID_ACTION",
                "reason": f"unsupported MicroDuck action {action!r} (expected 'move' or 'stop')",
                **base,
            }

        if action == "move":
            try:
                clamped = clamp_microduck_twist(
                    vx=payload.get("vx", 0.0),
                    vy=payload.get("vy", 0.0),
                    vyaw=payload.get("vyaw", 0.0),
                    duration_s=payload.get("duration_s", 0.5),
                    max_duration_s=MAX_MICRODUCK_DURATION_S,
                )
            except ValueError as exc:
                append_audit_record(
                    audit_path,
                    event="microduck.propose",
                    decision="DENY",
                    details={"action": action, "code": "ERR_INVALID_NUMERIC", "reason": str(exc)[:240]},
                )
                return 422, {
                    "ok": False,
                    "decision": "DENY",
                    "proposal_id": None,
                    "code": "ERR_INVALID_NUMERIC",
                    "reason": str(exc),
                    **base,
                }
        else:
            clamped = {"vx": 0.0, "vy": 0.0, "vyaw": 0.0, "duration_s": 0.0}

        raw_scope = payload.get("scope_uri")
        try:
            eff_scope = normalize_scope_uri(raw_scope) if raw_scope is not None else self.cell_scope_uri
        except ValueError as exc:
            return 422, {
                "ok": False,
                "decision": "DENY",
                "proposal_id": None,
                "code": "INVALID_SCOPE_URI",
                "reason": str(exc),
                **base,
            }

        zone_id = payload.get("zone_id") or payload.get("require_zone_lease")
        actor_id = payload.get("actor_id") or payload.get("robot_id")
        reason_note = str(payload.get("reason") or "")[:240]
        requester = str(payload.get("requester") or "ai_planner").strip().lower()

        if action != "stop":
            if self.estop_latched:
                msg = f"software HOLD latched ({self.estop_reason or 'hold'}); MicroDuck proposal refused"
                append_audit_record(
                    audit_path,
                    event="microduck.propose",
                    decision="DENY",
                    details={"action": action, "code": CODE_SOFTWARE_HOLD_LATCHED, "reason": msg},
                )
                return 409, {
                    "ok": False,
                    "decision": "HOLD",
                    "proposal_id": None,
                    "code": CODE_SOFTWARE_HOLD_LATCHED,
                    "reason": msg,
                    **base,
                }

            held_scope, hold_info = self.swarm_board.is_scope_held(eff_scope)
            if held_scope:
                msg = f"segment HOLD active on scope '{(hold_info or {}).get('scope_uri', eff_scope)}'"
                append_audit_record(
                    audit_path,
                    event="microduck.propose",
                    decision="DENY",
                    details={"action": action, "code": "ERR_SEGMENT_HOLD_ACTIVE", "scope_uri": eff_scope, "reason": msg},
                )
                return 409, {
                    "ok": False,
                    "decision": "HOLD",
                    "proposal_id": None,
                    "code": "ERR_SEGMENT_HOLD_ACTIVE",
                    "reason": msg,
                    **base,
                }

            fg_ok, fg_code, fg_reason, _ = self.evaluate_local_fabric_and_zone_gates(
                actor_id=actor_id,
                zone_id=zone_id,
            )
            if not fg_ok:
                append_audit_record(
                    audit_path,
                    event="microduck.propose",
                    decision="DENY",
                    details={"action": action, "code": fg_code, "zone_id": zone_id, "reason": fg_reason[:240]},
                )
                status = 409 if fg_code == ERR_ZONE_LEASE_CONFLICT else 403
                return status, {
                    "ok": False,
                    "decision": "DENY",
                    "proposal_id": None,
                    "code": fg_code,
                    "reason": fg_reason,
                    **base,
                }

            spoc_res = check_spoc_authority(self.root, requester=requester)
            if not spoc_res.allowed:
                append_audit_record(
                    audit_path,
                    event="microduck.propose",
                    decision="DENY",
                    details={"action": action, "code": "ERR_SPOC_DENIED", "reason": spoc_res.reason[:240]},
                )
                return 403, {
                    "ok": False,
                    "decision": "DENY",
                    "proposal_id": None,
                    "code": "ERR_SPOC_DENIED",
                    "reason": spoc_res.reason,
                    **base,
                }

        now_mono = time.monotonic()
        proposal_id = f"mdprop-{secrets.token_hex(6)}"
        with self._microduck_lock:
            self._prune_microduck_proposals_locked(now_mono)
            self._microduck_proposals[proposal_id] = {
                "proposal_id": proposal_id,
                "action": action,
                "clamped": dict(clamped),
                "zone_id": str(zone_id).strip() if isinstance(zone_id, str) and zone_id.strip() else None,
                "actor_id": str(actor_id).strip() if isinstance(actor_id, str) and actor_id.strip() else None,
                "scope_uri": eff_scope,
                "requester": requester,
                "reason": reason_note,
                "created_mono": now_mono,
                "expires_mono": now_mono + float(self._microduck_proposal_ttl_s),
                "consumed": False,
            }

        trust_level = self.trust_ladder.get(self._active_robot_id()).level.name
        rec = append_audit_record(
            audit_path,
            event="microduck.propose",
            decision="ALLOW",
            details={
                "proposal_id": proposal_id,
                "action": action,
                "clamped": clamped,
                "zone_id": zone_id,
                "scope_uri": eff_scope,
                "trust_level": trust_level,
                "session_mode": session_mode or self.session_mode,
                "software_pl_sil_credit": 0,
            },
        )
        return 200, {
            "ok": True,
            "decision": "ALLOW",
            "proposal_id": proposal_id,
            "action": action,
            "clamped": clamped,
            "trust_level": trust_level,
            "expires_in_s": float(self._microduck_proposal_ttl_s),
            "audit_hash": rec["hash"],
            **base,
        }

    def microduck_execute(
        self,
        payload: dict[str, Any],
        *,
        session_mode: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Execute a previously proposed MicroDuck command through the single-bus-owner client."""
        audit_path = self.root / self.config.audit_path
        base = self._microduck_base_fields()
        if not isinstance(payload, dict):
            return 422, {
                "ok": False,
                "decision": "DENY",
                "executed": False,
                "proposal_id": None,
                "code": "ERR_INVALID_PAYLOAD",
                "reason": "request body must be a JSON object",
                **base,
            }

        proposal_id = str(payload.get("proposal_id") or "").strip() or None
        raw_action = payload.get("action")
        requested_action = str(raw_action).strip().lower() if isinstance(raw_action, str) and raw_action.strip() else None

        now_mono = time.monotonic()
        prop: dict[str, Any] | None = None
        with self._microduck_lock:
            self._prune_microduck_proposals_locked(now_mono)
            if proposal_id is not None:
                prop = self._microduck_proposals.get(proposal_id)
                if prop is None:
                    append_audit_record(
                        audit_path,
                        event="microduck.execute",
                        decision="DENY",
                        details={"proposal_id": proposal_id, "code": "ERR_PROPOSAL_NOT_FOUND"},
                    )
                    return 403, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_PROPOSAL_NOT_FOUND",
                        "reason": f"unknown or expired MicroDuck proposal_id {proposal_id!r}",
                        **base,
                    }
                if prop.get("consumed"):
                    append_audit_record(
                        audit_path,
                        event="microduck.execute",
                        decision="DENY",
                        details={"proposal_id": proposal_id, "code": "ERR_PROPOSAL_REPLAYED"},
                    )
                    return 403, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_PROPOSAL_REPLAYED",
                        "reason": f"MicroDuck proposal_id {proposal_id!r} was already consumed (single-use)",
                        **base,
                    }
                if now_mono > float(prop.get("expires_mono", 0.0)):
                    append_audit_record(
                        audit_path,
                        event="microduck.execute",
                        decision="DENY",
                        details={"proposal_id": proposal_id, "code": "ERR_PROPOSAL_EXPIRED"},
                    )
                    return 403, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_PROPOSAL_EXPIRED",
                        "reason": f"MicroDuck proposal_id {proposal_id!r} expired",
                        **base,
                    }
            elif requested_action != "stop":
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"action": requested_action, "code": "ERR_PROPOSAL_REQUIRED"},
                )
                return 403, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": None,
                    "code": "ERR_PROPOSAL_REQUIRED",
                    "reason": "proposal_id from POST /v1/microduck/propose is required for MicroDuck actuation",
                    **base,
                }

        if prop is not None:
            action = str(prop["action"])
            if requested_action is not None and requested_action != action:
                return 403, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "ERR_PROPOSAL_MISMATCH",
                    "reason": f"execute action {requested_action!r} does not match proposed action {action!r}",
                    **base,
                }
            clamped = dict(prop["clamped"])
            # Monotonic bounds check: execute may never widen proposed clamped bounds
            if action == "move" and any(k in payload for k in ("vx", "vy", "vyaw", "duration_s")):
                try:
                    req_clamped = clamp_microduck_twist(
                        vx=payload.get("vx", clamped["vx"]),
                        vy=payload.get("vy", clamped["vy"]),
                        vyaw=payload.get("vyaw", clamped["vyaw"]),
                        duration_s=payload.get("duration_s", clamped["duration_s"]),
                        max_duration_s=MAX_MICRODUCK_DURATION_S,
                    )
                except ValueError as exc:
                    return 422, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_INVALID_NUMERIC",
                        "reason": str(exc),
                        **base,
                    }
                if (
                    abs(req_clamped["vx"]) > abs(clamped["vx"]) + 1e-9
                    or abs(req_clamped["vy"]) > abs(clamped["vy"]) + 1e-9
                    or abs(req_clamped["vyaw"]) > abs(clamped["vyaw"]) + 1e-9
                    or req_clamped["duration_s"] > clamped["duration_s"] + 1e-9
                ):
                    return 403, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_BOUNDS_WIDENING_FORBIDDEN",
                        "reason": "execute parameters may never widen proposed MicroDuck bounds",
                        **base,
                    }
                clamped = req_clamped
            eff_zone = payload.get("zone_id") or payload.get("require_zone_lease") or prop.get("zone_id")
            eff_actor = payload.get("actor_id") or payload.get("robot_id") or prop.get("actor_id")
            raw_scope = payload.get("scope_uri")
            try:
                eff_scope = normalize_scope_uri(raw_scope) if raw_scope is not None else prop.get("scope_uri")
            except ValueError as exc:
                return 422, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "INVALID_SCOPE_URI",
                    "reason": str(exc),
                    **base,
                }
            requester = str(payload.get("requester") or prop.get("requester") or "ai_planner").strip().lower()
        else:
            action = "stop"
            clamped = {"vx": 0.0, "vy": 0.0, "vyaw": 0.0, "duration_s": 0.0}
            eff_zone = payload.get("zone_id") or payload.get("require_zone_lease")
            eff_actor = payload.get("actor_id") or payload.get("robot_id")
            eff_scope = self.cell_scope_uri
            requester = str(payload.get("requester") or "ai_planner").strip().lower()

        rid = self._active_robot_id()
        trust_rec = self.trust_ladder.get(rid)

        if action != "stop":
            # 1. Re-check HOLD & Segment HOLD (TOCTOU)
            if self.estop_latched:
                msg = f"software HOLD latched ({self.estop_reason or 'hold'}); MicroDuck execution refused"
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"proposal_id": proposal_id, "code": CODE_SOFTWARE_HOLD_LATCHED, "reason": msg},
                )
                return 409, {
                    "ok": False,
                    "decision": "HOLD",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": CODE_SOFTWARE_HOLD_LATCHED,
                    "reason": msg,
                    **base,
                }

            held_scope, hold_info = self.swarm_board.is_scope_held(eff_scope)
            if held_scope:
                msg = f"segment HOLD active on scope '{(hold_info or {}).get('scope_uri', eff_scope)}'"
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"proposal_id": proposal_id, "code": "ERR_SEGMENT_HOLD_ACTIVE", "reason": msg},
                )
                return 409, {
                    "ok": False,
                    "decision": "HOLD",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "ERR_SEGMENT_HOLD_ACTIVE",
                    "reason": msg,
                    **base,
                }

            # 1b. The change hold: a cell whose change is not recorded (or waits for a person)
            # does not move. A stop is never held (this block is skipped for "stop").
            change_problem = self.change_hold_problem()
            if change_problem is not None:
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"proposal_id": proposal_id, "code": CODE_CELL_CHANGE_HOLD, "reason": change_problem[:240]},
                )
                return 409, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": CODE_CELL_CHANGE_HOLD,
                    "reason": f"{CODE_CELL_CHANGE_HOLD}: {change_problem}",
                    **base,
                }

            # 2. Enforce L0_OBSERVE read-only default (live actuation requires L1+)
            if trust_rec.level == TrustLevel.L0_OBSERVE:
                msg = (
                    "Cell is in L0_OBSERVE (read-only); promote to L1_ATOMIC_ASSIST or higher "
                    "before live MicroDuck actuation"
                )
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={
                        "proposal_id": proposal_id,
                        "code": "ERR_L0_OBSERVE_ONLY",
                        "trust_level": trust_rec.level.name,
                        "reason": msg,
                    },
                )
                return 403, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "ERR_L0_OBSERVE_ONLY",
                    "reason": msg,
                    "trust_level": trust_rec.level.name,
                    **base,
                }

            # 3. Re-check SensorFabric hard gates & ZoneLease keep-outs (TOCTOU)
            zones_to_check: list[str | None] = [eff_zone]
            if prop is not None and prop.get("zone_id") and prop.get("zone_id") != eff_zone:
                zones_to_check.append(prop.get("zone_id"))
            for z_check in zones_to_check:
                fg_ok, fg_code, fg_reason, _ = self.evaluate_local_fabric_and_zone_gates(
                    actor_id=eff_actor,
                    zone_id=z_check,
                )
                if not fg_ok:
                    append_audit_record(
                        audit_path,
                        event="microduck.execute",
                        decision="DENY",
                        details={"proposal_id": proposal_id, "code": fg_code, "zone_id": z_check, "reason": fg_reason[:240]},
                    )
                    status = 409 if fg_code == ERR_ZONE_LEASE_CONFLICT else 403
                    return status, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": fg_code,
                        "reason": fg_reason,
                        **base,
                    }

            # 4. Re-check SPOC authority
            spoc_res = check_spoc_authority(self.root, requester=requester)
            if not spoc_res.allowed:
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"proposal_id": proposal_id, "code": "ERR_SPOC_DENIED", "reason": spoc_res.reason[:240]},
                )
                return 403, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "ERR_SPOC_DENIED",
                    "reason": spoc_res.reason,
                    **base,
                }

        client = self.microduck_client
        # 5. A real MicroDuck moves only on a person's signed approval, like every other real move.
        # This release draws no approval card for it, so a real one does not move. A stop always goes.
        if action != "stop" and client is not None and getattr(client, "simulated", False) is not True:
            msg = "a real MicroDuck move needs a person's signed approval, and this release has no approval card for it"
            append_audit_record(
                audit_path,
                event="microduck.execute",
                decision="DENY",
                details={"proposal_id": proposal_id, "action": action, "code": CODE_REQUIRED},
            )
            return 403, {
                "ok": False,
                "decision": "DENY",
                "executed": False,
                "proposal_id": proposal_id,
                "code": CODE_REQUIRED,
                "reason": f"{CODE_REQUIRED}: {msg}",
                **base,
            }
        if client is None or not getattr(client, "is_connected", True):
            msg = "MicroDuck bridge client is not connected or configured on this robot-gate daemon"
            append_audit_record(
                audit_path,
                event="microduck.execute",
                decision="DENY",
                details={"proposal_id": proposal_id, "action": action, "code": "ERR_MICRODUCK_UNAVAILABLE"},
            )
            return 503, {
                "ok": False,
                "decision": "DENY",
                "executed": False,
                "proposal_id": proposal_id,
                "code": "ERR_MICRODUCK_UNAVAILABLE",
                "reason": msg,
                **base,
            }

        # Check MicroDuck battery floor before moving
        if action != "stop":
            try:
                health = client.health()
                bat = health.get("battery") if isinstance(health, dict) else None
                volts = bat.get("volts") if isinstance(bat, dict) else None
                if (
                    volts is not None
                    and not isinstance(volts, bool)
                    and isinstance(volts, (int, float))
                    and math.isfinite(float(volts))
                    and float(volts) < float(microduck_facts.MIN_BATTERY_V)
                ):
                    msg = (
                        f"MicroDuck battery {float(volts):.2f} V is below conservative floor "
                        f"{microduck_facts.MIN_BATTERY_V:.1f} V; move refused"
                    )
                    append_audit_record(
                        audit_path,
                        event="microduck.execute",
                        decision="DENY",
                        details={
                            "proposal_id": proposal_id,
                            "code": "ERR_MICRODUCK_LOW_BATTERY",
                            "battery_volts": float(volts),
                        },
                    )
                    return 409, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_MICRODUCK_LOW_BATTERY",
                        "reason": msg,
                        **base,
                    }
            except (MicroDuckBridgeError, OSError) as exc:
                msg = f"MicroDuck bridge health check failed before actuation: {exc}"
                append_audit_record(
                    audit_path,
                    event="microduck.execute",
                    decision="DENY",
                    details={"proposal_id": proposal_id, "code": "ERR_MICRODUCK_BRIDGE_ERROR", "reason": msg[:240]},
                )
                return 503, {
                    "ok": False,
                    "decision": "DENY",
                    "executed": False,
                    "proposal_id": proposal_id,
                    "code": "ERR_MICRODUCK_BRIDGE_ERROR",
                    "reason": msg,
                    **base,
                }

        # Atomically mark single-use proposal consumed before bus dispatch
        if prop is not None:
            with self._microduck_lock:
                if prop.get("consumed"):
                    return 403, {
                        "ok": False,
                        "decision": "DENY",
                        "executed": False,
                        "proposal_id": proposal_id,
                        "code": "ERR_PROPOSAL_REPLAYED",
                        "reason": f"MicroDuck proposal_id {proposal_id!r} was already consumed",
                        **base,
                    }
                prop["consumed"] = True

        try:
            if action == "stop":
                drive_res: dict[str, Any] = {"stopped": True, "bridge": client.stop()}
            elif hasattr(client, "drive"):
                drive_res = client.drive(
                    clamped["vx"],
                    clamped["vy"],
                    clamped["vyaw"],
                    clamped["duration_s"],
                    should_abort=lambda: bool(self.estop_latched),
                )
            else:
                client.move(clamped["vx"], clamped["vy"], clamped["vyaw"])
                client.stop()
                drive_res = {"ok": True, "ticks": 1, "clamped": clamped}
        except (MicroDuckBridgeError, OSError, ValueError) as exc:
            msg = f"MicroDuck bridge execution failed: {exc}"
            append_audit_record(
                audit_path,
                event="microduck.execute",
                decision="DENY",
                details={"proposal_id": proposal_id, "action": action, "code": "ERR_MICRODUCK_BRIDGE_ERROR", "reason": msg[:240]},
            )
            return 503, {
                "ok": False,
                "decision": "DENY",
                "executed": False,
                "proposal_id": proposal_id,
                "code": "ERR_MICRODUCK_BRIDGE_ERROR",
                "reason": msg,
                **base,
            }

        rec = append_audit_record(
            audit_path,
            event="microduck.execute",
            decision="ALLOW",
            details={
                "proposal_id": proposal_id,
                "action": action,
                "clamped": clamped,
                "zone_id": eff_zone,
                "scope_uri": eff_scope,
                "trust_level": trust_rec.level.name,
                "session_mode": session_mode or self.session_mode,
                "software_pl_sil_credit": 0,
            },
        )
        return 200, {
            "ok": True,
            "decision": "ALLOW",
            "executed": True,
            "proposal_id": proposal_id,
            "action": action,
            "clamped": clamped,
            "trust_level": trust_rec.level.name,
            "bridge_result": drive_res,
            "audit_hash": rec["hash"],
            **base,
        }

    def hardware_interlock_attestation_payload(
        self,
        *,
        interlock_id: str,
        safety_plc_id: str,
        ttl_s: float = 300.0,
    ) -> dict[str, Any]:
        """Build the canonical dict that a safety-PLC / hardware-interlock signer signs."""
        md_sha, _ = self.hitl.manifest_hashes()
        return {
            "schema": "graft.hardware_interlock_attestation/1",
            "interlock_id": str(interlock_id).strip(),
            "safety_plc_id": str(safety_plc_id).strip(),
            "cell_id": self.hitl.cell_id(),
            "robot_md_sha256": md_sha,
            "ttl_s": round(float(ttl_s), 3),
        }

    def register_hardware_interlock_attestation(
        self,
        *,
        interlock_id: str,
        safety_plc_id: str,
        signature_b64: str,
        ttl_s: float = 300.0,
        public_key_pem: str | bytes | None = None,
        standard: str = "ISO 13849-1",
    ) -> HardwareInterlockAttestation:
        """Verify and install a short-lived signed hardware-interlock attestation (fail-closed)."""
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        iid = str(interlock_id or "").strip()
        plc = str(safety_plc_id or "").strip()
        if not iid or not plc:
            raise ValueError("interlock_id and safety_plc_id must be non-empty strings")
        if isinstance(ttl_s, bool) or not isinstance(ttl_s, (int, float)) or not math.isfinite(float(ttl_s)):
            raise ValueError("ttl_s must be a finite number")
        ttl_f = float(ttl_s)
        if ttl_f < 1.0 or ttl_f > 1800.0:
            raise ValueError("ttl_s must be in [1.0, 1800.0] seconds")
        if not isinstance(signature_b64, str) or not signature_b64.strip():
            raise ValueError("signature_b64 is required")

        try:
            sig_bytes = base64.b64decode(signature_b64.strip(), validate=True)
        except Exception as exc:
            raise ValueError(f"invalid base64 signature: {exc}") from exc

        if public_key_pem is not None:
            pem_bytes = public_key_pem.encode("utf-8") if isinstance(public_key_pem, str) else bytes(public_key_pem)
            pub_obj = serialization.load_pem_public_key(pem_bytes)
        else:
            pub_path = _rkf(self.root / self.config.public_key_path) if self.config.public_key_path else None
            if pub_path is None or not pub_path.exists():
                raise ValueError("no public key available to verify hardware interlock attestation")
            from . import pqsig as _pqsig

            keys = _pqsig.load_public_keys(pub_path)
            pub_obj = keys.ed25519
        if not isinstance(pub_obj, Ed25519PublicKey):
            raise ValueError("hardware interlock verification requires an Ed25519 public key")

        canonical_doc = self.hardware_interlock_attestation_payload(
            interlock_id=iid,
            safety_plc_id=plc,
            ttl_s=ttl_f,
        )
        msg_bytes = json.dumps(canonical_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        try:
            pub_obj.verify(sig_bytes, msg_bytes)
        except Exception as exc:
            append_audit_record(
                self.root / self.config.audit_path,
                event="interlock.attestation",
                decision="DENY",
                details={"interlock_id": iid, "safety_plc_id": plc, "reason": "INVALID_SIGNATURE"},
            )
            raise ValueError("hardware interlock attestation signature verification failed") from exc

        att = HardwareInterlockAttestation(
            interlock_id=iid,
            safety_plc_id=plc,
            cell_id=canonical_doc["cell_id"],
            robot_md_sha256=canonical_doc["robot_md_sha256"],
            issued_at_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            expires_monotonic_s=time.monotonic() + ttl_f,
            signature_sha256=hashlib.sha256(sig_bytes).hexdigest(),
            standard=str(standard or "ISO 13849-1"),
        )
        with self._lock:
            self._hardware_interlock_attestation = att
        append_audit_record(
            self.root / self.config.audit_path,
            event="interlock.attestation",
            decision="ALLOW",
            details={
                "interlock_id": iid,
                "safety_plc_id": plc,
                "ttl_s": round(ttl_f, 3),
                "signature_sha256": att.signature_sha256[:16],
                "software_pl_sil_credit": 0,
            },
        )
        return att

    def void_hardware_interlock_attestation(self, reason: str = "hold") -> None:
        with self._lock:
            had = self._hardware_interlock_attestation is not None
            self._hardware_interlock_attestation = None
        if had:
            append_audit_record(
                self.root / self.config.audit_path,
                event="interlock.attestation.void",
                decision="DENY",
                details={"reason": str(reason)[:200]},
            )

    def current_hardware_interlock_attestation(self) -> HardwareInterlockAttestation | None:
        with self._lock:
            att = self._hardware_interlock_attestation
        if att is None or self.estop_latched:
            return None
        try:
            md_sha, _ = self.hitl.manifest_hashes()
            cid = self.hitl.cell_id()
        except Exception:
            return None
        if not att.is_valid(time.monotonic(), cell_id=cid, robot_md_sha256=md_sha):
            return None
        return att

    def has_verified_local_or_interlock_attestation(self) -> tuple[bool, str | None]:
        """Return (True, kind) iff this cell holds a current verified local physical-presence
        E-stop attestation or verified ISO 13849-1 hardware-interlock attestation."""
        if self.hitl.current_attestation() is not None:
            return True, "local_physical_presence_estop"
        if self.current_hardware_interlock_attestation() is not None:
            return True, "hardware_interlock_iso13849"
        return False, None

    def _active_robot_id(self) -> str:
        if self.config.embodiment:
            return str(self.config.embodiment)
        try:
            manifest = load_manifest(self.root / self.config.manifest_path)
            return manifest.get_embodiment(None).name
        except Exception:
            return "default_cell"

    def _load_or_init_inbox(self) -> list[dict[str, Any]]:
        if self._inbox_path.exists():
            try:
                data = json.loads(self._inbox_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    return data if self.cell_kind() == "practice" else self._mark_demo_notes(data)
            except Exception:
                pass
        return _default_ratchet_inbox() if self.cell_kind() == "practice" else []

    @staticmethod
    def _mark_demo_notes(items: list[Any]) -> list[Any]:
        """Older gates wrote the made-up notes into real cells too. One nobody has answered is
        kept in the list (the numbers of the others stay right) but does not wait for a person."""
        def same(item: Any) -> dict[str, Any]:
            return {k: v for k, v in item.items() if k != "created_at"} if isinstance(item, dict) else {}

        demo = [same(d) for d in _default_ratchet_inbox()]
        return [{**it, "status": "demo"} if same(it) in demo else it for it in items]

    def cell_kind(self) -> str:
        """``practice`` for the cell ``robot-gate demo`` makes, else ``real``. The demo signs its
        ROBOT.md as ``demo-...``; with a servo port connected, or the motors on, it is real."""
        demo = str(self.config.signing_kid or "").startswith("demo-")
        port = getattr(self, "servo_port_choice", None)
        connected = port is not None and os.path.exists(str(port.port))
        return "practice" if demo and not connected and self.mode != "armed" else "real"

    def _save_inbox(self) -> None:
        self._inbox_path.parent.mkdir(parents=True, exist_ok=True)
        self._inbox_path.write_text(json.dumps(self.ratchet_inbox, indent=2) + "\n", encoding="utf-8")

    @staticmethod
    def _watchdog_urlopen(url_or_req: Any, *, timeout: float = 0.25) -> Any:
        # Local stop-lane watchdog traffic must never be routed through an outbound HTTP_PROXY.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(url_or_req, timeout=timeout)

    def _watchdog_status(self) -> dict[str, Any]:
        """Inspect optional Rust `graft-watchdog` stop-lane daemon without blocking offline runs."""
        base = {
            "service": "graft-watchdog",
            "configured": bool(self.watchdog_url),
            "url": self.watchdog_url or "http://127.0.0.1:8786",
            "reachable": False,
            "state": "TRIPPED" if self.estop_latched else "LOCAL_HARNESS_ONLY",
            "heartbeat_age_ms": None,
            "timeout_ms": 3000,
            "software_hold_latched": self.estop_latched,
            "pusher_running": bool(self.watchdog_pusher is not None and self.watchdog_pusher.is_running),
            "is_hardware_estop": False,
        }
        if not self.watchdog_url:
            return base
        try:
            with self._watchdog_urlopen(f"{self.watchdog_url.rstrip('/')}/health", timeout=0.25) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            base["reachable"] = True
            base["state"] = str(data.get("state", "TRIPPED" if self.estop_latched else "ARMED"))
            base["heartbeat_age_ms"] = data.get("heartbeat_age_ms")
            base["timeout_ms"] = data.get("timeout_ms", 3000)
            base["stop_count"] = data.get("stop_count", 0)
        except Exception as exc:
            # The health call failed: say so, rather than guessing the watchdog's state.
            base["state"] = "UNREACHABLE"
            base["error"] = str(exc)
        return base

    def _watchdog_blocks_motion(self) -> tuple[bool, str | None, dict[str, Any]]:
        """Fail-closed check against configured `graft-watchdog` stop-lane daemon.

        When `self.watchdog_url` is unset, returns `(False, None, status)`.
        When configured, refuses arming/motion fail-closed if the watchdog is unreachable
        or reports any state other than `ARMED` (e.g. `TRIPPED`).
        """
        wd = self._watchdog_status()
        if not self.watchdog_url:
            return False, None, wd
        if not wd.get("reachable"):
            err = wd.get("error") or "unreachable"
            return True, f"WATCHDOG_UNREACHABLE ({self.watchdog_url}): {err}", wd
        state = str(wd.get("state") or "TRIPPED").upper()
        if state != "ARMED":
            age = wd.get("heartbeat_age_ms")
            return True, f"WATCHDOG_TRIPPED: graft-watchdog state={state} (heartbeat_age_ms={age})", wd
        return False, None, wd

    @property
    def clear_token(self) -> str:
        """Always-on clear token for server-side verification & test fixtures (NEVER exposed via API/HTML)."""
        return _resolve_clear_token(self)

    def _watchdog_auth_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        tok = (os.environ.get("GRAFT_WATCHDOG_TOKEN") or self.watchdog_token or "").strip()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        return headers

    def _notify_watchdog_stop(self, reason: str) -> bool:
        if not self.watchdog_url:
            return False
        try:
            req = urllib.request.Request(
                f"{self.watchdog_url.rstrip('/')}/stop",
                data=json.dumps({"reason": reason}).encode("utf-8"),
                headers=self._watchdog_auth_headers(),
                method="POST",
            )
            with self._watchdog_urlopen(req, timeout=0.25):
                return True
        except Exception:
            return False

    def _notify_watchdog_heartbeat(self) -> bool:
        if not self.watchdog_url:
            return False
        try:
            req = urllib.request.Request(
                f"{self.watchdog_url.rstrip('/')}/heartbeat",
                data=b"{}",
                headers=self._watchdog_auth_headers(),
                method="POST",
            )
            with self._watchdog_urlopen(req, timeout=0.25) as resp:
                return 200 <= getattr(resp, "status", 200) < 300
        except Exception:
            return False

    def _restop_watchdog_after_clear(self) -> bool:
        """Send the watchdog stop again for the latched HOLD (a release's /clear went out after
        it). With the pusher on, the pusher records the send as this HOLD's stop."""
        reason = self.estop_reason or "software_hold_latched"
        pusher = self.watchdog_pusher
        if pusher is None:
            return self._notify_watchdog_stop(reason)
        with pusher._stop_send_lock:
            ok = self._notify_watchdog_stop(reason)
            with pusher._lock:
                pusher._stop_sent_for_hold = True
                pusher.last_hold_stop_ok = ok
                if ok:
                    pusher.stops_sent += 1
        return ok

    def _notify_watchdog_clear(self) -> bool:
        if not self.watchdog_url:
            return False
        try:
            req = urllib.request.Request(
                f"{self.watchdog_url.rstrip('/')}/clear",
                data=b"{}",
                headers=self._watchdog_auth_headers(),
                method="POST",
            )
            with self._watchdog_urlopen(req, timeout=0.25) as resp:
                return 200 <= getattr(resp, "status", 200) < 300
        except Exception:
            return False

    def _sensor_snapshot(self, now: float | None = None) -> tuple[list[dict[str, Any]], list[str]]:
        t = time.time() if now is None else now
        rows: list[dict[str, Any]] = []
        stale: list[str] = []
        for sid, s in self.sensors.items():
            # Keep simulated local shop sensors fresh unless explicitly backdated for staleness testing
            age_s = max(0.0, t - float(s.get("last_seen_epoch", t)))
            ttl_s = float(s.get("ttl_s", 2.0))
            fresh = age_s <= ttl_s
            if not fresh:
                stale.append(sid)
            rows.append(
                {
                    "sensor_id": sid,
                    "kind": s.get("kind", "unknown"),
                    "transport": s.get("transport", "local"),
                    "endpoint": s.get("endpoint", ""),
                    "ttl_s": ttl_s,
                    "age_s": round(age_s, 3),
                    "fresh": fresh,
                    "frames_ingested": int(s.get("frames_ingested", 0)),
                }
            )
        return rows, sorted(stale)

    def _meshes_for_embodiment(self, emb: Any) -> list[dict[str, Any]]:
        if self.live_meshes:
            return list(self.live_meshes.values())
        if self.cell_kind() != "practice":
            return []
        # A practice cell shows one made-up obstacle, so the drawing has something in it.
        bmin = emb.workspace.bmin
        bmax = emb.workspace.bmax
        dx = bmax[0] - bmin[0]
        dy = bmax[1] - bmin[1]
        dz = bmax[2] - bmin[2]
        obs_min = [
            round(bmin[0] + 0.68 * dx, 3),
            round(bmin[1] + 0.65 * dy, 3),
            round(bmin[2] + 0.05 * dz, 3),
        ]
        obs_max = [
            round(bmin[0] + 0.88 * dx, 3),
            round(bmin[1] + 0.86 * dy, 3),
            round(bmin[2] + 0.45 * dz, 3),
        ]
        return [
            {
                "mesh_id": "lan_lidar_cart_edge",
                "source_sensors": ["lan_lidar_3d", "oakd_pro_rgb_d"],
                "voxel_size_m": 0.04,
                "voxel_count": 48,
                "face_count": 216,
                "min": obs_min,
                "max": obs_max,
                "engine": f"rust:graft_core:{graft_core_version()}" if rust_kernel_active() else "python:voxel_aabb",
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        ]

    def _live_fingerprint(self) -> str:
        return compute_fingerprint(self.root, [Path(p) for p in self.config.watched_paths]).digest

    def _verify_manifest_and_envelope_provenance(self) -> tuple[bool, str]:
        """Verify live `ROBOT.md` and optional signed `envelope.json` have not drifted since signing."""
        manifest_path = self.root / self.config.manifest_path
        if not manifest_path.exists():
            return False, f"ROBOT.md not found at {manifest_path}"

        pub_path = _rkf(self.root / self.config.public_key_path) if self.config.public_key_path else None
        if self.config.require_signed_manifest:
            if pub_path is None or not pub_path.exists():
                return False, f"public key required for signed ROBOT.md verification ({pub_path})"
            msig = verify_manifest_signature(
                manifest_path,
                pub_path,
                expected_kid=self.config.signing_kid,
            )
            if not msig.valid:
                return False, f"ROBOT.md signature verification failed ({msig.reason})"
        elif pub_path is not None and pub_path.exists():
            # Even when unsigned manifests are allowed, verify if a signature footer is present
            try:
                raw_md = manifest_path.read_text(encoding="utf-8")
            except OSError as exc:
                return False, f"ROBOT.md unreadable ({exc})"
            if "ROBOT-MD-SIG" in raw_md:
                msig = verify_manifest_signature(
                    manifest_path,
                    pub_path,
                    expected_kid=self.config.signing_kid,
                )
                if not msig.valid:
                    return False, f"ROBOT.md signature verification failed ({msig.reason})"

        # Verify optional signed envelope.json if present in workspace or .robot-gate/
        for env_path in (self.root / "envelope.json", self.root / ".robot-gate" / "envelope.json"):
            if not env_path.exists():
                continue
            try:
                env_doc = json.loads(env_path.read_text(encoding="utf-8"))
            except Exception as exc:
                return False, f"{env_path.name} unreadable/corrupted ({exc})"
            if not isinstance(env_doc, dict):
                return False, f"{env_path.name} must be a JSON object"
            if "signature" in env_doc and pub_path is not None and pub_path.exists():
                env_ok, env_msg = verify_envelope_signature(env_doc, pub_path)
                if not env_ok:
                    return False, f"{env_path.name} drifted or signature invalid ({env_msg})"

        return True, "provenance_verified"

    def validate_latch(
        self,
        *,
        now_epoch: float | None = None,
        allow_sim_only: bool = False,
    ) -> tuple[bool, str, GateReceipt | None]:
        """Verify that a PASS receipt exists, is signed, fresh, and matches live workspace files.

        Refuses live arming fail-closed when Stage 2 `hardware_drift` status is `NOT_MEASURED`
        unless `allow_sim_only=True` is explicitly requested for L0_OBSERVE / dry-run inspection.
        """
        ok, msg, receipt, _word = self.latch_detail(now_epoch=now_epoch, allow_sim_only=allow_sim_only)
        return ok, msg, receipt

    def latch_detail(
        self,
        *,
        now_epoch: float | None = None,
        allow_sim_only: bool = False,
    ) -> tuple[bool, str, GateReceipt | None, str]:
        """:meth:`validate_latch` plus one fixed status word for screens (never exception text
        or paths): ``ok``, ``missing``, ``expired``, ``failed``, ``workspace_changed`` or
        ``not_measured``. Takes no lock."""
        receipt_path = self.root / self.config.receipt_path
        if not receipt_path.exists():
            return False, "no gate_receipt.json found; run `robot-gate check` before arming", None, "missing"
        try:
            receipt = GateReceipt.load(receipt_path)
        except Exception as exc:
            return False, f"gate_receipt.json unreadable: {exc}", None, "failed"

        pub_path = _rkf(self.root / self.config.public_key_path) if self.config.public_key_path else None
        if pub_path is not None and not self.config.require_signed_manifest and not pub_path.exists():
            pub_path = None
        sig_ok, sig_msg = verify_receipt_signature(receipt, pub_path)
        if not sig_ok:
            return False, f"receipt signature verification failed: {sig_msg}", receipt, "failed"

        hw_status = _hardware_drift_status(receipt)
        if not allow_sim_only:
            if hw_status == "NOT_MEASURED":
                return (
                    False,
                    "Stage 2 hardware_drift is NOT_MEASURED — run 'robot-gate check --live' before arming live motion",
                    receipt,
                    "not_measured",
                )
            if not receipt.passed:
                failed = [s.name for s in receipt.stages if _stage_status(s) != "PASS"]
                return False, f"latest gate receipt FAILED stages: {', '.join(failed)}", receipt, "failed"
        else:
            sim_ok = bool(getattr(receipt, "sim_only_passed", receipt.passed))
            if not sim_ok:
                failed = [s.name for s in receipt.stages if _stage_status(s) == "FAIL"]
                return False, f"latest gate receipt FAILED stages: {', '.join(failed)}", receipt, "failed"

        now = time.time() if now_epoch is None else now_epoch
        age_s = now - receipt.epoch_s
        if age_s > self.config.receipt_ttl_s:
            return (
                False,
                f"gate receipt expired ({int(age_s)}s old > TTL {self.config.receipt_ttl_s}s); re-run `robot-gate check`",
                receipt,
                "expired",
            )

        live_fp = self._live_fingerprint()
        if live_fp != receipt.fingerprint:
            return (
                False,
                f"workspace changed since last check (live={live_fp[:12]} != receipt={receipt.fingerprint[:12]}); re-run `robot-gate check`",
                receipt,
                "workspace_changed",
            )

        prov_ok, prov_msg = self._verify_manifest_and_envelope_provenance()
        if not prov_ok:
            return False, prov_msg, receipt, "workspace_changed"

        if allow_sim_only and hw_status == "NOT_MEASURED":
            return True, "latch_sim_only_verified", receipt, "not_measured"
        return True, "latch_verified", receipt, "ok"

    # --- the change hold (gate.yaml hold_motion_on_open_changes) -------------------------

    def change_hold_enabled(self) -> bool:
        return bool(getattr(self.config, "hold_motion_on_open_changes", False))

    def change_hold_state(self, *, max_age_s: float = 0.0) -> dict[str, Any]:
        """``robot-gate change status`` as the gate reads it, for the change hold.

        Off (the default): ``{"enabled": false, "held": false, ...}`` and the change records are
        not read. On: ``held`` is true while the cell may not run as it is now (an unrecorded
        change, a record waiting for a person, a blocked or rejected record, no records yet, or
        records that cannot be read). A read younger than ``max_age_s`` is reused; 0 reads now.
        Takes no lock a HOLD takes and writes nothing."""
        if not self.change_hold_enabled():
            return {
                "enabled": False,
                "held": False,
                "ok": None,
                "code": None,
                "reason": None,
                "latest_seq": None,
                "latest_verdict": None,
                "unrecorded_changes": 0,
                "unrecorded_kinds": [],
                "checked_at_ms": None,
                "next_step": None,
            }
        now = time.monotonic()
        if max_age_s > 0:
            with self._change_hold_lock:
                cached = self._change_hold_cache
            if cached is not None and now - cached[0] <= max_age_s:
                return dict(cached[1])
        from .changes import status as _change_status

        try:
            st = _change_status(self.root, self.config)
            ok = bool(st.get("ok_to_run"))
            reason = str(st.get("reason") or "")
            pending = [c for c in st.get("unrecorded_changes") or [] if isinstance(c, dict)]
            latest_seq = st.get("latest_seq")
            latest_verdict = st.get("latest_verdict")
        except Exception as exc:  # noqa: BLE001 - records that cannot be read hold motion
            ok = False
            reason = f"the change records could not be read ({type(exc).__name__})"
            pending, latest_seq, latest_verdict = [], None, None
        if ok:
            next_step = None
        elif latest_verdict == "review" and not pending:
            next_step = (
                f"A named person reviews the change, then runs `robot-gate change confirm {latest_seq} --by NAME` "
                "(or `change reject`)."
            )
        else:
            next_step = (
                "Run `robot-gate change status` at the robot, then `robot-gate change` to record the change "
                "(and `robot-gate change confirm N --by NAME` if a person must review it)."
            )
        state = {
            "enabled": True,
            "held": not ok,
            "ok": ok,
            "code": None if ok else CODE_CELL_CHANGE_HOLD,
            "reason": reason,
            "latest_seq": latest_seq,
            "latest_verdict": latest_verdict,
            "unrecorded_changes": len(pending),
            "unrecorded_kinds": sorted({str(c.get("kind")) for c in pending if c.get("kind")}),
            "checked_at_ms": int(time.time() * 1000),
            "next_step": next_step,
        }
        with self._change_hold_lock:
            self._change_hold_cache = (now, state)
        return dict(state)

    def change_hold_problem(self, *, max_age_s: float = 0.0) -> str | None:
        """Why the change hold refuses motion now (None: it does not, or it is off)."""
        if not self.change_hold_enabled():
            return None
        st = self.change_hold_state(max_age_s=max_age_s)
        if not st["held"]:
            return None
        return (
            "the cell changed and the change is not recorded or is waiting for a person "
            f"({st['reason']}). Run `robot-gate change status` at the robot"
        )

    def _hold_refusal_message(self, what: str) -> str:
        return (
            f"{CODE_SOFTWARE_HOLD_LATCHED}: a software HOLD latched while this {what} was being checked "
            f"({self.estop_reason or 'hold'}); nothing was committed and the approval is used up."
        )

    def _arm_preconditions(self) -> tuple[bool, str, GateReceipt | None]:
        """Hold, watchdog and Hard Receipt Latch checks shared by arming paths (caller holds the lock)."""
        ok, msg, receipt, _code = self._arm_preconditions_coded()
        return ok, msg, receipt

    def _arm_preconditions_coded(self) -> tuple[bool, str, GateReceipt | None, str | None]:
        """:meth:`_arm_preconditions` plus the refusal code: ``SOFTWARE_HOLD_LATCHED``,
        ``CHECK_NOT_NOW``, ``CELL_CHANGE_HOLD`` (gate.yaml hold_motion_on_open_changes),
        ``WATCHDOG_BLOCKED`` or ``LIVE_CHECK_INVALID`` (None when it passed)."""
        if self.estop_latched:
            return (
                False,
                f"cannot arm while software gateway hold is latched ({self.estop_reason or 'estop'})",
                None,
                CODE_SOFTWARE_HOLD_LATCHED,
            )
        running = self.check_running_reason()
        if running is not None:
            return False, running, None, CODE_CHECK_NOT_NOW
        change_problem = self.change_hold_problem()
        if change_problem is not None:
            return False, f"cannot arm: {change_problem}", None, CODE_CELL_CHANGE_HOLD
        wd_blocked, wd_reason, _ = self._watchdog_blocks_motion()
        if wd_blocked:
            self._disarm_for_fault(bob_sequence.code_of(wd_reason))
            return False, f"cannot arm while graft-watchdog is tripped/unavailable ({wd_reason})", None, CODE_WATCHDOG_BLOCKED
        ok, msg, receipt = self.validate_latch()
        if not ok:
            self._disarm_for_fault("HARD_RECEIPT_LATCH_INVALID")
            return False, msg, receipt, CODE_LIVE_CHECK_INVALID
        if self.estop_latched:  # again, after the slow watchdog probe and live check
            return (
                False,
                f"cannot arm while software gateway hold is latched ({self.estop_reason or 'estop'})",
                None,
                CODE_SOFTWARE_HOLD_LATCHED,
            )
        return True, "ok", receipt, None

    def arm(self, authorization: Any = None) -> tuple[bool, str]:
        """Arm the motors. Needs a signed RCAN AUTHORIZE for the pending arm request
        (`POST /v1/trust/request-promotion` with `arm: true` at the current tier). No boolean arms."""
        ok, msg, _code = self.arm_with_code(authorization)
        return ok, msg

    def arm_with_code(self, authorization: Any = None) -> tuple[bool, str, str | None]:
        """:meth:`arm` plus the refusal code (None when armed)."""
        with self._lock:
            audit_path = self.root / self.config.audit_path
            ok, msg, receipt, pre_code = self._arm_preconditions_coded()
            if not ok:
                append_audit_record(
                    audit_path, event="harness.arm", decision="DENY", details={"reason": msg, "code": pre_code}
                )
                self.hitl.record_refusal("trust.promote", "ARM_PRECONDITIONS_FAILED", msg, authorization, extra={"arm": True})
                return False, msg, pre_code
            try:
                approval = self.hitl.check_promotion(authorization, arm_only=True)
                self.hitl.spend(approval)
            except HitlDenied as exc:
                reason = f"{exc.code}: {exc.reason}"
                append_audit_record(
                    audit_path,
                    event="harness.arm",
                    decision="DENY",
                    details={"reason": reason, "code": exc.code},
                )
                return False, reason, exc.code
            # A HOLD may have latched during the slow steps above (the watchdog probe, the live
            # check, the approval check): the latch wins. The approval stays spent, so it cannot
            # arm the motors after the HOLD is released.
            if not self._commit_armed():
                if self._last_commit_refusal == CODE_CHECK_NOT_NOW:
                    msg = self._commit_check_words()
                    code = CODE_CHECK_NOT_NOW
                else:
                    msg = self._hold_refusal_message("arm")
                    code = CODE_SOFTWARE_HOLD_LATCHED
                append_audit_record(
                    audit_path,
                    event="harness.arm",
                    decision="DENY",
                    details={"reason": msg, "code": code, "approval_spent": True},
                )
                return False, msg, code
            append_audit_record(
                audit_path,
                event="harness.arm",
                decision="ALLOW",
                details={
                    "fingerprint": receipt.fingerprint[:16] if receipt else "",
                    "principal": approval.principal_id,
                    "authority": approval.message_id,
                    "tier": self.hitl.trust_tier_name(),
                    "estop_basis": "signed_estop_attestation",
                    "estop_attest_id": approval.pending.tool_args.get("estop_attest_id"),
                },
            )
            return True, "armed", None

    def enroll_approver(
        self,
        *,
        pairing_id: str,
        operator: str,
        fingerprint: str | None = None,
        match_code: str | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Pin a paired phone's approver key after a person at the robot confirmed it (RG-5).

        By match code (a phone that offered one) or by fingerprint (older phones, the console
        page); both share 3 attempts, and the third wrong one revokes the device (audited
        ``pair.revoke``, reason ``match_code_locked``) and raises ``ENROLLMENT_LOCKED``.

        On a right code: a key that is already pinned only makes the device's bearer full
        (ROBOT.md is not rewritten or re-signed, so the live check and the E-stop statement
        stand). Otherwise, under the manifest lock: the current ROBOT.md must verify
        (``MANIFEST_SIGNATURE_INVALID`` otherwise, checked before the code); the new text is
        signed in memory and verified; the cell drops to L0 (disarmed, E-stop statement void);
        then ROBOT.md is replaced in one step. Only then is the enrollment marked done and the
        bearer made full. On any failure ROBOT.md is byte for byte as before and the refusal
        says so. Raises :class:`PairingError`."""
        # ROBOT.md changes only under the cell's manifest lock (shared with every command that
        # writes it), taken before the runtime lock so a HOLD never waits for it.
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(manifest_lock(self.root))
            except ManifestLockBusy:
                raise PairingError(
                    "ENROLLMENT_REFUSED",
                    "another command is changing ROBOT.md. ROBOT.md was not changed; try again when it is done.",
                    409,
                ) from None
            except OSError as exc:  # the lock file could not be opened
                raise PairingError(
                    "ENROLLMENT_REFUSED",
                    f"the manifest lock could not be taken ({type(exc).__name__}). ROBOT.md was not changed.",
                    409,
                ) from None
            with self._lock:
                return self._enroll_approver_locked(
                    pairing_id=pairing_id, operator=operator, fingerprint=fingerprint, match_code=match_code
                )

    def _manifest_text_verifies(self, text: str) -> bool:
        """True when ``text`` carries a signature that verifies with the cell's public key."""
        from .gate import _verify_manifest_text_at

        pub = _rkf(self.root / self.config.public_key_path) if self.config.public_key_path else None
        try:
            return bool(_verify_manifest_text_at(text, pub, expected_kid=self.config.signing_kid).valid)
        except Exception:  # noqa: BLE001 - a key that cannot be read does not verify
            return False

    def _enroll_approver_locked(
        self,
        *,
        pairing_id: str,
        operator: str,
        fingerprint: str | None,
        match_code: str | None,
    ) -> tuple[bool, dict[str, Any]]:
        """enroll_approver with the manifest lock and the runtime lock held. Runs under the
        pairing lock too, so a new pair/begin waits for it instead of revoking its device."""
        with self._pairing_flow_lock:
            return self._enroll_approver_flow(
                pairing_id=pairing_id, operator=operator, fingerprint=fingerprint, match_code=match_code
            )

    def _retire_older_devices(self, device_id: str, fingerprint: str, principal_id: str) -> list[str]:
        """Revoke the other live devices of the key just confirmed for ``device_id``: those that
        recorded the same key, and 0.8.0 phones (no recorded key) of the same principal."""
        retired: list[str] = []
        for d in self.device_bearers.devices():
            other = str(d.get("device_id") or "")
            if not other or other == device_id or d.get("revoked"):
                continue
            same_key = d.get("approver_fingerprint") == fingerprint
            legacy_same = (
                d.get("approver_fingerprint") is None
                and d.get("pairing_id") is None
                and d.get("kind") == "phone"
                and d.get("principal_id") == principal_id
            )
            if (same_key or legacy_same) and self._revoke_device_for_pairing(other, "replaced_by_new_pairing"):
                retired.append(other)
        if retired:
            self.pairing.drop_for_devices(set(retired))
        return retired

    def _enroll_approver_flow(
        self,
        *,
        pairing_id: str,
        operator: str,
        fingerprint: str | None,
        match_code: str | None,
    ) -> tuple[bool, dict[str, Any]]:
        from .gate import _resolve_signing_key_path

        key_path, _src = _resolve_signing_key_path(self.root, self.config.private_key_path)
        if key_path is None or not Path(key_path).exists():
            raise PairingError("CELL_KEY_UNAVAILABLE", "no cell signing key to re-sign ROBOT.md", 409)
        md_path = self.root / self.config.manifest_path
        try:
            text = md_path.read_text(encoding="utf-8")
        except (OSError, ValueError) as exc:
            raise PairingError(
                "ENROLLMENT_REFUSED", f"ROBOT.md could not be read ({type(exc).__name__}). ROBOT.md was not changed.", 409
            ) from None
        # The gate never signs a ROBOT.md that does not verify now: that would bless an edit no
        # person signed. Checked before the code, so no attempt is used.
        if not self._manifest_text_verifies(text):
            raise PairingError(
                CODE_MANIFEST_SIGNATURE_INVALID,
                "ROBOT.md is not signed or its signature does not verify. Check what changed in it, then "
                "run robot-gate sign. ROBOT.md was not changed.",
                409,
            )
        # The phone's record is saved after ROBOT.md is replaced: a record store that cannot be
        # opened and locked now is refused first, before anything changes or a try is used.
        store_problem = self.device_bearers.change_problem()
        if store_problem is not None:
            raise PairingError(
                "ENROLLMENT_REFUSED",
                f"the phone's record could not be saved ({store_problem}). ROBOT.md was not changed.",
                409,
            )
        try:
            pe = self.pairing.confirm(pairing_id, fingerprint, match_code=match_code)
        except EnrollmentLocked as exc:
            self._revoke_device_for_pairing(exc.enrollment.device_id, "match_code_locked")
            raise
        device = self.device_bearers.get(pe.device_id)
        if pe.match_code_supported and (device is None or device.revoked):
            self.pairing.finish(pe)
            raise PairingError("ENROLLMENT_NOT_FOUND", "the device of this enrollment was revoked; pair again", 404)
        audit_path = self.root / self.config.audit_path
        rid = self._active_robot_id()
        pinned = self._pinned_approver_for(pe.entry) if pe.match_code_supported else None
        if pinned is not None:
            try:
                confirmed = self.device_bearers.confirm(
                    pe.device_id, pinned.principal_id, approver_fingerprint=pe.fingerprint
                )
            except OSError as exc:
                raise PairingError(
                    "ENROLLMENT_REFUSED",
                    f"the phone's record could not be saved ({type(exc).__name__}). ROBOT.md was not changed.",
                    409,
                ) from None
            self.pairing.finish(pe)
            if confirmed is None:
                raise PairingError("ENROLLMENT_NOT_FOUND", "the device of this enrollment was revoked; pair again", 404)
            self._retire_older_devices(pe.device_id, pe.fingerprint, str(pinned.principal_id))
            rec = append_audit_record(
                audit_path,
                event="approvers.enroll",
                decision="ALLOW",
                details={
                    "pairing_id": pe.pairing_id,
                    "device_id": pe.device_id,
                    "principal_id": pinned.principal_id,
                    "fingerprint": pe.fingerprint,
                    "key_storage": pe.entry.get("key_storage"),
                    "operator": operator[:80],
                    "confirmed_by": "match_code",
                    "already_pinned": True,
                    "manifest_resigned": False,
                },
            )
            return True, {
                "enrolled": True,
                "already_pinned": True,
                "principal_id": pinned.principal_id,
                "fingerprint": pe.fingerprint,
                "device_id": pe.device_id,
                "manifest_resigned": False,
                "trust_level": self.trust_ladder.get(rid).level.name,
                "mode": self.mode,
                "audit_hash": rec["hash"],
                "note": "This key was already pinned. ROBOT.md was not changed; the phone's access is now full.",
            }
        try:
            new_text = add_approver_to_manifest_text(text, pe.entry)
        except ValueError as exc:
            raise PairingError("ENROLLMENT_REFUSED", str(exc), 409) from exc
        # Signed in memory and verified before anything is written.
        try:
            signed_text, _sig = sign_manifest_text(new_text, Path(key_path), self.config.signing_kid)
        except Exception as exc:  # noqa: BLE001 - a broken key is a plain refusal
            raise PairingError(
                "ENROLLMENT_REFUSED",
                f"the cell key could not sign ROBOT.md ({type(exc).__name__}). ROBOT.md was not changed.",
                409,
            ) from None
        if not self._manifest_text_verifies(signed_text):
            raise PairingError(
                "ENROLLMENT_REFUSED",
                "the re-signed ROBOT.md did not verify with the cell's public key. ROBOT.md was not changed.",
                409,
            )
        # The cell is made safe before ROBOT.md changes: disarmed, at L0 (a demote disarms too)
        # and without an E-stop statement. If the write then fails it stays that way.
        if self.mode == "armed":
            self.disarm()
        dem = None
        if self.trust_ladder.get(rid).level > TrustLevel.L0_OBSERVE:
            dem = self.trust_ladder.demote_on_fault(rid, reason="approvers_changed", target_level=TrustLevel.L0_OBSERVE)
        self.hitl.void_attestation("approvers_changed")
        try:
            # Compared with the text read and signed just before the replace: a change made
            # meanwhile by a writer that takes no lock is never overwritten.
            write_manifest_text(md_path, signed_text, expected_current=text)
        except ManifestWriteError as exc:
            raise PairingError(
                "ENROLLMENT_REFUSED",
                f"{exc}. ROBOT.md was not changed. The cell was already disarmed and set to L0.",
                409,
            ) from None
        # The manifest write succeeded: only now is the enrollment done.
        self.pairing.finish(pe)
        # The device records the key the gate pinned for it: /v1/ready calls it an approver
        # only while that key is pinned.
        device_live = True
        record_error: str | None = None
        try:
            if pe.match_code_supported:
                device_live = (
                    self.device_bearers.confirm(
                        pe.device_id, pe.entry["principal_id"], approver_fingerprint=pe.fingerprint
                    )
                    is not None
                )
            else:
                self.device_bearers.set_principal(
                    pe.device_id, pe.entry["principal_id"], approver_fingerprint=pe.fingerprint
                )
        except OSError as exc:
            # ROBOT.md already pins the key: said plainly below, never a 500.
            record_error = type(exc).__name__
            device_live = False
        retire_error: str | None = None
        if device_live:
            try:
                self._retire_older_devices(pe.device_id, pe.fingerprint, str(pe.entry["principal_id"]))
            except OSError as exc:
                retire_error = type(exc).__name__
        details = {
            "pairing_id": pe.pairing_id,
            "device_id": pe.device_id,
            "principal_id": pe.entry["principal_id"],
            "fingerprint": pe.fingerprint,
            "key_storage": pe.entry.get("key_storage"),
            "operator": operator[:80],
            "manifest_resigned": True,
            "demoted_to": TrustLevel.L0_OBSERVE.name if dem else None,
        }
        if pe.match_code_supported:
            details["confirmed_by"] = "match_code"
            details["already_pinned"] = False
        if record_error is not None:
            details["device_record_saved"] = False
            details["device_record_error"] = record_error
        if retire_error is not None:
            details["older_devices_error"] = retire_error
        rec = append_audit_record(audit_path, event="approvers.enroll", decision="ALLOW", details=details)
        body = {
            "enrolled": True,
            "principal_id": pe.entry["principal_id"],
            "fingerprint": pe.fingerprint,
            "manifest_resigned": True,
            "trust_level": self.trust_ladder.get(rid).level.name,
            "mode": self.mode,
            "audit_hash": rec["hash"],
            "note": "ROBOT.md was re-signed; run POST /v1/check before arming again.",
        }
        if record_error is not None:
            body["note"] = (
                "ROBOT.md was re-signed with this key, so the key is pinned, but this phone's record "
                f"could not be saved ({record_error}), so the phone is not an approver's phone yet: "
                "pair the phone again (robot-gate phone pair). Run POST /v1/check before arming again."
            )
        elif not device_live:
            body["note"] = (
                "ROBOT.md was re-signed with this key, but the phone's device was revoked meanwhile: "
                "pair the phone again. Run POST /v1/check before arming again."
            )
        if pe.match_code_supported:
            body["already_pinned"] = False
            body["device_id"] = pe.device_id
        return True, body

    def _revoke_device_for_pairing(self, device_id: str, reason: str) -> bool:
        """Revoke one device for a pairing reason and audit it as ``pair.revoke``. The revoke
        happens even when the audit row cannot be written."""
        rec = self.device_bearers.get(device_id)
        if rec is None or rec.revoked:
            return False
        self.device_bearers.revoke(device_id, reason=reason)
        try:
            append_audit_record(
                self.root / self.config.audit_path,
                event="pair.revoke",
                decision="ALLOW",
                details={"device_id": device_id, "pairing_id": rec.pairing_id, "reason": reason},
            )
        except Exception:  # noqa: BLE001 - the revoke stands without its row
            pass
        return True

    def revoke_provisional_devices(self, reason: str, *, device_ids: set[str] | None = None) -> list[str]:
        """Revoke live provisional devices (all, or those in ``device_ids``) and drop the
        enrollments held for them. Full devices are never touched here. Only the serving gate
        revokes (any other runtime returns an empty list)."""
        if self.device_bearers.read_only:
            return []
        ids = set(self.device_bearers.provisional_device_ids())
        if device_ids is not None:
            ids &= set(device_ids)
        revoked = [d for d in sorted(ids) if self._revoke_device_for_pairing(d, reason)]
        if revoked:
            self.pairing.drop_for_devices(set(revoked))
        return revoked

    def expire_pairing_enrollments(self) -> list[str]:
        """Drop enrollments whose 600 s ran out and revoke their provisional devices."""
        gone = self.pairing.take_expired()
        ids = {e.device_id for e in gone if e.match_code_supported}
        return self.revoke_provisional_devices("enrollment_expired", device_ids=ids) if ids else []

    def _pinned_approver_for(self, entry: dict[str, str]) -> Any:
        """The pinned approver whose Ed25519 key and ML-DSA key hash equal ``entry``'s, or None
        (also None when the signed approvers cannot be read)."""
        try:
            ed = base64.b64decode(str(entry.get("ed25519_pub") or ""), validate=True)
        except (ValueError, TypeError):
            return None
        pq = str(entry.get("pq_pub_sha256") or "").lower()
        try:
            approvers = self.hitl.approvers()
        except Exception:  # noqa: BLE001 - no readable approvers: not pinned
            return None
        for a in approvers:
            if bytes(a.ed25519_pub) == ed and str(a.pq_pub_sha256).lower() == pq:
                return a
        return None

    # --- GET /v1/ready: the go-live checklist (SPEC-PAIRING v2 section 4) -------------------
    #
    # Everything below takes no runtime lock, never verifies the audit chain, never reads the
    # servo bus and never calls _arm_preconditions. Results that verify signatures or the
    # receipt are reused for up to READY_CACHE_MAX_AGE_S while the files they depend on keep
    # the same (inode, size, mtime_ns).

    def _ready_paths(self) -> dict[str, Any]:
        root = self.root
        cfg = self.config
        pub = _rkf(root / cfg.public_key_path) if cfg.public_key_path else None
        return {
            "manifest": root / cfg.manifest_path,
            "public_key": pub,
            "envelopes": [root / "envelope.json", root / ".robot-gate" / "envelope.json"],
            "receipt": root / cfg.receipt_path,
            "gate_yaml": root / "gate.yaml",
            "profile": root / cfg.hardware_profile_path,
        }

    def _ready_watched_key(self) -> tuple[Any, ...]:
        """The (inode, size, mtime) of every file under the watched paths. The walk is part of
        the 2 s cache: a folder with thousands of skill files is walked at most once per 2 s
        however often /v1/ready is read. The live check and the approval step walk it fresh."""

        def compute() -> tuple[Any, ...]:
            watched: list[Path] = []
            for raw in self.config.watched_paths:
                p = Path(raw)
                p = p if p.is_absolute() else self.root / p
                if p.is_dir():
                    try:
                        watched.extend(
                            sorted(c for c in p.rglob("*") if c.is_file() and "__pycache__" not in c.parts)
                        )
                    except OSError:
                        watched.append(p)
                else:
                    watched.append(p)
            return _StatKeyedCache.stat_key(watched)

        return self._ready_cache.get("watched_walk", ("walk",), compute)

    @staticmethod
    def _present(paths: Any) -> list[Path]:
        return [p for p in paths if p is not None]

    def ready_latch(self) -> tuple[bool, str, str, int | None]:
        """``(valid, latch message, status word, valid_until_ms)`` for the live receipt, cached."""
        paths = self._ready_paths()
        key = (
            _StatKeyedCache.stat_key(
                self._present(
                    [paths["receipt"], paths["public_key"], *paths["envelopes"], paths["manifest"],
                     paths["gate_yaml"], paths["profile"]]
                )
            ),
            self._ready_watched_key(),
        )

        def compute() -> tuple[bool, str, str, int | None]:
            ok, msg, receipt, word = self.latch_detail()
            until = None
            if ok and receipt is not None:
                until = int(round((float(receipt.epoch_s) + float(self.config.receipt_ttl_s)) * 1000))
            return ok, msg, word, until

        ok, msg, word, until = self._ready_cache.get("latch", key, compute)
        if ok and until is not None and int(time.time() * 1000) > until:
            # The cache never serves a receipt past its TTL.
            return False, "gate receipt expired; re-run `robot-gate check`", "expired", None
        return ok, msg, word, until

    def _ready_provenance(self) -> tuple[bool, str]:
        paths = self._ready_paths()
        key = _StatKeyedCache.stat_key(self._present([paths["manifest"], paths["public_key"], *paths["envelopes"]]))
        return self._ready_cache.get("provenance", key, self._verify_manifest_and_envelope_provenance)

    def _ready_approvers(self) -> dict[str, Any]:
        """Pinned approvers from the signed ROBOT.md (public facts only), cached."""
        paths = self._ready_paths()
        key = _StatKeyedCache.stat_key(self._present([paths["manifest"], paths["public_key"], *paths["envelopes"]]))

        def compute() -> dict[str, Any]:
            approvers, entries, problem, _reason = self.hitl.approvers_detail()
            by_pid = {str(e.get("principal_id")): e for e in entries if isinstance(e.get("principal_id"), str)}
            listed: list[dict[str, Any]] = []
            for a in approvers:
                entry = by_pid.get(str(a.principal_id)) or {}
                raw_label = entry.get("device_label")
                label = None
                if isinstance(raw_label, str):
                    label = "".join(ch for ch in raw_label if ch.isprintable()).strip()[:64] or None
                try:
                    fp = approver_fingerprint(bytes(a.ed25519_pub), str(a.pq_pub_sha256))
                    short = f"{fp[0:4]} {fp[4:8]}"
                except ValueError:
                    short = None
                listed.append({"principal_id": str(a.principal_id), "device_label": label, "fingerprint_short": short})
            keys: set[tuple[str, str]] = set()
            for a in approvers:
                try:
                    keys.add((str(a.principal_id), approver_fingerprint(bytes(a.ed25519_pub), str(a.pq_pub_sha256))))
                except ValueError:
                    continue
            return {
                "count": len(approvers),
                "problem": problem,
                "list": listed,
                "principals": frozenset(str(a.principal_id) for a in approvers),
                # (principal, full key fingerprint) of every pinned approver.
                "keys": frozenset(keys),
            }

        return self._ready_cache.get("approvers", key, compute)

    def _ready_manifest_invalid(self) -> bool:
        """True when ROBOT.md and the cell's public key are there and the signature does not
        verify (a cell without a public key has no signature to break). Cached on the files."""
        paths = self._ready_paths()
        md, pub = paths["manifest"], paths["public_key"]

        def compute() -> bool:
            if pub is None or not Path(pub).exists() or not Path(md).exists():
                return False
            try:
                text = Path(md).read_text(encoding="utf-8")
            except (OSError, ValueError):
                return True
            return not self._manifest_text_verifies(text)

        return bool(self._ready_cache.get("manifest_sig", _StatKeyedCache.stat_key(self._present([md, pub])), compute))

    def _ready_cell_facts(self) -> dict[str, Any]:
        """RURI, cell id, E-stop devices and the declared stop means from ROBOT.md (a YAML
        parse), cached on its stat."""
        md = self.root / self.config.manifest_path

        def compute() -> dict[str, Any]:
            return {
                "ruri": self.hitl.ruri(),
                "cell_id": self.hitl.cell_id(),
                "estop_ids": self.hitl.estop_device_ids(),
                "stop_means": self.hitl.stop_means(),
            }

        return self._ready_cache.get("cell", _StatKeyedCache.stat_key([md]), compute)

    def stop_means_now(self) -> _stop_means.StopMeans:
        """The stop means ROBOT.md declares (cached on its stat; missing = hardwired E-stop)."""
        try:
            sm = self._ready_cell_facts().get("stop_means")
        except Exception:  # noqa: BLE001 - a read never fails on this
            sm = None
        return sm if isinstance(sm, _stop_means.StopMeans) else self.hitl.stop_means()

    def stop_means_view(self, facts: dict[str, Any] | None = None) -> dict[str, Any]:
        """``stop_means`` for GET /v1/ready and /v1/status: the kind, the reason and who
        decided, one plain sentence, the exact statement words the phone shows and signs, and
        the question a HOLD release asks. States what a person declared; judges nothing."""
        facts = facts if facts is not None else self._ready_cell_facts()
        sm = facts.get("stop_means") if isinstance(facts.get("stop_means"), _stop_means.StopMeans) else \
            _stop_means.StopMeans()
        ids = list(facts.get("estop_ids") or [])
        out = sm.to_dict(ids if sm.hardwired else None)
        text: str | None
        if sm.hardwired:
            version = "1"
            text = None
            if ids:
                try:
                    from rcan import hitl as _rh_text

                    text = _rh_text.estop_statement(ids[0], "1")
                except Exception:  # noqa: BLE001 - rcan missing: the phone has its own copy of these words
                    text = None
        else:
            version = _stop_means.STATEMENT_VERSION if sm.usable else None
            text = _stop_means.statement_text(sm)
        out["statement_version"] = version
        out["statement_text"] = text
        out["release_question"] = _stop_means.release_question(sm)
        out["software_hold_is_a_stop_means"] = False
        return out

    def _ready_approvals_problem(self) -> str | None:
        """None, or one fixed word: ``missing`` (rcan.hitl or the cell key) or ``failed``
        (the spent-approval set could not be rebuilt). Never exception text or paths."""
        if not self.hitl.available:
            return "missing"
        if self.hitl.spent is None:
            return "failed"
        from .gate import _resolve_signing_key_path

        key_path, _src = _resolve_signing_key_path(self.root, self.config.private_key_path)
        key = _StatKeyedCache.stat_key([key_path] if key_path is not None else [])
        has_key = self._ready_cache.get("cell_key", key, lambda: self.hitl.cell_public() is not None)
        return None if has_key else "missing"

    def _ready_baseline(self) -> dict[str, Any]:
        """``recorded`` is false when hardware_profile.json is missing, unreadable, or the
        synthetic one ``robot-gate init`` writes (its ``source`` says so)."""
        prof = self.root / self.config.hardware_profile_path

        def compute() -> dict[str, Any]:
            return baseline_state(prof)

        return self._ready_cache.get("baseline", _StatKeyedCache.stat_key([prof]), compute)

    def _watchdog_blocks_now(self) -> bool:
        """Ask the watchdog now (not the reused answer) and keep the answer for /v1/ready."""
        self._ready_cache.drop("watchdog")
        return self._ready_watchdog_blocks()

    def _ready_watchdog_blocks(self) -> bool:
        if not self.watchdog_url:
            return False
        return bool(
            self._ready_cache.get("watchdog", (self.watchdog_url,), lambda: self._watchdog_blocks_motion()[0])
        )

    def survey_busy_reason(self) -> str | None:
        """Why the read-only servo survey must wait (None when it may read now)."""
        run = getattr(self, "_sequence_run", None)
        if run is not None and getattr(run, "running", False):
            return "a bob.sequence is running"
        if self.hitl.moves_in_flight() > 0:
            return "a move is in flight"
        if getattr(self.full_auto, "session", None) is not None:
            return "full auto is on"
        if bool(getattr(self.autonomy_runner, "running", False)):
            return "the autonomy runner is on"
        return None

    def servo_survey(self) -> tuple[int, dict[str, Any]]:
        """Stage 1 read-only servo survey through the bus owner (console route). Refused while a
        bob.sequence runs or a move is in flight. Sends only PING and READ packets."""
        why = self.survey_busy_reason()
        if why is not None:
            return 409, deny_body("SERVO_SURVEY_BUSY", f"the servo survey waits: {why}; nothing was read")
        bus = self.servo_bus
        survey = getattr(bus, "survey_servos", None)
        sim_pos = dict(getattr(self, "simulated_arm_joints_deg", {}) or {})
        try:
            if survey is None:
                from . import servo_survey as _ss

                body = _ss.sim_survey(list(BOB_STS3215_JOINTS), sim_pos,
                                      port=str(getattr(bus, "default_port", "")), why="this bus has no survey")
            else:
                body = survey(sim_positions_deg=sim_pos)
        except Exception as exc:  # noqa: BLE001 - a bus fault is an answer, not a crash
            return 503, deny_body("SERVO_SURVEY_FAILED", f"the servo survey could not read the bus: {type(exc).__name__}")
        append_audit_record(
            self.root / self.config.audit_path,
            event="servo.survey",
            decision="READ",
            details={"sim": bool(body.get("sim")), "online_servos": body.get("online_servos"),
                     "port": body.get("port")},
        )
        body["is_hardware_estop"] = False
        body["iso_13850_notice"] = SAFETY_BOUNDARY_STATEMENT
        return 200, body

    def busy_reason(self) -> str | None:
        """Why the robot cannot take a live check or a new baseline now (None when it can).
        Reads flags only; takes no lock."""
        if self.mode == "armed":
            return "the motors are armed"
        if getattr(self.full_auto, "session", None) is not None:
            return "full auto is on"
        if bool(getattr(self.autonomy_runner, "running", False)):
            return "the autonomy runner is on"
        if self.hitl.moves_in_flight() > 0:
            return "a move is in flight"
        return None

    def device_is_approver(self, device: Any) -> bool:
        """``phone.approver`` as /v1/ready computes it: confirmed, no enrollment waiting, and
        the key the gate confirmed for it is pinned in the signed ROBOT.md."""
        if device is None or getattr(device, "provisional", False):
            return False
        if any(e.device_id == device.device_id for e in self.pairing.pending_enrollments()):
            return False
        return _device_is_pinned_approver(device, self._ready_approvers())

    def check_running(self) -> bool:
        return self._check_lock.locked()

    def ready(self, bearer: str | None = None) -> dict[str, Any]:
        """The go-live checklist: every fact, the steps in their fixed order, and the next one.

        ``bearer`` is the Authorization bearer the caller sent (the phone link forwards it); a
        device bearer the gate verifies here names ``phone``. A device bearer that is unknown,
        revoked, or revoked by this read (its enrollment ran out) raises
        :class:`ReadyBearerInvalid` (401). ``next`` is ``hold_latched``, ``manifest_invalid``,
        ``watchdog``, the first step not done, or ``ready``; at L3 and disarmed the arm step is
        ``l3_not_offered`` (``blocked_by`` says so). A provisional device reads only
        ``schema``, ``ts_ms``, ``robot``, ``phone``, ``steps``, ``next`` and a small ``glance`` that
        says only that the phone waits for its match code. Holds no runtime
        lock (see the section comment) and writes nothing; the one exception, in the contract,
        is that an enrollment whose time ran out revokes its provisional device."""
        # A device bearer is verified first: an unknown or revoked one is refused (401), never
        # answered with the view for callers without a bearer.
        token = (bearer or "").strip()
        device = None
        if token.startswith("rgd_"):
            device = self.device_bearers.verify(token)
            if device is None:
                raise ReadyBearerInvalid("unknown or revoked device bearer")
        # An enrollment that ran out revokes its provisional device before anything is read.
        try:
            expired = set(self.expire_pairing_enrollments())
        except Exception:  # noqa: BLE001 - a read never fails on housekeeping
            expired = set()
        if device is not None and device.device_id in expired:
            raise ReadyBearerInvalid(
                "this phone's pairing ran out before its match code was typed at the robot. Pair again."
            )
        now_ms = int(time.time() * 1000)
        facts = self._ready_cell_facts()
        # The device's own state first, the approvers after it: an enrollment that lands between
        # the two reads then gives "still waiting", never "confirmed, not an approver".
        provisional = waiting = False
        if device is not None:
            provisional = bool(device.provisional)
            waiting = any(
                e.device_id == device.device_id for e in self.pairing.pending_enrollments()
            )
        approvers = self._ready_approvers()
        phone: dict[str, Any] | None = None
        if device is not None:
            phone = {
                "device_id": device.device_id,
                "provisional": provisional,
                "approver": bool(not provisional and not waiting and _device_is_pinned_approver(device, approvers)),
            }
        # For callers without a bearer, "paired" means a phone that is paired and whose key this
        # gate confirmed (a record made by 0.8.0 carries none and does not count).
        any_phone = any(
            not d.get("revoked")
            and not d.get("provisional")
            and d.get("kind") == "phone"
            and bool(d.get("approver_fingerprint"))
            for d in self.device_bearers.devices()
        )

        latch_ok, _latch_msg, latch_word, valid_until = self.ready_latch()
        att = self.hitl.current_attestation()
        rid = self.hitl.cell_id()
        rec = self.trust_ladder.peek(rid)  # reads only: /v1/ready writes nothing
        pol = TRUST_POLICIES[rec.level]
        have = int(rec.clean_runs_at_level)
        needed = int(pol.runs_needed_to_graduate)
        baseline = self._ready_baseline()
        item = self.hitl.current_pending()
        est = None if item is not None else self.hitl.current_estop_request()
        if item is not None:
            # Added: what kind of plan it is (an ``intent.plan`` is not a move), and when it ends.
            card = {"waiting": True, "kind": item.tool_name, "proposer_id": item.proposer_id,
                    "plan_kind": item.plan_kind, "expires_at_ms": int(item.expires_at_ms)}
        elif est is not None:
            card = {"waiting": True, "kind": est.tool_name, "proposer_id": est.proposer_id,
                    "plan_kind": None, "expires_at_ms": int(est.expires_at_ms)}
        else:
            card = {"waiting": False, "kind": None, "proposer_id": None}
        choice = getattr(self, "servo_port_choice", None)
        mode = self.mode
        hold = bool(self.estop_latched)

        done = {
            "pair": (device.kind == "phone") if device is not None else any_phone,
            "enroll": bool(phone and phone["approver"]) if device is not None else approvers["count"] > 0,
            # The stop means ROBOT.md declares: a hardwired E-stop needs a device (as before);
            # any other kind counts once its declaration is usable (robot_gate.stop_means).
            "estop_declare": (bool(facts["estop_ids"]) if facts["stop_means"].hardwired
                              else facts["stop_means"].usable),
            "baseline": bool(baseline["recorded"]),
            "live_check": bool(latch_ok),
            "estop_statement": att is not None,
            "evidence": rec.level > TrustLevel.L0_OBSERVE or have >= needed,
            # Armed counts only at L1 or higher: at L0 no live move is possible.
            "arm": mode == "armed" and rec.level >= TrustLevel.L1_ATOMIC_ASSIST,
        }
        steps = [{"id": sid, "done": bool(done[sid]), "where": where} for sid, where in READY_STEPS]
        blocked_by: str | None = None
        if hold:
            nxt, blocked_by = "hold_latched", "hold_latched"
        elif self._ready_manifest_invalid():
            # ROBOT.md was changed after it was signed: no step can be done until a person checks
            # the change and runs robot-gate sign (enrolling would be refused).
            nxt, blocked_by = "manifest_invalid", "manifest_signature"
        elif self._ready_watchdog_blocks():
            nxt, blocked_by = "watchdog", "watchdog"
        else:
            nxt = next((st["id"] for st in steps if not st["done"]), "ready")
            if rec.level >= TrustLevel.L3_AUTONOMOUS_FROZEN and mode != "armed":
                # Arming at L3 is not offered through approvals: the phone cannot do the arm
                # step. Arm at the robot, or demote and arm from the phone.
                blocked_by = "l3_not_offered"
                if nxt == "arm":
                    nxt = "l3_not_offered"
        change_hold = self.change_hold_state(max_age_s=READY_CACHE_MAX_AGE_S)
        if change_hold["held"] and blocked_by is None:
            # ``next`` keeps its meaning (the first step not done); ``blocked_by`` and
            # ``change_hold`` say that no move, arming or promotion is accepted until the change
            # is recorded and, where needed, confirmed by a person.
            blocked_by = "change_hold"
        if device is not None and provisional:
            # A phone that is paired but not confirmed reads only the steps, its own state and
            # the robot's name (judged on the one read above, so the reply agrees with itself).
            return {
                "schema": READY_SCHEMA,
                "ts_ms": now_ms,
                "robot": {"ruri": facts["ruri"], "cell_id": facts["cell_id"]},
                "phone": phone,
                "steps": steps,
                "next": nxt,
                # Added: the same one glance, saying only that this phone waits for its match code.
                "glance": _glance.for_unconfirmed_phone(),
            }
        doc = {
            "schema": READY_SCHEMA,
            "ts_ms": now_ms,
            # ``kind`` is new: "real", or "practice" for the cell `robot-gate demo` makes.
            "robot": {"ruri": facts["ruri"], "cell_id": facts["cell_id"], "kind": self.cell_kind()},
            "gate": {
                "version": __version__,
                "approvals_available": bool(self.hitl.available),
                "approvals_problem": self._ready_approvals_problem(),
            },
            "mode": mode,
            "tier": rec.level.name,
            "hold_latched": hold,
            # The last HOLD's outcome: complete is True only when every step of it worked.
            "hold": self._ready_hold(hold),
            "full_auto": getattr(self.full_auto, "session", None) is not None,
            "phone": phone,
            "approvers": {
                "count": approvers["count"],
                "problem": approvers["problem"],
                "list": [dict(a) for a in approvers["list"]],
            },
            "estop": {
                "declared": bool(facts["estop_ids"]),
                "device_ids": list(facts["estop_ids"]),
                "statement": {
                    "current": att is not None,
                    "expires_at_ms": int(att.expires_at_ms) if att is not None else None,
                },
            },
            # Added: the stop means ROBOT.md declares (safety.stop_means; missing = hardwired
            # E-stop). The phone shows ``statement_text`` for the statement step.
            "stop_means": self.stop_means_view(facts),
            # Added: a person tested this stop and signed for it before, so the list says "test it
            # again" after a HOLD, never "wire it". For the words only: no rule reads it.
            "stop_tested_before": self._stop_tested_before(facts, rec.level),
            "baseline": {"recorded": bool(baseline["recorded"]), "source": baseline["source"]},
            "live_check": {
                "valid": bool(latch_ok),
                "status": latch_word,
                "valid_until_ms": valid_until if latch_ok else None,
                "serial_port": choice.port if choice is not None else self.servo_bus.default_port,
                "serial_port_source": choice.source_word if choice is not None else "fallback",
                "serial_candidates": int(choice.candidates) if choice is not None else 0,
                # Every /dev/serial/by-id device seen at start (path, device, servo_adapter),
                # and why the only one was not chosen by itself: go-live can print the
                # gate.yaml line from these.
                "serial_by_id": [dict(d) for d in choice.by_id] if choice is not None else [],
                "serial_not_chosen_reason": choice.not_chosen_reason if choice is not None else None,
                "running": self.check_running(),
            },
            "evidence": {"needed": needed, "have": have, "ok": have >= needed},
            "card": card,
            "steps": steps,
            "blocked_by": blocked_by,
            "next": nxt,
            # Added: gate.yaml hold_motion_on_open_changes and `robot-gate change status`.
            "change_hold": {k: change_hold[k] for k in ("enabled", "held", "ok", "code", "reason",
                                                        "latest_seq", "latest_verdict",
                                                        "unrecorded_changes", "next_step")},
            # 0.9.1, added: whether the phone may view the robot's camera (the current gate.yaml
            # phone_link.camera, default off) and the named sources the gate serves.
            "camera": {
                "offered": camera_on_in_gate_yaml(self.root),
                "sources": self.cameras.names(),
                # 0.10.0, added: the newest cached frame size per HTTP source (the OAK-D colour
                # stream is 640x360), read from the JPEG header; null before a first frame.
                "frame_sizes": self.cameras.frame_sizes(),
            },
        }
        # Added (one checklist): the ordered bring-up steps with a status, a place, a plain
        # instruction and a command each, the one step to do now, and plain sentences. New
        # fields only: every field above keeps its meaning (robot_gate.bringup).
        doc["checklist"] = _bringup.checklist(doc)
        now_st = _bringup.now_step(doc["checklist"])
        doc["now"] = now_st["id"] if now_st else None
        labels = self._device_labels()
        doc["plain"] = _bringup.ready_plain(doc, last_hold=self.last_hold, labels=labels)
        # Added (one glance): one status (green, amber or hold), one plain reason and one next
        # step, worked out once here so every screen says the same (robot_gate.glance).
        doc["glance"] = _glance.glance(
            doc, last_hold=self._hold_for_words(hold), labels=labels, activity=self.activity.view(),
            moves_in_flight=self.hitl.moves_in_flight(),
        )
        if device is not None:
            doc = self._ready_for_device(doc)
        return doc

    def _stop_tested_before(self, facts: dict[str, Any], level: TrustLevel) -> bool:
        """True when this gate holds a statement (current or ended) for the stop means ROBOT.md
        names now. After a restart it holds none; a level above L0 then says so, because a person
        signed the statement to get there."""
        att = self.hitl._attestation.get(self.hitl.cell_id())
        if att is None:
            return level > TrustLevel.L0_OBSERVE
        sm = facts["stop_means"]
        return att.stop_means_kind == sm.kind and (not sm.hardwired or att.stop_device_id in facts["estop_ids"])

    def _hold_for_words(self, latched: bool) -> dict[str, Any] | None:
        """The HOLD a screen talks about: this run's last one, or the one kept over a restart
        (its reason and time from hold.json; what its steps did is not known any more)."""
        if not latched:
            return None
        if self.last_hold is None:
            return {"reason": self.estop_reason, "at": self._restored_hold_at}
        return {**self.last_hold, "running": self._hold_steps_running}

    def _device_labels(self) -> dict[str, str]:
        """device id -> its name, for the plain HOLD sentence. Never fails a read."""
        try:
            return {str(d.get("device_id")): str(d.get("label"))
                    for d in self.device_bearers.devices() if d.get("device_id") and d.get("label")}
        except Exception:  # noqa: BLE001 - a missing name only makes the sentence shorter
            return {}

    @staticmethod
    def _ready_for_device(doc: dict[str, Any]) -> dict[str, Any]:
        """``/v1/ready`` for a device bearer (a paired phone): no serial port name, no by-id path
        (it carries the adapter's serial number), no reason that quotes one, and every other
        string that names a device path or a loopback URL hidden (cameras.scrub_for_device).
        ``serial_port_set`` says whether a port is chosen. Callers on the robot itself (no device
        bearer: go-live, the console) get the full document (robot-gate 0.10.0, D2)."""
        from .cameras import scrub_for_device

        out = dict(doc)
        lc = dict(out.get("live_check") or {})
        if lc:
            lc["serial_port_set"] = bool(lc.get("serial_port"))
            lc["serial_port"] = None
            lc["serial_by_id"] = []
            lc["serial_not_chosen_reason"] = None
            out["live_check"] = lc
        return scrub_for_device(out)

    def _ready_hold(self, latched: bool) -> dict[str, Any]:
        last = self.last_hold
        return {
            "latched": bool(latched),
            "complete": None if last is None else bool(last.get("complete")),
            "watchdog_notified": None if last is None else bool(last.get("watchdog_notified")),
        }

    def approvals_request_refusal(self) -> tuple[str, str] | None:
        """``(APPROVALS_UNAVAILABLE, reason)`` when the gate cannot read its approvers (the
        signed ROBOT.md list) or its spent approvals, so no approval could be accepted; else
        None. The reason is fixed words. Cached like /v1/ready; takes no runtime lock."""
        problem = self._ready_approvals_problem()
        if problem is None:
            problem = self._ready_approvers()["problem"]
        if problem is None:
            return None
        return CODE_APPROVALS_UNAVAILABLE, (
            f"the robot cannot read its approvers ({problem}), so no approval could be accepted. "
            "At the robot, run robot-gate go-live."
        )

    def promotion_request_refusal(self, *, arm: bool, to_level: int | None) -> tuple[str, str] | None:
        """What the approval step would refuse for this request, decided now, before a card is
        drawn: ``(code, reason)`` with code ``SOFTWARE_HOLD_LATCHED``, ``APPROVALS_UNAVAILABLE``,
        ``CELL_CHANGE_HOLD``, ``CHECK_NOT_NOW`` or ``WATCHDOG_BLOCKED`` (arming only), ``LIVE_CHECK_INVALID`` or
        ``EVIDENCE_INCOMPLETE``, else None. The reason is fixed words (no paths, no exception
        text); the full detail is the result's ``detail``, for the audit row. Takes no runtime
        lock and writes nothing. The approval step keeps every one of its own checks; this only
        spares a Face ID."""
        if self.estop_latched:
            return _RequestRefusal(
                CODE_SOFTWARE_HOLD_LATCHED,
                "a software HOLD is latched. Release it at the robot before promoting or arming.",
                detail=f"hold latched ({self.estop_reason or 'hold'})",
            )
        rec = self.trust_ladder.peek(self.hitl.cell_id())
        cur = int(rec.level)
        target = cur + 1 if to_level is None else int(to_level)
        if target not in (cur, cur + 1) or (target == cur and not arm) or target >= int(TrustLevel.L3_AUTONOMOUS_FROZEN):
            return None  # a malformed request: request_promotion refuses it with its own code
        approvals = self.approvals_request_refusal()
        if approvals is not None:
            return approvals
        change_problem = self.change_hold_problem()
        if change_problem is not None:
            return _RequestRefusal(
                CODE_CELL_CHANGE_HOLD,
                "the cell changed and the change is not recorded or is waiting for a person. "
                "Run robot-gate change status at the robot.",
                detail=change_problem,
            )
        if arm:
            running = self.check_running_reason()
            if running is not None:
                return CODE_CHECK_NOT_NOW, running
        # The watchdog answer /v1/ready gives (reused for up to 2 s). A refusal is never made
        # on a reused answer: a blocked one is asked again, so a watchdog that was just cleared
        # is not refused.
        if arm and self._ready_watchdog_blocks() and self._watchdog_blocks_now():
            return CODE_WATCHDOG_BLOCKED, (
                "the watchdog blocks arming: it is tripped or not answering. "
                "At the robot, check graft-watchdog, then ask again."
            )
        # The live check, as the approval step reads it: arming always needs a valid live
        # receipt; a promotion checks the receipt when there is one (or the motors are armed)
        # and otherwise the signed ROBOT.md and envelope.
        receipt_exists = (self.root / self.config.receipt_path).exists()
        if arm or receipt_exists or self.mode == "armed":
            ok, msg, word, _until = self.ready_latch()
            sentence = LIVE_CHECK_WORD_SENTENCES.get(word, LIVE_CHECK_WORD_SENTENCES["failed"])
        else:
            ok, msg = self._ready_provenance()
            sentence = (
                "the signed ROBOT.md or its envelope does not verify. "
                "At the robot, run robot-gate go-live."
            )
        if not ok:
            return _RequestRefusal(CODE_LIVE_CHECK_INVALID, sentence, detail=msg)
        if target > cur:
            needed = int(TRUST_POLICIES[rec.level].runs_needed_to_graduate)
            if int(rec.clean_runs_at_level) < needed:
                return CODE_EVIDENCE_INCOMPLETE, (
                    f"{rec.robot_id} has {rec.clean_runs_at_level}/{needed} "
                    f"clean verified runs at {rec.level.name}."
                )
        return None

    # --- the live check and the baseline ------------------------------------------------

    def live_telemetry_provider(self) -> Any:
        """What a live check reads: the gate's own bus, on its configured port only."""
        return FeetechDirectTelemetryProvider(self.servo_bus, port=self.servo_bus.default_port)

    def run_check(self, *, live: bool, device: Any = None) -> tuple[int, dict[str, Any]]:
        """``POST /v1/check``: one check at a time in this gate (a second caller gets 409
        ``CHECK_NOT_NOW`` at once, never a queue). A device may ask only while nothing moves:
        not armed, no full auto, no autonomy runner, no move in flight. The receipt and the
        envelope are written atomically; a failed receipt stands."""

        def not_now(why: str) -> tuple[int, dict[str, Any]]:
            if device is not None:
                try:
                    self.refusal_rows.note(
                        "check.refused", CODE_CHECK_NOT_NOW, f"device:{device.device_id}", {"reason": why}
                    )
                except Exception:  # noqa: BLE001 - the refusal is answered either way
                    pass
            return 409, deny_body(CODE_CHECK_NOT_NOW, f"{why}; no check was run")

        # One rule for every caller (console, phone, agent): no check while anything moves.
        why = self.busy_reason()
        if why is not None:
            return not_now(f"the robot cannot run a check now: {why}")
        if not self._check_lock.acquire(blocking=False):
            return not_now("another live check is running")
        try:
            why = self.busy_reason()
            if why is not None:
                return not_now(f"the robot cannot run a check now: {why}")
            # The check lock taken for arming is let go only by a disarm (every path that leaves
            # armed drops it), never here: an arm that commits at this moment keeps its lock,
            # and this check is then refused below (CheckBusy).
            provider = self.live_telemetry_provider() if live else None
            try:
                receipt = run_gate_check(
                    self.root,
                    self.config,
                    telemetry_provider=provider,
                    sim_only=(not live),
                    wait_for_other_check=False,
                )
            except CheckBusy:
                return not_now("another check of this cell is running (robot-gate check on this computer)")
            except CheckLockUnavailable:
                return 503, deny_body(CODE_CHECK_LOCK_UNAVAILABLE, CHECK_LOCK_UNAVAILABLE_REASON)
            return 200, receipt.to_dict()
        finally:
            self._check_lock.release()

    def capture_baseline(self, *, live: bool) -> tuple[int, dict[str, Any]]:
        """``POST /v1/snapshot``: record hardware_profile.json (the rest pose the live check
        compares against). Live: read from the gate's own bus on its configured port. Refused
        (409 ``CHECK_NOT_NOW``) while armed, in full auto, with the autonomy runner on, with a
        move in flight, or while a check runs. Written atomically."""
        why = self.busy_reason()
        if why is not None:
            return 409, deny_body(CODE_CHECK_NOT_NOW, f"the baseline cannot be recorded now: {why}")
        if not self._check_lock.acquire(blocking=False):
            return 409, deny_body(CODE_CHECK_NOT_NOW, "a live check is running; record the baseline after it")
        try:
            try:
                with check_single_flight(self.root, wait=False):
                    why = self.busy_reason()
                    if why is not None:
                        return 409, deny_body(
                            CODE_CHECK_NOT_NOW, f"the baseline cannot be recorded now: {why}"
                        )
                    return self._capture_baseline_locked(live=live)
            except CheckBusy:
                return 409, deny_body(
                    CODE_CHECK_NOT_NOW, "a check of this cell is running; record the baseline after it"
                )
            except CheckLockUnavailable:
                return 503, deny_body(CODE_CHECK_LOCK_UNAVAILABLE, CHECK_LOCK_UNAVAILABLE_REASON)
        finally:
            self._check_lock.release()

    def _capture_baseline_locked(self, *, live: bool) -> tuple[int, dict[str, Any]]:
        manifest = load_manifest(self.root / self.config.manifest_path)
        emb = manifest.get_embodiment(self.config.embodiment)
        live_servos_list: list[dict[str, Any]] | None = None
        try:
            if live:
                port = self.servo_bus.default_port
                read_res = self.servo_bus.read_all_servos(
                    port=port,
                    min_voltage_v=emb.min_bus_voltage_v,
                    max_temp_c=emb.max_temp_c,
                )
                if not read_res["connected"]:
                    raise RuntimeError(read_res.get("error") or f"no servos responded on {port}")
                # A baseline needs every servo: one recorded from a partial read would make
                # every later live check fail on the joints that did not answer.
                problem = snapshot_problem(read_res)
                if problem is not None:
                    append_audit_record(
                        self.root / self.config.audit_path,
                        event="harness.snapshot",
                        decision="DENY",
                        details={"code": CODE_SNAPSHOT_INCOMPLETE, "reason": problem, "live": True},
                    )
                    return 409, deny_body(CODE_SNAPSHOT_INCOMPLETE, problem)
                snap = self.servo_bus.to_hardware_snapshot(emb.name, read_res)
                with self._lock:
                    self.latest_servo_telemetry = read_res
                    if read_res.get("gripper_position_pct") is not None:
                        self.simulated_gripper_pct = float(read_res["gripper_position_pct"])
                live_servos_list = read_res["servos"]
            else:
                snap = StaticBaselineProvider().read_snapshot(emb)
        except Exception as exc:  # noqa: BLE001 - same body FastAPI gave for the HTTPException before
            return 503, {"detail": f"hardware snapshot failed: {exc}"}
        out_path = self.root / self.config.hardware_profile_path
        atomic_write_text(out_path, json.dumps(snap.to_dict(), indent=2) + "\n")
        append_audit_record(
            self.root / self.config.audit_path,
            event="harness.snapshot",
            decision="ALLOW",
            details={"source": snap.source, "actuators": len(snap.actuators), "live": bool(live)},
        )
        out = snap.to_dict()
        if live_servos_list is not None:
            out["servos"] = live_servos_list
        state = baseline_state(out_path)
        out["baseline"] = {"recorded": bool(state["recorded"]), "source": state["source"]}
        return 200, out

    def dry_run_state_problem(self, *, expect_tier: str | None, expect_no_card: bool) -> str | None:
        """For an evidence dry run that named the state it expects: what changed, or None.
        The caller holds the runtime lock, so a promotion cannot land in between."""
        if self.estop_latched:
            return "a software HOLD is latched"
        if expect_tier is not None:
            tier = self.trust_ladder.get(self.hitl.cell_id()).level.name
            if tier != expect_tier:
                return f"the robot is at {tier}, not {expect_tier}"
        if expect_no_card and (self.hitl.current_pending() is not None or self.hitl.current_estop_request() is not None):
            return "a card is already waiting on the phone"
        return None

    def _disarm_for_fault(self, code: str) -> None:
        """Disarm because of a fault (a tripped or silent watchdog, a live check no longer valid),
        from any request. A ``bob.sequence`` running now reads it as its fault (HOLD after motion,
        the one gripper open while a piece is held), not as a person's disarm. Plain reads."""
        try:
            run = self._sequence_run
            if run is not None and run.running and self._mode == "armed" and run.disarm_fault is None:
                run.disarm_fault = (code, bob_sequence.words_for(code), True)
        except Exception:  # noqa: BLE001 - the disarm below always happens
            pass
        self.mode = "sim"

    def disarm(self) -> None:
        with self._lock:
            self.mode = "sim"
            append_audit_record(
                self.root / self.config.audit_path,
                event="harness.disarm",
                decision="ALLOW",
                details={"mode": "sim"},
            )

    def latch_hold_flags(self, reason: str) -> bool:
        """Latch the software HOLD now, before any lock or audit write.

        The bus guard reads these flags without a lock (``HitlGate.stop_problem``), so from here
        on no servo write is allowed. The rest of the HOLD (watchdog stop, full-auto end, runner
        pause, records) is done by :meth:`latch_estop`. Returns True when the latch was clear.
        """
        was_clear = not self.estop_latched
        self.estop_latched = True
        # The bus's own flag, right after: a goal-position write that passed the guard before
        # this latch and still waits for the bus lock is refused there, before its first packet.
        try:
            self._servo_bus.hold_latched = True
        except Exception:  # noqa: BLE001 - the runtime latch stands; the guard still refuses
            pass
        if was_clear:
            self._hold_epoch = getattr(self, "_hold_epoch", 0) + 1
        # Right after the latch (plain attribute reads, no lock): does a running bob.sequence
        # hold a piece now? The rest of the HOLD opens the gripper once if so (decision 2), even
        # when the sequence's own thread has seen the latch and ended by then. Wrapped: nothing
        # here may keep the rest of the latch (disarm, pusher wake, hold.json) from running.
        try:
            seq_run = getattr(self, "_sequence_run", None)
            if seq_run is not None and seq_run.running and seq_run.holds_piece():
                seq_run.release_epoch = getattr(self, "_hold_epoch", 0)
                seq_run.release_wanted = True
        except Exception:  # noqa: BLE001 - the gripper step then reads the run itself
            pass
        self.estop_reason = clean_hold_reason(reason, "operator_estop")
        # Disarm without the ``mode`` setter: its E-stop statement void writes an audit row,
        # which latch_estop does later (best effort) for every HOLD. The setter refuses
        # "armed" from here on, so an arm in flight cannot undo this.
        self._mode = "sim"
        if was_clear:
            # Until the rest of this HOLD has run, the last HOLD is not complete.
            self.last_hold = {
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "reason": self.estop_reason,
                "complete": False,
                "watchdog_notified": False,
                "step_errors": [],
                "audit_error": None,
                **self._hold_name(self.estop_reason),
            }
            # The words of the glance need it: a HOLD still running its steps has not failed.
            self._hold_steps_running = True
        pusher = self.watchdog_pusher
        if pusher is not None:
            pusher._wake_event.set()  # the pusher's loop sends the watchdog stop at once
        if was_clear:
            # The HOLD as a file, in this same step, after the flags: it survives a restart.
            # A write that fails never undoes the latch; latch_estop reports it as a step.
            self._persist_hold()
        return was_clear

    def _persist_hold(self) -> None:
        """Write hold.json for the current HOLD; remember the error instead of raising."""
        reason = self.estop_reason or "operator_software_hold"
        try:
            write_hold_file(self.root, reason)
            self._hold_file_error = None
            self._hold_file_reason = reason
        except Exception as exc:  # noqa: BLE001 - the latch already holds in memory
            self._hold_file_error = str(exc) if isinstance(exc, HoldFileError) else type(exc).__name__
            self._hold_file_reason = None

    def _hold_file_step(self) -> None:
        """The HOLD step that keeps hold.json (with this HOLD's reason). Raises on failure.

        Not written and fsynced again when this gate's earlier write worked, with this reason,
        and the file is still there (a release may have removed it): a repeat HOLD writes
        nothing. Only looks at the file (lstat), never opens it."""
        reason = self.estop_reason or "operator_software_hold"
        if self._hold_file_error is None and self._hold_file_reason == reason:
            try:
                present = stat.S_ISREG(os.lstat(self.root / HOLD_FILE_REL).st_mode)
            except OSError:
                present = False
            if present:
                return
        self._persist_hold()
        if self._hold_file_error is not None:
            raise HoldFileError(self._hold_file_error)

    def _pusher_stop_sent_for_current_hold(self) -> bool:
        """True when a HOLD is latched and the pusher already sent the watchdog stop for it.
        Read before a request latches, so a stop the pusher sends for this request's own latch
        counts as this request's stop."""
        pusher = self.watchdog_pusher
        return bool(self.estop_latched and pusher is not None and pusher._stop_sent_for_hold)

    def _record_last_hold(
        self, reason: str, watchdog_notified: bool, step_errors: list[str], audit_error: str | None
    ) -> bool:
        """Keep the outcome of the HOLD that just ran (shown in /v1/status and /v1/ready).
        Complete means every step worked, its audit row was written and, when a watchdog is
        configured, the watchdog was told. Returns ``complete``."""
        complete = bool(not step_errors and audit_error is None and (watchdog_notified or not self.watchdog_url))
        self.last_hold = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "reason": reason,
            "complete": complete,
            "watchdog_notified": bool(watchdog_notified),
            "step_errors": list(step_errors),
            "audit_error": audit_error,
            # Only when a watchdog is set up: without one, ``watchdog_notified`` is False too.
            **({"watchdog_missed": True} if self.watchdog_url and not watchdog_notified else {}),
            **self._hold_name(reason),
        }
        self._hold_steps_running = False
        return complete

    #: A HOLD without a name this soon after a named one is the same press.
    HOLD_NAME_KEPT_S = 10.0

    def _hold_name(self, reason: str) -> dict[str, str]:
        """``{"named_reason": ...}`` when this HOLD came without a name and a paired phone's own
        HOLD came just before it, else nothing. HearAura sends each HOLD twice at the same moment:
        through its session, with its name, and straight to the gate without one, so that HOLD
        works whatever state the session is in. The words name the phone, whichever came last.
        ``reason`` and the audit rows stay exactly as sent."""
        m = _bringup.PHONE_HOLD.match(reason)
        if m is None:
            return {}
        now = time.monotonic()
        if not m.group("who").startswith("unpaired@"):
            self._hold_named = (reason, now)
            return {}
        named = self._hold_named
        return {"named_reason": named[0]} if named and now - named[1] <= self.HOLD_NAME_KEPT_S else {}

    def latch_estop(
        self,
        reason: str = "operator_estop",
        *,
        _pusher_sent_before: bool | None = None,
        _repeat_stop: bool = True,
        _gripper_released: Any = None,
        _early_watchdog: tuple[bool, str | None, int] | None = None,
    ) -> dict[str, Any]:
        """Software HOLD (0 PL/SIL; not an ISO 13850 E-stop).

        Right after the latch, before the runtime lock, the gripper step of decision 2
        (:meth:`hold_gripper_release`); ``_gripper_released`` is its result when the caller
        (:meth:`engage_hold`) already ran it outside the lock.

        Order: the latch flags first (no lock); then, under the runtime lock, the side effects
        (watchdog stop, zone lease revoke, autonomy runner HOLD, full-auto end); then the records
        (E-stop statement void, gate-decision STOP, ``harness.estop`` audit row). Every step is
        best effort: a failing step, including any audit write, is reported in the reply
        (``hold_step_errors``, ``audit_error``, ``hold_complete``) and in ``last_hold``, and
        never skips a later step or turns the HOLD into an error.

        Watchdog: one stop per HOLD request, and ``watchdog_notified`` is True only when that
        stop reached the watchdog. ``_pusher_sent_before`` says whether the pusher had already
        sent the stop for a HOLD that was latched before this request. When it had not, a stop
        the pusher's loop sends for this request's latch is this request's stop, and
        ``watchdog_notified`` is that send's result. When it had, the request sends the stop
        again (``_repeat_stop``), as it does with the pusher off.
        """
        reason = clean_hold_reason(reason, "operator_estop")
        pusher = self.watchdog_pusher
        if _pusher_sent_before is None:
            _pusher_sent_before = self._pusher_stop_sent_for_current_hold()
        self.latch_hold_flags(reason)
        # The motors are disarmed: let go of the check lock taken for arming.
        self._drop_armed_check_lock()
        step_errors: list[str] = []
        if _gripper_released is None and _early_watchdog is None:
            # With no pusher, the watchdog stop goes before the gripper step (which may wait
            # for the bus), as it does with the pusher on.
            _early_watchdog = self._watchdog_stop_before_gripper(reason)
        # After the latch, never before it, and outside the runtime lock (so the bus guard keeps
        # refusing every other servo write at once): in the middle of a bob.sequence that holds
        # a piece, ONE bounded gripper-open write.
        gripper_released = self.hold_gripper_release() if _gripper_released is None else _gripper_released

        def step(name: str, fn: Any, default: Any = None) -> Any:
            try:
                return fn()
            except Exception as exc:  # noqa: BLE001 - a HOLD never fails on one of its steps
                step_errors.append(f"{name}: {type(exc).__name__}: {exc}"[:240])
                return default

        with self._lock:
            # Again under the lock, so an arm or clear that held the lock cannot undo the latch.
            self.latch_hold_flags(reason)
            # Under the runtime lock no guarded write is in flight: the HOLD's gripper open is
            # reported as done only while it is still the last write the gripper got.
            gripper_released = self._gripper_release_still_last(gripper_released)
            step("hold_file", self._hold_file_step)
            if pusher is not None:
                if _pusher_sent_before and _repeat_stop:
                    # Already latched and told: tell the watchdog again for this HOLD.
                    watchdog_notified = bool(step("watchdog_stop", lambda: self._notify_watchdog_stop(reason), False))
                else:
                    sent_now = bool(step("watchdog_stop", lambda: pusher.notify_stop(reason=reason), False))
                    # When the pusher's own loop saw this latch first, it sent this HOLD's stop
                    # (notify_stop waited for that send to finish); its result counts.
                    watchdog_notified = sent_now or (not _pusher_sent_before and bool(pusher.last_hold_stop_ok))
            elif self.watchdog_url:
                if _early_watchdog is not None and _early_watchdog[2] == getattr(self, "_hold_epoch", 0):
                    # Sent before the gripper step (and the latch still stands since then).
                    watchdog_notified = bool(_early_watchdog[0])
                    if _early_watchdog[1]:
                        step_errors.append(_early_watchdog[1])
                else:
                    # Not sent yet, or a release cleared the latch (and told the watchdog to clear)
                    # after it was sent, and this HOLD latched again: tell it to stop now.
                    watchdog_notified = bool(step("watchdog_stop", lambda: self._notify_watchdog_stop(reason), False))
            else:
                watchdog_notified = False
            step(
                "zone_lease_revoke",
                lambda: self.zone_lease_manager.revoke_holder(self._active_robot_id(), reason=f"estop:{reason}"),
            )
            if getattr(self, "microduck_client", None) is not None and getattr(self.microduck_client, "is_connected", True):
                step("microduck_stop", lambda: self.microduck_client.stop())
            if getattr(self, "autonomy_runner", None) is not None:
                step("autonomy_runner_hold", lambda: self.autonomy_runner.on_software_hold(reason=reason))
            if getattr(self, "full_auto", None) is not None:
                step("full_auto_end", lambda: self.full_auto.on_hold(reason))

            # Records, after every side effect above.
            step("estop_statement_void", lambda: self.hitl.void_attestation(f"hold:{reason}"))
            step("interlock_attestation_void", lambda: self.void_hardware_interlock_attestation(f"hold:{reason}"))
            stop_rec = step("gate_decision_stop", lambda: self.hitl.record_stop(reason))
            if stop_rec is None and not any(e.startswith("gate_decision_stop") for e in step_errors):
                step_errors.append("gate_decision_stop: the STOP record could not be written")
            rec = step(
                "audit_row",
                lambda: append_audit_record(
                    self.root / self.config.audit_path,
                    event="harness.estop",
                    decision="LATCHED",
                    details={
                        "reason": reason,
                        "watchdog_notified": watchdog_notified,
                        "hold_step_errors": list(step_errors),
                        "gripper_released": gripper_released,
                        "safety_note": SAFETY_BOUNDARY_STATEMENT,
                    },
                ),
            )
            audit_error = None
            if rec is None:
                audit_error = "the HOLD is latched, but its audit row could not be written: " + next(
                    (e for e in step_errors if e.startswith("audit_row")), "unknown error"
                )
            complete = self._record_last_hold(reason, watchdog_notified, step_errors, audit_error)
            return {
                "estop_latched": True,
                "mode": self.mode,
                "watchdog_notified": watchdog_notified,
                "hold_complete": complete,
                "audit_hash": rec["hash"] if rec else None,
                "audit_error": audit_error,
                "hold_step_errors": step_errors,
                "gripper_released": gripper_released,
                "safety_note": SAFETY_BOUNDARY_STATEMENT,
            }

    def clear_estop(
        self,
        tier: str = "",
        *,
        operator: str = "",
        physical_estop_verified: bool = False,
        stop_means_confirmed: str | None = None,
    ) -> tuple[bool, str]:
        """Release the software HOLD. The person confirms the stop means ROBOT.md declares:
        ``physical_estop_verified`` for a hardwired E-stop (as before), ``stop_means_confirmed``
        (the declared kind) for any other (robot_gate.stop_means)."""
        sm = self.stop_means_now()
        with self._lock:
            audit_path = self.root / self.config.audit_path
            if tier != "commission":
                msg = f"estop clear requires explicit 'commission' tier (got '{tier}')"
                append_audit_record(
                    audit_path,
                    event="estop.clear.denied",
                    decision="DENY",
                    details={"reason": msg, "tier": tier, "operator": operator},
                )
                return False, msg
            op = operator.strip() if isinstance(operator, str) else ""
            if not op:
                msg = "OPERATOR_REQUIRED: estop clear requires non-empty commissioning operator name"
                append_audit_record(
                    audit_path,
                    event="estop.clear.denied",
                    decision="DENY",
                    details={"reason": msg, "tier": tier},
                )
                return False, msg
            if sm.hardwired and physical_estop_verified is not True:
                msg = "PHYSICAL_ESTOP_UNVERIFIED: estop clear requires physical_estop_verified=true commissioning attestation"
                append_audit_record(
                    audit_path,
                    event="estop.clear.denied",
                    decision="DENY",
                    details={"reason": msg, "tier": tier, "operator": op},
                )
                return False, msg
            problem = _stop_means.release_confirmation_problem(
                sm, {"physical_estop_verified": physical_estop_verified is True,
                     "stop_means_confirmed": stop_means_confirmed})
            if problem is not None:
                append_audit_record(
                    audit_path,
                    event="estop.clear.denied",
                    decision="DENY",
                    details={"reason": problem, "tier": tier, "operator": op, "stop_means_kind": sm.kind},
                )
                return False, problem
            # The HOLD file goes first: when it cannot be removed the HOLD stays, here and at
            # the next start.
            try:
                remove_hold_file(self.root)
                self._hold_file_reason = None
            except HoldFileError as exc:
                msg = f"the HOLD stays latched: {exc}. Fix that and release again."
                append_audit_record(
                    audit_path,
                    event="estop.clear.denied",
                    decision="DENY",
                    details={"reason": msg, "tier": tier, "operator": op},
                )
                return False, msg
            # Sim first, then clear the latch: no moment where the latch is clear and the mode
            # is still armed (the setter also voids the E-stop statement when leaving armed).
            self.mode = "sim"
            self.estop_latched = False
            self._set_bus_hold(False)
            self.estop_reason = None
            self._hold_named = None
            if self.watchdog_pusher is not None:
                self.watchdog_pusher.notify_hold_cleared()
            # What the person confirmed, as it was: a hardwired E-stop within reach, or the
            # declared stop means (never a claim of an E-stop the robot does not have).
            confirmed: dict[str, Any] = {"physical_estop_verified": True} if sm.hardwired else {
                "physical_estop_verified": False,
                "stop_means_kind": sm.kind,
                "stop_means_confirmed": sm.kind,
                "confirmed_question": _stop_means.release_question(sm),
                "stop_means": _stop_means.record_sentence(sm),
            }
            append_audit_record(
                audit_path,
                event="harness.estop_clear",
                decision="ALLOW",
                details={
                    "tier": tier,
                    "operator": op,
                    **confirmed,
                },
            )
            return True, "cleared (mode remains sim until explicitly armed)"

    def invoke(
        self,
        *,
        tool: str,
        target_xyz_m: tuple[float, float, float],
        force_n: float = 0.0,
        velocity_mps: float = 0.0,
        zone_id: str | None = None,
        actor_id: str | None = None,
    ) -> dict[str, Any]:
        """Default-deny bounded action evaluation with record-before-dispatch audit logging."""
        with self._lock:
            audit_path = self.root / self.config.audit_path

            if self.estop_latched:
                reason = f"software gateway hold latched ({self.estop_reason or 'estop'})"
                rec = append_audit_record(
                    audit_path,
                    event="harness.invoke",
                    decision="DENY",
                    details={"tool": tool, "reason": reason},
                )
                return {"decision": "DENY", "mode": self.mode, "reason": reason, "audit_hash": rec["hash"]}

            wd_blocked, wd_reason, _ = self._watchdog_blocks_motion()
            if wd_blocked:
                if self.mode == "armed":
                    self._disarm_for_fault(bob_sequence.code_of(wd_reason))
                reason = f"watchdog stop-lane active ({wd_reason})"
                rec = append_audit_record(
                    audit_path,
                    event="harness.invoke",
                    decision="DENY",
                    details={"tool": tool, "reason": reason},
                )
                return {"decision": "DENY", "mode": self.mode, "reason": reason, "audit_hash": rec["hash"]}

            fg_ok, fg_code, fg_reason, _ = self.evaluate_local_fabric_and_zone_gates(
                actor_id=actor_id,
                zone_id=zone_id,
            )
            if not fg_ok:
                reason = f"{fg_code}: {fg_reason}"
                rec = append_audit_record(
                    audit_path,
                    event="harness.invoke",
                    decision="DENY",
                    details={"tool": tool, "code": fg_code, "reason": reason[:240]},
                )
                return {
                    "decision": "DENY",
                    "allowed": False,
                    "code": fg_code,
                    "mode": self.mode,
                    "reason": reason,
                    "audit_hash": rec["hash"],
                }

            # If armed, re-verify the live fingerprint on EVERY action (0 wrong moves!)
            if self.mode == "armed":
                ok, latch_msg, _ = self.validate_latch()
                if not ok:
                    self._disarm_for_fault("HARD_RECEIPT_LATCH_INVALID")
                    reason = f"auto-disarmed: {latch_msg}"
                    rec = append_audit_record(
                        audit_path,
                        event="harness.invoke",
                        decision="DENY",
                        details={"tool": tool, "reason": reason},
                    )
                    return {"decision": "DENY", "mode": self.mode, "reason": reason, "audit_hash": rec["hash"]}

            manifest = load_manifest(self.root / self.config.manifest_path)
            emb = manifest.get_embodiment(self.config.embodiment)
            allowed, h_margin, reason = emb.evaluate_point(
                target_xyz_m,
                force_n=force_n,
                velocity_mps=velocity_mps,
                tool_name=tool,
            )
            decision = "ALLOW" if allowed else "DENY"
            rec = append_audit_record(
                audit_path,
                event="harness.invoke",
                decision=decision,
                details={
                    "mode": self.mode,
                    "embodiment": emb.name,
                    "tool": tool,
                    "target_xyz_m": [round(v, 4) for v in target_xyz_m],
                    "force_n": force_n,
                    "velocity_mps": velocity_mps,
                    "cbf_margin_h_m": round(h_margin, 4),
                    "reason": reason,
                },
            )
            return {
                "decision": decision,
                "mode": self.mode,
                "embodiment": emb.name,
                "cbf_margin_h_m": round(h_margin, 4),
                "reason": reason,
                "audit_hash": rec["hash"],
            }

    def audit_check(self) -> AuditChainCheck:
        """The audit chain check for status screens (cached; see ``check_audit_chain_cached``).
        Never call it while holding the runtime lock: a HOLD needs that lock."""
        return check_audit_chain_cached(self.root / self.config.audit_path)

    def status(self, *, audit_check: AuditChainCheck | None = None) -> dict[str, Any]:
        chk = audit_check if audit_check is not None else self.audit_check()
        audit_res = chk.result
        try:
            self.refusal_rows.flush()
        except Exception:  # noqa: BLE001 - a status read never fails on a held-back count
            pass
        # Read before the runtime lock (it may hash the cell's files) and reused for up to 2 s, so
        # a status poll does not read the change records each time. A move reads them fresh.
        change_hold = self.change_hold_state(max_age_s=READY_CACHE_MAX_AGE_S)
        with self._lock:
            latch_ok, latch_msg, receipt = self.validate_latch()
            sim_latch_ok, _, _ = self.validate_latch(allow_sim_only=True)
            doc = {
                "version": __version__,
                "mode": self.mode,
                "estop_latched": self.estop_latched,
                "latch_valid": latch_ok,
                "latch_status": latch_msg,
                "sim_only_ready": sim_latch_ok,
                "stage2_status": _hardware_drift_status(receipt) if receipt else None,
                "live_fingerprint": self._live_fingerprint(),
                "receipt_fingerprint": receipt.fingerprint if receipt else None,
                "audit_valid": audit_res.valid,
                "audit_records": audit_res.record_count,
                "audit_error": audit_res.error,
                "audit_note": self._audit_note(audit_res),
                "audit_checked_at": chk.checked_at_utc,
                "watchdog": self._watchdog_status(),
                "last_hold": dict(self.last_hold) if self.last_hold is not None else None,
                "session_mode": self.session_mode,
                # Added: why the arm will not move when gate.yaml hold_motion_on_open_changes is
                # on and `robot-gate change status` is not OK (enabled false: the setting is off).
                "change_hold": change_hold,
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            }
        # Added: the stop means ROBOT.md declares, in fields and one plain sentence.
        doc["stop_means"] = self.stop_means_view()
        # Added: one plain sentence for each jargon field above (the fields stay as they are).
        doc["plain"] = _bringup.status_plain(doc, labels=self._device_labels())
        return doc

    def _audit_note(self, audit_res: Any) -> str | None:
        """Plain words for a person when the audit log has a damaged line (None when it has not)."""
        hitl = getattr(self, "hitl", None)
        torn = list(getattr(hitl, "spent_torn_lines", []) or [])
        spent_error = getattr(hitl, "spent_error", None)
        if audit_res.valid and not torn and not spent_error:
            return None
        parts: list[str] = []
        err = str(audit_res.error or "")
        if not audit_res.valid and "invalid JSON" in err:
            parts.append(
                f"The audit log has a line that is not complete ({err.split(':', 1)[0]}). This is what a "
                "write cut short by a power cut or a full disk leaves. To move it aside, run "
                f"`robot-gate audit repair --dir {self.root}`; it keeps the line in a .torn.jsonl file, "
                "writes an audit.repair row, and refuses any other kind of damage."
            )
        elif not audit_res.valid:
            parts.append(
                f"The audit log does not verify ({err}). This is not a line cut short, so "
                "`robot-gate audit repair` will not change it; a person needs to look at the log."
            )
        if torn and spent_error is None:
            parts.append(
                "Approvals still work: when the gate started it skipped the torn "
                f"line{'s' if len(torn) != 1 else ''} {', '.join(str(n) for n in torn)}."
            )
        if spent_error:
            parts.append(f"Approvals are refused until the log is fixed: {spent_error}.")
        return " ".join(parts) or None

    # --- Graft Cell Console runtime operations ---
    def _autodemote_if_l3(self, robot_id: str | None, *, reason: str) -> dict[str, Any] | None:
        """Fail-closed automatic L3 -> L1 demotion on voltage sag, temp spike, HOLD, or boundary fault."""
        with self._lock:
            rid = robot_id or self._active_robot_id()
            rec_state = self.trust_ladder.get(rid)
            if rec_state.level < TrustLevel.L3_AUTONOMOUS_FROZEN:
                return None
            dem = self.trust_ladder.demote_on_fault(
                rid,
                reason=reason,
                target_level=TrustLevel.L1_ATOMIC_ASSIST,
            )
            self.hitl.void_attestation(f"demotion:{reason}")
            audit = append_audit_record(
                self.root / self.config.audit_path,
                event="trust.auto_demote",
                decision="DENY",
                details={
                    "robot_id": rid,
                    "from": dem["from"],
                    "to": dem["to"],
                    "reason": reason,
                    "trust_sha256": dem["sha256"],
                },
            )
            return {**dem, "audit_hash": audit["hash"]}

    def _discover_frozen_skills(self) -> list[dict[str, str]]:
        """Return frozen YAML skills under workspace `skills/` with canonical SHA-256 digests."""
        sdir = self.root / "skills"
        out: list[dict[str, str]] = []
        if not sdir.is_dir():
            return out
        for p in sorted(sdir.glob("*.yaml")):
            try:
                raw = p.read_text(encoding="utf-8")
                digest = sha256_canonical({"file": p.name, "content": raw})
                out.append({"name": p.stem, "file": p.name, "sha256": digest})
            except Exception:
                continue
        return out

    def engage_hold(
        self, reason: str = "operator_software_hold", *, _pusher_sent_before: bool | None = None
    ) -> dict[str, Any]:
        """Engage deterministic software HOLD latch (paired with hardwired ISO 13850 shop E-stops).

        A HOLD pressed while one is already latched tells the watchdog again (as 0.8.0 did); a
        new HOLD sends exactly one watchdog stop. ``hold_complete`` is True only when every step
        worked (see :meth:`latch_estop`) and the L3 auto-demotion did not fail."""
        reason = clean_hold_reason(reason, "operator_software_hold")
        if _pusher_sent_before is None:
            _pusher_sent_before = self._pusher_stop_sent_for_current_hold()
        self.latch_hold_flags(reason)
        # With no pusher, the watchdog stop first; then decision 2: the one bounded gripper-open
        # step, after the latch and before the lock.
        early_watchdog = self._watchdog_stop_before_gripper(reason)
        gripper_released = self.hold_gripper_release()
        with self._lock:
            res = self.latch_estop(
                reason=reason,
                _pusher_sent_before=_pusher_sent_before,
                _repeat_stop=True,
                _gripper_released=gripper_released,
                _early_watchdog=early_watchdog,
            )
            try:
                auto_dem = self._autodemote_if_l3(None, reason=f"software_hold:{reason}")
            except Exception as exc:  # noqa: BLE001 - the trust demotion happens before its audit row
                res["hold_step_errors"].append(f"auto_demote: {type(exc).__name__}: {exc}"[:240])
                res["hold_complete"] = self._record_last_hold(
                    reason, bool(res.get("watchdog_notified")), res["hold_step_errors"], res.get("audit_error")
                )
                auto_dem = None
            wd = self._watchdog_status()
            wd["stop_dispatched"] = bool(res.get("watchdog_notified"))
            return {
                **res,
                "hold_latched": True,
                "reason": reason,
                "latch_kind": "software_boundary_latch",
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
                "watchdog": wd,
                "auto_demoted": auto_dem is not None,
                "auto_demote": auto_dem,
            }

    def release_hold(
        self,
        tier: str = "",
        *,
        operator: str = "",
        physical_estop_verified: bool = False,
        stop_means_confirmed: str | None = None,
    ) -> tuple[bool, dict[str, Any]]:
        """Release deterministic software HOLD latch (requires explicit 'commission' tier + attestation; stays in sim mode)."""
        with self._lock:
            ok, msg = self.clear_estop(
                tier=tier,
                operator=operator,
                physical_estop_verified=physical_estop_verified,
                stop_means_confirmed=stop_means_confirmed,
            )
            watchdog_cleared = self._notify_watchdog_clear() if ok else False
            if ok and self.estop_latched:
                # A HOLD latched while the watchdog clear was in flight: that clear must not
                # leave the watchdog running. Tell it to stop again.
                self._restop_watchdog_after_clear()
            wd = self._watchdog_status()
            if ok:
                wd["clear_dispatched"] = watchdog_cleared
            payload = {
                "hold_latched": self.estop_latched,
                "estop_latched": self.estop_latched,
                "mode": self.mode,
                "message": msg,
                "latch_kind": "software_boundary_latch",
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
                "watchdog": wd,
            }
            return ok, payload

    def trust_record_run(
        self,
        *,
        robot_id: str | None = None,
        skill_name: str = "verified_dry_run",
        source: str = "gate",
        evidence: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one clean run on the Trust Ladder. Gate-internal: HTTP callers get 403
        (`POST /v1/trust/record-run`); the gate records runs from its own receipts through
        :meth:`record_gate_run`."""
        with self._lock:
            rid = robot_id or self._active_robot_id()
            res = self.trust_ladder.record_verified_run(rid, skill_name)
            rec = append_audit_record(
                self.root / self.config.audit_path,
                event="trust.verified_run",
                decision="ALLOW",
                details={
                    "robot_id": rid,
                    "skill": skill_name,
                    "level": res["level"],
                    "clean_runs_at_level": res["clean_runs_at_level"],
                    "trust_sha256": res["sha256"],
                    "source": source,
                    **({"evidence": evidence} if evidence else {}),
                },
            )
            return {**res, "audit_hash": rec["hash"], "trust": self.trust_ladder.snapshot()}

    def record_gate_run(self, kind: str, evidence: dict[str, Any]) -> dict[str, Any] | None:
        """Record a clean run from the gate's own receipts (the only way runs are recorded).

        * ``dry_run``: an allowed dry run, counted only at L0_OBSERVE and only until the cell has
          the evidence it needs for L1 (the design: one gate-recorded clean dry run).
        * ``execute_receipt``: a live move or chain (``bob.move``, the gripper, ``bob.sequence``)
          that the gate itself sent to the arm under a signed approval, counted at L1 and above.
          An approved ``intent.plan`` is not one: it writes nothing to the arm.
        Returns the recorded run, or None when this receipt does not count.
        """
        with self._lock:
            rid = self._active_robot_id()
            rec = self.trust_ladder.get(rid)
            if kind == "dry_run":
                if rec.level != TrustLevel.L0_OBSERVE:
                    return None
                if rec.clean_runs_at_level >= TRUST_POLICIES[rec.level].runs_needed_to_graduate:
                    return None
            elif kind == "execute_receipt":
                if rec.level < TrustLevel.L1_ATOMIC_ASSIST:
                    return None
            else:
                raise ValueError(f"unknown gate run kind {kind!r}")
            return self.trust_record_run(
                robot_id=rid,
                skill_name=f"gate_{kind}",
                source=f"gate:{kind}",
                evidence=evidence,
            )

    # --- bob.sequence: one approval per chain at L2 (see sequence.py) ----------------------------

    def dry_run_bob_sequence(self, plan: dict[str, Any]) -> dict[str, Any]:
        """Check every step of a canonical ``bob.sequence`` as a single ``bob.move`` would be
        (``move_bob(preview_only=True)``), each from the previous step's target, so the swept
        path between steps is checked too. Nothing moves and no state changes."""
        with self._lock:
            prev = self._last_bob_pose
        verdicts: list[dict[str, Any]] = []
        failures: list[str] = []
        margins: list[float] = []
        caps: dict[str, Any] = {}
        for i, step in enumerate(plan["steps"]):
            code, v = self.move_bob(
                **bob_sequence.step_move_kwargs(plan, i), preview_only=True, _sequence={"preview_from": prev}
            )
            ok = code == 200 and v.get("decision") == "ALLOW"
            reason = None if ok else str(v.get("reason") or v.get("detail") or "denied")
            verdicts.append(
                {
                    "index": i,
                    "name": step["name"],
                    "decision": "ALLOW" if ok else "DENY",
                    "margin_m": v.get("margin_m"),
                    "target_xyz_m": v.get("target_xyz_m"),
                    "gripper_pct": v.get("gripper_pct"),
                    "reason": reason,
                }
            )
            if ok:
                if isinstance(v.get("margin_m"), (int, float)):
                    margins.append(float(v["margin_m"]))
                caps = {k: v.get(k) for k in ("speed_cap_pct", "torque_cap_pct", "trust_level_name")}
            else:
                failures.append(f"step {i + 1} ({step['name']}): {reason}")
            tgt = v.get("target_xyz_m")
            if isinstance(tgt, (list, tuple)) and len(tgt) == 3:
                prev = (float(tgt[0]), float(tgt[1]), float(tgt[2]))
        return {
            "approved": not failures,
            "verdicts": verdicts,
            "failures": failures,
            "min_margin_m": round(min(margins), 4) if margins and not failures else None,
            **caps,
        }

    def start_bob_sequence(self, item: Any, authorization: Any) -> tuple[int, dict[str, Any]]:
        """``POST /v1/plan/execute`` for the pending ``bob.sequence``: check the tier and the
        AUTHORIZE, then run the steps on the gate's own thread. The approval is spent once, at
        the first step's dispatch. Returns at once; ``GET /v1/activity`` follows each step."""
        plan = dict(item.plan)
        plan_hash = str(item.plan_hash)
        proposer = str(item.proposer_id)
        kind = bob_sequence.PLAN_KIND_SEQUENCE
        audit_path = self.root / self.config.audit_path

        def refuse(code: str, reason: str, *, touch_activity: bool = True) -> tuple[int, dict[str, Any]]:
            words = bob_sequence.words_for(code)
            if touch_activity:
                # "Refused" only when the card is gone or spent; a card still waiting stays
                # waiting_approval (the person may still approve it).
                cur = self.hitl.current_pending()
                if cur is None or cur.plan_hash != plan_hash:
                    self.activity.refused(plan, plan_hash, proposer, code=code, words=words)
            try:
                append_audit_record(
                    audit_path,
                    event="bob.sequence",
                    decision="DENY",
                    details={"plan_hash": plan_hash[:16], "code": code, "reason": reason[:240], "moved": False},
                )
            except Exception:  # noqa: BLE001 - the refusal stands without its row
                pass
            return 200, deny_body(code, reason, succeeded=False, plan_kind=kind, plan_hash=plan_hash,
                                  state="refused", words=words)

        if self.hitl.trust_tier() != int(TrustLevel.L2_SUPERVISED_CHAIN):
            return refuse(
                bob_sequence.CODE_NEEDS_L2,
                f"the robot is at {self.hitl.trust_tier_name()}; a bob.sequence runs under one approval only at "
                "L2_SUPERVISED_CHAIN (at L1 each move needs its own approval)",
            )
        running = self._sequence_run
        if running is not None and running.running:
            return refuse(bob_sequence.CODE_RUNNING, "another bob.sequence is running", touch_activity=False)
        try:
            approval = self.hitl.check_plan(authorization, plan_kind=kind, plan_bytes=item.plan_bytes)
        except HitlDenied as exc:
            return refuse(exc.code, exc.reason)
        with self._sequence_start_lock:
            running = self._sequence_run
            if running is not None and running.running:
                return refuse(bob_sequence.CODE_RUNNING, "another bob.sequence is running", touch_activity=False)
            md_sha, env_sha = self.hitl.manifest_hashes()
            pose_grip = {k: float(v["gripper_pct"]) for k, v in BOB_NAMED_POSES.items() if "gripper_pct" in v}
            run = bob_sequence.SequenceRun(
                plan=plan,
                plan_hash=plan_hash,
                approval=approval,
                proposer_id=proposer,
                started_ms=int(time.time() * 1000),
                deadline_monotonic=time.monotonic() + bob_sequence.SEQUENCE_DEADLINE_S,
                gripper_after=bob_sequence.gripper_after_each_step(plan, pose_grip),
                open_pct=bob_sequence.open_pct_for(plan),
                md_sha=md_sha,
                env_sha=env_sha,
                attest_id=(approval.pending.tool_args or {}).get("estop_attest_id"),
            )
            self._sequence_run = run
        self.activity.running(run)
        n = len(plan["steps"])
        try:
            append_audit_record(
                audit_path,
                event="bob.sequence",
                decision="START",
                details={"plan_hash": plan_hash[:16], "goal": plan.get("goal"), "steps": n,
                         "principal": approval.principal_id, "authority": approval.message_id},
            )
        except Exception:  # noqa: BLE001 - the steps write their own rows
            pass
        threading.Thread(target=self._run_bob_sequence, args=(run,), name="bob-sequence", daemon=True).start()
        return 200, {
            "decision": "ALLOW",
            "allowed": True,
            "accepted": True,
            "state": "running",
            "plan_kind": kind,
            "plan_hash": plan_hash,
            "goal": plan.get("goal"),
            "total_steps": n,
            "executed_on_hardware": False,
            "reason": "The gate is running the sequence now, one step at a time. GET /v1/activity shows each step.",
            "is_hardware_estop": False,
            "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
        }

    def _sequence_stop_reason(self, run: Any, *, after_last: bool = False) -> tuple[str, str, bool] | None:
        """Why the chain must stop before its next step: ``(code, words, fault)`` or None. A
        fault after a step has moved latches HOLD; a HOLD, a disarm or a demotion does not.

        Asked before each step, again inside its dispatch right before the write, while waiting
        for a step to arrive, and (``after_last``: the stops and the run's own faults only) after
        the last step. Takes no lock a HOLD takes."""
        if self.estop_latched:
            return "SOFTWARE_HOLD_LATCHED", "HOLD latched", False
        if self.mode != "armed":
            # Disarmed by a fault (any request's watchdog or live-check refusal): a fault.
            disarm_fault = getattr(run, "disarm_fault", None)
            if disarm_fault is not None:
                return disarm_fault
            return "SEQUENCE_DISARMED", "The motors were locked", False
        if self.hitl.trust_tier() != int(TrustLevel.L2_SUPERVISED_CHAIN):
            return "SEQUENCE_DEMOTED", "The robot is no longer at L2", False
        fault = getattr(run, "fault", None)
        if fault is not None:
            return fault
        if after_last:
            return None
        try:
            md_sha, env_sha = self.hitl.manifest_hashes()
        except Exception:  # noqa: BLE001 - an unreadable ROBOT.md is a change
            md_sha, env_sha = "", ""
        if (md_sha, env_sha) != (run.md_sha, run.env_sha):
            return "MANIFEST_CHANGED", "ROBOT.md or the envelope changed", True
        if self.change_hold_problem(max_age_s=1.0) is not None:
            return CODE_CELL_CHANGE_HOLD, bob_sequence.words_for(CODE_CELL_CHANGE_HOLD), True
        if not self.hitl.attestation_is_current(getattr(run, "attest_id", None), md_sha):
            return (
                "ESTOP_STATEMENT_EXPIRED",
                bob_sequence.words_for("ESTOP_STATEMENT_EXPIRED"),
                True,
            )
        if time.monotonic() > run.deadline_monotonic:
            return "SEQUENCE_TIMEOUT", "It did not finish within 120 s of the approval", True
        return None

    def _sequence_end(self, run: Any, index: int, code: str, words: str, *, fault: bool, detail: str = "") -> None:
        """Stop the chain at ``index``: refused when nothing moved yet, else stopped (HOLD on a fault)."""
        audit_path = self.root / self.config.audit_path
        name = str(run.plan["steps"][index].get("name") or "") if 0 <= index < len(run.plan["steps"]) else ""
        moved = run.last_executed >= 0
        hold = None
        if not moved and not run.spent:
            # Refused before step 0 moved: the approval is used up and its card taken down, so
            # the same AUTHORIZE can never start this sequence later without a new look.
            self.hitl.void_approval(run.approval, f"bob.sequence refused before it moved: {code}")
            run.spent = True
        if moved and fault and not self.estop_latched:
            try:
                hold = self.engage_hold(f"bob.sequence stopped at step {index + 1} ({name}): {words}")
            except Exception:  # noqa: BLE001 - the latch flags are set first inside engage_hold
                self.latch_hold_flags(f"bob.sequence stopped at step {index + 1}")
        if moved:
            self.activity.stopped(run, index, code=code, words=words)
        else:
            self.activity.refused(run.plan, run.plan_hash, run.proposer_id, code=code, words=words)
        try:
            append_audit_record(
                audit_path,
                event="bob.sequence",
                decision="STOPPED" if moved else "DENY",
                details={
                    "plan_hash": run.plan_hash[:16],
                    "step": index,
                    "step_name": name,
                    "code": code,
                    "words": words,
                    "detail": detail[:240],
                    "moved": moved,
                    "hold_latched_by_sequence": hold is not None,
                    "gripper_released": (hold or {}).get("gripper_released"),
                },
            )
        except Exception:  # noqa: BLE001
            pass

    def _sequence_settle(self, run: Any, prev_joints: dict[str, float], prev_grip: float | None,
                         body: dict[str, Any]) -> None:
        """Wait until the servos read one step's commanded arm joints, within
        ``sequence_arrive_tolerance_deg`` (the gripper is left out: a piece stops it), and, when
        the step changes the gripper, for at least the jaw's travel estimate plus a margin (at most
        ``sequence_settle_max_s``), before the next step is sent. Bounded by the step's travel estimate (the largest joint or gripper
        travel at the step's speed) plus ``sequence_arrive_margin_s``, and by the 120 s limit.
        The stop reasons are checked while waiting; a stop ends the wait at once. Not reached by
        the bound: the run records a fault (``SEQUENCE_NOT_ARRIVED``), which stops the chain with
        a HOLD. Reads the servos without the runtime lock (only the bus lock each read takes)."""
        speed = max(50.0, float(body.get("speed_steps_s") or 100))
        travel = 0.0
        for jn, deg in (body.get("joints_deg") or {}).items():
            before = prev_joints.get(jn)
            d_steps = 2048.0 if before is None else abs(float(deg) - float(before)) / 360.0 * 4096.0
            travel = max(travel, d_steps / speed)
        grip = body.get("gripper_pct")
        jaw_s = 0.0
        if grip is not None:
            g_speed = max(50.0, min(speed, float(GRIPPER_MAX_SPEED_STEPS_S)))
            if prev_grip is None:
                g_steps = float(abs(self.servo_bus.open_steps - self.servo_bus.close_steps))
            else:
                g_steps = float(abs(self.servo_bus.pct_to_gripper_steps(float(grip))
                                    - self.servo_bus.pct_to_gripper_steps(float(prev_grip))))
            jaw_s = g_steps / g_speed
            travel = max(travel, jaw_s)
        start = time.monotonic()
        end = min(start + travel + float(self.sequence_arrive_margin_s), run.deadline_monotonic)
        # A step that changes the gripper also waits for the jaw: its travel estimate plus a
        # margin, at most sequence_settle_max_s (FIXLIST-091-2 N2). The arm read cannot tell.
        jaw_end = start
        if jaw_s > 0:
            jaw_end = start + max(0.0, min(jaw_s + SEQUENCE_JAW_MARGIN_S, float(self.sequence_settle_max_s)))
        targets: dict[str, int] = {}
        for jn, deg in (body.get("joints_deg") or {}).items():
            if jn == "gripper" or jn not in BOB_JOINT_ZERO_STEPS:
                continue
            targets[jn] = int(self.servo_bus.joint_deg_to_steps(jn, float(deg))[0])
        tol_steps = float(self.sequence_arrive_tolerance_deg) / 360.0 * 4096.0
        arrived = False
        while True:
            stop = self._sequence_stop_reason(run)
            if stop is not None:
                if stop[2] and getattr(run, "fault", None) is None:
                    run.fault = stop  # a fault seen while waiting is the run's, also after the last step
                return
            arrived = arrived or self._servos_at(targets, tol_steps)
            if arrived:
                if time.monotonic() >= jaw_end:
                    return
            elif time.monotonic() >= end:
                if getattr(run, "fault", None) is None:
                    run.fault = ("SEQUENCE_NOT_ARRIVED", bob_sequence.words_for("SEQUENCE_NOT_ARRIVED"), True)
                return
            time.sleep(0.03)

    def _servos_at(self, targets: dict[str, int], tol_steps: float) -> bool:
        """True when one servo read shows every joint in ``targets`` within ``tol_steps``."""
        if not targets:
            return True
        try:
            reading = self.servo_bus.read_all_servos()
            rows = {str(r.get("name")): r for r in (reading.get("servos") or []) if isinstance(r, dict)}
            for jn, want in targets.items():
                row = rows.get(jn)
                if not row or not row.get("online") or not _is_finite_float(row.get("position_steps")):
                    return False
                if abs(float(row["position_steps"]) - float(want)) > tol_steps:
                    return False
            return True
        except Exception:  # noqa: BLE001 - an unread servo is not one that arrived
            return False

    def _run_bob_sequence(self, run: Any) -> None:
        """The sequence's own thread: each step through ``move_bob``'s live path, checked again
        right before it is sent; stop at the first that fails, a HOLD, a disarm, a demotion, a
        changed ROBOT.md or envelope, or the time limit."""
        plan = run.plan
        n = len(plan["steps"])
        index = 0
        try:
            for index in range(n):
                stop = self._sequence_stop_reason(run)
                if stop is not None:
                    self._sequence_end(run, index, stop[0], stop[1], fault=stop[2])
                    return
                run.current = index
                self.activity.at_step(run, index)
                with self._lock:
                    prev_joints = dict(self._last_commanded_joints_deg)
                    prev_grip = self._last_commanded_gripper_pct
                code, body = self.move_bob(
                    **bob_sequence.step_move_kwargs(plan, index),
                    live_hardware=True,
                    _sequence={"run": run, "index": index},
                )
                if not (code == 200 and body.get("allowed") is True and body.get("executed_on_hardware") is True):
                    reason = str(body.get("reason") or body.get("detail") or "refused")
                    own = str(body.get("code") or bob_sequence.code_of(reason))
                    # The step's own code wins. Only a stop code (HOLD, disarm, demotion, the bus
                    # guard, a re-check before the write) hands over to the stop reason, with its
                    # code and fault rule. move_bob's own faults (a watchdog, a live check no
                    # longer valid, ...) disarm too, but they are faults: HOLD after motion.
                    stop = self._sequence_stop_reason(run) if bob_sequence.step_code_is_stop(own, reason) else None
                    if stop is not None:
                        s_code, words, fault = stop
                    else:
                        s_code, words, fault = own, bob_sequence.words_for(own), True
                    self._sequence_end(run, index, s_code, words, fault=fault, detail=reason)
                    return
                run.last_executed = index
                self._sequence_settle(run, prev_joints, prev_grip, body)
            # A stop during the last step's motion: not a finished sequence, and no clean run.
            stop = self._sequence_stop_reason(run, after_last=True)
            if stop is not None:
                self._sequence_end(run, n - 1, stop[0], stop[1], fault=stop[2])
                return
            run.current = None
            rec = append_audit_record(
                self.root / self.config.audit_path,
                event="bob.sequence",
                decision="ALLOW",
                details={
                    "plan_hash": run.plan_hash[:16],
                    "goal": plan.get("goal"),
                    "steps": n,
                    "principal": run.approval.principal_id,
                    "authority": run.approval.message_id,
                    "executed_on_hardware": True,
                },
            )
            # One finished sequence is one clean run (decision 4 of 2026-12-12), never one per step.
            self.record_gate_run(
                "execute_receipt",
                {
                    "audit_hash": rec["hash"],
                    "plan_kind": bob_sequence.PLAN_KIND_SEQUENCE,
                    "plan_hash": run.plan_hash,
                    "authority": run.approval.message_id,
                    "steps": n,
                },
            )
            self.activity.done(run)
        except Exception as exc:  # noqa: BLE001 - never leave a sequence running on an error
            self._sequence_end(run, index, "SEQUENCE_ERROR", "The gate hit an error", fault=True,
                               detail=f"{type(exc).__name__}: {exc}")
        finally:
            run.running = False
            run.current = None

    @contextlib.contextmanager
    def _sequence_dispatch(self, run: Any, index: int, cmd: dict[str, Any]) -> Any:
        """Allow servo bus writes on this thread for one step of an approved sequence. The first
        step spends the approval (write-ahead, once); every step writes its own gate-decision
        ALLOW naming the person and the AUTHORIZE. A HOLD or disarm refuses the write."""
        hitl = self.hitl
        if not run.spent:
            hitl.spend(run.approval)
            run.spent = True
        else:
            # Steps after the first: every stop reason before the step's gate-decision ALLOW, so
            # a step the re-check refuses leaves no ALLOW behind (FIXLIST-091-2 N3).
            hitl._refuse_if_stopped("sequence_dispatch")
            stop = self._sequence_stop_reason(run)
            if stop is not None:
                raise HitlDenied(stop[0], f"{stop[1]}; nothing was written to the bus")
            step_cmd = {**cmd, "plan_kind": bob_sequence.PLAN_KIND_SEQUENCE, "plan_hash": run.plan_hash,
                        "sequence_step": index}
            hitl.record_decision(
                principal=run.approval.principal_id,
                authority=run.approval.message_id,
                cmd=step_cmd,
                decision=_GD_ALLOW,
                applied=step_cmd,
                strict=True,
            )
        hitl._refuse_if_stopped("sequence_dispatch")
        # Every stop reason again, after the step's preflight read and right before its write.
        stop = self._sequence_stop_reason(run)
        if stop is not None:
            raise HitlDenied(stop[0], f"{stop[1]}; nothing was written to the bus")

        def _pre_write() -> None:
            # Called by the bus guard under the runtime lock, right before the packets: a change
            # that landed while the write waited for that lock is seen (FIXLIST-091-2 S1).
            stop_now = self._sequence_stop_reason(run)
            if stop_now is not None:
                raise HitlDenied(stop_now[0], f"{stop_now[1]}; nothing was written to the bus")

        hitl._tls.ticket = f"sequence:{run.approval.thought_id}:{index}"
        hitl._tls.pre_write = _pre_write
        hitl._enter_dispatch()
        try:
            yield
        finally:
            hitl._tls.ticket = None
            hitl._tls.pre_write = None
            hitl._leave_dispatch()

    def _watchdog_stop_before_gripper(self, reason: str) -> tuple[bool, str | None, int] | None:
        """With a watchdog configured and no pusher, send this HOLD's watchdog stop now, before
        the gripper step. Returns ``(notified, step error, hold epoch)``, or None when not sent
        here (the pusher was woken by the latch, or there is no watchdog). Never raises."""
        if self.watchdog_pusher is not None or not self.watchdog_url:
            return None
        epoch = getattr(self, "_hold_epoch", 0)
        try:
            return bool(self._notify_watchdog_stop(reason)), None, epoch
        except Exception as exc:  # noqa: BLE001 - a HOLD never fails on one of its steps
            return False, f"watchdog_stop: {type(exc).__name__}: {exc}"[:240], epoch

    def _gripper_release_still_last(self, gripper_released: Any) -> Any:
        """``gripper_released`` stays True only when the HOLD's open is still the last write the
        gripper got (the bus counts them); otherwise False. Plain reads; never raises."""
        if gripper_released is not True:
            return gripper_released
        try:
            run = getattr(self, "_sequence_run", None)
            mark = getattr(run, "release_mark", None)
            count = getattr(self.servo_bus, "gripper_writes", None)
            if mark is not None and count is not None and int(count) != int(mark):
                return False
        except Exception:  # noqa: BLE001
            return False
        return True

    def hold_gripper_release(self) -> Any:
        """The HOLD path's gripper step (decision 2 of 2026-12-12), run after the latch is set.

        Only while a ``bob.sequence`` runs and its current or last executed step holds a piece
        (or did at this HOLD's latch): ONE bounded gripper-open write (``open_gripper_bounded``).
        Returns True or False for that write, or ``"not_needed"``, about this HOLD only: a later
        HOLD with no sequence running reads ``"not_needed"``. A second request for the same HOLD
        while that write is in flight reads ``"in_progress"``. Never raises."""
        try:
            run = getattr(self, "_sequence_run", None)
            epoch = getattr(self, "_hold_epoch", 0)
            if run is None:
                return "not_needed"
            this_hold = bool(run.release_wanted) and run.release_epoch == epoch
            if not (run.running or this_hold):
                return "not_needed"
            if run.release_tried:
                if run.release_epoch == epoch:
                    # This HOLD's open was already tried, by another request: its result, or
                    # "in_progress" while that one write is still in flight (never a second write).
                    return run.release_result if run.release_result is not None else "in_progress"
                return "not_needed"
            if not (this_hold or run.holds_piece()) or not run.claim_release():
                return "not_needed"
            run.release_epoch = epoch
            bus = self.servo_bus
            try:
                ok = bool(
                    bus.open_gripper_bounded(
                        target_steps=bus.pct_to_gripper_steps(run.open_pct),
                        lock_timeout_s=self.hold_gripper_lock_timeout_s,
                    )
                )
            except Exception:  # noqa: BLE001 - a HOLD never fails on this step
                ok = False
            if ok:
                run.release_mark = getattr(bus, "release_mark", None)
            run.release_result = ok
            return ok
        except Exception:  # noqa: BLE001
            return False

    def _trust_promote_rehearsal(
        self,
        *,
        rid: str,
        op: str,
        cur_rec: Any,
        next_lvl: int,
        estop_ok: bool,
        latch_status: str,
        resolved_skill_hash: str | None,
        resolved_skill_name: str | None,
        servo_preflight: dict[str, Any] | None,
        ignored_overrides: bool,
        audit_path: Path,
    ) -> tuple[bool, int, dict[str, Any]]:
        """Dry verdict for a sim_only promotion without an AUTHORIZE (caller holds the lock).

        Reports whether the gate-recorded evidence would allow the step. The persisted tier does
        not change. Armed motors are disarmed, as before, so a rehearsal never runs next to them.
        """
        pol = TRUST_POLICIES[cur_rec.level]
        evidence_ok = cur_rec.clean_runs_at_level >= pol.runs_needed_to_graduate
        disarmed = False
        if self.mode == "armed":
            self.mode = "sim"
            disarmed = True
        would = TrustLevel(next_lvl).name
        details = {
            "robot_id": rid,
            "from": cur_rec.level.name,
            "would_promote_to": would,
            "tier_changed": False,
            "operator": op,
            "sim_only": True,
            "bench_rehearsal_mode": True,
            "evidence_ok": evidence_ok,
            "clean_runs_at_level": cur_rec.clean_runs_at_level,
            "runs_needed": pol.runs_needed_to_graduate,
            "overrides_ignored": ignored_overrides,
            "latch_status": latch_status,
            "frozen_skill_hash": resolved_skill_hash,
            "frozen_skill_name": resolved_skill_name,
            "estop_basis": "operator_boolean_sim_only",
            "hardware_estop_verified": bool(estop_ok),
            "hitl_authorized": False,
            "disarmed_unapproved_promotion": disarmed,
            # A rehearsal reads no servo: it says nothing about servo health.
            "servo_health": "not_read",
        }
        rec = append_audit_record(audit_path, event="trust.promote.rehearsal", decision="ALLOW", details=details)
        return True, 200, {
            "ok": True,
            "decision": "ALLOW",
            "allowed": True,
            **details,
            "principal": None,
            "authority": None,
            "armed": False,
            "servo_preflight": servo_preflight,
            "message": (
                f"Rehearsal only: {rid} stays at {cur_rec.level.name}. A real promotion to {would} "
                "needs a signed RCAN AUTHORIZE (POST /v1/trust/request-promotion). "
                "This rehearsal read no servo, so it says nothing about servo health: the real "
                "promotion reads all six servos after the approval and refuses unhealthy ones."
            ),
            "audit_hash": rec["hash"],
            "trust": self.trust_ladder.snapshot(),
            "is_hardware_estop": False,
        }

    def trust_promote(
        self,
        *,
        robot_id: str | None = None,
        operator: str = "shop_operator",
        hardware_estop_verified: bool = False,
        confirm_hardware_estop: bool | None = None,
        operator_override_for_bench_test: bool = False,
        operator_signoff: bool = False,
        sim_only: bool = False,
        target_level: int | None = None,
        frozen_skill_hash: str | None = None,
        frozen_skill_name: str | None = None,
        check_servo_health: bool | None = None,
        port: str | None = None,
        authorization: Any = None,
    ) -> tuple[bool, int, dict[str, Any]]:
        """Promote the Trust Ladder one step.

        A live promotion needs a signed RCAN AUTHORIZE for the pending `trust.promote` item
        (`POST /v1/trust/request-promotion`); the E-stop booleans and the bench override are then
        ignored and the bound E-stop attestation stands in for them. Without an AUTHORIZE only a
        `sim_only` bench rehearsal is accepted: it returns a dry verdict, never changes the
        persisted tier, ignores the bench override and sign-off, and disarms armed motors.
        """
        with self._lock:
            rid = robot_id or self._active_robot_id()
            audit_path = self.root / self.config.audit_path
            op = operator.strip() or "shop_operator"
            hitl_path = authorization is not None
            estop_ok = bool(hardware_estop_verified or confirm_hardware_estop)

            def _deny(
                http_code: int,
                msg: str,
                *,
                audit_extra: dict[str, Any] | None = None,
                resp_extra: dict[str, Any] | None = None,
                code: str | None = None,
                recorded: bool = False,
            ) -> tuple[bool, int, dict[str, Any]]:
                if not recorded:
                    self.hitl.record_refusal(
                        "trust.promote",
                        code or msg.split(":", 1)[0].strip() or "TRUST_PROMOTE_REFUSED",
                        msg,
                        authorization,
                        extra={"robot_id": rid, "sim_only": bool(sim_only)},
                    )
                rec = append_audit_record(
                    audit_path,
                    event="trust.promote",
                    decision="DENY",
                    details={
                        "robot_id": rid,
                        "operator": op,
                        **(audit_extra or {}),
                        "reason": msg,
                        **({"code": code} if code else {}),
                    },
                )
                return False, http_code, {
                    "error": msg,
                    "decision": "DENY",
                    "allowed": False,
                    **({"code": code} if code else {}),
                    **(resp_extra or {}),
                    "audit_hash": rec["hash"],
                }

            if self.estop_latched:
                return _deny(
                    412,
                    f"SOFTWARE_HOLD_LATCHED: release Software HOLD ({self.estop_reason or 'hold'}) "
                    "before promoting Trust Ladder level.",
                    code=CODE_SOFTWARE_HOLD_LATCHED,
                )

            approval = None
            if hitl_path:
                try:
                    approval = self.hitl.check_promotion(authorization, arm_only=False)
                except HitlDenied as exc:
                    return _deny(403, f"{exc.code}: {exc.reason}", code=exc.code, recorded=True)
                # Booleans are ignored: the bound E-stop attestation replaces them, and the
                # bench override cannot stand in for gate-recorded evidence.
                estop_ok = True
                operator_override_for_bench_test = False
                operator_signoff = False
                sim_only = False
                op = approval.principal_id or op
                # The person's signature does not cover a body flag, so the body cannot switch
                # the servo health read off: an approved live promotion always reads it.
                check_servo_health = True
                # A promotion with arm is refused while a check runs, before anything changes;
                # the approval is not spent, so it can be used once the check is over.
                if bool(approval.pending.tool_args.get("arm")):
                    running = self.check_running_reason()
                    if running is not None:
                        return _deny(409, f"{CODE_CHECK_NOT_NOW}: {running}", code=CODE_CHECK_NOT_NOW)

            # Without an AUTHORIZE the booleans only gate a sim_only rehearsal; a live promotion is
            # refused with HITL_AUTHORIZATION_REQUIRED below, after the structural checks (so the
            # caller sees a hold or a broken latch first) and before any servo is read.
            if sim_only and not estop_ok:
                return _deny(
                    412,
                    "HARDWARE_ESTOP_UNVERIFIED: operator must confirm physical hardwired 12V kill switch / "
                    "ISO 13850 shop E-stop reachability (`confirm_hardware_estop=true` or `hardware_estop_verified=true`) "
                    "before promoting trust level.",
                )

            cur_rec = self.trust_ladder.get(rid)
            cur_lvl = int(cur_rec.level)
            if cur_lvl >= int(TrustLevel.L3_AUTONOMOUS_FROZEN):
                return _deny(409, f"{rid} is already at max level L3_AUTONOMOUS_FROZEN")

            next_lvl = cur_lvl + 1
            if target_level is not None and int(target_level) != next_lvl:
                return _deny(
                    412,
                    f"TRUST_STEP_REQUIRED: robot '{rid}' is at L{cur_lvl} ({cur_rec.level.name}); "
                    f"promote step-by-step to L{next_lvl} ({TrustLevel(next_lvl).name}) first (requested L{int(target_level)}).",
                    audit_extra={"requested_target": int(target_level)},
                )

            servo_preflight: dict[str, Any] | None = None

            # Rung-specific evidence & sign-off rules:
            # L0 -> L1: clean run OR operator_override_for_bench_test (cleanly audited)
            # L1 -> L2: >= 3 clean verified runs OR explicit operator_signoff / operator_override_for_bench_test (audited)
            # L2 -> L3: >= 5 clean verified runs AND frozen_skill_hash verified against actual skills/*.yaml on disk!
            allow_override = False
            resolved_skill_hash: str | None = None
            resolved_skill_name: str | None = None

            if next_lvl == int(TrustLevel.L1_ATOMIC_ASSIST):
                allow_override = bool(operator_override_for_bench_test)
            elif next_lvl == int(TrustLevel.L2_SUPERVISED_CHAIN):
                allow_override = bool(operator_signoff or operator_override_for_bench_test)
            elif next_lvl == int(TrustLevel.L3_AUTONOMOUS_FROZEN):
                allow_override = False
                skills = self._discover_frozen_skills()
                raw_req_hash = str(frozen_skill_hash or "").strip().lower()
                norm_req_hash = raw_req_hash[7:] if raw_req_hash.startswith("sha256:") else raw_req_hash
                if not skills:
                    return _deny(
                        412,
                        "FROZEN_SKILL_HASH_REQUIRED: L2 -> L3_AUTONOMOUS_FROZEN requires >= 5 clean verified runs "
                        "and an actual frozen YAML skill file under skills/*.yaml on disk.",
                    )
                if raw_req_hash:
                    if len(norm_req_hash) < 16 or not re.fullmatch(r"[0-9a-f]{16,64}", norm_req_hash):
                        return _deny(
                            412,
                            "FROZEN_SKILL_HASH_INVALID: L3_AUTONOMOUS_FROZEN requires a valid hex SHA-256 "
                            "frozen_skill_hash matching an actual frozen YAML skill under skills/*.yaml.",
                        )
                    matched_skill = next(
                        (
                            s
                            for s in skills
                            if (
                                s["sha256"].lower() == raw_req_hash
                                or s["sha256"].lower().removeprefix("sha256:") == norm_req_hash
                            )
                        ),
                        None,
                    )
                    if matched_skill is None:
                        return _deny(
                            412,
                            f"FROZEN_SKILL_HASH_UNVERIFIED: frozen_skill_hash '{raw_req_hash[:24]}...' does not match "
                            "any actual skills/*.yaml file on disk.",
                            audit_extra={"requested_hash": raw_req_hash[:24]},
                        )
                    resolved_skill_hash = matched_skill["sha256"]
                    resolved_skill_name = str(frozen_skill_name or matched_skill["name"]).strip() or matched_skill["name"]
                else:
                    chosen = skills[0]
                    if frozen_skill_name:
                        matched = next(
                            (s for s in skills if s["name"] == frozen_skill_name or s["file"] == frozen_skill_name),
                            None,
                        )
                        if matched is None:
                            return _deny(
                                412,
                                f"FROZEN_SKILL_NOT_FOUND: skill '{frozen_skill_name}' not found under skills/*.yaml on disk.",
                            )
                        chosen = matched
                    resolved_skill_hash = chosen["sha256"]
                    resolved_skill_name = chosen["name"]

            # Hard Receipt Latch & ROBOT.md / envelope.json provenance enforcement for L1+ promotion:
            # Always refuse promotion (HTTP 412) if ROBOT.md / envelope.json drifted since signing
            # or if an existing gate_receipt.json fails validate_latch(). Explicit `sim_only=True`
            # bench rehearsal mode accepts `NOT_MEASURED` sim-only receipts and is clearly audited.
            latch_status = "not_applicable"
            if next_lvl >= int(TrustLevel.L1_ATOMIC_ASSIST):
                receipt_exists = (self.root / self.config.receipt_path).exists()
                if receipt_exists or self.mode == "armed":
                    latch_ok, latch_msg, _ = self.validate_latch(allow_sim_only=bool(sim_only))
                else:
                    latch_ok, latch_msg = self._verify_manifest_and_envelope_provenance()
                if not latch_ok:
                    return _deny(
                        412,
                        f"HARD_RECEIPT_LATCH_INVALID: {latch_msg}",
                        audit_extra={
                            "from": cur_rec.level.name,
                            "attempted_to": TrustLevel(next_lvl).name,
                            "sim_only": bool(sim_only),
                            "latch_status": latch_msg,
                        },
                        resp_extra={"latch_status": latch_msg},
                        code=CODE_LIVE_CHECK_INVALID,
                    )
                latch_status = (
                    latch_msg
                    if (receipt_exists or self.mode == "armed")
                    else ("sim_only_bench_rehearsal" if sim_only else "manifest_provenance_verified")
                )

            if approval is None and not sim_only:
                return _deny(
                    403,
                    f"{CODE_REQUIRED}: a live trust promotion needs a signed RCAN AUTHORIZE from a pinned "
                    "approver (POST /v1/trust/request-promotion, then send `authorization`). "
                    "Without one only a sim_only bench rehearsal is accepted.",
                    code=CODE_REQUIRED,
                )
            if approval is None:
                # sim_only bench rehearsal without an AUTHORIZE: a dry verdict only. It never
                # changes the persisted Trust Ladder (live caps, arm cards and full-auto offers
                # read that ladder), and the bench override / sign-off booleans count for nothing.
                return self._trust_promote_rehearsal(
                    rid=rid,
                    op=op,
                    cur_rec=cur_rec,
                    next_lvl=next_lvl,
                    estop_ok=estop_ok,
                    latch_status=latch_status,
                    resolved_skill_hash=resolved_skill_hash,
                    resolved_skill_name=resolved_skill_name,
                    servo_preflight=servo_preflight,
                    ignored_overrides=bool(operator_override_for_bench_test or operator_signoff),
                    audit_path=audit_path,
                )
            # Live 6/6 STS3215 servo health pre-flight (>= 10.5 V, < 60.0 C). Only here, after the
            # AUTHORIZE was accepted and every structural check passed, and only on the configured
            # port: a promotion without an accepted approval never reads a servo or opens a device.
            if approval is not None:
                servo_preflight = self.servo_bus.read_all_servos(
                    port=port,
                    min_voltage_v=BOB_LIVE_PREFLIGHT_MIN_V,
                    max_temp_c=BOB_LIVE_PREFLIGHT_MAX_TEMP_C,
                )
                self.latest_servo_telemetry = servo_preflight
                if self._servos_unhealthy(servo_preflight):
                    return _deny(
                        412,
                        f"SERVO_HEALTH_PREFLIGHT_FAILED: live 6/6 STS3215 health check failed for L{cur_lvl}->L{next_lvl} "
                        f"(online={servo_preflight.get('online_servos', 0)}/6, "
                        f"min_V={servo_preflight.get('min_voltage_v', 0.0)}V [req>={BOB_LIVE_PREFLIGHT_MIN_V}V], "
                        f"max_T={servo_preflight.get('max_temp_c', 0.0)}C [req<{BOB_LIVE_PREFLIGHT_MAX_TEMP_C}C], "
                        f"error={servo_preflight.get('error')}).",
                        audit_extra={
                            "from": cur_rec.level.name,
                            "attempted_to": TrustLevel(next_lvl).name,
                            "online_servos": servo_preflight.get("online_servos", 0),
                            "min_voltage_v": servo_preflight.get("min_voltage_v", 0.0),
                            "max_temp_c": servo_preflight.get("max_temp_c", 0.0),
                        },
                        resp_extra={"servo_preflight": servo_preflight},
                    )

            try:
                self.hitl.spend(approval)
            except HitlDenied as exc:
                return _deny(403, f"{exc.code}: {exc.reason}", code=exc.code, recorded=True)
            # A HOLD may have latched during the approval check or the servo read: the latch wins
            # and nothing is promoted. The approval stays spent (as dispatch() does), so it cannot
            # promote after the HOLD is released.
            if self.estop_latched:
                return _deny(412, self._hold_refusal_message("promotion"), code=CODE_SOFTWARE_HOLD_LATCHED)

            ok, res = self.trust_ladder.promote(rid, operator=op, force_demo=allow_override)
            if not ok:
                rec = append_audit_record(
                    audit_path,
                    event="trust.promote",
                    decision="DENY",
                    details={
                        "robot_id": rid,
                        "operator": op,
                        "sim_only": bool(sim_only),
                        "latch_status": latch_status,
                        "reason": res.get("error", "promotion_refused"),
                    },
                )
                status_code = 409 if "already at max" in str(res.get("error", "")).lower() else 412
                if str(res.get("error", "")).startswith(CODE_EVIDENCE_INCOMPLETE):
                    res = {**res, "code": CODE_EVIDENCE_INCOMPLETE}
                return False, status_code, {**res, "audit_hash": rec["hash"]}

            if next_lvl == int(TrustLevel.L3_AUTONOMOUS_FROZEN) and resolved_skill_hash:
                self.active_frozen_skill_hash = resolved_skill_hash
                self.active_frozen_skill_name = resolved_skill_name

            disarmed_unapproved = False  # the sim_only rehearsal path returned above

            armed_now = False
            arm_error: str | None = None
            if approval is not None and bool(approval.pending.tool_args.get("arm")):
                arm_ok, arm_msg, arm_receipt = self._arm_preconditions()
                if arm_ok and not self._commit_armed():
                    if self._last_commit_refusal == CODE_CHECK_NOT_NOW:
                        arm_ok, arm_msg = False, f"{CODE_CHECK_NOT_NOW}: {self._commit_check_words()}."
                    else:
                        # A HOLD latched after the checks: the latch wins.
                        arm_ok, arm_msg = False, (
                            f"{CODE_SOFTWARE_HOLD_LATCHED}: a software HOLD latched before the motors were armed "
                            f"({self.estop_reason or 'hold'}); the motors stay disarmed."
                        )
                if arm_ok:
                    armed_now = True
                    append_audit_record(
                        audit_path,
                        event="harness.arm",
                        decision="ALLOW",
                        details={
                            "fingerprint": arm_receipt.fingerprint[:16] if arm_receipt else "",
                            "principal": approval.principal_id,
                            "authority": approval.message_id,
                            "tier": res["to"],
                            "with_promotion": True,
                        },
                    )
                else:
                    arm_error = arm_msg
                    append_audit_record(
                        audit_path,
                        event="harness.arm",
                        decision="DENY",
                        details={"reason": arm_msg, "with_promotion": True},
                    )
            # A promotion arms only through its own approved arm above: without one it never
            # leaves the cell armed at the new tier.
            disarmed_without_arm = False
            if not armed_now and self._mode == "armed":
                self.mode = "sim"
                self._mode = "sim"
                disarmed_without_arm = True
            # What stood in for the hardwired E-stop check. Live: the signed E-stop attestation bound
            # into the approval (a person's statement, not machine verification). Sim rehearsal:
            # the operator booleans, which grant nothing live.
            if approval is not None:
                estop_fields: dict[str, Any] = {
                    "estop_basis": "signed_estop_attestation",
                    "estop_attest_id": approval.pending.tool_args.get("estop_attest_id"),
                }
            else:
                estop_fields = {
                    "estop_basis": "operator_boolean_sim_only",
                    "hardware_estop_verified": bool(estop_ok),
                    "confirm_hardware_estop": bool(estop_ok),
                }
            hitl_fields: dict[str, Any] = {
                **estop_fields,
                "hitl_authorized": approval is not None,
                "principal": approval.principal_id if approval else None,
                "authority": approval.message_id if approval else None,
                "armed": armed_now,
                "arm_error": arm_error,
                "disarmed_unapproved_promotion": disarmed_unapproved,
            }

            rec = append_audit_record(
                audit_path,
                event="trust.promote",
                decision="ALLOW",
                details={
                    "robot_id": rid,
                    "from": res["from"],
                    "to": res["to"],
                    "operator": op,
                    "operator_override_for_bench_test": bool(operator_override_for_bench_test),
                    "operator_signoff": bool(operator_signoff),
                    "sim_only": bool(sim_only),
                    "bench_rehearsal_mode": bool(sim_only),
                    "latch_status": latch_status,
                    "frozen_skill_hash": resolved_skill_hash,
                    "frozen_skill_name": resolved_skill_name,
                    "servo_health_checked": bool(servo_preflight is not None),
                    "servo_min_v": servo_preflight.get("min_voltage_v") if servo_preflight else None,
                    "servo_max_t": servo_preflight.get("max_temp_c") if servo_preflight else None,
                    "trust_sha256": res["sha256"],
                    **hitl_fields,
                    "disarmed_promotion_without_arm": disarmed_without_arm,
                },
            )
            return True, 200, {
                "ok": True,
                "decision": "ALLOW",
                "allowed": True,
                **hitl_fields,
                **res,
                "operator": op,
                "operator_override_for_bench_test": bool(operator_override_for_bench_test),
                "operator_signoff": bool(operator_signoff),
                "sim_only": bool(sim_only),
                "bench_rehearsal_mode": bool(sim_only),
                "latch_status": latch_status,
                "frozen_skill_hash": resolved_skill_hash,
                "frozen_skill_name": resolved_skill_name,
                "servo_preflight": servo_preflight,
                "speed_cap_pct": BOB_TRUST_CAPS[next_lvl]["speed_cap_pct"],
                "torque_cap_pct": BOB_TRUST_CAPS[next_lvl]["torque_cap_pct"],
                "audit_hash": rec["hash"],
                "trust": self.trust_ladder.snapshot(),
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

    def trust_demote(
        self,
        *,
        robot_id: str | None = None,
        operator: str = "shop_operator",
        reason: str = "operator_demote",
        target_level: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            rid = robot_id or self._active_robot_id()
            current = self.trust_ladder.get(rid)
            if target_level is None:
                lvl = TrustLevel(max(0, int(current.level) - 1))
            else:
                clamped = max(0, min(int(TrustLevel.L3_AUTONOMOUS_FROZEN), int(target_level)))
                lvl = TrustLevel(clamped)
            res = self.trust_ladder.demote_on_fault(rid, reason=reason, target_level=lvl)
            self.hitl.void_attestation(f"demotion:{reason}")
            rec = append_audit_record(
                self.root / self.config.audit_path,
                event="trust.demote",
                decision="ALLOW",
                details={
                    "robot_id": rid,
                    "from": res["from"],
                    "to": res["to"],
                    "operator": operator,
                    "reason": reason,
                    "trust_sha256": res["sha256"],
                },
            )
            return {
                "ok": True,
                **res,
                "operator": operator,
                "audit_hash": rec["hash"],
                "trust": self.trust_ladder.snapshot(),
            }

    def get_ratchet_inbox(self) -> dict[str, Any]:
        with self._lock:
            pending = [item for item in self.ratchet_inbox if item.get("status") == "pending"]
            objects_view = {
                oid: {
                    "object_id": spec.object_id,
                    "tags": list(spec.tags),
                    "provenance": spec.provenance,
                    "part_number": spec.part_number,
                    "visual_condition": spec.visual_condition,
                    "notes": spec.notes,
                }
                for oid, spec in self.semantic_registry.objects.items()
            }
            return {
                "pending_count": len(pending),
                "pending": pending,
                "all_items": list(self.ratchet_inbox),
                "crystallized_rules": list(self.semantic_registry.ratchet_history),
                "objects": objects_view,
                "registry_head_sha256": self.semantic_registry.head_sha256,
            }

    def submit_ratchet_proposal(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Evaluate a semantic proposal (with optional stub VLM critic) and enqueue flagged hazards."""
        with self._lock:
            proposal = SemanticActionProposal(
                verb=str(payload.get("verb", "pour")),
                source_object_id=str(payload.get("source_object_id", "unknown_source")),
                target_object_id=payload.get("target_object_id"),
                expected_part_number=payload.get("expected_part_number"),
                prompt_text=str(payload.get("prompt_text", "")),
                camera_caption=str(payload.get("camera_caption", "")),
            )
            use_critic = bool(payload.get("use_stub_critic", True))
            critic = RuleBasedVLMStubCritic() if use_critic else None
            verdict = self.semantic_registry.evaluate_proposal(
                proposal,
                critic=critic,
                auto_ratchet_from_critic=False,
            )
            enqueued_item = None
            if verdict.decision in ("DENY", "ESCALATE_L1_HUMAN"):
                suggested: dict[str, list[str]] = {}
                if critic is not None:
                    cv = critic.review(
                        proposal,
                        self.semantic_registry.objects.get(proposal.source_object_id),
                        self.semantic_registry.objects.get(proposal.target_object_id) if proposal.target_object_id else None,
                    )
                    suggested = {k: list(v) for k, v in cv.suggested_tags.items()}
                if not suggested and payload.get("suggested_tags"):
                    suggested = {
                        str(k): [str(t) for t in v]
                        for k, v in dict(payload["suggested_tags"]).items()
                        if isinstance(v, list)
                    }
                item_id = f"ratchet-{len(self.ratchet_inbox) + 1:03d}"
                enqueued_item = {
                    "item_id": item_id,
                    "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "status": "pending",
                    "tier_triggered": verdict.tier_triggered,
                    "decision": verdict.decision,
                    "verb": proposal.verb,
                    "source_object_id": proposal.source_object_id,
                    "target_object_id": proposal.target_object_id,
                    "camera_caption": proposal.camera_caption or proposal.prompt_text,
                    "critic_id": critic.critic_id if critic else "tier2_deterministic",
                    "reason": "; ".join(verdict.reasons),
                    "suggested_tags": suggested or {proposal.source_object_id: ["unidentified"]},
                    "verdict_sha256": verdict.verdict_sha256,
                }
                self.ratchet_inbox.append(enqueued_item)
                self._save_inbox()
            return {
                "decision": verdict.decision,
                "tier_triggered": verdict.tier_triggered,
                "reasons": list(verdict.reasons),
                "verdict_sha256": verdict.verdict_sha256,
                "enqueued_item": enqueued_item,
            }

    def approve_ratchet(
        self,
        *,
        item_id: str | None = None,
        operator: str = "shop_operator",
        object_id: str | None = None,
        tags: list[str] | None = None,
        note: str = "",
    ) -> tuple[bool, int, dict[str, Any]]:
        """Crystallize a VLM veto/tag into a permanent deterministic rule via SemanticWorldRegistry."""
        with self._lock:
            op = operator.strip() or "shop_operator"
            target_item: dict[str, Any] | None = None
            tag_map: dict[str, list[str]] = {}

            if item_id:
                for it in self.ratchet_inbox:
                    if it.get("item_id") == item_id:
                        target_item = it
                        break
                if target_item is None:
                    return False, 404, {"error": f"ratchet inbox item '{item_id}' not found"}
                if object_id and tags:
                    tag_map[str(object_id)] = [str(t) for t in tags]
                else:
                    for oid, tlist in (target_item.get("suggested_tags") or {}).items():
                        if tlist:
                            tag_map[str(oid)] = [str(t) for t in tlist]
                if not tag_map and target_item.get("source_object_id"):
                    tag_map[str(target_item["source_object_id"])] = ["operator_flagged_hazard"]
            elif object_id and tags:
                tag_map[str(object_id)] = [str(t) for t in tags]
            else:
                return False, 422, {"error": "provide either 'item_id' or both 'object_id' and 'tags'"}

            crystallized: list[dict[str, Any]] = []
            for oid, tlist in tag_map.items():
                digest = self.semantic_registry.ratchet_tag(
                    oid,
                    tlist,
                    source=f"operator:{op}",
                    provenance="operator_verified",
                    note=note or (str(target_item.get("reason", "")) if target_item else "operator_crystallized"),
                )
                crystallized.append({"object_id": oid, "tags": tlist, "sha256": digest})

            if target_item is not None:
                target_item["status"] = "crystallized"
                target_item["approved_by"] = op
                target_item["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                target_item["crystallized_rules"] = crystallized
                self._save_inbox()

            rec = append_audit_record(
                self.root / self.config.audit_path,
                event="ratchet.approve",
                decision="ALLOW",
                details={
                    "item_id": item_id,
                    "operator": op,
                    "crystallized": crystallized,
                    "registry_head_sha256": self.semantic_registry.head_sha256,
                },
            )
            return True, 200, {
                "ok": True,
                "item_id": item_id,
                "operator": op,
                "crystallized": crystallized,
                "registry_head_sha256": self.semantic_registry.head_sha256,
                "audit_hash": rec["hash"],
            }

    def dismiss_ratchet(
        self,
        *,
        item_id: str,
        operator: str = "shop_operator",
        reason: str = "false_positive_verified_by_operator",
    ) -> tuple[bool, int, dict[str, Any]]:
        with self._lock:
            op = operator.strip() or "shop_operator"
            target_item = None
            for it in self.ratchet_inbox:
                if it.get("item_id") == item_id:
                    target_item = it
                    break
            if target_item is None:
                return False, 404, {"error": f"ratchet inbox item '{item_id}' not found"}

            target_item["status"] = "dismissed"
            target_item["dismissed_by"] = op
            target_item["dismiss_reason"] = reason
            target_item["dismissed_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            self._save_inbox()

            rec = append_audit_record(
                self.root / self.config.audit_path,
                event="ratchet.dismiss",
                decision="ALLOW",
                details={"item_id": item_id, "operator": op, "reason": reason},
            )
            return True, 200, {
                "ok": True,
                "item_id": item_id,
                "status": "dismissed",
                "operator": op,
                "reason": reason,
                "audit_hash": rec["hash"],
            }

    def get_audit_receipts(
        self,
        *,
        limit: int = 50,
        decision: str | None = None,
        event_prefix: str | None = None,
        audit_check: AuditChainCheck | None = None,
    ) -> dict[str, Any]:
        """The newest audit rows and the chain check. File work only: no runtime lock."""
        audit_path = self.root / self.config.audit_path
        chk = audit_check if audit_check is not None else self.audit_check()
        ver = chk.result

        def _match(rec: dict[str, Any]) -> bool:
            if decision and str(rec.get("decision", "")).upper() != decision.upper():
                return False
            if event_prefix and not str(rec.get("event", "")).startswith(event_prefix):
                return False
            return True

        records = read_audit_tail_records(audit_path, limit=max(1, int(limit)), predicate=_match)
        rec_path = self.root / self.config.receipt_path
        latest_gate = GateReceipt.load(rec_path).to_dict() if rec_path.exists() else None
        return {
            "schema": "graft-audit-receipts/0.1",
            "canonicalization": "RFC-8785-JCS",
            "hash_algorithm": "SHA-256",
            "chain_valid": ver.valid,
            "record_count": ver.record_count,
            "head_hash": ver.head_hash,
            "error": ver.error,
            "checked_at": chk.checked_at_utc,
            "latest_gate_receipt": latest_gate,
            "receipts": records,
        }

    def _gate_decisions_export(self) -> dict[str, Any]:
        """The Bounded Embodiment ``gate-decision-0.1`` chain, as exported in EV-03 bundles."""
        from .gate_decisions import SCHEMA_ID, SCHEMA_NAME, verify_gate_decisions

        try:
            rows, line_errors = self.hitl.decisions.read_with_errors()
        except (OSError, ValueError) as exc:
            return {
                "schema": SCHEMA_NAME,
                "schema_id": SCHEMA_ID,
                "chain": {"valid": False, "record_count": 0, "head_hash": None, "errors": [f"unreadable: {exc}"]},
                "records": [],
            }
        return {
            "schema": SCHEMA_NAME,
            "schema_id": SCHEMA_ID,
            "verifier": f"bounded-embodiment {bounded_embodiment_version()} schema + robot-gate chain check",
            "chain": verify_gate_decisions(rows, line_errors=line_errors).as_dict(),
            "records": rows,
        }

    def export_ev03_bundle(self) -> dict[str, Any]:
        """Build an offline-verifiable RFC 8785 JSON receipt summary bundle (EV-03)."""
        # The full chain check and the read of every row are file work: done before the runtime
        # lock, so a HOLD never waits for an export.
        audit_path = self.root / self.config.audit_path
        ver = verify_audit_chain(audit_path)
        all_records: list[dict[str, Any]] = []
        if audit_path.exists():
            # A torn or damaged line is left out here and never hides the other rows; the chain
            # check above reports it.
            for _idx, rec in read_rows_skipping_damage(audit_path):
                all_records.append(rec)
        with self._lock:
            manifest = load_manifest(self.root / self.config.manifest_path)
            emb = manifest.get_embodiment(self.config.embodiment)

            rec_path = self.root / self.config.receipt_path
            latest_gate = GateReceipt.load(rec_path).to_dict() if rec_path.exists() else None

            envelope_doc = build_envelope_doc(
                machine_id=emb.name,
                workspace_min=emb.workspace.bmin,
                workspace_max=emb.workspace.bmax,
                exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
                max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
                max_contact_force_n=emb.max_contact_force_n,
            )

            keyring = None
            if self.config.public_key_path:
                pub_path = _rkf(self.root / self.config.public_key_path)
                if pub_path.exists():
                    try:
                        keyring = keyring_from_public_pem(pub_path)
                    except Exception:
                        keyring = None

            rid = emb.name
            self.trust_ladder.get(rid)
            body: dict[str, Any] = {
                "bundle_schema": "graft-ev03-offline-summary/0.1",
                "exported_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "robot_gate_version": __version__,
                "bounded_embodiment_version": bounded_embodiment_version(),
                "canonicalization": "RFC-8785-JCS",
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
                "embodiment": emb.name,
                "envelope_0_2": envelope_doc,
                "end_effectors": _extract_end_effectors_summary(manifest, emb),
                "audit_chain": {
                    "valid": ver.valid,
                    "record_count": ver.record_count,
                    "head_hash": ver.head_hash,
                    "error": ver.error,
                },
                "audit_records": all_records,
                "gate_decisions": self._gate_decisions_export(),
                "gate_receipt": latest_gate,
                "trust_ladder": {
                    **self.trust_ladder.snapshot(),
                    "history": list(self.trust_ladder.history[-50:]),
                },
                "semantic_ratchet": {
                    "registry_head_sha256": self.semantic_registry.head_sha256,
                    "objects_tracked": len(self.semantic_registry.objects),
                    "crystallized_rules": list(self.semantic_registry.ratchet_history),
                },
                "public_keyring": keyring,
            }
            bundle_sha256 = sha256_canonical(body)
            return {**body, "bundle_sha256": bundle_sha256}

    def console_state(self) -> dict[str, Any]:
        """Unified Graft Cell Console snapshot for the local shop-floor UI and MCP Workbench."""
        from .telemetry import HardwareSnapshot

        # One chain check per poll, before the runtime lock (a HOLD needs that lock).
        chk = self.audit_check()
        receipts_bundle = self.get_audit_receipts(limit=25, audit_check=chk)
        try:
            self.refusal_rows.flush()
        except Exception:  # noqa: BLE001
            pass
        with self._lock:
            manifest = load_manifest(self.root / self.config.manifest_path)
            emb = manifest.get_embodiment(self.config.embodiment)
            rid = emb.name
            self.trust_ladder.get(rid)

            st = self.status(audit_check=chk)
            prof_path = self.root / self.config.hardware_profile_path
            prof = HardwareSnapshot.load(prof_path).to_dict() if prof_path.exists() else None
            rec_path = self.root / self.config.receipt_path
            latest_gate = GateReceipt.load(rec_path).to_dict() if rec_path.exists() else None
            sensors_list, stale_sensors = self._sensor_snapshot()
            trust_snap = self.trust_ladder.snapshot()
            active_trust = trust_snap["robots"].get(rid, {})

            policies_list = [
                {
                    "level": int(lvl),
                    "level_name": lvl.name,
                    "label": pol.label,
                    "motion_allowed": pol.motion_allowed,
                    "speed_scale": pol.speed_scale,
                    "force_scale": pol.force_scale,
                    "requires_hitl_approval": pol.requires_hitl_approval,
                    "runs_needed_to_graduate": pol.runs_needed_to_graduate,
                    "description": pol.description,
                }
                for lvl, pol in sorted(TRUST_POLICIES.items(), key=lambda kv: int(kv[0]))
            ]

            vault_configured = bool((os.environ.get("GRAFT_VAULT_API_KEY") or "").strip())
            vault_url = (os.environ.get("GRAFT_VAULT_URL") or "").strip() or "https://graftrobotics.ai/api/vault/receipts"

            return {
                "schema": "graft-cell-console-state/0.1",
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "organization": str(manifest.data.get("organization") or "Operator"),
                **st,
                "vault_status": {
                    "configured": vault_configured,
                    "mode": "opt_in_connected" if vault_configured else "offline_itar_safe",
                    "vault_url": vault_url if vault_configured else None,
                    "portal_url": "https://graftrobotics.ai/vault/?demo=1",
                },
                "rust_kernel": {
                    "active": rust_kernel_active(),
                    "version": graft_core_version(),
                },
                "envelope": {
                    "envelope_version": "0.2",
                    "embodiment": emb.name,
                    "hal_driver": emb.hal_driver,
                    "dof": emb.dof,
                    "workspace": {"min": list(emb.workspace.bmin), "max": list(emb.workspace.bmax)},
                    "exclusions": [
                        {"name": ex.name, "min": list(ex.bmin), "max": list(ex.bmax)}
                        for ex in emb.exclusions
                    ],
                    "max_tcp_velocity_mps": emb.max_tcp_velocity_mps,
                    "max_contact_force_n": emb.max_contact_force_n,
                    "min_bus_voltage_v": emb.min_bus_voltage_v,
                    "max_temp_c": emb.max_temp_c,
                    "max_joint_drift_rad": emb.max_joint_drift_rad,
                    "max_tcp_drift_mm": emb.max_tcp_drift_mm,
                    "allowed_tools": list(emb.allowed_tools),
                },
                "live_meshes": self._meshes_for_embodiment(emb),
                "sensors": sensors_list,
                "stale_sensors": stale_sensors,
                "hardware_profile": prof,
                "trust_ladder": {
                    "active_robot_id": rid,
                    "active": active_trust,
                    "head_sha256": trust_snap["head_sha256"],
                    "policies": policies_list,
                    "history": list(self.trust_ladder.history[-15:]),
                },
                "semantic_ratchet": self.get_ratchet_inbox(),
                "end_effectors": _extract_end_effectors_summary(manifest, emb),
                "recent_receipts": receipts_bundle["receipts"],
                "audit_chain": {
                    "valid": receipts_bundle["chain_valid"],
                    "record_count": receipts_bundle["record_count"],
                    "head_hash": receipts_bundle["head_hash"],
                    "error": receipts_bundle["error"],
                },
                "latest_gate_receipt": latest_gate,
                "hold_latch": {
                    "latched": self.estop_latched,
                    "reason": self.estop_reason,
                    "mode": self.mode,
                    "latch_kind": "software_boundary_latch",
                    "is_hardware_estop": False,
                    "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
                    "watchdog": self._watchdog_status(),
                },
                "live_servos": self.latest_servo_telemetry,
                "gripper": self.gripper_status(),
                "bob_arm": self.bob_arm_status(),
                "frozen_skills": self._discover_frozen_skills(),
                "active_frozen_skill": (
                    {"name": self.active_frozen_skill_name, "sha256": self.active_frozen_skill_hash}
                    if self.active_frozen_skill_hash
                    else None
                ),
                "camera": self.camera.status_snapshot(trigger_start=False, wait_s=0.0),
            }

    # --- Live Servo Bus Read, Safe Bounded Gripper Control, & LLM Chat Commands ---
    def _default_parallel_2f(self, emb: EmbodimentSpec) -> EndEffectorConfig:
        ee = emb.get_end_effector()
        if ee is not None:
            return ee
        return EndEffectorConfig(
            family="parallel_2f",
            name=f"{emb.name}_parallel_2f_jaw",
            driver=emb.hal_driver,
            max_payload_kg=0.35,
            max_accel_mps2=1.5,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=8.0,
            fail_safe_on_software_hold="maintain_grasp",
            stroke_mm=(0.0, 62.0),
            force_range_n=(1.5, 18.0),
        )

    def port_problem(self, port: Any) -> str | None:
        """None when ``port`` is empty or names the configured servo port; else the refusal text."""
        try:
            self.servo_bus.resolve_port(port)
        except PortNotConfigured as exc:
            return str(exc)
        return None

    @staticmethod
    def _servos_unhealthy(
        telemetry: dict[str, Any],
        *,
        require_all_healthy: bool = False,
    ) -> bool:
        return (
            not telemetry.get("connected")
            or (require_all_healthy and not telemetry.get("all_healthy"))
            or int(telemetry.get("online_servos", 0)) < len(BOB_STS3215_JOINTS)
            or float(telemetry.get("min_voltage_v", 0.0)) < BOB_LIVE_PREFLIGHT_MIN_V
            or float(telemetry.get("max_temp_c", 999.0)) >= BOB_LIVE_PREFLIGHT_MAX_TEMP_C
        )

    def _check_pre_parse_live_latch(
        self,
        *,
        active_rid: str,
        event_tag: str,
    ) -> tuple[bool, str | None, dict[str, Any] | None]:
        """Pre-parse Hard Receipt Latch verification when armed + live_hardware=True."""
        with self._lock:
            pre_armed = self.mode == "armed"
        if not pre_armed:
            return True, None, None
        pre_latch_ok, pre_latch_msg, _ = self.validate_latch()
        if pre_latch_ok:
            return True, None, None
        with self._lock:
            self._disarm_for_fault("HARD_RECEIPT_LATCH_INVALID")
        auto_dem = self._autodemote_if_l3(active_rid, reason=f"{event_tag}:{pre_latch_msg}")
        return False, f"HARD_RECEIPT_LATCH_INVALID (auto-disarmed): {pre_latch_msg}", auto_dem

    def _build_contact_resistance_summary(
        self,
        telemetry: dict[str, Any] | None,
    ) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
        """Compute read-only 0 PL/SIL contact-resistance & gripper-object heuristics from STS3215 telemetry."""
        with self._lock:
            cmd_joints = dict(self._last_commanded_joints_deg)
            cmd_grip_pct = self._last_commanded_gripper_pct

        live_by_id: dict[int, dict[str, Any]] = {}
        live_by_name: dict[str, dict[str, Any]] = {}
        if isinstance(telemetry, dict) and isinstance(telemetry.get("servos"), list):
            for row in telemetry["servos"]:
                if isinstance(row, dict):
                    if "id" in row:
                        live_by_id[int(row["id"])] = row
                    if "name" in row:
                        live_by_name[str(row["name"])] = row

        per_joint: dict[str, dict[str, Any]] = {}
        max_load_pct = 0.0
        max_load_joint: str | None = None
        resistance_joints: list[str] = []
        any_online = False

        for sid, jname, zero_steps in BOB_STS3215_JOINTS:
            row = live_by_id.get(sid) or live_by_name.get(jname)
            if row and row.get("online"):
                any_online = True
                raw_lp = row.get("load_pct")
                if _is_finite_float(raw_lp):
                    load_pct = round(abs(float(raw_lp)), 1)
                else:
                    load_pct = round(abs(float(row.get("load_ratio", 0.0))) * 100.0, 1)

                if load_pct > max_load_pct or max_load_joint is None:
                    max_load_pct = load_pct
                    max_load_joint = jname

                if _is_finite_float(row.get("position_rad")):
                    actual_deg = math.degrees(float(row["position_rad"]))
                else:
                    actual_deg = ((int(row.get("position_steps", zero_steps)) - zero_steps) / 4096.0) * 360.0

                if jname in cmd_joints and _is_finite_float(cmd_joints[jname]):
                    err_deg: float | None = round(abs(actual_deg - float(cmd_joints[jname])), 2)
                else:
                    err_deg = None

                res_flag = bool(
                    load_pct >= CONTACT_RESISTANCE_LOAD_THRESHOLD_PCT
                    or (
                        err_deg is not None
                        and err_deg >= CONTACT_RESISTANCE_FOLLOWING_ERR_DEG
                        and load_pct >= GRIPPER_OBJECT_LOAD_THRESHOLD_PCT
                    )
                )
                if res_flag:
                    resistance_joints.append(jname)
                per_joint[jname] = {
                    "load_pct": load_pct,
                    "following_error_deg": err_deg,
                    "resistance_detected": res_flag,
                }
            else:
                per_joint[jname] = {
                    "load_pct": 0.0,
                    "following_error_deg": None,
                    "resistance_detected": False,
                }

        connected = bool(isinstance(telemetry, dict) and telemetry.get("connected") and any_online)
        empty_stop = self.servo_bus.close_steps
        open_stop = self.servo_bus.open_steps
        grip_row = live_by_id.get(GRIPPER_SERVO_ID) or live_by_name.get("gripper")
        gripper_object_detected = False
        gripper_load_pct: float | None = None
        gripper_pos_steps: int | None = None

        if connected and grip_row and grip_row.get("online"):
            gripper_pos_steps = int(grip_row.get("position_steps", empty_stop))
            gripper_load_pct = per_joint["gripper"]["load_pct"]
            elevated_grip_load = gripper_load_pct >= GRIPPER_OBJECT_LOAD_THRESHOLD_PCT
            above_empty_stop = gripper_pos_steps > (empty_stop + GRIPPER_OBJECT_MIN_CLOSED_MARGIN_STEPS)
            if elevated_grip_load and above_empty_stop:
                if cmd_grip_pct is not None:
                    cmd_steps = self.servo_bus.pct_to_gripper_steps(cmd_grip_pct)
                    closing_blocked = (
                        cmd_grip_pct <= GRIPPER_OBJECT_CMD_CLOSED_MAX_PCT
                        or (
                            cmd_grip_pct <= 50.0
                            and gripper_pos_steps > (cmd_steps + GRIPPER_OBJECT_MIN_CLOSED_MARGIN_STEPS)
                        )
                    )
                    gripper_object_detected = bool(closing_blocked)
                else:
                    gripper_object_detected = gripper_pos_steps < (open_stop - GRIPPER_OBJECT_MIN_CLOSED_MARGIN_STEPS)

            if gripper_object_detected:
                per_joint["gripper"]["resistance_detected"] = True
                if "gripper" not in resistance_joints:
                    resistance_joints.append("gripper")

        following_errors = {jn: per_joint[jn]["following_error_deg"] for _, jn, _ in BOB_STS3215_JOINTS}
        finite_errs = [v for v in following_errors.values() if v is not None]

        summary: dict[str, Any] = {
            "connected": connected,
            "max_load_pct": round(max_load_pct, 1) if connected else 0.0,
            "max_load_joint": max_load_joint if connected else None,
            "load_threshold_pct": CONTACT_RESISTANCE_LOAD_THRESHOLD_PCT,
            "following_error_threshold_deg": CONTACT_RESISTANCE_FOLLOWING_ERR_DEG,
            "resistance_detected": bool(connected and (resistance_joints or gripper_object_detected)),
            "resistance_joints": resistance_joints if connected else [],
            "max_following_error_deg": max(finite_errs) if (connected and finite_errs) else None,
            "following_error_deg": following_errors,
            "gripper_object_detected": gripper_object_detected,
            "gripper_load_pct": gripper_load_pct,
            "gripper_position_steps": gripper_pos_steps,
            "gripper_empty_stop_steps": empty_stop,
            "is_hardware_estop": False,
            "safety_notice": CONTACT_RESISTANCE_SAFETY_NOTICE,
        }
        return summary, per_joint

    def read_live_servos(
        self,
        *,
        port: str | None = None,
        save_baseline: bool = False,
    ) -> dict[str, Any]:
        """Thread-safe, strictly read-only STS3215 servo read across IDs 1..6.

        A ``port`` other than the configured one is refused before anything is read or recorded
        (``code: PORT_NOT_CONFIGURED``). ``save_baseline`` is for in-process callers only; the
        HTTP baseline is ``POST /v1/snapshot``.
        """
        port_problem = self.port_problem(port)
        if port_problem is not None:
            return {
                "ok": False,
                "connected": False,
                "port": self.servo_bus.default_port,
                "error": port_problem,
                "code": PORT_NOT_CONFIGURED,
                "servos": [],
                "snapshot_updated": False,
            }
        manifest = load_manifest(self.root / self.config.manifest_path)
        emb = manifest.get_embodiment(self.config.embodiment)

        res = self.servo_bus.read_all_servos(
            port=port,
            min_voltage_v=emb.min_bus_voltage_v,
            max_temp_c=emb.max_temp_c,
        )
        contact_resistance, per_joint_cr = self._build_contact_resistance_summary(res)
        enriched_servos: list[dict[str, Any]] = []
        for s in res.get("servos") or []:
            jinfo = per_joint_cr.get(str(s.get("name", "")), {})
            enriched_servos.append(
                {
                    **s,
                    "following_error_deg": jinfo.get("following_error_deg"),
                    "resistance_detected": bool(jinfo.get("resistance_detected", False)),
                }
            )
        res_out = {**res, "servos": enriched_servos, "contact_resistance": contact_resistance}

        snapshot_updated = False
        auto_dem: dict[str, Any] | None = None
        with self._lock:
            self.latest_servo_telemetry = res_out
            if res_out.get("gripper_position_pct") is not None:
                self.simulated_gripper_pct = float(res_out["gripper_position_pct"])
            # Update simulated joint angles from live readback when online
            if res_out.get("connected") and enriched_servos:
                for s in enriched_servos:
                    if s.get("online") and s.get("name") in self.simulated_arm_joints_deg:
                        self.simulated_arm_joints_deg[s["name"]] = round(math.degrees(float(s.get("position_rad", 0.0))), 1)
            # Fail-closed L3 -> L1 auto-demotion on servo voltage sag, temp spike, or offline servo
            if self._servos_unhealthy(res_out):
                auto_dem = self._autodemote_if_l3(
                    emb.name,
                    reason=(
                        f"servo_health_fault: online={res_out.get('online_servos', 0)}/6, "
                        f"min_V={res_out.get('min_voltage_v', 0.0)}V, max_T={res_out.get('max_temp_c', 0.0)}C"
                    ),
                )
            if save_baseline and res_out["connected"]:
                snap = self.servo_bus.to_hardware_snapshot(emb.name, res_out)
                snap.save(self.root / self.config.hardware_profile_path)
                snapshot_updated = True
                append_audit_record(
                    self.root / self.config.audit_path,
                    event="servos.snapshot",
                    decision="ALLOW",
                    details={
                        "port": res_out["port"],
                        "online_servos": res_out["online_servos"],
                        "min_voltage_v": res_out["min_voltage_v"],
                        "max_temp_c": res_out["max_temp_c"],
                    },
                )
            else:
                append_audit_record(
                    self.root / self.config.audit_path,
                    event="servos.read",
                    decision="ALLOW" if res_out["connected"] else "DENY",
                    details={
                        "port": res_out["port"],
                        "connected": res_out["connected"],
                        "online_servos": res_out["online_servos"],
                        "min_voltage_v": res_out["min_voltage_v"],
                        "max_temp_c": res_out["max_temp_c"],
                        "max_load_pct": contact_resistance["max_load_pct"],
                        "resistance_detected": contact_resistance["resistance_detected"],
                        "error": res_out.get("error"),
                        "auto_demoted": auto_dem is not None,
                    },
                )

        return {
            **res_out,
            "embodiment": emb.name,
            "snapshot_updated": snapshot_updated,
            "min_bus_voltage_limit_v": emb.min_bus_voltage_v,
            "max_temp_limit_c": emb.max_temp_c,
            "auto_demoted": auto_dem is not None,
            "auto_demote": auto_dem,
        }

    def gripper_status(self) -> dict[str, Any]:
        with self._lock:
            rid = self._active_robot_id()
            trust_rec = self.trust_ladder.get(rid)
            lvl = int(trust_rec.level)
            caps = BOB_TRUST_CAPS.get(lvl, BOB_TRUST_CAPS[0])
            eff_speed_cap = caps["speed_cap_pct"] if lvl >= 1 else GRIPPER_MAX_SPEED_PCT
            return {
                "servo_id": GRIPPER_SERVO_ID,
                "position_pct": round(self.simulated_gripper_pct, 1),
                "calibrated_close_steps": self.servo_bus.close_steps,
                "calibrated_open_steps": self.servo_bus.open_steps,
                "speed_cap_pct": eff_speed_cap,
                "torque_cap_pct": GRIPPER_TORQUE_CAP_PCT,
                "trust_level": lvl,
                "trust_level_name": trust_rec.level.name,
                "hardware_eligible": (lvl >= int(TrustLevel.L1_ATOMIC_ASSIST) and not self.estop_latched),
                "hold_latched": self.estop_latched,
                "last_command": self.last_gripper_command,
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

    def bob_arm_status(self) -> dict[str, Any]:
        """Current Bob (SO-ARM101) arm state, safe named poses, joint limits, and trust speed/torque caps."""
        with self._lock:
            rid = self._active_robot_id()
            trust_rec = self.trust_ladder.get(rid)
            lvl = int(trust_rec.level)
            caps = BOB_TRUST_CAPS.get(lvl, BOB_TRUST_CAPS[0])
            joints_view: list[dict[str, Any]] = []
            live_map: dict[int, dict[str, Any]] = {}
            if self.latest_servo_telemetry and isinstance(self.latest_servo_telemetry.get("servos"), list):
                for s in self.latest_servo_telemetry["servos"]:
                    live_map[int(s.get("id", 0))] = s
            contact_resistance, per_joint_cr = self._build_contact_resistance_summary(self.latest_servo_telemetry)
            for sid, jname, zero_steps in BOB_STS3215_JOINTS:
                live = live_map.get(sid)
                lo_deg, hi_deg = BOB_JOINT_LIMITS_DEG[jname]
                jcr = per_joint_cr.get(jname, {})
                if live and live.get("online"):
                    pos_steps = int(live.get("position_steps", zero_steps))
                    pos_deg = round(math.degrees(float(live.get("position_rad", 0.0))), 1)
                    volt = float(live.get("voltage_v", 0.0))
                    temp = float(live.get("temp_c", 0.0))
                    status = str(live.get("status", "OK"))
                    online = True
                else:
                    if sid == GRIPPER_SERVO_ID:
                        pos_steps = self.servo_bus.pct_to_gripper_steps(self.simulated_gripper_pct)
                        pos_deg = round(((pos_steps - zero_steps) / 4096.0) * 360.0, 1)
                    else:
                        pos_deg = round(float(self.simulated_arm_joints_deg.get(jname, 0.0)), 1)
                        pos_steps, _ = self.servo_bus.joint_deg_to_steps(jname, pos_deg)
                    volt = 0.0
                    temp = 0.0
                    status = "SIM"
                    online = False
                joints_view.append(
                    {
                        "id": sid,
                        "name": jname,
                        "online": online,
                        "status": status,
                        "position_deg": pos_deg,
                        "position_steps": pos_steps,
                        "limit_deg": [lo_deg, hi_deg],
                        "voltage_v": volt,
                        "temp_c": temp,
                        "load_pct": jcr.get("load_pct", 0.0),
                        "following_error_deg": jcr.get("following_error_deg"),
                        "resistance_detected": bool(jcr.get("resistance_detected", False)),
                    }
                )
            cur_joint_map = {str(row["name"]): float(row["position_deg"]) for row in joints_view}
            pose_report = bob_named_pose_report()
            surface_m, surface_problem = self._bob_base_to_surface()
            return {
                "embodiment": rid,
                "active_pose": self.simulated_arm_pose,
                "joints": joints_view,
                # 0.10.0: the one arm model, the named-pose check (typed vs FK) and the surface.
                "arm_model": {
                    **bob_arm_model.model_facts(),
                    "ik_limits_deg": {k: list(v) for k, v in bob_ik_limits_deg().items()},
                    "ik_limits_frame": BOB_IK_SAFE_LIMITS_FRAME,
                    "ik_reach_tolerance_m": BOB_IK_REACH_TOLERANCE_M,
                },
                "named_pose_check": {
                    "tolerance_m": bob_arm_model.NAMED_POSE_TOLERANCE_M,
                    "typed_points_disagree": sorted(k for k, v in pose_report.items() if v["typed_disagrees"]),
                    "poses": pose_report,
                },
                "surface": bob_surface_facts(surface_m, surface_problem),
                "physical_bench_pose": self._bob_physical_bench_pose(cur_joint_map),
                "contact_resistance": contact_resistance,
                "named_poses": {
                    k: {
                        "name": k,
                        "label": v["label"],
                        "description": v["description"],
                        # 0.10.0: the FK point of the pose's joints (what the gate checks).
                        "tcp_xyz_m": list(bob_named_pose_xyz_m(k)),
                        "typed_tcp_xyz_m": list(v["tcp_xyz_m"]),
                        "typed_disagrees": pose_report[k]["typed_disagrees"],
                        "joints_deg": dict(v["joints_deg"]),
                        "gripper_pct": v["gripper_pct"],
                    }
                    for k, v in BOB_NAMED_POSES.items()
                },
                "trust_level": lvl,
                "trust_level_name": trust_rec.level.name,
                "speed_cap_pct": caps["speed_cap_pct"],
                "torque_cap_pct": caps["torque_cap_pct"],
                "hardware_eligible": (lvl >= int(TrustLevel.L1_ATOMIC_ASSIST) and not self.estop_latched),
                "hold_latched": self.estop_latched,
                "frozen_skill_hash": self.active_frozen_skill_hash,
                "frozen_skill_name": self.active_frozen_skill_name,
                "last_move": self.last_arm_move,
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

    def _bob_base_to_surface(self, manifest: Any = None) -> tuple[float | None, str | None]:
        """``kinematics.base_to_surface_m`` from ROBOT.md: (value, None), (None, None) when not
        declared, or (None, problem) when declared but not a number in [0, 2] m."""
        if manifest is None:
            try:
                manifest = load_manifest(self.root / self.config.manifest_path)
            except Exception:  # noqa: BLE001 - no manifest: nothing declared
                return None, None
        return base_to_surface_from_manifest(manifest, self.config.embodiment)

    @staticmethod
    def _bob_fk_xyz_m(joints_deg: dict[str, float]) -> tuple[float, float, float]:
        """Bob's tool point for gate joint degrees: the one arm model (SO-101 URDF, arm_model.py)."""
        return bob_arm_model.fk_gate_xyz_m(joints_deg)

    @staticmethod
    def _bob_physical_bench_pose(joints_deg: dict[str, float]) -> dict[str, float]:
        """Physical SO-ARM101 bench-frame pose (0 PL/SIL read-only telemetry), from the same model
        as every check (arm_model.bench_pose). ``left_mm`` is +y; which way + pan turns is
        arm_model.BOB_PAN_SIGN (not yet measured on Bob)."""
        return bob_arm_model.bench_pose(joints_deg)

    @staticmethod
    def _bob_ik_joints_deg(xyz_m: tuple[float, float, float]) -> dict[str, float]:
        """SO-ARM101 inverse kinematics on the one arm model (arm_model.ik_gate).

        Steepest approach first, inside the IK safe ranges in gate degrees (including the
        wrist_flex +23.5 deg ceiling). For a point it cannot reach it returns the closest clamped
        joints; the caller compares their FK with the target (the 5 mm IK_UNREACHABLE rule).
        """
        res = bob_arm_model.ik_gate(xyz_m, bob_ik_limits_deg())
        clamped: dict[str, float] = {}
        for jn, val in res.joints_deg.items():
            lo, hi = BOB_JOINT_LIMITS_DEG[jn]
            clamped[jn] = round(max(lo, min(hi, float(val))), 2)
        return clamped

    def move_bob(
        self,
        *,
        pose: str | None = None,
        joints_deg: dict[str, Any] | list[Any] | None = None,
        xyz_m: list[Any] | tuple[Any, ...] | None = None,
        gripper_pct: Any = None,
        speed_pct: Any = None,
        force_n: Any = 6.0,
        live_hardware: bool = False,
        confirm_hardware_estop: bool = False,
        skill_hash: str | None = None,
        port: str | None = None,
        authorization: Any = None,
        preview_only: bool = False,
        _sequence: dict[str, Any] | None = None,
        zone_id: str | None = None,
        actor_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Safe bounded Bob (SO-ARM101) arm execution with Envelope 0.2, 6/6 servo pre-flight, and L1/L2/L3 caps.

        ``_sequence`` is gate-internal (``bob.sequence``): ``{"preview_from": xyz or None}`` for a
        dry-run step (the swept path starts at the previous step's target), or ``{"run": run,
        "index": i}`` for a live step under the sequence's one approval, which the step loop
        checked and the first step's dispatch spends.

        Live hardware needs `authorization`: a signed RCAN AUTHORIZE for the pending `bob.move` plan
        with these exact arguments (`POST /v1/plan/dry-run` with `kind: "bob.move"`).
        `confirm_hardware_estop` is ignored; the bound E-stop attestation replaces it.
        `preview_only` runs every check up to dispatch and changes no state (used by dry-run).
        """
        audit_path = self.root / self.config.audit_path
        active_rid = self._active_robot_id()
        if preview_only:
            live_hardware = False
        # A request may name only the configured servo port (dry run, preview and live alike).
        port_problem = self.port_problem(port)
        if port_problem is not None:
            return 400, deny_body(PORT_NOT_CONFIGURED, port_problem.split(": ", 1)[-1])

        # Pre-parse Hard Receipt Latch verification when armed + live_hardware=True so even
        # YAML-corrupting ROBOT.md tampering cleanly auto-disarms and fails closed!
        if live_hardware:
            pre_ok, pre_reason, auto_dem = self._check_pre_parse_live_latch(
                active_rid=active_rid, event_tag="hard_latch_invalid_live_move"
            )
            if not pre_ok and pre_reason is not None:
                cur_trust = self.trust_ladder.get(active_rid)
                cur_caps = BOB_TRUST_CAPS.get(int(cur_trust.level), BOB_TRUST_CAPS[0])
                rec = append_audit_record(
                    audit_path,
                    event="bob.move",
                    decision="DENY",
                    details={
                        "pose": pose,
                        "trust_level": cur_trust.level.name,
                        "live_hardware": True,
                        "auto_demoted": auto_dem is not None,
                        "reason": pre_reason[:240],
                    },
                )
                return 200, {
                    "detail": None,
                    "decision": "DENY",
                    "allowed": False,
                    "mode": "blocked",
                    "pose": pose,
                    "joints_deg": None,
                    "target_xyz_m": None,
                    "margin_m": None,
                    "speed_cap_pct": cur_caps["speed_cap_pct"],
                    "effective_speed_pct": 0.0,
                    "torque_cap_pct": cur_caps["torque_cap_pct"],
                    "trust_level": int(cur_trust.level),
                    "trust_level_name": cur_trust.level.name,
                    "executed_on_hardware": False,
                    "readback": None,
                    "auto_demoted": auto_dem is not None,
                    "auto_demote": auto_dem,
                    "reason": pre_reason,
                    "next_step_hint": "Workspace changed or gate receipt is missing/invalid/expired; re-run POST /v1/check then POST /v1/arm.",
                    "audit_hash": rec["hash"],
                    "is_hardware_estop": False,
                    "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
                }

        manifest = load_manifest(self.root / self.config.manifest_path)
        emb = manifest.get_embodiment(self.config.embodiment)
        trust_rec = self.trust_ladder.get(emb.name)
        trust_lvl = int(trust_rec.level)
        trust_name = trust_rec.level.name
        caps = BOB_TRUST_CAPS.get(trust_lvl, BOB_TRUST_CAPS[0])
        speed_cap_pct = caps["speed_cap_pct"]
        torque_cap_pct = caps["torque_cap_pct"]

        def _err_resp(
            http_code: int,
            *,
            reason: str,
            hint: str,
            resolved_pose: str | None = None,
            resolved_joints: dict[str, float] | None = None,
            resolved_xyz: list[float] | None = None,
            margin_m: float | None = None,
            auto_dem: dict[str, Any] | None = None,
            code: str | None = None,
        ) -> tuple[int, dict[str, Any]]:
            rec = append_audit_record(
                audit_path,
                event="bob.move",
                decision="DENY",
                details={
                    "pose": resolved_pose,
                    "target_xyz_m": resolved_xyz,
                    "trust_level": trust_name,
                    "live_hardware": bool(live_hardware),
                    "margin_m": margin_m,
                    "auto_demoted": auto_dem is not None,
                    "reason": reason[:240],
                    **({"code": code} if code else {}),
                },
            )
            if live_hardware and not preview_only and not str(code or "").startswith("HITL_"):
                # HITL refusals already wrote their gate-decision record in the verifier.
                self.hitl.record_refusal(
                    "plan.execute",
                    code or reason.split(":", 1)[0].strip() or "LIVE_MOVE_REFUSED",
                    reason,
                    authorization,
                    extra={"plan_kind": "bob.move"},
                )
            cur_trust = self.trust_ladder.get(emb.name)
            return http_code, {
                "detail": reason if http_code >= 400 else None,
                **({"code": code} if code else {}),
                "decision": "DENY",
                "allowed": False,
                "mode": "blocked",
                "pose": resolved_pose,
                "joints_deg": resolved_joints,
                "target_xyz_m": resolved_xyz,
                "margin_m": margin_m,
                "speed_cap_pct": speed_cap_pct,
                "effective_speed_pct": 0.0,
                "torque_cap_pct": torque_cap_pct,
                "trust_level": int(cur_trust.level),
                "trust_level_name": cur_trust.level.name,
                "executed_on_hardware": False,
                "readback": None,
                "auto_demoted": auto_dem is not None,
                "auto_demote": auto_dem,
                "reason": reason,
                "next_step_hint": hint,
                "audit_hash": rec["hash"],
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

        # 1) Validate numeric inputs (fail-closed on NaN/Inf/bool)
        if not _is_finite_float(force_n) or float(force_n) < 0.0:
            return _err_resp(
                422,
                reason=f"NON_FINITE_FORCE: force_n={force_n!r} must be a non-negative finite number",
                hint="Pass a finite non-negative force_n within ROBOT.md max_contact_force_n.",
            )
        req_force_n = float(force_n)

        if speed_pct is not None:
            if not _is_finite_float(speed_pct) or float(speed_pct) <= 0.0 or float(speed_pct) > 100.0:
                return _err_resp(
                    422,
                    reason=f"INVALID_SPEED_PCT: speed_pct={speed_pct!r} must be a finite number in (0, 100]",
                    hint="Provide speed_pct in (0, 100]; Trust Ladder caps it automatically (L1<=30%, L2<=60%).",
                )
            requested_speed_pct = float(speed_pct)
        else:
            requested_speed_pct = float(speed_cap_pct if speed_cap_pct > 0 else 30)

        resolved_gripper_pct: float | None = None
        if gripper_pct is not None:
            if not _is_finite_float(gripper_pct) or float(gripper_pct) < 0.0 or float(gripper_pct) > 100.0:
                return _err_resp(
                    422,
                    reason=f"INVALID_GRIPPER_PCT: gripper_pct={gripper_pct!r} must be finite in [0, 100]",
                    hint="Provide gripper_pct in [0, 100].",
                )
            resolved_gripper_pct = round(float(gripper_pct), 1)

        # 2) Resolve target pose / joints_deg / xyz_m
        ik_fk_xyz: tuple[float, float, float] | None = None
        ik_miss_m = 0.0
        resolved_pose: str | None = None
        resolved_joints: dict[str, float] = dict(self.simulated_arm_joints_deg)
        resolved_xyz_tuple: tuple[float, float, float] | None = None
        pose_fk_xyz: tuple[float, float, float] | None = None
        typed_xyz: tuple[float, float, float] | None = None
        target_mismatch: str | None = None

        if pose is not None and str(pose).strip():
            pkey = str(pose).strip().lower().replace("-", "_").replace(" ", "_")
            if pkey not in BOB_NAMED_POSES:
                return _err_resp(
                    422,
                    reason=f"UNKNOWN_POSE: pose='{pose}' must be one of {sorted(BOB_NAMED_POSES.keys())}",
                    hint="Use one of the safe named poses: home, ready, inspect_mat, or retract.",
                )
            spec = BOB_NAMED_POSES[pkey]
            resolved_pose = pkey
            resolved_joints = dict(spec["joints_deg"])
            # The point the pose's joints reach (FK), never the typed tcp_xyz_m.
            resolved_xyz_tuple = bob_named_pose_xyz_m(pkey)
            pose_fk_xyz = resolved_xyz_tuple
            if resolved_gripper_pct is None and "gripper_pct" in spec:
                resolved_gripper_pct = float(spec["gripper_pct"])

        if joints_deg is not None:
            def _check_joint_bounds(jn: str, val: Any, *, err_label: str | None = None) -> tuple[int, dict[str, Any]] | None:
                if not _is_finite_float(val):
                    return _err_resp(422, reason=f"NON_FINITE_JOINT: {err_label or jn}={val!r}", hint="Pass finite degrees.")
                lo, hi = BOB_JOINT_LIMITS_DEG[jn]
                if float(val) < lo or float(val) > hi:
                    return _err_resp(
                        422,
                        reason=f"JOINT_LIMIT_EXCEEDED: {jn}={val} deg outside physical bounds [{lo}, {hi}] deg",
                        hint=f"Keep {jn} within [{lo}, {hi}] deg.",
                    )
                return None

            arm_names = [jn for sid, jn, _ in BOB_STS3215_JOINTS if sid != GRIPPER_SERVO_ID]
            if isinstance(joints_deg, list):
                if len(joints_deg) not in (5, 6):
                    return _err_resp(
                        422,
                        reason=f"INVALID_JOINTS_LIST: expected 5 or 6 joint angles, got {len(joints_deg)}",
                        hint="Pass a dict of joint names or a 5/6-element list of finite angles in degrees.",
                    )
                for idx, val in enumerate(joints_deg[:5]):
                    jn = arm_names[idx]
                    bad = _check_joint_bounds(jn, val, err_label=f"index {idx}")
                    if bad is not None:
                        return bad
                    resolved_joints[jn] = round(float(val), 2)
                if len(joints_deg) == 6 and resolved_gripper_pct is None and not _is_finite_float(joints_deg[5]):
                    return _err_resp(422, reason="NON_FINITE_GRIPPER_ANGLE", hint="Pass finite gripper value.")
            elif isinstance(joints_deg, dict):
                for jn, val in joints_deg.items():
                    if jn == "gripper_pct":
                        if not _is_finite_float(val) or float(val) < 0.0 or float(val) > 100.0:
                            return _err_resp(422, reason=f"INVALID_GRIPPER_PCT: {val!r}", hint="Use [0, 100].")
                        resolved_gripper_pct = round(float(val), 1)
                        continue
                    if jn not in BOB_JOINT_LIMITS_DEG:
                        return _err_resp(
                            422,
                            reason=f"UNKNOWN_JOINT: '{jn}' is not a Bob SO-ARM101 joint",
                            hint=f"Valid joints: {list(BOB_JOINT_LIMITS_DEG.keys())}",
                        )
                    bad = _check_joint_bounds(jn, val)
                    if bad is not None:
                        return bad
                    if jn != "gripper":
                        resolved_joints[jn] = round(float(val), 2)
            else:
                return _err_resp(422, reason="INVALID_JOINTS_TYPE: joints_deg must be dict or list", hint="Pass dict or list.")
            if resolved_xyz_tuple is None:
                resolved_xyz_tuple = self._bob_fk_xyz_m(resolved_joints)

        if xyz_m is not None:
            if not isinstance(xyz_m, (list, tuple)) or len(xyz_m) != 3 or not all(_is_finite_float(v) for v in xyz_m):
                return _err_resp(
                    422,
                    reason=f"INVALID_XYZ_M: xyz_m={xyz_m!r} must be a 3-element finite [x, y, z] list in meters",
                    hint="Provide finite [x, y, z] coordinates in meters inside Bob's workspace.",
                )
            resolved_xyz_tuple = (float(xyz_m[0]), float(xyz_m[1]), float(xyz_m[2]))
            typed_xyz = resolved_xyz_tuple
            if joints_deg is None and resolved_pose is None:
                resolved_joints = self._bob_ik_joints_deg(resolved_xyz_tuple)
                # The IK returns its closest joints even for a point Bob cannot reach. Where those
                # joints actually put the gripper (their FK) is what moves, so that is what the
                # checks below and the card describe; a miss over 5 mm is refused.
                ik_requested_xyz = resolved_xyz_tuple
                ik_fk_xyz = self._bob_fk_xyz_m(resolved_joints)
                ik_miss_m = math.dist(ik_fk_xyz, ik_requested_xyz)

        if joints_deg is not None or resolved_pose is not None:
            # The joints come from the pose and/or joints_deg (never from the IK): they are what
            # moves, so their FK point is the one every check below sees. A named pose or an
            # xyz_m sent with them must name that same point (within 5 mm), or the move is
            # refused before any check passes (TARGET_MISMATCH, below the HOLD checks).
            sent_fk_xyz = self._bob_fk_xyz_m(resolved_joints)
            for label, named in (
                (f"pose '{resolved_pose}'", pose_fk_xyz if joints_deg is not None else None),
                ("xyz_m", typed_xyz),
            ):
                if named is not None and target_mismatch is None:
                    off_m = math.dist(named, sent_fk_xyz)
                    if off_m > BOB_TARGET_MATCH_TOLERANCE_M:
                        target_mismatch = (
                            f"TARGET_MISMATCH: {label} names {[round(v, 4) for v in named]}, but the joints "
                            f"that would be sent put the tool at {[round(v, 4) for v in sent_fk_xyz]}, "
                            f"{off_m * 1000:.1f} mm away (at most {BOB_TARGET_MATCH_TOLERANCE_M * 1000:.0f} mm)."
                        )
            resolved_xyz_tuple = sent_fk_xyz

        if resolved_xyz_tuple is None:
            # Default to home if nothing was specified
            resolved_pose = "home"
            resolved_joints = dict(BOB_NAMED_POSES["home"]["joints_deg"])
            resolved_xyz_tuple = bob_named_pose_xyz_m("home")

        resolved_xyz_list = [round(v, 4) for v in resolved_xyz_tuple]

        # 3) Software HOLD latch & configured graft-watchdog check (blocks BOTH sim & live)
        if self.estop_latched:
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"software_hold_blocked_move:{self.estop_reason or 'hold'}")
            return _err_resp(
                200,
                reason=f"SOFTWARE_HOLD_LATCHED: Bob arm motion blocked while Software HOLD is engaged ({self.estop_reason or 'hold'}).",
                hint="Release Software HOLD (`POST /v1/release` with commission tier) before commanding Bob.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=0.0,
                auto_dem=auto_dem,
            )

        wd_blocked, wd_reason, _ = self._watchdog_blocks_motion()
        if wd_blocked:
            with self._lock:
                if self.mode == "armed":
                    self._disarm_for_fault(bob_sequence.code_of(wd_reason))
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"watchdog_tripped_blocked_move:{wd_reason}")
            return _err_resp(
                200,
                reason=f"{wd_reason}: Bob arm motion blocked while graft-watchdog is TRIPPED/unavailable.",
                hint="Restore supervisor heartbeat and clear graft-watchdog (`POST /clear` / `POST /v1/release`) before commanding Bob.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=0.0,
                auto_dem=auto_dem,
            )

        # 3b) Envelope 0.3 SensorFabric hard-gate & ZoneLease keep-out enforcement (fail-closed)
        fg_ok, fg_code, fg_reason, _ = self.evaluate_local_fabric_and_zone_gates(
            actor_id=actor_id or emb.name,
            zone_id=zone_id,
        )
        if not fg_ok:
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"local_gate_denied:{fg_code}")
            return _err_resp(
                200,
                reason=f"{fg_code}: {fg_reason}",
                hint="Resolve active SensorFabric hard-gate violations or acquire the required ZoneLease before commanding Bob.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=0.0,
                auto_dem=auto_dem,
                code=fg_code,
            )

        if target_mismatch is not None:
            return _err_resp(
                200,
                reason=target_mismatch,
                hint="Send one target: a named pose, joints_deg, or xyz_m. With more than one they must name the same point.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=None,
                code="TARGET_MISMATCH",
            )

        # 4) Rust graft-core Envelope 0.2 keep-in / keep-out / continuous swept-path / force / velocity check at EVERY trust level (L0-L3)!
        eff_speed_pct = (
            min(requested_speed_pct, float(speed_cap_pct))
            if speed_cap_pct > 0
            else min(requested_speed_pct, 30.0)
        )
        eff_vel_mps = round(emb.max_tcp_velocity_mps * (eff_speed_pct / 100.0), 4)
        # Resolve the manifest's declared arm motion tool (supports both Graft 'arm.move_bounded'
        # and OpenCastor / RCAN 3.0 'arm.move_to' / 'arm.home' manifests while remaining default-deny
        # when a manifest explicitly lists only non-motion tools).
        bob_tool_name = "arm.move_bounded"
        if emb.allowed_tools:
            candidates = (
                ("arm.home", "arm.move_bounded", "arm.move_to", "arm.move", "arm.move_joints", "arm.set_pose")
                if resolved_pose == "home"
                else ("arm.move_bounded", "arm.move_to", "arm.move", "arm.move_joints", "arm.set_pose", "arm.home")
            )
            for cand in candidates:
                if cand in emb.allowed_tools:
                    bob_tool_name = cand
                    break
        allowed, h_margin, eval_reason = emb.evaluate_point(
            resolved_xyz_tuple,
            force_n=req_force_n,
            velocity_mps=eff_vel_mps,
            tool_name=bob_tool_name,
        )
        margin_m = round(float(h_margin), 4) if math.isfinite(float(h_margin)) else -999.0
        if allowed and ik_fk_xyz is not None:
            requested_list = resolved_xyz_list
            if ik_miss_m > BOB_IK_REACH_TOLERANCE_M:
                return _err_resp(
                    200,
                    reason=(
                        f"IK_UNREACHABLE: Bob cannot reach {requested_list}; the closest his joints get is "
                        f"{[round(v, 4) for v in ik_fk_xyz]}, {ik_miss_m * 1000:.1f} mm away "
                        f"(at most {BOB_IK_REACH_TOLERANCE_M * 1000:.0f} mm)."
                    ),
                    hint="Choose a point Bob can reach (closer to or farther from his base, higher or lower), or a named pose.",
                    resolved_pose=resolved_pose,
                    resolved_joints=resolved_joints,
                    resolved_xyz=requested_list,
                    margin_m=margin_m,
                    code="IK_UNREACHABLE",
                )
            # The envelope again, at the point the commanded joints reach.
            resolved_xyz_tuple = ik_fk_xyz
            resolved_xyz_list = [round(v, 4) for v in resolved_xyz_tuple]
            allowed, h_margin, eval_reason = emb.evaluate_point(
                resolved_xyz_tuple,
                force_n=req_force_n,
                velocity_mps=eff_vel_mps,
                tool_name=bob_tool_name,
            )
            margin_m = round(float(h_margin), 4) if math.isfinite(float(h_margin)) else -999.0
        if not allowed:
            auto_dem = self._autodemote_if_l3(
                emb.name,
                reason=f"boundary_fault_envelope_deny: target={resolved_xyz_list} ({eval_reason})",
            )
            return _err_resp(
                200,
                reason=f"ENVELOPE_0_2_DENY (h={margin_m}m): {eval_reason}",
                hint="Target violates Bob's Envelope 0.2 keep-in/keep-out bounds (e.g. table_surface_keepout Z <= 0.00m). Choose a safe interior coordinate or named pose.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                auto_dem=auto_dem,
            )

        # 0.10.0: a declared base_to_surface_m (signed ROBOT.md kinematics) puts the surface at
        # z = -base_to_surface_m; no tool point may go below it. Not declared: as before.
        surface_m, surface_problem = self._bob_base_to_surface(manifest)
        if surface_problem is not None:
            return _err_resp(
                200,
                reason=f"BASE_TO_SURFACE_INVALID: {surface_problem}",
                hint="Fix kinematics.base_to_surface_m in ROBOT.md (metres, or leave it out) and sign it again.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                code="BASE_TO_SURFACE_INVALID",
            )
        if surface_m is not None and resolved_xyz_tuple[2] < -surface_m:
            # A boundary fault like an envelope refusal: an L3 robot drops to L1 the same way.
            auto_dem = self._autodemote_if_l3(
                emb.name,
                reason=f"boundary_fault_below_surface: target={resolved_xyz_list} (surface z={-surface_m:.4f})",
            )
            return _err_resp(
                200,
                reason=(
                    f"BELOW_SURFACE: the tool point {resolved_xyz_list} is "
                    f"{(-surface_m - resolved_xyz_tuple[2]) * 1000:.1f} mm below the surface "
                    f"(base_to_surface_m {surface_m} in ROBOT.md puts it at z = {-surface_m:.4f})."
                ),
                hint="Choose a point above the surface.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                auto_dem=auto_dem,
                code="BELOW_SURFACE",
            )

        with self._lock:
            prev_bob_pose = self._last_bob_pose
        if preview_only and _sequence is not None and "preview_from" in _sequence:
            prev_bob_pose = _sequence["preview_from"]
        swept_waypoints: list[tuple[float, float, float]] = (
            [prev_bob_pose, resolved_xyz_tuple] if prev_bob_pose is not None else [resolved_xyz_tuple]
        )
        swept_allowed, swept_margin, swept_violator, swept_checked, swept_kernel = check_swept_path_fast(
            swept_waypoints,
            emb.workspace.bmin,
            emb.workspace.bmax,
            [(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
            samples_per_segment=16,
        )
        swept_margin_r = round(float(swept_margin), 4) if math.isfinite(float(swept_margin)) else -999.0
        if not swept_allowed:
            prev_list = [round(v, 4) for v in prev_bob_pose] if prev_bob_pose is not None else None
            swept_reason = (
                f"ENVELOPE_0_2_SWEPT_PATH_DENY (h={swept_margin_r}m, kernel={swept_kernel}): "
                f"continuous swept path from {prev_list} to {resolved_xyz_list} intersects '{swept_violator}'"
            )
            auto_dem = self._autodemote_if_l3(
                emb.name,
                reason=f"boundary_fault_swept_path_deny: target={resolved_xyz_list} ({swept_violator})",
            )
            return _err_resp(
                200,
                reason=swept_reason,
                hint="Motion chord between current pose and target intersects a keep-out or workspace boundary. Route around the barrier with intermediate safe waypoints.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=swept_margin_r,
                auto_dem=auto_dem,
            )
        if math.isfinite(float(swept_margin)):
            margin_m = round(min(float(margin_m), float(swept_margin)), 4)

        want_live = bool(live_hardware)

        if preview_only:
            return 200, {
                "decision": "ALLOW",
                "allowed": True,
                "mode": "preview",
                "pose": resolved_pose or "custom",
                "joints_deg": resolved_joints,
                "gripper_pct": resolved_gripper_pct,
                "target_xyz_m": resolved_xyz_list,
                "margin_m": margin_m,
                "swept_path_checked": prev_bob_pose is not None,
                "swept_kernel": swept_kernel,
                "speed_cap_pct": speed_cap_pct,
                "effective_speed_pct": round(eff_speed_pct, 1),
                "torque_cap_pct": torque_cap_pct,
                "trust_level": trust_lvl,
                "trust_level_name": trust_name,
                "executed_on_hardware": False,
                "reason": f"PREVIEW_ALLOW: Envelope 0.2 passed (h={margin_m}m); nothing was moved or changed.",
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

        # 5) Simulation-only path (when live_hardware=False)
        if not want_live:
            with self._lock:
                self.simulated_arm_joints_deg = dict(resolved_joints)
                self.simulated_arm_pose = resolved_pose or "custom"
                self._last_bob_pose = resolved_xyz_tuple
                if resolved_gripper_pct is not None:
                    self.simulated_gripper_pct = resolved_gripper_pct
            reason = (
                f"SIM_ALLOW: Bob simulated move to {resolved_pose or resolved_xyz_list} passed Rust graft-core "
                f"Envelope 0.2 (h={margin_m}m, zero hardware writes)."
            )
            rec = append_audit_record(
                audit_path,
                event="bob.move",
                decision="ALLOW",
                details={
                    "mode": "sim",
                    "pose": resolved_pose,
                    "target_xyz_m": resolved_xyz_list,
                    "joints_deg": resolved_joints,
                    "margin_m": margin_m,
                    "swept_path_checked": prev_bob_pose is not None,
                    "swept_checked_points": swept_checked,
                    "swept_kernel": swept_kernel,
                    "trust_level": trust_name,
                    "executed_on_hardware": False,
                },
            )
            with self._lock:
                self.last_arm_move = {
                    "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "mode": "sim",
                    "pose": resolved_pose or "custom",
                    "target_xyz_m": resolved_xyz_list,
                    "executed_on_hardware": False,
                    "audit_hash": rec["hash"],
                }
            return 200, {
                "decision": "ALLOW",
                "allowed": True,
                "mode": "sim",
                "pose": resolved_pose or "custom",
                "joints_deg": resolved_joints,
                "gripper_pct": resolved_gripper_pct,
                "target_xyz_m": resolved_xyz_list,
                "margin_m": margin_m,
                "swept_path_checked": prev_bob_pose is not None,
                "swept_kernel": swept_kernel,
                "speed_cap_pct": speed_cap_pct,
                "effective_speed_pct": round(eff_speed_pct, 1),
                "torque_cap_pct": torque_cap_pct,
                "trust_level": trust_lvl,
                "trust_level_name": trust_name,
                "executed_on_hardware": False,
                "readback": None,
                "auto_demoted": False,
                "auto_demote": None,
                "reason": reason,
                "next_step_hint": "Live motion: promote to L1+, arm with a signed approval, dry-run this move, and send the approver's AUTHORIZE with `live_hardware=true`.",
                "audit_hash": rec["hash"],
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

        # 6) Live hardware guards: L0 refuses live writes with DENY!
        if trust_lvl < int(TrustLevel.L1_ATOMIC_ASSIST):
            return _err_resp(
                200,
                reason=(
                    f"L0_OBSERVE_LIVE_REFUSED: Bob is in {trust_name} (motion_allowed=false). "
                    "Live STS3215 arm actuation is hard-refused with zero serial writes."
                ),
                hint="Promote Trust Ladder to L1_ATOMIC_ASSIST (30% speed) with a signed approval and passing 6/6 servo health.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
            )

        # 6b) HARD RECEIPT LATCH: live hardware actuation requires armed mode AND live receipt/fingerprint verification!
        with self._lock:
            is_armed = self.mode == "armed"
            current_mode = self.mode
        if not is_armed:
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"hard_latch_disarmed_live_move:mode={current_mode}")
            return _err_resp(
                200,
                reason=(
                    f"HARD_RECEIPT_LATCH_DISARMED: live Bob hardware actuation requires armed mode "
                    f"(current mode='{current_mode}'). Run POST /v1/check then POST /v1/arm first."
                ),
                hint="Run POST /v1/check to emit a fresh signed gate_receipt.json, then POST /v1/arm before live motion.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                auto_dem=auto_dem,
            )
        latch_ok, latch_msg, _ = self.validate_latch()
        if not latch_ok:
            with self._lock:
                self._disarm_for_fault("HARD_RECEIPT_LATCH_INVALID")
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"hard_latch_invalid_live_move:{latch_msg}")
            return _err_resp(
                200,
                reason=f"HARD_RECEIPT_LATCH_INVALID (auto-disarmed): {latch_msg}",
                hint="Workspace changed or gate receipt is missing/invalid/expired; re-run POST /v1/check then POST /v1/arm.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                auto_dem=auto_dem,
            )

        seq_run = _sequence.get("run") if _sequence is not None else None
        seq_index = int(_sequence.get("index", 0)) if _sequence is not None else 0
        running_seq = self._sequence_run
        if seq_run is None and running_seq is not None and running_seq.running:
            # One approved sequence at a time, and no other live move in the middle of it.
            return _err_resp(
                200,
                reason=f"{bob_sequence.CODE_RUNNING}: a bob.sequence is running; wait for it to finish or press HOLD",
                hint="Read GET /v1/activity; send this move again when the sequence is done.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                code=bob_sequence.CODE_RUNNING,
            )

        # Human second factor: a signed RCAN AUTHORIZE bound to exactly this move. The old
        # `confirm_hardware_estop` boolean is ignored; the bound E-stop attestation replaces it.
        try:
            move_plan = canonical_bob_move(
                pose=pose,
                joints_deg=joints_deg,
                xyz_m=xyz_m,
                gripper_pct=gripper_pct,
                speed_pct=speed_pct,
                force_n=force_n,
                skill_hash=skill_hash,
                port=port,
            )
            move_bytes = canonical_bytes(move_plan)
            approval = None
            lease_ticket = None
            if seq_run is None and (authorization is None or authorization == {}):
                # Full auto: inside an active lease a move that is one step of the leased frozen
                # skill needs no per-move signature. The lease checks the motion, not the label.
                lease_ticket = self.full_auto.lease_ticket(
                    skill_hash, action="plan.execute", motion=(PLAN_KIND_BOB_MOVE, move_plan["args"])
                )
            if lease_ticket is None and seq_run is None:
                approval = self.hitl.check_plan(authorization, plan_kind=PLAN_KIND_BOB_MOVE, plan_bytes=move_bytes)
        except (HitlDenied, ValueError) as exc:
            h_code = exc.code if isinstance(exc, HitlDenied) else CODE_PLAN_MISMATCH
            h_reason = exc.reason if isinstance(exc, HitlDenied) else str(exc)
            return _err_resp(
                200,
                reason=f"{h_code}: {h_reason}",
                hint=(
                    "Dry-run this exact move (POST /v1/plan/dry-run with kind 'bob.move'), have a pinned "
                    "approver sign the PENDING_AUTH on their phone, and send the AUTHORIZE as `authorization`."
                ),
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                code=h_code,
            )

        # L3_AUTONOMOUS_FROZEN requires a matching frozen YAML skill hash verified against skills/*.yaml on disk!
        if trust_lvl == int(TrustLevel.L3_AUTONOMOUS_FROZEN):
            raw_req = str(skill_hash or "").strip().lower()
            norm_req = raw_req[7:] if raw_req.startswith("sha256:") else raw_req
            valid_hashes: set[str] = set()
            for s in self._discover_frozen_skills():
                h = s["sha256"].lower()
                valid_hashes.add(h)
                if h.startswith("sha256:"):
                    valid_hashes.add(h[7:])
            if not raw_req or (raw_req not in valid_hashes and norm_req not in valid_hashes):
                return _err_resp(
                    200,
                    reason=(
                        "L3_FROZEN_SKILL_REQUIRED: at L3_AUTONOMOUS_FROZEN, live execution requires a matching "
                        "frozen YAML skill hash (`skill_hash`) verified against skills/*.yaml on disk."
                    ),
                    hint="Supply the active on-disk frozen skill_hash or demote to L1/L2 for supervised interactive moves.",
                    resolved_pose=resolved_pose,
                    resolved_joints=resolved_joints,
                    resolved_xyz=resolved_xyz_list,
                    margin_m=margin_m,
                )

        # 7) 6/6 STS3215 Servo Voltage & Temp Pre-Flight (>= 10.5 V, < 60.0 C)
        preflight = self.servo_bus.read_all_servos(
            port=port,
            min_voltage_v=BOB_LIVE_PREFLIGHT_MIN_V,
            max_temp_c=BOB_LIVE_PREFLIGHT_MAX_TEMP_C,
        )
        with self._lock:
            self.latest_servo_telemetry = preflight

        if self._servos_unhealthy(preflight):
            auto_dem = self._autodemote_if_l3(
                emb.name,
                reason=(
                    f"bus_preflight_fault: online={preflight.get('online_servos', 0)}/6, "
                    f"min_V={preflight.get('min_voltage_v', 0.0)}V, max_T={preflight.get('max_temp_c', 0.0)}C"
                ),
            )
            return _err_resp(
                200,
                reason=(
                    f"BUS_PREFLIGHT_FAILED: live Bob arm move refused (online={preflight.get('online_servos', 0)}/6, "
                    f"min_V={preflight.get('min_voltage_v', 0.0)}V [req>={BOB_LIVE_PREFLIGHT_MIN_V}V], "
                    f"max_T={preflight.get('max_temp_c', 0.0)}C [req<{BOB_LIVE_PREFLIGHT_MAX_TEMP_C}C], "
                    f"error={preflight.get('error')})."
                ),
                hint="Verify 12V servo supply (>=10.5V), cool servos (<60C), and confirm all 6 STS3215 servos are online.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                auto_dem=auto_dem,
            )

        # 8) Dispatch smooth, speed/torque-clamped STS3215 Goal Position writes under thread-safe bus lock
        capped_speed_pct = int(round(min(requested_speed_pct, float(speed_cap_pct))))
        target_speed_steps_s = min(
            caps["max_speed_steps_s"],
            max(60, int(round(caps["max_speed_steps_s"] * (capped_speed_pct / max(1.0, float(speed_cap_pct)))))),
        )
        try:
            if seq_run is not None:
                dispatch_ctx: Any = self._sequence_dispatch(
                    seq_run, seq_index, {"plan_kind": PLAN_KIND_BOB_MOVE, "args": move_plan["args"]}
                )
            elif approval is not None:
                dispatch_ctx = self.hitl.dispatch(approval)
            else:
                dispatch_ctx = self.full_auto.dispatch(
                    lease_ticket, {"plan_kind": PLAN_KIND_BOB_MOVE, "plan_hash": plan_hash_of(move_bytes)}
                )
            with dispatch_ctx:
                hw_res = self.servo_bus.write_arm_goal_positions(
                    joints_deg=resolved_joints,
                    gripper_pct=resolved_gripper_pct,
                    speed_cap_pct=capped_speed_pct,
                    torque_cap_pct=torque_cap_pct,
                    speed_steps_s=target_speed_steps_s,
                    torque_limit_raw=caps["torque_limit_raw"],
                    port=port,
                )
        except HitlDenied as exc:
            return _err_resp(
                200,
                reason=f"{exc.code}: {exc.reason}",
                hint="Ask the approver for a fresh AUTHORIZE for a new dry-run of this move.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
                code=exc.code,
            )
        except Exception as exc:
            return _err_resp(
                503,
                reason=f"HARDWARE_WRITE_ERROR: {type(exc).__name__}: {exc}",
                hint="Check /dev/ttyACM0 connection and 12V servo power, then retry.",
                resolved_pose=resolved_pose,
                resolved_joints=resolved_joints,
                resolved_xyz=resolved_xyz_list,
                margin_m=margin_m,
            )

        with self._lock:
            self.simulated_arm_joints_deg = dict(resolved_joints)
            self._last_commanded_joints_deg.update({k: float(v) for k, v in resolved_joints.items()})
            self.simulated_arm_pose = resolved_pose or "custom"
            self._last_bob_pose = resolved_xyz_tuple
            if resolved_gripper_pct is not None:
                self.simulated_gripper_pct = resolved_gripper_pct
                self._last_commanded_gripper_pct = resolved_gripper_pct
                g_steps = self.servo_bus.pct_to_gripper_steps(resolved_gripper_pct)
                self._last_commanded_joints_deg["gripper"] = round(
                    ((g_steps - BOB_JOINT_ZERO_STEPS["gripper"]) / 4096.0) * 360.0, 2
                )
            if isinstance(hw_res.get("readback_servos"), list) and self.latest_servo_telemetry is not None:
                self.latest_servo_telemetry["servos"] = hw_res["readback_servos"]

        if seq_run is not None:
            auth_info = {
                **_authority_details(seq_run.approval, None, seq_run.plan_hash),
                "plan_kind": bob_sequence.PLAN_KIND_SEQUENCE,
                "sequence_step": seq_index,
                "sequence_step_name": str(seq_run.plan["steps"][seq_index].get("name") or ""),
            }
        else:
            auth_info = _authority_details(approval, lease_ticket, plan_hash_of(move_bytes))
        reason = (
            f"LIVE_ARM_EXECUTED: Bob moved to {resolved_pose or resolved_xyz_list} at {trust_name} "
            f"(speed<={capped_speed_pct}% [{hw_res['speed_steps_s']} steps/s], torque<={torque_cap_pct}%, "
            f"Envelope 0.2 margin h={margin_m}m)."
        )
        rec = append_audit_record(
            audit_path,
            event="bob.move",
            decision="ALLOW",
            details={
                "mode": "live_hardware",
                "pose": resolved_pose or "custom",
                "target_xyz_m": resolved_xyz_list,
                "joints_deg": resolved_joints,
                "gripper_pct": resolved_gripper_pct,
                "margin_m": margin_m,
                "speed_cap_pct": speed_cap_pct,
                "effective_speed_pct": capped_speed_pct,
                "speed_steps_s": hw_res["speed_steps_s"],
                "torque_cap_pct": torque_cap_pct,
                "torque_limit_raw": hw_res["torque_limit_raw"],
                "trust_level": trust_name,
                "skill_hash": skill_hash,
                "executed_on_hardware": True,
                **auth_info,
            },
        )
        if seq_run is None:
            # A step of a bob.sequence is not a run of its own: the whole sequence is one.
            self.record_gate_run(
                "execute_receipt",
                {
                    "audit_hash": rec["hash"],
                    "plan_kind": "bob.move",
                    "plan_hash": auth_info["plan_hash"],
                    "authority": auth_info["authority"],
                },
            )
        with self._lock:
            self.last_arm_move = {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "mode": "live_hardware",
                "pose": resolved_pose or "custom",
                "target_xyz_m": resolved_xyz_list,
                "speed_cap_pct": speed_cap_pct,
                "effective_speed_pct": capped_speed_pct,
                "executed_on_hardware": True,
                "audit_hash": rec["hash"],
            }

        return 200, {
            "decision": "ALLOW",
            "allowed": True,
            "mode": "live_hardware",
            "pose": resolved_pose or "custom",
            "joints_deg": resolved_joints,
            "gripper_pct": resolved_gripper_pct,
            "target_xyz_m": resolved_xyz_list,
            "margin_m": margin_m,
            "speed_cap_pct": speed_cap_pct,
            "effective_speed_pct": capped_speed_pct,
            "speed_steps_s": hw_res["speed_steps_s"],
            "torque_cap_pct": torque_cap_pct,
            "torque_limit_raw": hw_res["torque_limit_raw"],
            "trust_level": trust_lvl,
            "trust_level_name": trust_name,
            "executed_on_hardware": True,
            "commanded_joints": hw_res["commanded_joints"],
            "readback": hw_res["readback_servos"],
            "auto_demoted": False,
            "auto_demote": None,
            "reason": reason,
            "next_step_hint": "Keep physical hardwired 12V power kill switch / ISO 13850 stop within reach during live motion.",
            "audit_hash": rec["hash"],
            "is_hardware_estop": False,
            "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
        }

    def command_gripper(
        self,
        *,
        action: str = "set",
        position_pct: Any = None,
        live_hardware: bool = False,
        confirm_hardware_estop: bool = False,
        force_n: Any = 6.0,
        material: str = "hdpe_shop_tote",
        mass_kg: Any = 0.10,
        port: str | None = None,
        authorization: Any = None,
        preview_only: bool = False,
        skill_hash: str | None = None,
        zone_id: str | None = None,
        actor_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Safe, bounded manual gripper control with fail-closed validation, Hand HAL, and L1 guard.

        Live hardware needs `authorization`: a signed RCAN AUTHORIZE for the pending
        `gripper.command` plan with these exact arguments. `confirm_hardware_estop` is ignored.
        `preview_only` runs the checks up to dispatch and changes no state.
        """
        audit_path = self.root / self.config.audit_path
        active_rid = self._active_robot_id()
        if preview_only:
            live_hardware = False
        # A request may name only the configured servo port (dry run, preview and live alike).
        port_problem = self.port_problem(port)
        if port_problem is not None:
            return 400, deny_body(PORT_NOT_CONFIGURED, port_problem.split(": ", 1)[-1])

        def _grip_resp(
            http_code: int,
            *,
            decision: str = "DENY",
            allowed: bool = False,
            act_val: str,
            req_pct: Any = None,
            pos_pct: float | None = None,
            t_steps: int | None = None,
            j_width: float | None = None,
            mode_val: str = "blocked",
            exec_hw: bool = False,
            servo_id: int | None = None,
            speed_cap: int = GRIPPER_MAX_SPEED_PCT,
            trust_rec_override: Any = None,
            hw_eligible: bool = False,
            readback_val: Any = None,
            hand_hal_val: Any = None,
            reason: str,
            hint: str,
            audit_details: dict[str, Any],
            include_auto_dem: bool = False,
            auto_dem: dict[str, Any] | None = None,
            code: str | None = None,
        ) -> tuple[int, dict[str, Any]]:
            rec = append_audit_record(
                audit_path,
                event="gripper.command",
                decision=decision,
                details={**audit_details, **({"code": code} if code else {})},
            )
            if (
                decision != "ALLOW"
                and live_hardware
                and not preview_only
                and not str(code or "").startswith("HITL_")
            ):
                self.hitl.record_refusal(
                    "plan.execute",
                    code or reason.split(":", 1)[0].strip() or "LIVE_GRIPPER_REFUSED",
                    reason,
                    authorization,
                    extra={"plan_kind": "gripper.command"},
                )
            tr = trust_rec_override if trust_rec_override is not None else self.trust_ladder.get(active_rid)
            body: dict[str, Any] = {
                "decision": decision,
                "allowed": allowed,
                "action": act_val,
                "requested_position_pct": req_pct,
                "position_pct": round(self.simulated_gripper_pct, 1) if pos_pct is None else pos_pct,
                "target_steps": t_steps,
                "jaw_width_mm": j_width,
                "mode": mode_val,
                "executed_on_hardware": exec_hw,
                "servo_id": servo_id,
                "speed_cap_pct": speed_cap,
                "torque_cap_pct": GRIPPER_TORQUE_CAP_PCT,
                "trust_level": int(tr.level),
                "trust_level_name": tr.level.name,
                "hardware_eligible": hw_eligible,
                "readback": readback_val,
                "hand_hal": hand_hal_val,
                "reason": reason,
                "next_step_hint": hint,
                "audit_hash": rec["hash"],
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }
            if http_code >= 400:
                body["detail"] = reason
            if code:
                body["code"] = code
            if include_auto_dem:
                body["auto_demoted"] = auto_dem is not None
                body["auto_demote"] = auto_dem
            return http_code, body

        # Pre-parse Hard Receipt Latch verification when armed + live_hardware=True so even
        # YAML-corrupting ROBOT.md tampering cleanly auto-disarms and fails closed!
        if live_hardware:
            pre_ok, pre_reason, auto_dem = self._check_pre_parse_live_latch(
                active_rid=active_rid, event_tag="hard_latch_invalid_live_gripper"
            )
            if not pre_ok and pre_reason is not None:
                cur_trust = self.trust_ladder.get(active_rid)
                return _grip_resp(
                    200,
                    act_val=str(action or "set"),
                    req_pct=position_pct,
                    trust_rec_override=cur_trust,
                    hw_eligible=int(cur_trust.level) >= int(TrustLevel.L1_ATOMIC_ASSIST),
                    reason=pre_reason,
                    hint="Workspace changed or gate receipt is missing/invalid/expired; re-run POST /v1/check then POST /v1/arm.",
                    audit_details={
                        "mode": "blocked",
                        "action": str(action or "set"),
                        "trust_level": cur_trust.level.name,
                        "auto_demoted": auto_dem is not None,
                        "reason": pre_reason,
                    },
                    include_auto_dem=True,
                    auto_dem=auto_dem,
                )

        manifest = load_manifest(self.root / self.config.manifest_path)
        emb = manifest.get_embodiment(self.config.embodiment)
        ee_cfg = self._default_parallel_2f(emb)
        trust_rec = self.trust_ladder.get(emb.name)
        trust_lvl = int(trust_rec.level)
        trust_name = trust_rec.level.name

        act = str(action or "").strip().lower()
        if act not in ("open", "close", "set"):
            reason = f"INVALID_GRIPPER_ACTION: action='{action}' must be 'open', 'close', or 'set'"
            return _grip_resp(
                422,
                act_val=act,
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Use action in {'open', 'close', 'set'} with finite position_pct in [0, 100].",
                audit_details={"action": str(action), "reason": reason},
            )

        # Resolve target position_pct strictly (fail-closed on NaN/Inf/bool/out-of-range)
        raw_pct = position_pct
        if raw_pct is None:
            raw_pct = 100.0 if act == "open" else (0.0 if act == "close" else None)

        if not _is_finite_float(raw_pct) or float(raw_pct) < 0.0 or float(raw_pct) > 100.0:
            reason = f"NON_FINITE_OR_OUT_OF_RANGE: position_pct={raw_pct!r} must be a finite number in [0, 100]"
            return _grip_resp(
                422,
                act_val=act,
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Provide finite position_pct in [0, 100].",
                audit_details={"action": act, "position_pct": repr(raw_pct), "reason": reason},
            )

        if not _is_finite_float(force_n) or not _is_finite_float(mass_kg):
            reason = f"NON_FINITE_INPUT: force_n={force_n!r}, mass_kg={mass_kg!r} must be finite IEEE-754 numbers"
            return _grip_resp(
                422,
                act_val=act,
                req_pct=round(float(raw_pct), 1),
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Provide finite force_n and mass_kg values.",
                audit_details={"action": act, "reason": reason},
            )

        pct = round(float(raw_pct), 1)
        lo_s, hi_s = ee_cfg.stroke_mm
        jaw_width_mm = round(lo_s + (pct / 100.0) * (hi_s - lo_s), 2)
        target_steps = self.servo_bus.pct_to_gripper_steps(pct)

        # 1) Check Software HOLD latch & configured graft-watchdog (fail-closed)
        if self.estop_latched:
            reason = (
                f"SOFTWARE_HOLD_LATCHED: gripper motion blocked while Software HOLD is engaged "
                f"({self.estop_reason or 'hold'}); maintain_grasp active."
            )
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Release Software HOLD (`POST /v1/release` with commission tier) before commanding gripper.",
                audit_details={"action": act, "position_pct": pct, "reason": reason},
            )

        wd_blocked, wd_reason, _ = self._watchdog_blocks_motion()
        if wd_blocked:
            with self._lock:
                if self.mode == "armed":
                    self._disarm_for_fault(bob_sequence.code_of(wd_reason))
            reason = (
                f"{wd_reason}: gripper motion blocked while graft-watchdog is TRIPPED/unavailable; "
                f"maintain_grasp active."
            )
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Restore supervisor heartbeat and clear graft-watchdog (`POST /clear` / `POST /v1/release`) before commanding gripper.",
                audit_details={"action": act, "position_pct": pct, "reason": reason},
            )

        # 1b) Envelope 0.3 SensorFabric hard-gate & ZoneLease keep-out enforcement (fail-closed)
        fg_ok, fg_code, fg_reason, _ = self.evaluate_local_fabric_and_zone_gates(
            actor_id=actor_id or emb.name,
            zone_id=zone_id,
        )
        if not fg_ok:
            reason = f"{fg_code}: {fg_reason}"
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                reason=reason,
                hint="Resolve active SensorFabric hard-gate violations or acquire the required ZoneLease before commanding gripper.",
                audit_details={"action": act, "position_pct": pct, "reason": reason},
                code=fg_code,
            )

        # 2) Evaluate mechanics.py parallel_2f Universal Hand HAL
        grasp_intent = GraspIntent(
            part_id="bob_manual_gripper_cmd",
            material=str(material or "hdpe_shop_tote"),
            mass_kg=float(mass_kg),
            grasp_width_mm=jaw_width_mm,
            commanded_force_n=float(force_n),
        )
        hal_verdict = evaluate_grasp_intent(ee_cfg, grasp_intent)
        hal_dict = hal_verdict.to_dict()
        if not hal_verdict.allowed:
            reason = f"HAND_HAL_DENY ({ee_cfg.family}): {'; '.join(hal_verdict.reasons)}"
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                hand_hal_val=hal_dict,
                reason=reason,
                hint=hal_verdict.recovery_hint,
                audit_details={
                    "action": act,
                    "position_pct": pct,
                    "jaw_width_mm": jaw_width_mm,
                    "force_n": float(force_n),
                    "hand_hal_sha256": hal_verdict.verdict_sha256,
                    "reason": reason,
                },
            )

        if preview_only:
            return 200, {
                "decision": "ALLOW",
                "allowed": True,
                "mode": "preview",
                "action": act,
                "position_pct": pct,
                "target_steps": target_steps,
                "jaw_width_mm": jaw_width_mm,
                "trust_level": trust_lvl,
                "trust_level_name": trust_name,
                "hand_hal": hal_dict,
                "executed_on_hardware": False,
                "reason": f"PREVIEW_ALLOW: Hand HAL passed for {pct:.1f}%; nothing was moved or changed.",
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }

        # 3) Trust Ladder & Hardware E-Stop Gate
        want_live = bool(live_hardware)

        # Case A: L0_OBSERVE or sim-only requested -> safe simulation, zero hardware writes!
        if (not want_live) or (trust_lvl < int(TrustLevel.L1_ATOMIC_ASSIST)):
            with self._lock:
                self.simulated_gripper_pct = pct
            if want_live and trust_lvl < int(TrustLevel.L1_ATOMIC_ASSIST):
                decision = "DENY"
                allowed_flag = False
                reason = (
                    f"L0_OBSERVE_SIM_ONLY: Bob is at {trust_name} (motion_allowed=false). "
                    f"Live hardware write DENIED; simulated jaw preview updated to {pct:.1f}% "
                    f"({jaw_width_mm:.1f}mm, {target_steps} steps) with ZERO hardware writes."
                )
                hint = (
                    "To enable live Servo ID 6 motion: promote Trust Ladder to L1_ATOMIC_ASSIST (30% speed) "
                    "with passing 6/6 servo health and a signed approval, then send the approver's AUTHORIZE for this command."
                )
            else:
                decision = "ALLOW"
                allowed_flag = True
                reason = (
                    f"SIM_ALLOW: simulated parallel_2f jaw set to {pct:.1f}% "
                    f"({jaw_width_mm:.1f}mm, target={target_steps} steps, Hand HAL SF={hal_verdict.safety_factor})."
                )
                hint = (
                    "Running safely in simulation. Live Servo ID 6 needs L1_ATOMIC_ASSIST, armed motors and "
                    "a signed AUTHORIZE for this exact command (live_hardware=true, authorization)."
                )

            code, payload = _grip_resp(
                200,
                decision=decision,
                allowed=allowed_flag,
                act_val=act,
                req_pct=pct,
                pos_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                mode_val="sim",
                trust_rec_override=trust_rec,
                hw_eligible=trust_lvl >= int(TrustLevel.L1_ATOMIC_ASSIST),
                hand_hal_val=hal_dict,
                reason=reason,
                hint=hint,
                audit_details={
                    "mode": "sim",
                    "action": act,
                    "position_pct": pct,
                    "target_steps": target_steps,
                    "jaw_width_mm": jaw_width_mm,
                    "live_hardware_requested": want_live,
                    "executed_on_hardware": False,
                    "trust_level": trust_name,
                    "hand_hal_sha256": hal_verdict.verdict_sha256,
                },
            )
            with self._lock:
                self.last_gripper_command = {
                    "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "mode": "sim",
                    "action": act,
                    "position_pct": pct,
                    "executed_on_hardware": False,
                    "audit_hash": payload["audit_hash"],
                }
            return code, payload

        # Case B0: HARD RECEIPT LATCH - live hardware actuation requires armed mode + valid live latch!
        with self._lock:
            is_armed = self.mode == "armed"
            current_mode = self.mode
        if not is_armed:
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"hard_latch_disarmed_live_gripper:mode={current_mode}")
            reason = (
                f"HARD_RECEIPT_LATCH_DISARMED: live Servo ID 6 actuation requires armed mode "
                f"(current mode='{current_mode}'). Run POST /v1/check then POST /v1/arm first."
            )
            cur_trust = self.trust_ladder.get(emb.name)
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=cur_trust,
                hw_eligible=int(cur_trust.level) >= int(TrustLevel.L1_ATOMIC_ASSIST),
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Run POST /v1/check to emit a fresh signed gate_receipt.json, then POST /v1/arm before live gripper motion.",
                audit_details={
                    "mode": "blocked",
                    "action": act,
                    "position_pct": pct,
                    "trust_level": trust_name,
                    "auto_demoted": auto_dem is not None,
                    "reason": reason,
                },
                include_auto_dem=True,
                auto_dem=auto_dem,
            )
        latch_ok, latch_msg, _ = self.validate_latch()
        if not latch_ok:
            with self._lock:
                self._disarm_for_fault("HARD_RECEIPT_LATCH_INVALID")
            auto_dem = self._autodemote_if_l3(emb.name, reason=f"hard_latch_invalid_live_gripper:{latch_msg}")
            reason = f"HARD_RECEIPT_LATCH_INVALID (auto-disarmed): {latch_msg}"
            cur_trust = self.trust_ladder.get(emb.name)
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=cur_trust,
                hw_eligible=int(cur_trust.level) >= int(TrustLevel.L1_ATOMIC_ASSIST),
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Workspace changed or gate receipt is missing/invalid/expired; re-run POST /v1/check then POST /v1/arm.",
                audit_details={
                    "mode": "blocked",
                    "action": act,
                    "position_pct": pct,
                    "trust_level": trust_name,
                    "auto_demoted": auto_dem is not None,
                    "reason": reason,
                },
                include_auto_dem=True,
                auto_dem=auto_dem,
            )

        running_seq = self._sequence_run
        if running_seq is not None and running_seq.running:
            # No gripper command in the middle of an approved bob.sequence (it may hold a piece).
            reason = f"{bob_sequence.CODE_RUNNING}: a bob.sequence is running; wait for it to finish or press HOLD"
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                hw_eligible=True,
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Read GET /v1/activity; send this command again when the sequence is done.",
                audit_details={
                    "mode": "blocked",
                    "action": act,
                    "position_pct": pct,
                    "trust_level": trust_name,
                    "reason": reason,
                },
                code=bob_sequence.CODE_RUNNING,
            )

        # Case B: human second factor. A signed RCAN AUTHORIZE bound to exactly this command;
        # `confirm_hardware_estop` is ignored (the bound E-stop attestation replaces it).
        try:
            grip_plan = canonical_gripper_command(
                action=action,
                position_pct=position_pct,
                force_n=force_n,
                material=material,
                mass_kg=mass_kg,
                port=port,
            )
            grip_bytes = canonical_bytes(grip_plan)
            approval = None
            lease_ticket = None
            if authorization is None or authorization == {}:
                lease_ticket = self.full_auto.lease_ticket(
                    skill_hash, action="plan.execute", motion=(PLAN_KIND_GRIPPER, grip_plan["args"])
                )
            if lease_ticket is None:
                approval = self.hitl.check_plan(authorization, plan_kind=PLAN_KIND_GRIPPER, plan_bytes=grip_bytes)
        except (HitlDenied, ValueError) as exc:
            h_code = exc.code if isinstance(exc, HitlDenied) else CODE_PLAN_MISMATCH
            h_reason = exc.reason if isinstance(exc, HitlDenied) else str(exc)
            reason = f"{h_code}: {h_reason}"
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                hw_eligible=True,
                hand_hal_val=hal_dict,
                reason=reason,
                hint=(
                    "Dry-run this exact command (POST /v1/plan/dry-run with kind 'gripper.command'), have a "
                    "pinned approver sign it on their phone, and send the AUTHORIZE as `authorization`."
                ),
                audit_details={
                    "mode": "blocked",
                    "action": act,
                    "position_pct": pct,
                    "trust_level": trust_name,
                    "reason": reason,
                },
                code=h_code,
            )

        # Case C: L1+ live hardware with an accepted AUTHORIZE -> Pre-flight ALL 6 servos first!
        preflight = self.servo_bus.read_all_servos(
            port=port,
            min_voltage_v=BOB_LIVE_PREFLIGHT_MIN_V,
            max_temp_c=BOB_LIVE_PREFLIGHT_MAX_TEMP_C,
        )
        with self._lock:
            self.latest_servo_telemetry = preflight

        if self._servos_unhealthy(preflight, require_all_healthy=True):
            auto_dem = self._autodemote_if_l3(
                emb.name,
                reason=(
                    f"gripper_preflight_fault: online={preflight['online_servos']}/6, "
                    f"min_V={preflight['min_voltage_v']}V, max_T={preflight['max_temp_c']}C"
                ),
            )
            reason = (
                f"BUS_PREFLIGHT_FAILED: live gripper write refused (online={preflight['online_servos']}/"
                f"{preflight['expected_servos']}, min_V={preflight['min_voltage_v']}V [req>={BOB_LIVE_PREFLIGHT_MIN_V}V], "
                f"max_T={preflight['max_temp_c']}C [req<{BOB_LIVE_PREFLIGHT_MAX_TEMP_C}C], error={preflight.get('error')})."
            )
            cur_trust = self.trust_ladder.get(emb.name)
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                servo_id=GRIPPER_SERVO_ID,
                speed_cap=BOB_TRUST_CAPS.get(int(cur_trust.level), BOB_TRUST_CAPS[1])["speed_cap_pct"] or GRIPPER_MAX_SPEED_PCT,
                trust_rec_override=cur_trust,
                hw_eligible=int(cur_trust.level) >= int(TrustLevel.L1_ATOMIC_ASSIST),
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Verify 12V servo power supply (>=10.5V), cool servos (<60C), and confirm all 6 STS3215 servos are online.",
                audit_details={
                    "mode": "blocked",
                    "action": act,
                    "position_pct": pct,
                    "trust_level": trust_name,
                    "preflight_online": preflight["online_servos"],
                    "preflight_min_v": preflight["min_voltage_v"],
                    "preflight_max_t": preflight["max_temp_c"],
                    "auto_demoted": auto_dem is not None,
                    "reason": reason,
                },
                include_auto_dem=True,
                auto_dem=auto_dem,
            )

        # Execute slow, torque-capped, strictly clamped STS3215 write to ONLY Servo ID 6
        caps = BOB_TRUST_CAPS.get(trust_lvl, BOB_TRUST_CAPS[1])
        eff_grip_speed_cap = caps["speed_cap_pct"]
        eff_grip_steps_s = GRIPPER_DEFAULT_SPEED_STEPS_S if trust_lvl == 1 else min(GRIPPER_MAX_SPEED_STEPS_S, 500)
        try:
            with (
                self.hitl.dispatch(approval)
                if approval is not None
                else self.full_auto.dispatch(
                    lease_ticket, {"plan_kind": PLAN_KIND_GRIPPER, "plan_hash": plan_hash_of(grip_bytes)}
                )
            ):
                hw_res = self.servo_bus.write_gripper_goal_position(
                    target_steps=target_steps,
                    port=port,
                    speed_steps_s=eff_grip_steps_s,
                    torque_limit=GRIPPER_TORQUE_LIMIT_RAW,
                )
        except HitlDenied as exc:
            reason = f"{exc.code}: {exc.reason}"
            return _grip_resp(
                200,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                trust_rec_override=trust_rec,
                hw_eligible=True,
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Ask the approver for a fresh AUTHORIZE for a new dry-run of this command.",
                audit_details={"mode": "blocked", "action": act, "position_pct": pct, "reason": reason},
                code=exc.code,
            )
        except Exception as exc:
            reason = f"HARDWARE_WRITE_ERROR: {type(exc).__name__}: {exc}"
            return _grip_resp(
                503,
                act_val=act,
                req_pct=pct,
                t_steps=target_steps,
                j_width=jaw_width_mm,
                servo_id=GRIPPER_SERVO_ID,
                speed_cap=eff_grip_speed_cap,
                trust_rec_override=trust_rec,
                hw_eligible=True,
                hand_hal_val=hal_dict,
                reason=reason,
                hint="Check /dev/ttyACM0 connection and retry.",
                audit_details={"action": act, "target_steps": target_steps, "reason": reason},
            )

        readback = hw_res["readback"]
        actual_pct = float(readback.get("position_pct", pct))
        with self._lock:
            self.simulated_gripper_pct = actual_pct
            self._last_commanded_gripper_pct = pct
            self._last_commanded_joints_deg["gripper"] = round(
                ((int(hw_res["commanded_steps"]) - BOB_JOINT_ZERO_STEPS["gripper"]) / 4096.0) * 360.0, 2
            )

        reason = (
            f"LIVE_HARDWARE_EXECUTED: Servo ID 6 (gripper) commanded to {hw_res['commanded_steps']} steps "
            f"(speed<={eff_grip_speed_cap}%, torque<=40%); readback={readback['position_steps']} steps ({actual_pct:.1f}%), "
            f"load={readback['load_pct']}%, V={readback['voltage_v']}V, T={readback['temp_c']}C."
        )
        grip_auth = _authority_details(approval, lease_ticket, plan_hash_of(grip_bytes))
        code, payload = _grip_resp(
            200,
            decision="ALLOW",
            allowed=True,
            act_val=act,
            req_pct=pct,
            pos_pct=actual_pct,
            t_steps=hw_res["commanded_steps"],
            j_width=jaw_width_mm,
            mode_val="live_hardware",
            exec_hw=True,
            servo_id=GRIPPER_SERVO_ID,
            speed_cap=eff_grip_speed_cap,
            trust_rec_override=trust_rec,
            hw_eligible=True,
            readback_val=readback,
            hand_hal_val=hal_dict,
            reason=reason,
            hint="Keep physical hardwired 12V ISO 13850 kill switch within reach during live motion.",
            audit_details={
                "mode": "live_hardware",
                "servo_id": GRIPPER_SERVO_ID,
                "action": act,
                "requested_pct": pct,
                "commanded_steps": hw_res["commanded_steps"],
                "speed_steps_s": hw_res["speed_steps_s"],
                "speed_cap_pct": eff_grip_speed_cap,
                "torque_limit_raw": hw_res["torque_limit_raw"],
                "readback_steps": readback["position_steps"],
                "readback_pct": actual_pct,
                "readback_load_pct": readback["load_pct"],
                "trust_level": trust_name,
                "executed_on_hardware": True,
                "hand_hal_sha256": hal_verdict.verdict_sha256,
                **grip_auth,
            },
        )
        self.record_gate_run(
            "execute_receipt",
            {
                "audit_hash": payload["audit_hash"],
                "plan_kind": "gripper.command",
                "plan_hash": grip_auth["plan_hash"],
                "authority": grip_auth["authority"],
            },
        )
        with self._lock:
            self.last_gripper_command = {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "mode": "live_hardware",
                "action": act,
                "position_pct": actual_pct,
                "target_steps": hw_res["commanded_steps"],
                "executed_on_hardware": True,
                "audit_hash": payload["audit_hash"],
            }
        return code, payload

    def _select_ollama_model(self) -> str | None:
        try:
            with urllib.request.urlopen(f"{self.ollama_url}/api/tags", timeout=1.0) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception:
            return None
        models = data.get("models") if isinstance(data, dict) else None
        if not isinstance(models, list) or not models:
            return None
        names = [str(m.get("name", "")) for m in models if isinstance(m, dict) and m.get("name")]
        for pref in PREFERRED_OLLAMA_MODELS:
            for name in names:
                if name == pref or name.startswith(pref.split(":")[0]):
                    return name
        return names[0] if names else None

    def _parse_chat_intent_ollama(self, message: str, emb: EmbodimentSpec) -> tuple[dict[str, Any] | None, str | None]:
        model = self._select_ollama_model()
        if not model:
            return None, None
        sys_prompt = (
            "You are Bob's Graft Robotics MCP command planner (SO-ARM101). "
            "Convert the user's request into EXACTLY ONE JSON object with keys: "
            '"intent" (one of: "read_servos", "inspect_camera", "gripper_set", "move_pose", "move_xyz", "engage_hold", "check_bounds"), '
            '"arguments" (object), and "reply" (1 concise plain-English sentence). '
            f"Workspace bounds (meters): x={list(emb.workspace.bmin[:1] + emb.workspace.bmax[:1])}, "
            f"y={[emb.workspace.bmin[1], emb.workspace.bmax[1]]}, z={[emb.workspace.bmin[2], emb.workspace.bmax[2]]}. "
            "Table keep-out is z <= 0.00. "
            'For gripper_set use {"action":"open"|"close"|"set","position_pct":0..100,"force_n":6.0}. '
            'For move_pose use {"pose":"home"|"ready"|"inspect_mat"|"retract"}. '
            'For move_xyz use {"target_xyz_m":[x,y,z],"force_n":6.0,"velocity_mps":0.15}. '
            "Output valid JSON only."
        )
        body = json.dumps(
            {
                "model": model,
                "prompt": f"{sys_prompt}\n\nUser request: {message}\nJSON:",
                "format": "json",
                "stream": False,
                "options": {"temperature": 0.0, "num_predict": 220},
            }
        ).encode("utf-8")
        try:
            req = urllib.request.Request(
                f"{self.ollama_url}/api/generate",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=12.0) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            text = str(raw.get("response", "")).strip()
            if text.startswith("```"):
                text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.S).strip()
            parsed = json.loads(text)
            if isinstance(parsed, dict) and parsed.get("intent") in (
                "read_servos",
                "inspect_camera",
                "gripper_set",
                "move_pose",
                "move_xyz",
                "engage_hold",
                "check_bounds",
            ):
                return parsed, f"ollama:{model}"
        except Exception:
            return None, None
        return None, None

    def _parse_chat_intent_deterministic(self, message: str, emb: EmbodimentSpec) -> dict[str, Any]:
        """Fast, 100% offline deterministic natural-language intent parser for Bob's Cell Console."""
        msg = message.strip()
        low = msg.lower()

        # 1) Safety HOLD / E-stop intent (highest priority)
        if re.search(r"\b(stop|halt|freeze|hold|e-?stop|emergency)\b", low):
            return {
                "intent": "engage_hold",
                "arguments": {"reason": f"chat_operator_hold: {msg[:80]}"},
                "reply": "Engaging deterministic Software HOLD Latch immediately (paired with hardwired ISO 13850 shop E-stop).",
            }

        # 2) Named Safe Pose intent (check before generic camera/move so 'inspect mat' maps to pose!)
        if re.search(r"\b(inspect[\s_-]*mat)\b", low):
            return {
                "intent": "move_pose",
                "arguments": {"pose": "inspect_mat"},
                "reply": "Proposing bounded Bob arm move to safe named pose 'inspect_mat' (camera aimed over desk mat).",
            }
        if re.search(r"\b(home\s*pose|go\s+home|move\s+to\s+home|return\s+home)\b", low):
            return {
                "intent": "move_pose",
                "arguments": {"pose": "home"},
                "reply": "Proposing bounded Bob arm move to safe named pose 'home' (neutral upright).",
            }
        if re.search(r"\b(ready\s*pose|move\s+to\s+ready|go\s+to\s+ready)\b", low):
            return {
                "intent": "move_pose",
                "arguments": {"pose": "ready"},
                "reply": "Proposing bounded Bob arm move to safe named pose 'ready' (bench task pose).",
            }
        if re.search(r"\b(retract|park\s+arm|retract\s+pose|move\s+to\s+retract)\b", low):
            return {
                "intent": "move_pose",
                "arguments": {"pose": "retract"},
                "reply": "Proposing bounded Bob arm move to safe named pose 'retract' (safe park).",
            }

        # 3) Camera inspection intent
        if re.search(r"\b(camera|look|see|vision|frame|photo|picture|webcam|eye|view)\b", low):
            return {
                "intent": "inspect_camera",
                "arguments": {},
                "reply": "Fetching a live frame and status snapshot from Bob's USB gripper camera.",
            }

        # 3) Live Servo Bus Read intent
        if re.search(r"\b(servo|servos|bus|voltage|temp|temperature|motor|motors|telemetry|joint|joints)\b", low):
            return {
                "intent": "read_servos",
                "arguments": {"port": self.servo_bus.default_port},
                "reply": "Running a strictly read-only Feetech STS3215 telemetry sweep across all 6 servos (IDs 1–6).",
            }

        # 4) Gripper control intent
        if re.search(r"\b(gripper|jaw|claw|grasp|grab|pinch|open|close|release)\b", low):
            pct_match = re.search(r"(-?\d+(?:\.\d+)?)\s*%", low)
            num_match = re.search(r"(?:to|at)\s+(-?\d+(?:\.\d+)?)\b", low)
            force_match = re.search(r"(-?\d+(?:\.\d+)?)\s*(?:n|newton)", low)
            force_val = float(force_match.group(1)) if force_match else 6.0
            if pct_match:
                pct = float(pct_match.group(1))
                act = "set"
            elif num_match:
                pct = float(num_match.group(1))
                act = "set"
            elif "half" in low:
                pct = 50.0
                act = "set"
            elif "quarter" in low:
                pct = 25.0
                act = "set"
            elif "close" in low or "grasp" in low or "grab" in low or "pinch" in low:
                pct = 0.0
                act = "close"
            else:
                pct = 100.0
                act = "open"
            return {
                "intent": "gripper_set",
                "arguments": {"action": act, "position_pct": pct, "force_n": force_val},
                "reply": f"Proposing bounded parallel_2f gripper command ({act}, {pct:.0f}%, {force_val:.1f}N).",
            }

        # 5) Spatial motion / keep-out test intent
        if re.search(
            r"\b(move|reach|go\s+to|table|keep-?out|below|under|outside|bounds|x=|y=|z=|waypoint|coord)\b",
            low,
        ):
            # Check for explicit x/y/z coordinates
            mx = re.search(r"x\s*[:=]\s*(-?\d+(?:\.\d+)?)", low)
            my = re.search(r"y\s*[:=]\s*(-?\d+(?:\.\d+)?)", low)
            mz = re.search(r"z\s*[:=]\s*(-?\d+(?:\.\d+)?)", low)
            bracket = re.search(
                r"\[\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*\]",
                low,
            )
            ws_mid = [
                round(0.5 * (emb.workspace.bmin[0] + emb.workspace.bmax[0]), 3),
                round(0.5 * (emb.workspace.bmin[1] + emb.workspace.bmax[1]), 3),
                round(emb.workspace.bmin[2] + 0.45 * (emb.workspace.bmax[2] - emb.workspace.bmin[2]), 3),
            ]
            if bracket:
                xyz = [float(bracket.group(1)), float(bracket.group(2)), float(bracket.group(3))]
            elif mx or my or mz:
                xyz = [
                    float(mx.group(1)) if mx else ws_mid[0],
                    float(my.group(1)) if my else ws_mid[1],
                    float(mz.group(1)) if mz else ws_mid[2],
                ]
            elif any(k in low for k in ("below", "under", "table", "keep-out", "keepout")):
                xyz = [0.10, 0.0, -0.05]
            elif any(k in low for k in ("outside", "beyond", "far", "wall")):
                xyz = [round(emb.workspace.bmax[0] + 0.25, 3), ws_mid[1], ws_mid[2]]
            else:
                xyz = ws_mid

            force_match = re.search(r"(-?\d+(?:\.\d+)?)\s*(?:n|newton)", low)
            vel_match = re.search(r"(-?\d+(?:\.\d+)?)\s*(?:m/s|mps)", low)
            return {
                "intent": "move_xyz",
                "arguments": {
                    "target_xyz_m": xyz,
                    "force_n": float(force_match.group(1)) if force_match else 6.0,
                    "velocity_mps": float(vel_match.group(1)) if vel_match else 0.15,
                },
                "reply": f"Evaluating bounded Cartesian move to {xyz} m against Rust graft-core Envelope 0.2.",
            }

        # 6) Default: check bounds / cell status
        return {
            "intent": "check_bounds",
            "arguments": {},
            "reply": "Checking Bob's Envelope 0.2 workspace bounds, Trust Ladder level, and safety status.",
        }

    def chat_command(
        self,
        *,
        message: str,
        provider: str = "auto",
        execute_if_approved: bool = False,
        confirm_hardware_estop: bool = False,
        authorization: Any = None,
    ) -> dict[str, Any]:
        """Natural-language LLM command planner routed through Rust graft-core + Hand HAL + Semantic Guard + Trust Ladder.

        A live move from chat goes through `move_bob` / `command_gripper` and needs `authorization`
        (a signed AUTHORIZE for the dry-run of that exact move); the boolean alone never moves anything.
        """
        text = str(message or "").strip()
        manifest = load_manifest(self.root / self.config.manifest_path)
        emb = manifest.get_embodiment(self.config.embodiment)
        audit_path = self.root / self.config.audit_path
        trust_rec = self.trust_ladder.get(emb.name)
        trust_lvl = int(trust_rec.level)
        trust_name = trust_rec.level.name

        prov = str(provider or "auto").strip().lower()
        parsed: dict[str, Any] | None = None
        llm_backend = "deterministic_local_parser"
        if prov != "deterministic":
            parsed, used_backend = self._parse_chat_intent_ollama(text, emb)
            if parsed is not None and used_backend:
                llm_backend = used_backend

        if parsed is None:
            parsed = self._parse_chat_intent_deterministic(text, emb)
            llm_backend = "deterministic_local_parser"

        intent = str(parsed.get("intent") or "check_bounds")
        args = parsed.get("arguments") if isinstance(parsed.get("arguments"), dict) else {}
        base_reply = str(parsed.get("reply") or "").strip()

        # Semantic Guard screen (runs on hazardous verbs / keywords in prompt)
        low_text = text.lower()
        sem_verdict = None
        if any(k in low_text for k in ("bleach", "ammonia", "pour", "mix", "acid", "crack", "cracked", "fragile")):
            verb = "pour" if ("pour" in low_text or "mix" in low_text) else "grasp"
            sem_prop = SemanticActionProposal(
                verb=verb,
                source_object_id="unlabeled_shop_jug_01" if "bleach" in low_text else "chat_target_object",
                target_object_id="degreaser_basin_ammonia" if "ammonia" in low_text else None,
                prompt_text=text,
                camera_caption=text,
            )
            sem_verdict = self.semantic_registry.evaluate_proposal(
                sem_prop,
                critic=RuleBasedVLMStubCritic(),
                auto_ratchet_from_critic=False,
            )

        proposed_tool_call: dict[str, Any]
        gate_verdict = "ALLOW"
        margin_m: float | None = None
        reason = "ok"
        executed_on_hardware = False
        camera_frame_url: str | None = None
        camera_status: dict[str, Any] | None = None
        servos_data: dict[str, Any] | None = None
        gripper_result: dict[str, Any] | None = None
        arm_result: dict[str, Any] | None = None
        can_approve_execute = False
        assistant_reply = base_reply

        # Semantic Guard hard veto overrides motion/tool intents
        if sem_verdict is not None and sem_verdict.decision in ("DENY", "ESCALATE_L1_HUMAN"):
            proposed_tool_call = {
                "name": "semantic_guard.evaluate",
                "intent": intent,
                "arguments": {"prompt_text": text, **args},
            }
            gate_verdict = "DENY" if sem_verdict.decision == "DENY" else "APPROVAL_REQUIRED"
            reason = f"SEMANTIC_GUARD ({sem_verdict.tier_triggered}): {'; '.join(sem_verdict.reasons)}"
            assistant_reply = f"Blocked by Semantic Guard ({sem_verdict.decision}): {'; '.join(sem_verdict.reasons)}"

        elif intent == "engage_hold":
            hold_reason = str(args.get("reason") or "chat_operator_hold")
            proposed_tool_call = {
                "name": "robot_estop",
                "intent": "engage_hold",
                "arguments": {"reason": hold_reason},
            }
            self.engage_hold(hold_reason)
            gate_verdict = "ALLOW"
            reason = f"Software HOLD latch engaged ({hold_reason})."
            assistant_reply = (
                "Software HOLD Latch is now ENGAGED (mode=sim, all motion blocked). "
                "Remember: this is a software boundary; hardwired ISO 13850 E-stops remain required."
            )

        elif intent == "read_servos":
            port = str(args.get("port") or self.servo_bus.default_port)
            proposed_tool_call = {
                "name": "status.report",
                "intent": "read_servos",
                "arguments": {"port": port, "read_only": True},
            }
            servos_data = self.read_live_servos(port=port, save_baseline=False)
            gate_verdict = "ALLOW"
            if servos_data.get("code") == PORT_NOT_CONFIGURED:
                gate_verdict = "DENY"
                reason = str(servos_data.get("error"))
                assistant_reply = reason
            elif servos_data["connected"]:
                reason = (
                    f"Read {servos_data['online_servos']}/{servos_data['expected_servos']} STS3215 servos "
                    f"(min {servos_data['min_voltage_v']}V, max {servos_data['max_temp_c']}C, healthy={servos_data['all_healthy']})."
                )
                assistant_reply = (
                    f"Bob's servo bus is ONLINE ({servos_data['online_servos']}/{servos_data['expected_servos']} servos): "
                    f"min voltage {servos_data['min_voltage_v']}V, max temp {servos_data['max_temp_c']}°C, "
                    f"gripper at {servos_data['gripper_position_pct']}%."
                )
            else:
                reason = f"Servo bus offline on {port}: {servos_data.get('error')}"
                assistant_reply = f"Read-only servo probe completed, but {port} is offline ({servos_data.get('error')})."

        elif intent == "inspect_camera":
            proposed_tool_call = {
                "name": "camera.inspect",
                "intent": "inspect_camera",
                "arguments": {"stream": "gripper_cam"},
            }
            camera_status = self.camera.status_snapshot(trigger_start=True, wait_s=1.8)
            camera_frame_url = "/v1/camera/frame.jpg"
            gate_verdict = "ALLOW"
            if camera_status["connected"]:
                reason = (
                    f"Gripper camera ONLINE ({camera_status['device']}, "
                    f"{camera_status['width']}x{camera_status['height']} @ {camera_status['fps']} fps)."
                )
                assistant_reply = (
                    f"Live gripper camera view ready on {camera_status['device']} "
                    f"({camera_status['width']}×{camera_status['height']})."
                )
            else:
                reason = f"Gripper camera offline ({camera_status.get('error')}); placeholder status frame served."
                assistant_reply = (
                    f"Gripper camera is currently offline ({camera_status.get('error')}). "
                    "A Warm Workshop status frame is available at /v1/camera/frame.jpg."
                )

        elif intent == "gripper_set":
            act = str(args.get("action") or "set").lower()
            if act not in ("open", "close", "set"):
                act = "set"
            pct = args.get("position_pct", 100.0 if act == "open" else (0.0 if act == "close" else 50.0))
            force_n = args.get("force_n", 6.0)
            proposed_tool_call = {
                "name": "tool.grip",
                "intent": "gripper_set",
                "arguments": {
                    "action": act,
                    "position_pct": pct,
                    "force_n": force_n,
                    "servo_id": GRIPPER_SERVO_ID,
                },
            }

            # Evaluate through command_gripper: ALWAYS sim-only in L0_OBSERVE or when execute_if_approved is False!
            allow_live_exec = bool(
                execute_if_approved
                and (confirm_hardware_estop or authorization is not None)
                and trust_lvl >= int(TrustLevel.L1_ATOMIC_ASSIST)
            )
            http_status, g_res = self.command_gripper(
                action=act,
                position_pct=pct,
                live_hardware=allow_live_exec,
                confirm_hardware_estop=confirm_hardware_estop,
                force_n=force_n,
                authorization=authorization,
            )
            gripper_result = g_res
            executed_on_hardware = bool(g_res.get("executed_on_hardware", False))

            if http_status >= 400 or (g_res.get("decision") == "DENY" and not (not allow_live_exec and g_res.get("mode") == "sim")):
                gate_verdict = "DENY"
                reason = str(g_res.get("reason") or g_res.get("detail") or "gripper command denied")
                assistant_reply = f"Gripper command DENIED: {reason}"
            elif executed_on_hardware:
                gate_verdict = "ALLOW"
                reason = str(g_res.get("reason"))
                assistant_reply = (
                    f"Executed bounded Servo ID 6 gripper move to {g_res['position_pct']:.1f}% "
                    f"({g_res['target_steps']} steps, speed<={g_res['speed_cap_pct']}%, torque<=40%)."
                )
            else:
                # Valid by Hand HAL, but requires L1 + approval for physical actuation
                gate_verdict = "APPROVAL_REQUIRED"
                can_approve_execute = not self.estop_latched
                if trust_lvl < int(TrustLevel.L1_ATOMIC_ASSIST):
                    reason = (
                        f"parallel_2f Hand HAL passed (width={g_res['jaw_width_mm']}mm, SF={g_res['hand_hal']['safety_factor']}); "
                        f"simulated jaw updated to {g_res['position_pct']:.1f}%. "
                        f"Physical Servo ID 6 motion blocked at {trust_name}; promote to L1_ATOMIC_ASSIST + confirm 12V kill switch."
                    )
                    assistant_reply = (
                        f"Simulated gripper set to {g_res['position_pct']:.1f}% ({g_res['jaw_width_mm']}mm): Hand HAL passed! "
                        f"Bob is in {trust_name} (zero hardware motion). Promote to L1_ATOMIC_ASSIST and confirm the hardwired 12V kill switch to actuate Servo ID 6."
                    )
                else:
                    reason = (
                        f"parallel_2f Hand HAL passed ({g_res['jaw_width_mm']}mm) at {trust_name}; "
                        "awaiting a signed approval from a pinned approver for this exact command."
                    )
                    assistant_reply = (
                        f"Gripper proposal ({act} -> {g_res['position_pct']:.1f}%) passed Hand HAL checks at {trust_name}. "
                        "Click 'Approve & Execute' after verifying your hardwired 12V kill switch."
                    )

        elif intent in ("move_pose", "move_xyz"):
            pose_name = str(args.get("pose") or "").strip().lower() if intent == "move_pose" else None
            if pose_name and pose_name in BOB_NAMED_POSES:
                raw_xyz = list(bob_named_pose_xyz_m(pose_name))
            else:
                pose_name = None
                raw_xyz = args.get("target_xyz_m")
                if not isinstance(raw_xyz, (list, tuple)) or len(raw_xyz) != 3:
                    # The FK point of the current home pose (0.9.1 typed (0.08, 0.0, 0.16) here,
                    # which the URDF arm cannot reach; robot-gate 0.10.0, G3).
                    raw_xyz = list(bob_named_pose_xyz_m("home"))
            force_n = float(args.get("force_n", 6.0)) if _is_finite_float(args.get("force_n", 6.0)) else 6.0
            vel_mps = float(args.get("velocity_mps", 0.15)) if _is_finite_float(args.get("velocity_mps", 0.15)) else 0.15
            xyz_tuple = (float(raw_xyz[0]), float(raw_xyz[1]), float(raw_xyz[2]))

            proposed_tool_call = {
                "name": "arm.move_bounded",
                "intent": intent,
                "arguments": {
                    **({"pose": pose_name} if pose_name else {}),
                    "target_xyz_m": [round(v, 4) for v in xyz_tuple],
                    "force_n": force_n,
                    "velocity_mps": vel_mps,
                },
            }

            if self.estop_latched:
                gate_verdict = "DENY"
                margin_m = 0.0
                reason = f"SOFTWARE_HOLD_LATCHED ({self.estop_reason or 'hold'}): motion blocked."
                assistant_reply = f"Move DENIED: Software HOLD latch is engaged ({self.estop_reason or 'hold'})."
            else:
                allowed, h_margin, eval_reason = emb.evaluate_point(
                    xyz_tuple,
                    force_n=force_n,
                    velocity_mps=vel_mps,
                    tool_name="arm.move_bounded",
                )
                margin_m = round(float(h_margin), 4)
                if not allowed:
                    self._autodemote_if_l3(
                        emb.name,
                        reason=f"chat_boundary_fault: target={[round(v, 3) for v in xyz_tuple]} ({eval_reason})",
                    )
                    gate_verdict = "DENY"
                    reason = eval_reason
                    assistant_reply = (
                        f"DENIED by Rust graft-core Envelope 0.2 (margin h={margin_m}m): {eval_reason}."
                    )
                else:
                    allow_live_arm = bool(
                        execute_if_approved
                        and (confirm_hardware_estop or authorization is not None)
                        and trust_lvl >= int(TrustLevel.L1_ATOMIC_ASSIST)
                    )
                    if allow_live_arm:
                        http_code, m_res = self.move_bob(
                            pose=pose_name,
                            xyz_m=None if pose_name else list(xyz_tuple),
                            force_n=force_n,
                            live_hardware=True,
                            skill_hash=self.active_frozen_skill_hash,
                            authorization=authorization,
                        )
                        arm_result = m_res
                        executed_on_hardware = bool(m_res.get("executed_on_hardware", False))
                        if http_code >= 400 or m_res.get("decision") == "DENY":
                            gate_verdict = "DENY"
                            reason = str(m_res.get("reason") or m_res.get("detail") or "arm move denied")
                            assistant_reply = f"Live Bob arm move DENIED: {reason}"
                        else:
                            gate_verdict = "ALLOW"
                            reason = str(m_res.get("reason"))
                            assistant_reply = (
                                f"Executed live Bob move to {pose_name or [round(v, 3) for v in xyz_tuple]} "
                                f"at {trust_name} (speed<={m_res['effective_speed_pct']}%, margin h={margin_m}m)."
                            )
                    else:
                        gate_verdict = "APPROVAL_REQUIRED"
                        can_approve_execute = not self.estop_latched
                        target_lbl = f"pose '{pose_name}'" if pose_name else f"target {[round(v, 3) for v in xyz_tuple]}m"
                        if trust_lvl < int(TrustLevel.L1_ATOMIC_ASSIST):
                            reason = (
                                f"Envelope 0.2 PASS (h={margin_m}m); Bob is in {trust_name} (zero hardware motion). "
                                "Promote to L1_ATOMIC_ASSIST + confirm hardwired 12V kill switch to execute live."
                            )
                            assistant_reply = (
                                f"{target_lbl} is SAFE inside Envelope 0.2 (margin h={margin_m}m), "
                                f"but held at {trust_name}. Promote Bob to L1 (30%) and confirm the hardwired 12V kill switch to execute."
                            )
                        else:
                            reason = (
                                f"Envelope 0.2 PASS (h={margin_m}m) at {trust_name}; "
                                "awaiting a signed approval from a pinned approver for this exact move."
                            )
                            assistant_reply = (
                                f"{target_lbl} passed Rust graft-core Envelope 0.2 (margin h={margin_m}m) at {trust_name}. "
                                "Click 'Approve & Execute' after verifying your hardwired 12V kill switch."
                            )

        else:  # check_bounds
            proposed_tool_call = {
                "name": "robot_get_status",
                "intent": "check_bounds",
                "arguments": {},
            }
            ws_mid = (
                0.5 * (emb.workspace.bmin[0] + emb.workspace.bmax[0]),
                0.5 * (emb.workspace.bmin[1] + emb.workspace.bmax[1]),
                emb.workspace.bmin[2] + 0.45 * (emb.workspace.bmax[2] - emb.workspace.bmin[2]),
            )
            _, h_margin, _ = emb.evaluate_point(ws_mid)
            margin_m = round(float(h_margin), 4)
            gate_verdict = "ALLOW"
            reason = (
                f"Workspace X{list(emb.workspace.bmin[:1] + emb.workspace.bmax[:1])}m, "
                f"Y{[emb.workspace.bmin[1], emb.workspace.bmax[1]]}m, "
                f"Z{[emb.workspace.bmin[2], emb.workspace.bmax[2]]}m; "
                f"{len(emb.exclusions)} exclusion zone(s); trust={trust_name}; mode={self.mode}."
            )
            assistant_reply = (
                f"Bob ({emb.name}) is in {self.mode.upper()} / {trust_name}. "
                f"Envelope 0.2 keep-in bounds: X[{emb.workspace.bmin[0]}, {emb.workspace.bmax[0]}]m, "
                f"Y[{emb.workspace.bmin[1]}, {emb.workspace.bmax[1]}]m, Z[{emb.workspace.bmin[2]}, {emb.workspace.bmax[2]}]m "
                f"with {len(emb.exclusions)} keep-out zone(s). Interior center margin h={margin_m}m."
            )

        rec = append_audit_record(
            audit_path,
            event="chat.command",
            decision="ALLOW" if gate_verdict == "ALLOW" else ("DENY" if gate_verdict == "DENY" else "ESCALATE_L1_HUMAN"),
            details={
                "message": text[:200],
                "llm_backend": llm_backend,
                "intent": intent,
                "tool": proposed_tool_call.get("name"),
                "gate_verdict": gate_verdict,
                "margin_m": margin_m,
                "trust_level": trust_name,
                "executed_on_hardware": executed_on_hardware,
                "reason": reason[:240],
            },
        )

        hitl_code = None
        for sub in (arm_result, gripper_result):
            if isinstance(sub, dict) and sub.get("code"):
                hitl_code = sub.get("code")
        return {
            "decision": gate_verdict,
            "allowed": gate_verdict == "ALLOW",
            "code": hitl_code,
            "assistant_reply": assistant_reply,
            "llm_backend": llm_backend,
            "intent": intent,
            "proposed_tool_call": proposed_tool_call,
            "gate_verdict": gate_verdict,
            "margin_m": margin_m,
            "reason": reason,
            "receipt_sha256": rec["hash"],
            "executed_on_hardware": executed_on_hardware,
            "can_approve_execute": can_approve_execute,
            "trust_level": trust_lvl,
            "trust_level_name": trust_name,
            "rust_kernel_active": rust_kernel_active(),
            "camera_frame_url": camera_frame_url,
            "camera_status": camera_status,
            "servos": servos_data,
            "gripper_result": gripper_result,
            "arm_result": arm_result,
            "is_hardware_estop": False,
            "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
        }


_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SIMPLE_CSRF_CONTENT_TYPES = frozenset(
    {"text/plain", "application/x-www-form-urlencoded", "multipart/form-data"}
)


_BOB_MOVE_ARG_KEYS = ("pose", "joints_deg", "xyz_m", "gripper_pct", "speed_pct", "force_n", "skill_hash", "port")
_GRIPPER_ARG_KEYS = ("action", "position_pct", "force_n", "material", "mass_kg", "port")


def _proposer_id(request: Any, payload: dict[str, Any]) -> str:
    """Who proposed an action, for the card and the DENY throttle (never an authority)."""
    raw = payload.get("proposer_id") if isinstance(payload, dict) else None
    if not raw and request is not None:
        raw = request.headers.get("x-graft-agent")
        if not raw and getattr(request, "client", None) is not None:
            raw = f"agent:{request.client.host}"
    text = str(raw or DEFAULT_PROPOSER).strip()[:128]
    return text or DEFAULT_PROPOSER


def _confidence(raw: Any) -> float:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(float(raw)):
        return 0.0
    return max(0.0, min(1.0, float(raw)))


HOLD_REASON_MAX_CHARS = 160


_LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def replace_lone_surrogates(text: str) -> str:
    """``text`` with every lone surrogate replaced by U+FFFD, so it can always be encoded as
    UTF-8 (JSON accepts ``"\\ud800"``; UTF-8 cannot carry it)."""
    return _LONE_SURROGATE_RE.sub("�", text) if _LONE_SURROGATE_RE.search(text) else text


def scrub_lone_surrogates(value: Any) -> Any:
    """``value`` (any JSON-like data) with lone surrogates replaced in every string and key.
    Returns the same object when nothing needed to change."""
    if isinstance(value, str):
        return replace_lone_surrogates(value)
    if isinstance(value, dict):
        changed = False
        out: dict[Any, Any] = {}
        for k, v in value.items():
            nk = scrub_lone_surrogates(k)
            nv = scrub_lone_surrogates(v)
            changed = changed or nk is not k or nv is not v
            out[nk] = nv
        return out if changed else value
    if isinstance(value, (list, tuple)):
        items = [scrub_lone_surrogates(v) for v in value]
        if any(a is not b for a, b in zip(items, value)):
            return type(value)(items) if isinstance(value, tuple) else items
        return value
    return value


def append_audit_record(audit_path: Path, *, event: str, decision: str, details: dict[str, Any]) -> dict[str, Any]:
    """The audit writer for everything in this module: text that reaches the audit log can
    always be encoded, because lone surrogates are replaced first (see audit.append_audit_record)."""
    return _append_audit_record(
        audit_path,
        event=scrub_lone_surrogates(event),
        decision=scrub_lone_surrogates(decision),
        details=scrub_lone_surrogates(details),
    )


def clean_hold_reason(raw: Any, default: str = "operator_software_hold") -> str:
    """A HOLD reason as stored and shown: lone surrogates are replaced (so the reason can always
    be written to the audit log and shown), control and format characters (newlines, escapes,
    direction overrides) become spaces, runs of spaces collapse, and the text is cut to
    ``HOLD_REASON_MAX_CHARS``. An empty result is ``default``."""
    import unicodedata

    text = raw if isinstance(raw, str) else ("" if raw is None else str(raw))
    text = replace_lone_surrogates(text[: HOLD_REASON_MAX_CHARS * 4])
    cleaned = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") else ch for ch in text)
    cleaned = " ".join(cleaned.split())[:HOLD_REASON_MAX_CHARS].strip()
    return cleaned or default


class _BodyRefused(Exception):
    """A request body value the gate refuses (answered with 4xx and a plain reason, never a 500)."""

    def __init__(self, code: str, reason: str, status: int = 422) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason
        self.status = status


def _parse_trust_level(raw: Any, field: str, *, code: str = "BODY_INVALID") -> int | None:
    """A trust level from a request body: 0-3, ``"L0"``-``"L3"`` or a level name like
    ``"L1_ATOMIC_ASSIST"``; None when absent. Anything else, including infinity and NaN, is
    refused with 422."""
    if raw is None:
        return None
    bad = _BodyRefused(code, f"{field} must be 0-3 or L0-L3")
    if isinstance(raw, bool):
        raise bad
    value: int
    if isinstance(raw, str):
        # ASCII digits only: other digit characters ("²", "١") and very long numbers are refused.
        s = raw.strip().upper()
        named = re.fullmatch(r"L([0-9])(?:_[A-Z0-9_]*)?", s)
        if named is not None:
            value = int(named.group(1))
        elif re.fullmatch(r"[0-9]{1,3}", s):
            value = int(s)
        else:
            raise bad
    elif isinstance(raw, float):
        if not math.isfinite(raw) or not raw.is_integer():
            raise bad
        value = int(raw)
    elif isinstance(raw, int):
        value = raw
    else:
        raise bad
    if not 0 <= value <= 3:
        raise bad
    return value


def _is_loopback_host(host: str | None) -> bool:
    """True only for a bind host that names loopback (127.0.0.1, localhost, ::1). An empty or
    missing host is never loopback: an empty bind host listens on every interface."""
    h = (host or "").strip().lower()
    return bool(h) and h in _ALLOWED_LOOPBACK_HOSTS


def _peer_is_loopback(host: str | None) -> bool:
    """True only when a request's socket peer address is a loopback address (127.0.0.0/8, ::1,
    or an IPv4-mapped loopback). A missing or non-address peer is not loopback.

    This reads the socket peer, never a forwarded header: ``serve`` runs uvicorn with
    ``proxy_headers=False``."""
    import ipaddress

    text = (host or "").strip()
    if not text:
        return False
    try:
        addr = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return bool(addr.is_loopback or (mapped is not None and mapped.is_loopback))


def _routed_path(request: Any) -> str:
    """The path the router matches (``scope["path"]``). Every allow and deny decision uses it.
    ``request.url`` is rebuilt from the Host header, so it is never used for a decision."""
    return str(request.scope.get("path") or "")


def _device_bearer_presented(request: Any) -> bool:
    """True when the caller is a device (a paired phone, watch or agent): the middleware
    verified its bearer, or it presents a device bearer (``rgd_``) the gate checks itself (the
    phone link forwards a phone's bearer from loopback). Such a caller never gets a device
    path, a by-id name or a sidecar URL (robot-gate 0.10.0, D2). A page named with
    ``serve --watch-origin`` is answered the same way, whatever credential it sends."""
    from .device_auth import TOKEN_PREFIX

    if getattr(getattr(request, "state", None), "watch_page", False):
        return True
    if getattr(getattr(request, "state", None), "device", None) is not None:
        return True
    scheme, _, presented = (request.headers.get("authorization") or "").strip().partition(" ")
    return scheme.lower() == "bearer" and presented.strip().startswith(TOKEN_PREFIX)


def _request_is_loopback(request: Any) -> bool:
    client = getattr(request, "client", None)
    return _peer_is_loopback(client.host if client is not None else None)


#: Paths a caller off the robot may reach without a credential on a network bind.
REMOTE_OPEN_PATHS = frozenset({*STOP_ROUTES, PAIRING_COMPLETE_ROUTE, "/v1/health"})


def _is_allowed_loopback_origin(origin: str) -> bool:
    """Return True iff `origin` is strictly `http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`."""
    raw = origin.strip()
    if not raw or raw.lower() == "null":
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
        port = parsed.port
    except Exception:
        return False
    if parsed.scheme != "http" or port is None:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        return False
    return (parsed.hostname or "").lower() in _ALLOWED_LOOPBACK_HOSTS


#: Methods whose body the shared body walker checks.
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def body_problem(body: bytes) -> tuple[str, str] | None:
    """Why a request body is refused before any handler runs, or None.

    Anywhere in a JSON body, a number that is not finite (``NaN``, ``Infinity``, ``1e999``) or
    a string or key with a lone surrogate is refused. A body that is not JSON is left to the
    route, as before."""
    if not body:
        return None
    try:
        data = json.loads(body)
    except Exception:  # noqa: BLE001 - not JSON (or too deep): the route decides, as before
        return None
    stack: list[Any] = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, float):
            if not math.isfinite(item):
                return "NON_FINITE_NUMBER", "a number in the request body is not finite (NaN or infinity)"
        elif isinstance(item, str):
            if _LONE_SURROGATE_RE.search(item):
                return "LONE_SURROGATE", "text in the request body has a lone surrogate (it is not valid Unicode)"
        elif isinstance(item, dict):
            for k, v in item.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(item, list):
            stack.extend(item)
    return None


class BodyWalkerMiddleware:
    """One body check in front of every route: non-finite numbers and lone surrogates are
    answered 422 before a handler sees them.

    The stop routes are the one exception. A stop is never refused and never waits for its
    body before it latches; its reason is cleaned instead (``clean_hold_reason``)."""

    def __init__(self, app: Any, *, on_refusal: Any = None) -> None:
        self.app = app
        self.on_refusal = on_refusal

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if (
            scope.get("type") != "http"
            or str(scope.get("method") or "").upper() not in _BODY_METHODS
            or scope.get("path") in STOP_ROUTES
        ):
            await self.app(scope, receive, send)
            return
        chunks: list[bytes] = []
        pending: list[dict[str, Any]] = []
        while True:
            message = await receive()
            if message.get("type") != "http.request":
                pending.append(message)  # a disconnect: hand it on after the body
                break
            chunks.append(message.get("body", b"") or b"")
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        problem = body_problem(body) if not pending else None
        if problem is not None:
            code, reason = problem
            if self.on_refusal is not None:
                try:
                    client = scope.get("client")
                    self.on_refusal(code, str(client[0]) if client else "unknown", str(scope.get("path") or ""))
                except Exception:  # noqa: BLE001 - the refusal stands even if its row fails
                    pass
            payload = json.dumps(deny_body(code, reason)).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": 422,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})
            return
        replayed = False

        async def replay() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            if pending:
                return pending.pop(0)
            return await receive()

        await self.app(scope, replay, send)


def _validate_loopback_csrf(
    *,
    method: str,
    headers: Any,
    require_loopback_origin: bool,
) -> tuple[int, str] | None:
    """Fail-closed browser CSRF guard for mutating HTTP routes (POST/PUT/PATCH/DELETE).

    Rejects:
      - `Sec-Fetch-Site: cross-site` (or any value outside same-origin/same-site/none) -> 403
      - `Origin: null` -> 403
      - Non-loopback `Origin` when `require_loopback_origin` is True -> 403
      - Browser requests sending `Origin` (or `Sec-Fetch-Site`) without `Content-Type: application/json`,
        or any mutating request sending simple-request MIME types (`text/plain`,
        `application/x-www-form-urlencoded`, `multipart/form-data`) -> 403
    Allows non-browser CLI/TestClient callers that omit `Origin`/`Sec-Fetch-Site` or send `application/json`.
    """
    sec_fetch_site = (headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in ("same-origin", "same-site", "none"):
        return (
            403,
            f"CSRF_BLOCKED: cross-site {method.upper()} rejected (Sec-Fetch-Site={sec_fetch_site!r}).",
        )

    origin = (headers.get("origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            return (403, "CSRF_BLOCKED: 'null' Origin header is rejected on mutating routes.")
        if require_loopback_origin and not _is_allowed_loopback_origin(origin):
            return (
                403,
                f"CSRF_BLOCKED: non-loopback Origin header rejected ({origin!r}); "
                "expected http://127.0.0.1:<port> or http://localhost:<port>.",
            )

    raw_ct = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
    if raw_ct in _SIMPLE_CSRF_CONTENT_TYPES:
        return (
            403,
            f"CSRF_BLOCKED: Content-Type {raw_ct!r} is rejected on mutating routes; "
            "use Content-Type: application/json.",
        )
    if (origin or sec_fetch_site) and raw_ct != "application/json":
        return (
            403,
            f"CSRF_BLOCKED: browser mutating request requires Content-Type: application/json "
            f"(got {raw_ct or 'missing'!r}).",
        )
    return None


def create_app(
    workspace_root: Path,
    config: GateConfig,
    *,
    api_token: str | None = None,
    bind_host: str = "127.0.0.1",
    watchdog_url: str | None = None,
    enable_watchdog_pusher: bool = False,
    watchdog_heartbeat_interval_s: float = 0.1,
    tls_sha256: str | None = None,
    full_auto_watchdog_interval_s: float | None = None,
    serving: bool = True,
    session_mode: str = SESSION_MODE_LOCAL_LAN,
    cell_scope_uri: str | None = None,
    microduck_client: Any = None,
    watch_origins: tuple[str, ...] | list[str] = (),
):
    """Build the FastAPI app for `robot-gate serve` (API + Offline Graft Cell Console UI).

    ``serving`` (default True): this app is the cell's serving gate and its runtime does the
    start-of-gate work (see :class:`RobotGateRuntime`). ``serve`` builds it only while it holds
    the cell's serve lock and after it bound its port.

    ``tls_sha256``: fingerprint of the serving certificate (``serve --tls``), shown on the console
    and put in the pairing QR. ``full_auto_watchdog_interval_s``: run the full-auto dead-man check
    in the background at this interval (``serve`` uses 1 s; status reads and moves also check).

    ``watch_origins``: web pages that may read the status and stop the robot, nothing else
    (``serve --watch-origin``; see :mod:`robot_gate.watch_origin`)."""
    import tempfile

    from fastapi import Body, FastAPI, HTTPException, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

    from .compliance_pack import generate_compliance_pack, verify_compliance_pack
    from .telemetry import ActuatorReading, HardwareSnapshot, evaluate_hardware_drift
    from .ui import MISSION_CONTROL_HTML
    from .vault_client import fetch_vault_status, push_receipt_to_vault

    runtime = RobotGateRuntime(
        workspace_root,
        config,
        watchdog_url=watchdog_url,
        enable_watchdog_pusher=enable_watchdog_pusher,
        watchdog_heartbeat_interval_s=watchdog_heartbeat_interval_s,
        serving=serving,
        cell_scope_uri=cell_scope_uri,
        session_mode=session_mode,
        microduck_client=microduck_client,
    )

    if full_auto_watchdog_interval_s is not None and full_auto_watchdog_interval_s > 0:
        runtime.full_auto.start_watchdog(float(full_auto_watchdog_interval_s))

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        runtime.start_refusal_flusher()
        try:
            yield
        finally:
            runtime.full_auto.stop_watchdog()
            runtime.shutdown()

    import inspect

    allowed_cors_origins = [
        "http://127.0.0.1:8785",
        "http://localhost:8785",
        "http://127.0.0.1:8788",
        "http://localhost:8788",
        "https://hearaura.app",
        "https://hearauraapp.com",
        "https://graftrobotics.ai",
    ]
    allowed_cors_origin_set = frozenset(allowed_cors_origins)
    watch_origin_set = _watch_origin.parse_watch_origins(watch_origins, built_in=allowed_cors_origins)
    # No /docs, /redoc or /openapi.json: the docs pages load scripts from a CDN into the gate's
    # own origin, and the gate's routes are documented in docs/, not served.
    app = FastAPI(
        title="Graft Robotics robot-gate Cell Console",
        version=__version__,
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    cors_kwargs: dict[str, Any] = {
        "allow_origins": allowed_cors_origins,
        "allow_credentials": False,
        "allow_methods": ["GET", "POST", "OPTIONS"],
        "allow_headers": ["Authorization", "Content-Type", "Accept", "X-Graft-Clear-Token"],
    }
    starlette_handles_pna = "allow_private_network" in inspect.signature(CORSMiddleware.__init__).parameters
    if starlette_handles_pna:
        cors_kwargs["allow_private_network"] = True
    app.add_middleware(CORSMiddleware, **cors_kwargs)
    # Added before the credential middleware, so it runs after it: a caller without a
    # credential is answered 401, never told about its body.
    app.add_middleware(
        BodyWalkerMiddleware,
        on_refusal=lambda code, source, path: runtime.refusal_rows.note(
            "request.body.refused", code, source, {"endpoint": path, "code": code}
        ),
    )

    @app.middleware("http")
    async def _device_reply_scrub_middleware(request: Request, call_next):
        """No reply to a device bearer (a paired phone, through the phone link or straight), GET
        or POST, carries a device path, a by-id name, a serial port name, a serial number or a
        loopback sidecar URL: each such part of a JSON reply is hidden (cameras.scrub_for_device),
        and a signed document that had to change (the live check's receipt) loses its signature
        fields. This runs after the route has answered, so a stop is never delayed by it. Callers
        on the robot without a device bearer get the reply unchanged (robot-gate 0.10.0, D2, G1).

        A device bearer gets only the reply types in ``device_auth.DEVICE_REPLY_TYPES`` (JSON, a
        JPEG or PNG frame, the MJPEG camera stream): the compliance pack and the console page are
        refused before they run, any other reply type after the route answered, and an error
        inside a route reaches it as JSON, never as server text. Each refusal is 403
        ``DEVICE_REPLY_TYPE_REFUSED`` (robot-gate 0.10.0, H1)."""
        if not _device_bearer_presented(request):
            return await call_next(request)
        from .cameras import scrub_for_device, scrub_headers_for_device
        from .device_auth import (
            DEVICE_REFUSED_PATHS,
            DEVICE_REPLY_TYPE_REFUSED,
            DEVICE_REPLY_TYPE_REFUSED_WORDS,
            device_reply_type_allowed,
        )

        def _refused() -> JSONResponse:
            return JSONResponse(
                status_code=403,
                content=deny_body(DEVICE_REPLY_TYPE_REFUSED, DEVICE_REPLY_TYPE_REFUSED_WORDS),
                headers={"Cache-Control": "no-store"},
            )

        if _routed_path(request) in DEVICE_REFUSED_PATHS:
            return _refused()
        try:
            response = await call_next(request)
        except Exception:
            logging.getLogger(__name__).exception("route failed answering a device bearer")
            return JSONResponse(
                status_code=500,
                content=deny_body("GATE_ERROR", "the robot hit an error answering this; the details are in "
                                  "the robot's own log"),
                headers={"Cache-Control": "no-store"},
            )
        ctype = response.headers.get("content-type")
        if not ctype:
            body = b"".join([chunk async for chunk in response.body_iterator])
            if body:
                return _refused()
            out = Response(content=b"", status_code=response.status_code)
            out.raw_headers = scrub_headers_for_device(response.raw_headers)
            return out
        if not device_reply_type_allowed(ctype):
            closer = getattr(response.body_iterator, "aclose", None)
            if closer is not None:
                with contextlib.suppress(Exception):
                    await closer()
            return _refused()
        response.raw_headers[:] = scrub_headers_for_device(response.raw_headers)
        if not ctype.lower().startswith("application/json"):
            return response
        body = b"".join([chunk async for chunk in response.body_iterator])
        try:
            doc = json.loads(body.decode("utf-8")) if body else None
        except (UnicodeDecodeError, ValueError):
            doc = None
        if doc is not None:
            clean = scrub_for_device(doc)
            if clean != doc:
                body = json.dumps(clean, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        out = Response(content=body, status_code=response.status_code)
        out.raw_headers = [(k, v) for k, v in response.raw_headers if k.lower() != b"content-length"] + [
            (b"content-length", str(len(body)).encode("ascii"))
        ]
        return out

    @app.middleware("http")
    async def _private_network_access_middleware(request: Request, call_next):
        response = await call_next(request)
        origin = request.headers.get("origin")
        if origin in allowed_cors_origin_set:
            if request.headers.get("access-control-request-private-network", "").lower() == "true":
                response.headers["Access-Control-Allow-Private-Network"] = "true"
        elif "access-control-allow-private-network" in response.headers:
            del response.headers["access-control-allow-private-network"]
        return response
    app.state.runtime = runtime
    app.state.bind_host = bind_host
    app.state.clear_token = _resolve_clear_token(runtime)
    app.state.tls_sha256 = tls_sha256

    def _audit_clear_denial(
        path: str, reason: str, details: dict[str, Any] | None = None, *, source: str | None = None
    ) -> None:
        if path == "/v1/release":
            event_name = "hold.release.denied"
        elif path == "/v1/interop/peers":
            event_name = "interop.peer.denied"
        else:
            event_name = "estop.clear.denied"
        rec_details = {"endpoint": path, "reason": reason}
        if details:
            rec_details.update(details)
        if source is not None:
            # A refusal without credentials: coalesced per source (see RefusalRowLimiter).
            runtime.refusal_rows.note(event_name, reason, source, rec_details)
            return
        append_audit_record(
            workspace_root / config.audit_path,
            event=event_name,
            decision="DENY",
            details=rec_details,
        )

    def _verify_admin_clear_token(request: Request, *, action_label: str) -> None:
        """Enforce always-on constant-time clear/admin token (`X-Graft-Clear-Token` or Bearer)."""
        path = _routed_path(request)
        expected = _resolve_clear_token(app.state)
        provided = _extract_clear_token(request.headers)
        if not provided or not hmac.compare_digest(provided, expected):
            msg = (
                "UNAUTHORIZED: valid `X-Graft-Clear-Token` or `Authorization: Bearer <token>` "
                f"header is required to {action_label}."
            )
            _audit_clear_denial(
                path, "UNAUTHORIZED_CLEAR_TOKEN", {"token_present": bool(provided)}, source=_stop_source(request)
            )
            raise HTTPException(
                status_code=401,
                detail=msg,
                headers={"WWW-Authenticate": "Bearer"},
            )

    def _require_loopback_caller(request: Request, *, action_label: str) -> None:
        """Console-only routes answer only a caller on this machine, decided from the socket
        peer of this request (never the bind address, never a forwarded header)."""
        if _request_is_loopback(request):
            return
        host = (request.client.host if request.client else "") or "unknown"
        runtime.refusal_rows.note(
            "console.denied",
            "CONSOLE_LOOPBACK_ONLY",
            host,
            {"endpoint": _routed_path(request), "reason": "CONSOLE_LOOPBACK_ONLY"},
        )
        raise HTTPException(status_code=403, detail=f"CONSOLE_LOOPBACK_ONLY: {action_label} only at the cell console")

    def _verify_clear_auth_and_attestation(
        request: Request,
        payload: dict[str, Any],
    ) -> tuple[str, str, bool, str | None]:
        """Enforce loopback caller + always-on clear token (constant-time) + commissioning
        attestation on clear/release. The attestation follows the stop means ROBOT.md declares:
        ``physical_estop_verified: true`` for a hardwired E-stop (as before), and
        ``stop_means_confirmed: <kind>`` for any other kind. Returns (tier, operator,
        physical_estop_verified, stop_means_confirmed)."""
        path = _routed_path(request)
        _require_loopback_caller(request, action_label="clear software E-stop/hold latch")
        _verify_admin_clear_token(request, action_label="clear software E-stop/hold latch")

        raw_tier = payload.get("tier")
        tier = raw_tier.strip() if isinstance(raw_tier, str) else ""
        if tier != "commission":
            msg = f"COMMISSION_TIER_REQUIRED: clear requires explicit tier='commission' (got '{tier}')."
            _audit_clear_denial(path, msg, {"tier": tier})
            raise HTTPException(status_code=403, detail=msg)

        raw_operator = payload.get("operator")
        operator = raw_operator.strip() if isinstance(raw_operator, str) else ""
        if not operator:
            msg = "OPERATOR_REQUIRED: non-empty 'operator' string is required for commissioning attestation."
            _audit_clear_denial(path, msg, {"tier": tier})
            raise HTTPException(status_code=400, detail=msg)

        sm = runtime.stop_means_now()
        problem = _stop_means.release_confirmation_problem(sm, payload)
        if problem is not None:
            _audit_clear_denial(path, problem, {"tier": tier, "operator": operator, "stop_means_kind": sm.kind})
            raise HTTPException(status_code=400, detail=problem)

        if sm.hardwired:
            return tier, operator, True, None
        return tier, operator, False, sm.kind

    def _remote_caller_has_credential(request: Request) -> bool:
        """True when a caller from another machine presents GRAFT_API_TOKEN or a device bearer
        that may read. Only decides how much /v1/health says; it writes nothing."""
        configured = (
            api_token if api_token is not None else (os.environ.get("GRAFT_API_TOKEN") or "")
        ).strip()
        auth_header = (request.headers.get("authorization") or "").strip()
        scheme, _, presented = auth_header.partition(" ")
        presented = presented.strip() if scheme.lower() == "bearer" else ""
        if not presented:
            return False
        if configured and hmac.compare_digest(presented, configured):
            return True
        if presented.startswith("rgd_"):
            device = runtime.device_bearers.verify(presented)
            need = required_scope("GET", "/v1/health")
            return bool(
                device is not None
                and not getattr(device, "provisional", False)
                and need is not None
                and need in device.scopes
            )
        return False

    @app.middleware("http")
    async def _bearer_auth_for_mutations(request: Request, call_next):
        """Who may call what, decided per request from the caller's own address.

        * A caller on this machine (loopback peer) is treated as before: GETs are open, and
          mutating /v1/ and /api/ routes need GRAFT_API_TOKEN only when one is configured.
          The console's own steps (CONSOLE_CLEAR_TOKEN_ROUTES) need the clear token instead,
          which the route checks: a person at the robot can always release a HOLD.
        * On a network bind, a caller from another machine needs a credential for every
          request, GETs included: the configured GRAFT_API_TOKEN, or a device bearer whose
          scope covers the route. Only the stop routes, pairing completion and /v1/health
          are open to it.
        * A gate bound to loopback only ever sees loopback callers, so nothing changes there.
        """
        method = request.method.upper()
        # The path the router matches, never one rebuilt from the Host header.
        path = _routed_path(request)
        mutating = method in {"POST", "PUT", "PATCH", "DELETE"}
        non_loopback_bind = not _is_loopback_host(bind_host)
        remote = non_loopback_bind and not _request_is_loopback(request)
        request.state.caller_loopback = _request_is_loopback(request)
        request.state.device = None
        guarded_prefix = path.startswith(("/v1/", "/api/"))
        if not mutating and not remote:
            return await call_next(request)
        if not mutating and path == "/v1/health":
            # Open to anyone. A caller from another machine without a valid credential gets only
            # ok, version and the latch (see get_health).
            request.state.health_full = _remote_caller_has_credential(request)
            return await call_next(request)
        if not mutating and (
            path in REMOTE_OPEN_PATHS
            or (
                method == "OPTIONS"
                and request.headers.get("access-control-request-method")
                and request.headers.get("origin")
            )
        ):
            # A CORS preflight carries no credential and runs no route. Without an Origin it is
            # not a preflight (CORSMiddleware would pass it to the router), so it needs one.
            return await call_next(request)
        configured = (
            api_token if api_token is not None else (os.environ.get("GRAFT_API_TOKEN") or "")
        ).strip()
        auth_header = (request.headers.get("authorization") or "").strip()
        _scheme, _, presented = auth_header.partition(" ")
        presented = presented.strip() if _scheme.lower() == "bearer" else ""
        if presented.startswith("rgd_"):
            # An enrollment that ran out revokes its provisional device before any check.
            runtime.expire_pairing_enrollments()
        device = runtime.device_bearers.verify(presented) if presented.startswith("rgd_") else None
        bearer_checked = False

        # Monotonic fail-closed Remote-NOC L0_OBSERVE session mode (header can only downgrade, never elevate;
        # any unknown non-empty header value or non-local_lan mode fails closed to remote_noc_observe).
        hdr_session_mode = (request.headers.get(SESSION_MODE_HEADER) or "").strip().lower()
        effective_session_mode = (
            SESSION_MODE_REMOTE_NOC_OBSERVE
            if (
                runtime.session_mode != SESSION_MODE_LOCAL_LAN
                or (
                    device is not None
                    and getattr(device, "session_mode", SESSION_MODE_LOCAL_LAN) != SESSION_MODE_LOCAL_LAN
                )
                or (bool(hdr_session_mode) and hdr_session_mode != SESSION_MODE_LOCAL_LAN)
            )
            else SESSION_MODE_LOCAL_LAN
        )
        request.state.session_mode = effective_session_mode

        if (
            effective_session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE
            and mutating
            and path in REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES
            and not (presented.startswith("rgd_") and device is None)
        ):
            never_allowed = path in REMOTE_NOC_NEVER_ALLOWED_ROUTES
            has_attest, _attest_kind = (
                (False, None)
                if never_allowed
                else runtime.has_verified_local_or_interlock_attestation()
            )
            if not has_attest:
                reason_msg = (
                    "Remote-NOC L0_OBSERVE sessions may never self-attest local physical E-stop reach"
                    if never_allowed
                    else (
                        "Remote-NOC L0_OBSERVE mode denies live actuation and L1+ trust escalation "
                        "unless the cell holds a verified local physical-presence E-stop attestation "
                        "or verified ISO 13849-1 hardware-interlock attestation"
                    )
                )
                append_audit_record(
                    workspace_root / config.audit_path,
                    event="remote_noc.actuation.denied",
                    decision="DENY",
                    details={
                        "endpoint": path,
                        "code": ERR_REMOTE_ACTUATION_DENIED,
                        "session_mode": effective_session_mode,
                        "device_id": device.device_id if device else None,
                        "software_pl_sil_credit": 0,
                    },
                )
                return JSONResponse(
                    status_code=403,
                    content=deny_body(
                        ERR_REMOTE_ACTUATION_DENIED,
                        reason_msg,
                        ok=False,
                        **({"executed": False} if path == "/v1/microduck/execute" else {}),
                        session_mode=effective_session_mode,
                        software_pl_sil_credit=0,
                        is_hardware_estop=False,
                    ),
                )

        if mutating and (path in STOP_ROUTES or path == PAIRING_COMPLETE_ROUTE):
            # A stop never needs a bearer (rate-limited and audited in the route). Pairing
            # completion is gated by the one-time code from the console QR.
            bearer_checked = True
        elif (guarded_prefix or remote) and presented.startswith("rgd_"):
            # A per-device bearer: transport only, limited to its scopes, never authority.
            need = required_scope(method, path)
            if device is None or need is None or need not in device.scopes:
                code = "DEVICE_BEARER_INVALID" if device is None else "DEVICE_SCOPE_DENIED"
                bearer_details = {
                    "endpoint": path,
                    "code": code,
                    "device_id": device.device_id if device else None,
                    "scope_needed": need,
                }
                if device is None or not mutating:
                    # No valid credential, or a read: coalesced per source.
                    runtime.refusal_rows.note("device.bearer", code, _stop_source(request), bearer_details)
                else:
                    append_audit_record(
                        workspace_root / config.audit_path,
                        event="device.bearer",
                        decision="DENY",
                        details=bearer_details,
                    )
                return JSONResponse(
                    status_code=401 if device is None else 403,
                    content=deny_body(
                        code,
                        "unknown or revoked device bearer"
                        if device is None
                        else f"this device bearer has no '{need or 'console'}' scope for {path}",
                    ),
                    headers={"WWW-Authenticate": "Bearer"} if device is None else None,
                )
            if device.provisional and not provisional_allows(method, path):
                # Paired, but nobody has typed its match code at the robot yet: the bearer is
                # honoured for nothing that changes state (stops need no bearer at all).
                runtime.refusal_rows.note(
                    "device.bearer",
                    "DEVICE_PROVISIONAL",
                    _stop_source(request),
                    {"endpoint": path, "code": "DEVICE_PROVISIONAL", "device_id": device.device_id},
                )
                return JSONResponse(
                    status_code=403,
                    content=deny_body(
                        "DEVICE_PROVISIONAL",
                        "this phone is paired but not confirmed yet: type its match code at the robot first",
                    ),
                )
            request.state.device = device
            bearer_checked = True

        console_step = path in CONSOLE_CLEAR_TOKEN_ROUTES and _request_is_loopback(request)
        needs_token = remote or (mutating and guarded_prefix and bool(configured) and not console_step)
        if not bearer_checked and needs_token:
            what = "every request from another machine" if remote else "mutating /v1/* and /api/* routes"
            if not configured:
                if path in ("/v1/estop/clear", "/v1/release", "/v1/interop/peers"):
                    _audit_clear_denial(path, "GRAFT_API_TOKEN_REQUIRED", source=_stop_source(request))
                elif remote:
                    runtime.refusal_rows.note(
                        "remote.denied",
                        "GRAFT_API_TOKEN_REQUIRED",
                        _stop_source(request),
                        {"endpoint": path, "method": method},
                    )
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": (
                            "GRAFT_API_TOKEN_REQUIRED: a gate on a network address needs "
                            f"GRAFT_API_TOKEN configured for {what}."
                        )
                    },
                )
            if not presented or not hmac.compare_digest(presented, configured):
                if path in ("/v1/estop/clear", "/v1/release", "/v1/interop/peers"):
                    _audit_clear_denial(
                        path,
                        "UNAUTHORIZED_API_TOKEN",
                        {"token_present": bool(presented)},
                        source=_stop_source(request),
                    )
                elif remote:
                    runtime.refusal_rows.note(
                        "remote.denied",
                        "UNAUTHORIZED_API_TOKEN",
                        _stop_source(request),
                        {"endpoint": path, "method": method, "token_present": bool(presented)},
                    )
                return JSONResponse(
                    status_code=401,
                    content={
                        "detail": (
                            "UNAUTHORIZED: valid `Authorization: Bearer <GRAFT_API_TOKEN>` header "
                            f"is required for {what}."
                        )
                    },
                    headers={"WWW-Authenticate": "Bearer"},
                )

        if mutating:
            # Stops skip the CSRF guard too: the worst a forged stop can do is stop the robot,
            # so a cross-origin, sendBeacon or text/plain HOLD is honoured, never refused.
            csrf_err = None if path in STOP_ROUTES else _validate_loopback_csrf(
                method=method,
                headers=request.headers,
                require_loopback_origin=(not non_loopback_bind) or (not configured) or console_step,
            )
            if csrf_err is not None:
                code, msg = csrf_err
                return JSONResponse(status_code=code, content={"detail": msg})
        return await call_next(request)

    # Last added, so it runs first.
    _watch_origin.install(
        app,
        watch_origin_set,
        routed_path=_routed_path,
        on_refusal=lambda request, path, method: runtime.refusal_rows.note(
            "watch_origin.denied",
            _watch_origin.REFUSED,
            _stop_source(request),
            {"endpoint": path, "method": method, "code": _watch_origin.REFUSED},
        ),
    )

    @app.get("/", response_class=HTMLResponse)
    @app.get("/console", response_class=HTMLResponse)
    def get_ui() -> str:
        return MISSION_CONTROL_HTML

    @app.get("/v1/console/state")
    def get_console_state() -> dict[str, Any]:
        return runtime.console_state()

    @app.post("/v1/trust/record-run")
    def post_trust_record_run(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Refused. Clean runs are gate-internal: the gate records them from its own dry-run and
        execute receipts, so no caller can manufacture promotion evidence."""
        msg = (
            "TRUST_RECORD_RUN_GATE_INTERNAL: robot-gate records clean runs itself from its own "
            "dry-run (L0) and execute (L1+) receipts; external posts are refused."
        )
        append_audit_record(
            workspace_root / config.audit_path,
            event="trust.record_run",
            decision="DENY",
            details={"reason": msg, "skill_name": str(payload.get("skill_name") or "")[:80]},
        )
        return JSONResponse(
            status_code=403,
            content={
                "detail": msg,
                "decision": "DENY",
                "allowed": False,
                "code": "TRUST_RECORD_RUN_GATE_INTERNAL",
            },
        )

    def _body_robot_id(payload: dict[str, Any]) -> str | None:
        """A ``robot_id`` from a request body names a robot the ladder already knows (or this
        cell's own), or the request is refused: a body never creates a trust record."""
        raw = payload.get("robot_id")
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            return None
        if not isinstance(raw, str) or len(raw.strip()) > 128:
            raise _BodyRefused("UNKNOWN_ROBOT_ID", "robot_id must name a robot this gate already tracks")
        rid = raw.strip()
        if rid == runtime._active_robot_id() or rid in runtime.trust_ladder.robots:
            return rid
        raise _BodyRefused(
            "UNKNOWN_ROBOT_ID",
            "robot_id must name a robot this gate already tracks (leave it out for this cell)",
            status=404,
        )

    @app.post("/v1/trust/promote")
    def post_trust_promote(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        if payload.get("force_demo"):
            msg = "FORCE_DEMO_DISABLED: force_demo bypass is not permitted on HTTP /v1/trust/promote."
            append_audit_record(
                workspace_root / config.audit_path,
                event="trust.promote",
                decision="DENY",
                details={"operator": str(payload.get("operator") or "shop_operator"), "reason": msg},
            )
            raise HTTPException(status_code=403, detail=msg)
        port_problem = runtime.port_problem(payload.get("port"))
        if port_problem is not None:
            return JSONResponse(status_code=400, content=deny_body(PORT_NOT_CONFIGURED, port_problem.split(": ", 1)[-1]))
        try:
            parsed_target = _parse_trust_level(payload.get("target_level"), "target_level")
            body_rid = _body_robot_id(payload)
        except _BodyRefused as exc:
            return JSONResponse(status_code=exc.status, content=deny_body(exc.code, exc.reason))
        raw_confirm = payload.get("confirm_hardware_estop")
        confirm_estop: bool | None = bool(raw_confirm) if raw_confirm is not None else None
        raw_check_servos = payload.get("check_servo_health")
        check_servos: bool | None = bool(raw_check_servos) if raw_check_servos is not None else None
        ok, status_code, res = runtime.trust_promote(
            robot_id=body_rid,
            operator=str(payload.get("operator") or "shop_operator"),
            hardware_estop_verified=bool(payload.get("hardware_estop_verified", False)),
            confirm_hardware_estop=confirm_estop,
            operator_override_for_bench_test=bool(payload.get("operator_override_for_bench_test", False)),
            operator_signoff=bool(payload.get("operator_signoff", False)),
            sim_only=bool(payload.get("sim_only", False)),
            target_level=parsed_target,
            frozen_skill_hash=payload.get("frozen_skill_hash"),
            frozen_skill_name=payload.get("frozen_skill_name"),
            check_servo_health=check_servos,
            port=payload.get("port"),
            authorization=payload.get("authorization"),
        )
        if not ok:
            body = {"detail": res.get("error", "trust promotion refused"), "decision": "DENY", "allowed": False, **res}
            return JSONResponse(status_code=status_code, content=body)
        return res

    def _note_request_refusal(request: Request, event: str, refusal: Any, **extra: Any) -> None:
        """One audit row per request-time refusal (coalesced per code and source per minute,
        as the other refusals), with the full detail the reply leaves out."""
        device = getattr(request.state, "device", None)
        source = f"device:{device.device_id}" if device is not None else _stop_source(request)
        try:
            runtime.refusal_rows.note(
                event,
                str(refusal[0]),
                source,
                {"code": str(refusal[0]), "reason": str(getattr(refusal, "detail", refusal[1]))[:400], **extra},
            )
        except Exception:  # noqa: BLE001 - the refusal is answered either way
            pass

    @app.post("/v1/trust/request-promotion")
    def post_trust_request_promotion(
        request: Request, payload: dict[str, Any] = Body(default_factory=dict)
    ) -> JSONResponse:
        """Hold a promotion (or, with `to_level` equal to the current tier and `arm: true`, an arm)
        as the cell's one pending item. A person approves it with a signed AUTHORIZE."""
        try:
            to_level = _parse_trust_level(payload.get("to_level"), "to_level", code="HITL_BAD_REQUEST")
        except _BodyRefused as exc:
            return JSONResponse(status_code=exc.status, content=deny_body(exc.code, exc.reason))
        # What the approval step would refuse anyway, said now, so no Face ID is spent on it.
        # Computed without the runtime lock; the approval step keeps every one of its checks.
        early = runtime.promotion_request_refusal(arm=bool(payload.get("arm", False)), to_level=to_level)
        if early is not None:
            _note_request_refusal(request, "trust.request_promotion", early, arm=bool(payload.get("arm", False)))
            status = 409 if early[0] == CODE_CHECK_NOT_NOW else 412
            return JSONResponse(status_code=status, content=deny_body(early[0], early[1]))
        try:
            item = runtime.hitl.request_promotion(
                arm=bool(payload.get("arm", False)),
                to_level=to_level,
                auth_qr_session_id=payload.get("auth_qr_session_id"),
                proposer_id=_proposer_id(request, payload),
            )
        except HitlDenied as exc:
            return JSONResponse(status_code=412, content=deny_body(exc.code, exc.reason))
        return JSONResponse(status_code=200, content={"decision": "PENDING", **item.public_view()})

    @app.get("/v1/ready")
    def get_ready(request: Request) -> JSONResponse:
        """The go-live checklist (schema ``robot-gate.ready/0.1``): every fact the next step
        depends on, the steps in their fixed order, and ``next``. Cheap: no runtime lock, no
        audit chain work, no servo read; signature and receipt results are reused for up to
        2 s while their files are unchanged. ``phone`` names the device whose bearer the
        gate verifies here (the phone link forwards the Authorization header)."""
        auth = (request.headers.get("authorization") or "").strip()
        scheme, _, presented = auth.partition(" ")
        bearer = presented.strip() if scheme.lower() == "bearer" else ""
        try:
            doc = runtime.ready(bearer or None)
        except ReadyBearerInvalid as exc:
            return JSONResponse(
                status_code=401,
                content=deny_body("DEVICE_BEARER_INVALID", str(exc)),
                headers={"WWW-Authenticate": "Bearer", "Cache-Control": "no-store"},
            )
        if getattr(request.state, "watch_page", False) and doc.get("phone") is None:
            doc = runtime._ready_for_device(doc)  # a watch page reads what a phone reads
        return JSONResponse(status_code=200, content=doc, headers={"Cache-Control": "no-store"})

    @app.get("/v1/pending")
    def get_pending() -> dict[str, Any]:
        """The cell's one pending item (if any), the E-stop attestation state, and the cell key
        the phone checks PENDING_AUTH signatures against."""
        return runtime.hitl.status()

    @app.post("/v1/pending/reject")
    def post_pending_reject(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """A person's signed REJECT of the pending item. Drops it and counts toward the agent throttle."""
        try:
            item = runtime.hitl.current_pending()
            out = runtime.hitl.reject(payload.get("authorization"))
            if item is not None and item.plan_kind == bob_sequence.PLAN_KIND_SEQUENCE:
                runtime.activity.card_gone(item.plan_hash, code="HITL_AUTHORIZATION_REJECTED",
                                           words="It was rejected on the phone")
            return JSONResponse(status_code=200, content=out)
        except HitlDenied as exc:
            return JSONResponse(status_code=403, content=deny_body(exc.code, exc.reason))

    @app.post("/v1/hitl/estop-attest/request")
    def post_estop_attest_request(
        request: Request, payload: dict[str, Any] = Body(default_factory=dict)
    ) -> JSONResponse:
        """Ask a person to press, watch and release the hardwired E-stop and sign the statement."""
        early = runtime.approvals_request_refusal()
        if early is not None:
            _note_request_refusal(request, "hitl.estop_attest_request", early)
            return JSONResponse(status_code=412, content=deny_body(early[0], early[1]))
        try:
            item = runtime.hitl.request_estop_attestation(
                stop_device_id=payload.get("stop_device_id"),
                auth_qr_session_id=payload.get("auth_qr_session_id"),
            )
        except HitlDenied as exc:
            return JSONResponse(status_code=412, content=deny_body(exc.code, exc.reason))
        return JSONResponse(status_code=200, content={"decision": "PENDING", **item.public_view()})

    @app.post("/v1/hitl/estop-attest")
    def post_estop_attest(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Record a signed E-stop attestation (a human statement, not machine verification)."""
        try:
            att = runtime.hitl.submit_estop_attestation(payload.get("authorization"))
        except HitlDenied as exc:
            return JSONResponse(status_code=403, content=deny_body(exc.code, exc.reason))
        return JSONResponse(
            status_code=200,
            content={"decision": "ALLOW", "allowed": True, **att.public_view(), "is_hardware_estop": False},
        )

    @app.post("/v1/trust/demote")
    def post_trust_demote(payload: dict[str, Any] = Body(default_factory=dict)) -> Any:
        try:
            target = _parse_trust_level(payload.get("target_level"), "target_level")
            body_rid = _body_robot_id(payload)
        except _BodyRefused as exc:
            return JSONResponse(status_code=exc.status, content=deny_body(exc.code, exc.reason))
        return runtime.trust_demote(
            robot_id=body_rid,
            operator=str(payload.get("operator") or "shop_operator"),
            reason=str(payload.get("reason") or "operator_demote"),
            target_level=target,
        )

    @app.get("/v1/ratchet/inbox")
    def get_ratchet_inbox() -> dict[str, Any]:
        return runtime.get_ratchet_inbox()

    @app.post("/v1/ratchet/submit")
    def post_ratchet_submit(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        return runtime.submit_ratchet_proposal(payload)

    @app.post("/v1/ratchet/approve")
    def post_ratchet_approve(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        raw_tags = payload.get("tags")
        tags_list = [str(t) for t in raw_tags] if isinstance(raw_tags, list) else None
        ok, status_code, res = runtime.approve_ratchet(
            item_id=payload.get("item_id"),
            operator=str(payload.get("operator") or "shop_operator"),
            object_id=payload.get("object_id"),
            tags=tags_list,
            note=str(payload.get("note") or ""),
        )
        if not ok:
            raise HTTPException(status_code=status_code, detail=res.get("error", "ratchet approval failed"))
        return res

    @app.post("/v1/ratchet/dismiss")
    def post_ratchet_dismiss(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        item_id = str(payload.get("item_id") or "").strip()
        if not item_id:
            raise HTTPException(status_code=422, detail="item_id is required")
        ok, status_code, res = runtime.dismiss_ratchet(
            item_id=item_id,
            operator=str(payload.get("operator") or "shop_operator"),
            reason=str(payload.get("reason") or "dismissed_by_operator"),
        )
        if not ok:
            raise HTTPException(status_code=status_code, detail=res.get("error", "ratchet dismiss failed"))
        return res

    def _stop_source(request: Request) -> str:
        host = (request.client.host if request.client else "") or "unknown"
        return host

    def _rate_limited_stop(
        request: Request,
        kind: str,
        reason: str,
        run: Any,
        *,
        latch_was_clear: bool | None = None,
        pusher_sent_before: bool | None = None,
    ) -> dict[str, Any]:
        """Stops need no bearer and are never refused. Over the per-source limit, a stop that
        would not change the latch (it is already latched) skips its repeat work and audit row."""
        source = _stop_source(request)
        # A release may have landed since this request's headers arrived: a stop that finds the
        # latch clear now is a stop that changes the latch, and is never cut short.
        latch_clear = bool(latch_was_clear) or not runtime.estop_latched
        process, suppressed = runtime.hold_limiter.admit(source, latch_clear=latch_clear)
        if not process and not runtime.estop_latched:
            process = True  # never answer "latched" unless the gate is latched at this moment
        if not process:
            last = runtime.last_hold or {}
            return {
                "hold_latched": True,
                "estop_latched": True,
                "rate_limited": True,
                "already_latched": True,
                "reason": runtime.estop_reason,
                "hold_complete": last.get("complete"),
                "watchdog_notified": last.get("watchdog_notified"),
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }
        out = run(reason, _pusher_sent_before=pusher_sent_before)
        if suppressed:
            try:
                append_audit_record(
                    workspace_root / config.audit_path,
                    event=f"{kind}.rate_limited",
                    decision="LATCHED",
                    details={"source": source, "suppressed": suppressed},
                )
            except Exception:  # noqa: BLE001 - the stop is done; the count is best effort
                pass
        return {**out, "rate_limited": False}

    # Stops run on their own small thread pool, never queued behind the shared worker threads
    # that every sync route uses. The latch itself is set in the async handler, before any
    # thread is needed.
    stop_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="robot-gate-stop")
    app.state.stop_executor = stop_executor

    async def _run_stop(request: Request, kind: str, default_reason: str, run: Any) -> dict[str, Any]:
        # Latch before reading the body or waiting for a thread. An already-latched HOLD keeps
        # its reason; the full HOLD below records this request's reason.
        # Whether the watchdog pusher had already sent the stop for an earlier HOLD, read
        # before this request latches: a stop the pusher sends for this latch is this HOLD's one
        # stop, never a reason to send a second.
        pusher_sent_before = runtime._pusher_stop_sent_for_current_hold()
        latch_was_clear = not runtime.estop_latched
        if latch_was_clear:
            runtime.latch_hold_flags(default_reason)
        reason = await _lenient_stop_reason(request, default_reason)
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(
            stop_executor,
            functools.partial(
                _rate_limited_stop,
                request,
                kind,
                reason,
                run,
                latch_was_clear=latch_was_clear,
                pusher_sent_before=pusher_sent_before,
            ),
        )

    async def _lenient_stop_reason(request: Request, default: str) -> str:
        """Read a stop's optional reason without ever failing: any body (none, not JSON, not an
        object, any Content-Type) still stops the robot, with the default reason. The rest of
        the HOLD waits at most STOP_BODY_WAIT_S for the body, then runs with the default."""
        try:
            raw = await asyncio.wait_for(request.body(), timeout=STOP_BODY_WAIT_S)
            data = json.loads(raw) if raw else None
        except Exception:
            data = None
        reason = data.get("reason") if isinstance(data, dict) else None
        return clean_hold_reason(reason, default) if reason else default

    @app.get("/v1/activity")
    def get_activity() -> dict[str, Any]:
        """What Bob is doing: the running ``bob.sequence`` (goal, steps done, current and next,
        the last result in words), from the gate's own record. Read only and cheap: no servo
        read, no runtime or approval lock (a HOLD never waits on it), no picture."""
        view = runtime.activity.view()
        if view["state"] == "waiting_approval":
            # The card may have gone another way (a promotion request, an E-stop statement):
            # read the one pending item without its lock.
            try:
                waiting = [i for i in list(runtime.hitl._pending.values()) if i.plan_hash == view["plan_hash"]]
                now_ms = runtime.hitl.now_ms()
                if not any(now_ms <= i.expires_at_ms for i in waiting):
                    runtime.activity.card_gone(view["plan_hash"], code="CARD_GONE", words="The card is no longer waiting")
                    view = runtime.activity.view()
            except Exception:  # noqa: BLE001 - a read never fails on this
                pass
        return {"schema": "robot-gate.activity/0.1", **view}

    @app.post("/v1/hold")
    async def post_hold(request: Request) -> dict[str, Any]:
        return await _run_stop(request, "hold", "operator_software_hold", runtime.engage_hold)

    @app.post("/v1/release")
    def post_release(
        request: Request,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> dict[str, Any]:
        tier, operator, phys_ok, sm_ok = _verify_clear_auth_and_attestation(request, payload)
        ok, res = runtime.release_hold(
            tier,
            operator=operator,
            physical_estop_verified=phys_ok,
            stop_means_confirmed=sm_ok,
        )
        if not ok:
            raise HTTPException(status_code=403, detail=res["message"])
        return res

    @app.get("/v1/audit/receipts")
    def get_audit_receipts(
        limit: int = 50,
        decision: str | None = None,
        event_prefix: str | None = None,
    ) -> dict[str, Any]:
        return runtime.get_audit_receipts(limit=limit, decision=decision, event_prefix=event_prefix)

    @app.get("/v1/audit/export-ev03")
    def get_audit_export_ev03() -> dict[str, Any]:
        return runtime.export_ev03_bundle()

    @app.get("/v1/compliance-pack")
    def get_compliance_pack(
        organization: str | None = None,
        embodiment: str | None = None,
    ) -> Response:
        """Generate, offline-verify (0 private keys), and stream graft-compliance-pack.zip."""
        import zipfile

        with tempfile.TemporaryDirectory(prefix="graft_cpack_") as td:
            try:
                pack = generate_compliance_pack(
                    workspace_root,
                    output_dir=Path(td),
                    zip_filename="graft-compliance-pack.zip",
                    organization=(organization.strip() if organization else None),
                    embodiment=(embodiment.strip() if embodiment else config.embodiment),
                )
                ver = verify_compliance_pack(pack.zip_path)
            except Exception as exc:
                raise HTTPException(
                    status_code=500,
                    detail=f"COMPLIANCE_PACK_GENERATION_FAILED: {exc}",
                ) from exc

            if not ver.valid:
                raise HTTPException(
                    status_code=500,
                    detail=f"COMPLIANCE_PACK_VERIFY_FAILED: {'; '.join(ver.errors)}",
                )

            # Defense-in-depth: double-check 0 .pem files before streaming bytes
            with zipfile.ZipFile(pack.zip_path, "r") as zf:
                pem_entries = [n for n in zf.namelist() if n.lower().endswith(".pem")]
                if pem_entries:
                    raise HTTPException(
                        status_code=500,
                        detail=f"PRIVATE_KEY_LEAK_BLOCKED: prohibited .pem entries detected: {pem_entries}",
                    )
            zip_bytes = pack.zip_path.read_bytes()

        return Response(
            content=zip_bytes,
            media_type="application/zip",
            headers={
                "Content-Disposition": 'attachment; filename="graft-compliance-pack.zip"',
                "Cache-Control": "no-store",
                "X-Graft-Manifest-Sha256": pack.manifest_sha256,
                "X-Graft-Compliance-Status": pack.overall_status,
                "X-Graft-Files-Verified": str(ver.files_verified),
                "X-Graft-Private-Keys-Exposed": "0",
            },
        )

    @app.get("/v1/vault/status")
    def get_vault_status(
        robot_id: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Return opt-in Cloudflare D1 Hosted Fleet Vault status (zero network when GRAFT_VAULT_API_KEY unset)."""
        res = fetch_vault_status(robot_id=robot_id, limit=limit)
        data = res.to_dict()
        data["configured"] = bool((os.environ.get("GRAFT_VAULT_API_KEY") or "").strip())
        data["portal_url"] = "https://graftrobotics.ai/vault/?demo=1"
        return data

    @app.post("/v1/vault/push")
    def post_vault_push(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        """Opt-in push of latest signed gate_receipt.json to Hosted Fleet Vault (fail-closed when offline)."""
        api_key = (os.environ.get("GRAFT_VAULT_API_KEY") or "").strip()
        if not api_key:
            raise HTTPException(
                status_code=400,
                detail="Offline mode: GRAFT_VAULT_API_KEY not configured",
            )
        res = push_receipt_to_vault(
            workspace_root,
            robot_id=(str(payload.get("robot_id")).strip() if payload.get("robot_id") else None),
            cell_name=(str(payload.get("cell_name")).strip() if payload.get("cell_name") else None),
            compliance_standard=(
                str(payload.get("compliance_standard")).strip()
                if payload.get("compliance_standard")
                else None
            ),
            api_key=api_key,
            vault_url=(str(payload.get("vault_url")).strip() if payload.get("vault_url") else None),
        )
        append_audit_record(
            workspace_root / config.audit_path,
            event="vault.push",
            decision="ALLOW" if res.ok else "DENY",
            details={
                "status": res.status,
                "receipt_id": res.receipt_id,
                "receipt_sha256": res.receipt_sha256,
                "alerts": len(res.alerts),
                "error": res.error,
            },
        )
        if not res.ok:
            code = res.http_status if (res.http_status and 400 <= res.http_status < 600) else 502
            raise HTTPException(status_code=code, detail=res.error or "Vault push failed")
        return res.to_dict()

    @app.get("/v1/health")
    def get_health(request: Request) -> dict[str, Any]:
        remote = not _is_loopback_host(bind_host) and not _request_is_loopback(request)
        if remote and not getattr(request.state, "health_full", False):
            # A caller from another machine with no credential: only what it needs to know that
            # the gate answers and whether it is held. No cell path, mode or watchdog address,
            # and no watchdog request is made for it.
            return {"ok": True, "version": __version__, "estop_latched": runtime.estop_latched}
        return {
            "ok": True,
            "version": __version__,
            "mode": runtime.mode,
            "workspace": str(runtime.root),
            "estop_latched": runtime.estop_latched,
            "watchdog": runtime._watchdog_status(),
            "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
        }

    @app.get("/v1/status")
    def get_status() -> dict[str, Any]:
        return runtime.status()

    @app.get("/v1/interop/status")
    def get_interop_status(recent_limit: int = 20) -> dict[str, Any]:
        clamped_limit = max(0, min(100, int(recent_limit)))
        return runtime.interop_status(recent_limit=clamped_limit)

    @app.post("/v1/interop/peers")
    def post_interop_peers(
        request: Request,
        payload: dict[str, Any] = Body(...),
    ) -> JSONResponse:
        _require_loopback_caller(request, action_label="register trusted interop peers")
        _verify_admin_clear_token(request, action_label="register trusted interop peers")
        persist = bool(payload.get("persist", False)) if isinstance(payload, dict) else False
        status_code, body = runtime.register_interop_peer(payload, persist=persist)
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/interop/propose")
    def post_interop_propose(payload: dict[str, Any] = Body(...)) -> JSONResponse:
        status_code, body = runtime.interop_propose(payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/interop/lease")
    def post_interop_lease(payload: dict[str, Any] = Body(...)) -> JSONResponse:
        status_code, body = runtime.interop_lease(payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/sensors/fabric")
    def get_sensors_fabric(max_bytes: int = 4096) -> dict[str, Any]:
        try:
            return runtime.sensor_fabric_status(max_bytes=int(max_bytes))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/v1/sensors/register")
    def post_sensors_register(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            return runtime.register_fabric_sensor(payload)
        except (KeyError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/v1/sensors/ingest")
    def post_sensors_ingest(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            return runtime.ingest_fabric_sensor(payload)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    # --- Multi-Robot Shop / Datacenter Swarm Board (`ShopSwarmBoard`, 0 PL/SIL) ---
    @app.get("/v1/swarm/board")
    def get_swarm_board(scope_uri: str | None = None, limit: int = 50) -> dict[str, Any]:
        try:
            return runtime.swarm_board_snapshot(scope_uri=scope_uri, limit=int(limit))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/v1/swarm/tasks")
    def post_swarm_tasks(payload: dict[str, Any] = Body(...)) -> JSONResponse:
        status_code, body = runtime.swarm_create_task(payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/swarm/tasks/{task_id}/claim")
    def post_swarm_task_claim(
        task_id: str,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> JSONResponse:
        status_code, body = runtime.swarm_claim_task(task_id, payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/swarm/tasks/{task_id}/complete")
    def post_swarm_task_complete(
        task_id: str,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> JSONResponse:
        status_code, body = runtime.swarm_complete_task(task_id, payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/swarm/hold")
    def post_swarm_hold(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        """Engage fail-closed scoped segment HOLD on ShopSwarmBoard (0 PL/SIL; never replaces ISO 13850 E-stop)."""
        return runtime.swarm_engage_hold(payload)

    # --- P1 MicroDuck Single-Bus-Owner Routes (0 PL/SIL) ---

    @app.get("/v1/microduck/status")
    def get_microduck_status(request: Request) -> dict[str, Any]:
        """Read-only MicroDuck bridge status, limits, HOLD state, and hard-gate snapshot (0 PL/SIL)."""
        return runtime.microduck_status(session_mode=getattr(request.state, "session_mode", runtime.session_mode))

    @app.post("/v1/microduck/propose")
    def post_microduck_propose(
        request: Request,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> JSONResponse:
        """Propose and monotonically clamp a MicroDuck command (dry-run only; gated by HOLD, SensorFabric, ZoneLease, Remote-NOC)."""
        status_code, body = runtime.microduck_propose(
            payload,
            session_mode=getattr(request.state, "session_mode", runtime.session_mode),
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/microduck/execute")
    def post_microduck_execute(
        request: Request,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> JSONResponse:
        """Execute a proposed MicroDuck command through the single-bus-owner client (requires L1+, local/interlocked, unheld, valid gates)."""
        status_code, body = runtime.microduck_execute(
            payload,
            session_mode=getattr(request.state, "session_mode", runtime.session_mode),
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/microduck/thermal")
    def get_microduck_thermal(
        request: Request,
        include_grid: bool = True,
        max_age_s: float = DEFAULT_THERMAL_TTL_S,
    ) -> dict[str, Any]:
        """Read-only latest Qwiic MLX90640/AMG8833 thermal frame and hotspot/ToF telemetry (0 PL/SIL)."""
        return runtime.microduck_thermal_latest(
            include_grid=bool(include_grid),
            max_age_s=float(max_age_s),
            session_mode=getattr(request.state, "session_mode", runtime.session_mode),
        )

    @app.post("/v1/microduck/thermal")
    def post_microduck_thermal(
        request: Request,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> JSONResponse:
        """Ingest a live Qwiic MLX90640/AMG8833 thermal frame from MicroDuck thermald (0 PL/SIL; RAM-only)."""
        status_code, body = runtime.microduck_thermal_ingest(
            payload,
            session_mode=getattr(request.state, "session_mode", runtime.session_mode),
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/microduck/thermal/history")
    def get_microduck_thermal_history(
        request: Request,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Read-only recent zero-pixel thermal frame summaries (0 PL/SIL)."""
        return runtime.microduck_thermal_history(
            limit=int(limit),
            session_mode=getattr(request.state, "session_mode", runtime.session_mode),
        )

    @app.get("/v1/workspace")
    def get_workspace() -> dict[str, Any]:
        manifest = load_manifest(workspace_root / config.manifest_path)
        emb = manifest.get_embodiment(config.embodiment)
        prof_path = workspace_root / config.hardware_profile_path
        prof = HardwareSnapshot.load(prof_path).to_dict() if prof_path.exists() else None
        rec_path = workspace_root / config.receipt_path
        rec = GateReceipt.load(rec_path).to_dict() if rec_path.exists() else None
        return {
            "embodiment": {
                "name": emb.name,
                "hal_driver": emb.hal_driver,
                "dof": emb.dof,
                "workspace": {"min": list(emb.workspace.bmin), "max": list(emb.workspace.bmax)},
                "exclusions": [
                    {"name": ex.name, "min": list(ex.bmin), "max": list(ex.bmax)}
                    for ex in emb.exclusions
                ],
                "max_tcp_velocity_mps": emb.max_tcp_velocity_mps,
                "max_contact_force_n": emb.max_contact_force_n,
                "min_bus_voltage_v": emb.min_bus_voltage_v,
                "max_temp_c": emb.max_temp_c,
                "max_joint_drift_rad": emb.max_joint_drift_rad,
                "max_tcp_drift_mm": emb.max_tcp_drift_mm,
                "allowed_tools": list(emb.allowed_tools),
            },
            "hardware_profile": prof,
            "latest_receipt": rec,
        }

    @app.get("/v1/servos/read")
    def get_servos_read(port: str | None = None, save_baseline: bool = False) -> Any:
        """Thread-safe, strictly read-only Feetech STS3215 telemetry read across IDs 1..6.

        A read never changes the hardware baseline: that is ``POST /v1/snapshot`` with
        ``{"live": true}``. A ``port`` other than the configured one is refused.
        """
        if save_baseline:
            return JSONResponse(
                status_code=400,
                content=deny_body(
                    "BASELINE_NEEDS_POST",
                    "a GET never writes the hardware baseline; send POST /v1/snapshot with "
                    '{"live": true} to save one.',
                ),
            )
        res = runtime.read_live_servos(port=port)
        if res.get("code") == PORT_NOT_CONFIGURED:
            return JSONResponse(status_code=400, content=res)
        return res

    @app.get("/v1/camera/status")
    def get_camera_status(request: Request) -> Any:
        """Inspect connected USB gripper camera status (auto-detects /dev/video*, never 500).
        A device bearer needs the camera scope and the camera offered (cameras.device_camera_refusal)."""
        from .cameras import device_camera_refusal

        refused = device_camera_refusal(request, runtime, "/v1/camera/status")
        if refused is not None:
            return JSONResponse(status_code=refused[0], content=refused[1], headers=refused[2])
        return runtime.camera.status_snapshot(trigger_start=True, wait_s=1.8)

    @app.get("/v1/camera/frame.jpg")
    def get_camera_frame(request: Request, source: str | None = None, cached: str | None = None) -> Response:
        """Serve the latest JPEG of a named camera (or the Warm Workshop offline status JPEG).

        ``source``: ``wrist`` (the default, the gripper camera) or ``oakd`` (one frame from the
        OAK-D sidecar on loopback), or another name from gate.yaml ``cameras``. ``cached=1``
        answers from the frame the gate holds, after waiting at most cameras.CACHED_WAIT_S for a
        fetch from an HTTP camera (the phone link always asks this way). A camera fault is never an error: the placeholder
        JPEG with ``X-Camera-Connected: false``. ``X-Camera-Frame-Age-Ms`` is the newest frame's
        age, when there has been one. A device bearer needs the camera scope and the camera
        offered in gate.yaml, on every bind (cameras.device_camera_refusal)."""
        from .cameras import device_camera_refusal

        refused = device_camera_refusal(request, runtime, "/v1/camera/frame.jpg")
        if refused is not None:
            return JSONResponse(status_code=refused[0], content=refused[1], headers=refused[2])
        cached_only = str(cached or "").strip().lower() in ("1", "true", "yes")
        got = runtime.cameras.frame(source, cached_only=cached_only, wait_s=1.8)
        if got is None:
            # A stable code, so a phone can tell "no such camera here" from an older gate.
            from .cameras import CAMERA_SOURCE_UNKNOWN_WORDS

            return JSONResponse(
                status_code=404,
                content={**deny_body("CAMERA_SOURCE_UNKNOWN", CAMERA_SOURCE_UNKNOWN_WORDS),
                         "detail": "unknown camera source", "sources": runtime.cameras.names()},
            )
        headers = {
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Camera-Connected": "true" if got["connected"] else "false",
            # A paired phone gets the product label, never the device path (D2); callers on the
            # robot itself (the workbench, the chess bridge) keep the device name.
            "X-Camera-Device": got["label"] if _device_bearer_presented(request) else got["device"],
        }
        if got["age_ms"] is not None:
            headers["X-Camera-Frame-Age-Ms"] = str(max(0, int(got["age_ms"])))
        return Response(content=got["jpeg"], media_type="image/jpeg", headers=headers)

    @app.get("/v1/camera/stream.mjpg")
    def get_camera_stream(request: Request, max_frames: int = 0) -> Response:
        """Serve multipart MJPEG live gripper camera stream backed by thread-safe frame cache.
        A device bearer needs the camera scope and the camera offered (cameras.device_camera_refusal)."""
        from .cameras import device_camera_refusal

        refused = device_camera_refusal(request, runtime, "/v1/camera/stream.mjpg")
        if refused is not None:
            return JSONResponse(status_code=refused[0], content=refused[1], headers=refused[2])

        from .cameras import camera_on_in_gate_yaml
        from .device_auth import TOKEN_PREFIX

        _scheme, _, _presented = (request.headers.get("authorization") or "").strip().partition(" ")
        device_bearer = getattr(request.state, "device", None) is not None or (
            _scheme.lower() == "bearer" and _presented.strip().startswith(TOKEN_PREFIX))

        def _frame_generator():
            sent = 0
            while True:
                # A device bearer's open stream ends as soon as gate.yaml stops offering the camera.
                if device_bearer and not camera_on_in_gate_yaml(runtime.root):
                    break
                jpeg_bytes, _, _ = runtime.camera.get_frame_jpeg(wait_s=1.0)
                yield (
                    b"--frame\r\n"
                    b"Content-Type: image/jpeg\r\n"
                    + f"Content-Length: {len(jpeg_bytes)}\r\n\r\n".encode("ascii")
                    + jpeg_bytes
                    + b"\r\n"
                )
                sent += 1
                if max_frames > 0 and sent >= max_frames:
                    break
                time.sleep(0.12)

        return StreamingResponse(
            _frame_generator(),
            media_type="multipart/x-mixed-replace; boundary=frame",
            headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
        )

    @app.get("/v1/bob/status")
    def get_bob_status() -> dict[str, Any]:
        """Read current Bob (SO-ARM101) arm state, named safe poses, joint limits, and Trust Ladder caps."""
        return runtime.bob_arm_status()

    @app.post("/v1/bob/move")
    def post_bob_move(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Safe bounded Bob (SO-ARM101) live/sim arm execution gated by Envelope 0.2, 6/6 servo health, and L1-L3 caps."""
        status_code, body = runtime.move_bob(
            pose=payload.get("pose"),
            joints_deg=payload.get("joints_deg"),
            xyz_m=payload.get("xyz_m") if "xyz_m" in payload else payload.get("target_xyz_m"),
            gripper_pct=payload.get("gripper_pct"),
            speed_pct=payload.get("speed_pct"),
            force_n=payload.get("force_n", 6.0),
            live_hardware=bool(payload.get("live_hardware", False)),
            confirm_hardware_estop=bool(payload.get("confirm_hardware_estop", False)),
            skill_hash=payload.get("skill_hash"),
            port=payload.get("port"),
            authorization=payload.get("authorization"),
            zone_id=payload.get("zone_id") or payload.get("require_zone_lease"),
            actor_id=payload.get("actor_id") or payload.get("robot_id"),
        )
        return JSONResponse(status_code=status_code, content=body)

    # ------------------------------------------------------------------
    # Full auto (L3_AUTONOMOUS_FROZEN) from the phone: a fresh signed AUTHORIZE activates the
    # existing autonomy lease; the phone's signed heartbeat is the dead-man; HOLD always ends it.
    # ------------------------------------------------------------------
    @app.get("/v1/autonomy/full-auto")
    def get_full_auto() -> dict[str, Any]:
        """Full-auto state for the phone, glasses and Watch: on/off, time left, heartbeat age."""
        runtime.full_auto.tick()
        return runtime.full_auto.status()

    @app.post("/v1/autonomy/full-auto/request")
    def post_full_auto_request(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Hold the full-auto unlock card (`autonomy.lease`) for the named approver's Face ID.

        Only a paired phone may ask: a device bearer with the authorize scope. The heartbeat
        device id is that bearer's device id; a `device_id` in the body is ignored."""
        device = getattr(request.state, "device", None)
        if device is None or SCOPE_AUTHORIZE not in device.scopes:
            reason = (
                "full auto is requested from a paired phone: send its device bearer "
                "(Authorization: Bearer rgd_...) with the authorize scope"
            )
            append_audit_record(
                workspace_root / config.audit_path,
                event="autonomy.full_auto.request",
                decision="DENY",
                details={"code": "FULL_AUTO_DEVICE_REQUIRED", "device_id": device.device_id if device else None},
            )
            return JSONResponse(status_code=403, content=deny_body("FULL_AUTO_DEVICE_REQUIRED", reason))
        try:
            item = runtime.full_auto.request(
                payload,
                proposer_id=_proposer_id(request, payload),
                device_id=device.device_id,
                device_principal_id=device.principal_id,
            )
        except HitlDenied as exc:
            status = 409 if exc.code == "FULL_AUTO_REQUEST_HELD_BY_ANOTHER_DEVICE" else 412
            return JSONResponse(status_code=status, content=deny_body(exc.code, exc.reason))
        return JSONResponse(status_code=200, content={"decision": "PENDING", **item.public_view()})

    @app.post("/v1/autonomy/full-auto/activate")
    def post_full_auto_activate(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Turn full auto on with the fresh AUTHORIZE for the pending `autonomy.lease` card."""
        try:
            body = runtime.full_auto.activate(payload.get("authorization"))
        except HitlDenied as exc:
            return JSONResponse(status_code=403, content=deny_body(exc.code, exc.reason))
        return JSONResponse(status_code=200, content=body)

    @app.post("/v1/autonomy/full-auto/heartbeat")
    def post_full_auto_heartbeat(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """The phone's signed dead-man heartbeat (PENDANT_HEARTBEAT shape + lease_id, seq)."""
        try:
            body = runtime.full_auto.heartbeat(payload.get("heartbeat", payload))
        except HitlDenied as exc:
            return JSONResponse(status_code=403, content=deny_body(exc.code, exc.reason))
        return JSONResponse(status_code=200, content=body)

    @app.post("/v1/autonomy/full-auto/end")
    def post_full_auto_end(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        """Turn full auto off (back to L2). Needs no approval; HOLD also ends it."""
        return runtime.full_auto.end(str(payload.get("reason") or "operator_ended")[:120])

    # ------------------------------------------------------------------
    # RG-4 / RG-5: console pairing, approver enrollment, per-device bearers. The console routes
    # answer only on loopback and only with the clear token a person types at the console.
    # ------------------------------------------------------------------
    def _require_console(request: Request, *, action_label: str) -> None:
        _require_loopback_caller(request, action_label=action_label)
        _verify_admin_clear_token(request, action_label=action_label)

    @app.get("/v1/console/servo-survey")
    def get_console_servo_survey(request: Request) -> JSONResponse:
        """Read-only servo survey (calibration stage 1): per servo, present position, load, current,
        voltage, temperature and the EEPROM angle limits and offset. PING and READ packets only.
        Console only (loopback and the clear token). Refused while a bob.sequence runs or a move
        is in flight. Without a servo port, plain sim values marked ``sim``."""
        _require_console(request, action_label="read the servo survey")
        status, body = runtime.servo_survey()
        return JSONResponse(status_code=status, content=body)

    @app.get("/v1/console/tls")
    def get_console_tls(request: Request) -> dict[str, Any]:
        """The TLS certificate fingerprint, for the console screen only (the phone pins it from the QR)."""
        _require_console(request, action_label="read the TLS fingerprint")
        fp = getattr(app.state, "tls_sha256", None)
        return {"tls": bool(fp), "sha256": fp, "display": format_tls_fingerprint(fp) if fp else None}

    _HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")

    @app.post("/v1/pair/begin")
    def post_pair_begin(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Start a pairing session and return its QR (gate URL, TLS pin, RURI, cell key, one-time
        code, Auth QR session). Console only.

        Pairing 0.2: every session makes a 16-byte secret; the reply carries it (``secret``) and
        the pairing link (``link``, when ``gate_url`` is https) once. Neither is logged or
        audited. ``tls_sha256`` (64 hex, the phone link's certificate) fills the QR's pin;
        ``require_match_code: true`` lets only a match-code client complete. A new session
        revokes every provisional device (paired, match code not typed yet)."""
        _require_console(request, action_label="start pairing")
        gate_url = str(payload.get("gate_url") or "").strip() or str(request.base_url).rstrip("/")
        req_tls = payload.get("tls_sha256")
        if req_tls is not None and not (isinstance(req_tls, str) and _HEX64.match(req_tls)):
            return JSONResponse(
                status_code=422, content=deny_body("PAIRING_BAD_REQUEST", "tls_sha256 must be 64 hex characters")
            )
        require_match = payload.get("require_match_code", False)
        if not isinstance(require_match, bool):
            return JSONResponse(
                status_code=422, content=deny_body("PAIRING_BAD_REQUEST", "require_match_code must be true or false")
            )
        tls_sha = req_tls.lower() if isinstance(req_tls, str) else getattr(app.state, "tls_sha256", None)
        ruri = runtime.hitl.ruri()
        cell_key = runtime.hitl.cell_public()
        with runtime._pairing_flow_lock:
            runtime.expire_pairing_enrollments()
            revoked = runtime.revoke_provisional_devices("new_pairing_begun")
            sess, code, secret = runtime.pairing.begin(
                gate_url=gate_url, tls_sha256=tls_sha, ruri=ruri, cell_key=cell_key, require_match_code=require_match
            )
        qr = sess.qr_with_code(code)
        link = None
        host_port = link_host_port(gate_url)
        cell = cell_pin_text(cell_key, ruri)
        if host_port and tls_sha and cell:
            try:
                link = pairing_link(host_port=host_port, secret=secret, tls_sha256_hex=tls_sha, cell=cell)
            except ValueError:
                link = None
        qr_text = base64.urlsafe_b64encode(json.dumps(qr, separators=(",", ":")).encode()).decode().rstrip("=")
        qr_svg = None
        try:
            import segno

            qr_svg = segno.make(qr_text, error="m").svg_data_uri(scale=4)
        except Exception:  # noqa: BLE001 - the text form still works
            qr_svg = None
        append_audit_record(
            workspace_root / config.audit_path,
            event="pair.begin",
            decision="ALLOW",
            details={
                "pairing_id": sess.pairing_id,
                "tls": bool(tls_sha),
                "gate_url": gate_url,
                "require_match_code": require_match,
                "link": link is not None,
                "revoked_provisional": revoked,
            },
        )
        warn = None
        if not tls_sha and not _is_loopback_host(urlparse(gate_url).hostname or ""):
            warn = "This gate has no TLS. The phone refuses to pair with a non-loopback gate without TLS (serve --tls)."
        return JSONResponse(
            status_code=200,
            content={
                "pairing_id": sess.pairing_id,
                "qr": qr,
                "qr_text": qr_text,
                "qr_svg_data_uri": qr_svg,
                "expires_at_ms": qr["expires_at_ms"],
                "warning": warn,
                "secret": secret_text(secret),
                "link": link,
            },
            headers={"Cache-Control": "no-store"},
        )

    def _pair_complete_refusal(sess: Any, status: int, code: str, reason: str) -> JSONResponse:
        append_audit_record(
            workspace_root / config.audit_path,
            event="pair.complete",
            decision="DENY",
            details={"pairing_id": sess.pairing_id, "code": code},
        )
        return JSONResponse(status_code=status, content=deny_body(code, reason))

    @app.post("/v1/pair/complete")
    def post_pair_complete(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """The phone finishes pairing with the one-time code. Returns its device bearer once and
        holds its approver enrollment until a person confirms it at the robot.

        With ``client.match_code: 1`` (required for a session begun with ``require_match_code``)
        an enrollment is required, the bearer is provisional (honoured only for ``GET
        /v1/ready`` until the match code is typed at the robot), and the reply carries the
        pairing id, the pin, the cell key and the enrollment's nonce. Without ``client``: the
        0.8.0 behaviour."""
        # The code is taken, the device issued and its enrollment held under the pairing lock:
        # a new pair/begin runs before or after all of it, never in between.
        with runtime._pairing_flow_lock:
            return _pair_complete_flow(request, payload)

    def _pair_complete_flow(request: Request, payload: dict[str, Any]) -> JSONResponse:
        try:
            sess = runtime.pairing.take(str(payload.get("one_time_code") or ""))
        except PairingError as exc:
            # No valid code means no credential: coalesced per source.
            runtime.refusal_rows.note("pair.complete", exc.code, _stop_source(request), {"code": exc.code})
            return JSONResponse(status_code=exc.status, content=deny_body(exc.code, exc.reason))
        kind = str(payload.get("kind") or "phone")
        client = payload.get("client")
        client_mc = client.get("match_code") if isinstance(client, dict) else None
        match_mode = isinstance(client_mc, int) and not isinstance(client_mc, bool) and client_mc == 1
        if sess.require_match_code and not match_mode:
            return _pair_complete_refusal(
                sess,
                422,
                "MATCH_CODE_CLIENT_REQUIRED",
                "this robot pairs only with an app that shows a match code. Update HearAura.",
            )
        if match_mode and payload.get("enrollment") is None:
            return _pair_complete_refusal(
                sess, 422, "ENROLLMENT_REQUIRED", "pairing with a match code needs the phone's approver enrollment"
            )
        entry = fp = None
        if payload.get("enrollment") is not None:
            try:
                entry, fp = entry_from_enrollment(decode_enrollment(payload["enrollment"]))
            except Exception as exc:  # noqa: BLE001 - any malformed payload is a refusal
                return _pair_complete_refusal(sess, 422, "ENROLLMENT_INVALID", str(exc)[:240])
        try:
            rec, token = runtime.device_bearers.issue(
                label=str(payload.get("device_label") or kind),
                kind=kind,
                # A device gets its principal only when its enrollment is confirmed at the robot
                # (the match code, or the fingerprint for a phone without match codes): never
                # from its own claim.
                principal_id=None,
                pairing_id=sess.pairing_id,
                provisional=match_mode,
            )
        except ValueError as exc:
            return _pair_complete_refusal(sess, 422, "PAIRING_BAD_REQUEST", str(exc)[:240])
        pe = None
        already_pinned = False
        if entry is not None and fp is not None:
            already_pinned = match_mode and runtime._pinned_approver_for(entry) is not None
            pe = runtime.pairing.hold_enrollment(
                sess, rec.device_id, entry, fp, match_code_supported=match_mode, already_pinned=already_pinned
            )
        details: dict[str, Any] = {
            "pairing_id": sess.pairing_id,
            "device_id": rec.device_id,
            "kind": kind,
            "scopes": list(rec.scopes),
            "enrollment_fingerprint": fp,
        }
        if match_mode:
            details.update({"provisional": True, "match_code": True, "already_pinned": already_pinned})
        append_audit_record(workspace_root / config.audit_path, event="pair.complete", decision="ALLOW", details=details)
        legacy_view = None
        if pe is not None:
            legacy_view = {
                k: v
                for k, v in pe.public_view().items()
                if k not in ("match_code_supported", "attempts_left", "already_pinned")
            }
        if not match_mode:
            return JSONResponse(
                status_code=200,
                content={
                    "device_id": rec.device_id,
                    "bearer": token,
                    "scopes": list(rec.scopes),
                    "auth_qr_session_id": sess.auth_qr_session_id,
                    "enrollment": legacy_view,
                    "note": "The bearer is shown once. It lets the device in; it never approves anything.",
                },
            )
        assert pe is not None and legacy_view is not None  # match mode always holds an enrollment
        return JSONResponse(
            status_code=200,
            content={
                "device_id": rec.device_id,
                "bearer": token,
                "scopes": list(rec.scopes),
                "auth_qr_session_id": sess.auth_qr_session_id,
                "pairing_id": sess.pairing_id,
                "provisional": True,
                "tls_sha256": sess.tls_sha256,
                "cell": {
                    "ruri": sess.qr.get("ruri"),
                    "cell_id": runtime.hitl.cell_id(),
                    "cell_pq_kid": sess.qr.get("cell_pq_kid"),
                    "cell_ed25519_pub": sess.qr.get("cell_ed25519_pub"),
                    "cell_ml_dsa_pub_sha256": sess.qr.get("cell_ml_dsa_pub_sha256"),
                },
                "enrollment": {
                    **legacy_view,
                    "status": "waiting",
                    "already_pinned": already_pinned,
                    "match_nonce": pe.match_nonce,
                    "match_digits": MATCH_DIGITS,
                },
                "note": (
                    "The bearer is shown once. It is provisional: until the match code is typed at "
                    "the robot it reads only GET /v1/ready. It never approves anything."
                ),
            },
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/v1/pair/enrollments")
    def get_pair_enrollments() -> dict[str, Any]:
        """Enrollments waiting for a person to confirm them at the robot (public keys and counters
        only; never the nonce, the match key or the match code)."""
        runtime.expire_pairing_enrollments()
        return {"enrollments": [e.public_view() for e in runtime.pairing.pending_enrollments()]}

    @app.get("/v1/pair/devices")
    def get_pair_devices() -> dict[str, Any]:
        runtime.expire_pairing_enrollments()
        return {"devices": runtime.device_bearers.devices()}

    @app.post("/v1/pair/cancel")
    def post_pair_cancel(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """End the open pairing session and revoke its provisional device. Console only
        (loopback and the clear token). ``pairing_id`` (optional) names the session: another
        open session is left alone, and a provisional device of the named session is revoked
        even when its session already ended. Full devices are never touched. Replies
        ``{"cancelled": bool, "pairing_id": str | null, "revoked": [device ids]}``."""
        _require_console(request, action_label="cancel pairing")
        raw_id = payload.get("pairing_id")
        if raw_id is not None and not (isinstance(raw_id, str) and 0 < len(raw_id) <= 64):
            return JSONResponse(
                status_code=422, content=deny_body("PAIRING_BAD_REQUEST", "pairing_id must be a pairing id")
            )
        with runtime._pairing_flow_lock:
            ended = runtime.pairing.cancel(raw_id)
            pid = ended.pairing_id if ended is not None else raw_id
            revoked: list[str] = []
            if pid is not None:
                ids = {
                    str(d["device_id"])
                    for d in runtime.device_bearers.devices()
                    if d.get("pairing_id") == pid and d.get("provisional") and not d.get("revoked")
                }
                revoked = runtime.revoke_provisional_devices("pairing_cancelled", device_ids=ids) if ids else []
        append_audit_record(
            workspace_root / config.audit_path,
            event="pair.cancel",
            decision="ALLOW",
            details={"pairing_id": pid, "session_ended": ended is not None, "revoked": revoked},
        )
        return JSONResponse(
            status_code=200,
            content={"cancelled": ended is not None, "pairing_id": ended.pairing_id if ended else None, "revoked": revoked},
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/pair/revoke")
    def post_pair_revoke(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Revoke a device bearer. Console only. An enrollment still waiting for it is dropped."""
        _require_console(request, action_label="revoke a device")
        with runtime._pairing_flow_lock:
            rec = runtime.device_bearers.revoke(
                str(payload.get("device_id") or ""), reason=str(payload.get("reason") or "revoked_at_console")
            )
            if rec is None:
                return JSONResponse(status_code=404, content=deny_body("DEVICE_NOT_FOUND", "no such device"))
            runtime.pairing.drop_for_devices({rec.device_id})
        append_audit_record(
            workspace_root / config.audit_path, event="pair.revoke", decision="ALLOW", details={"device_id": rec.device_id}
        )
        return JSONResponse(status_code=200, content={"revoked": True, **rec.public_view()})

    @app.post("/v1/approvers/enroll")
    def post_approvers_enroll(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """A person at the robot confirms a held enrollment (clear token, tier=commission): by
        ``match_code`` (the 6 digits the phone shows; spaces ignored) or, for phones without
        match codes, by ``fingerprint``. The gate pins the key in ROBOT.md
        safety.hitl_approvers, re-signs ROBOT.md, and drops the cell to L0; a key that is
        already pinned only makes the device's bearer full."""
        _require_console(request, action_label="enroll an approver")
        if str(payload.get("tier") or "") != "commission":
            return JSONResponse(status_code=403, content=deny_body("COMMISSION_TIER_REQUIRED", "enrollment requires tier='commission'"))
        raw_mc = payload.get("match_code")
        try:
            ok, body = runtime.enroll_approver(
                pairing_id=str(payload.get("pairing_id") or ""),
                fingerprint=None if raw_mc is not None else str(payload.get("fingerprint") or ""),
                match_code=None if raw_mc is None else str(raw_mc),
                operator=str(payload.get("operator") or "console"),
            )
        except PairingError as exc:
            append_audit_record(
                workspace_root / config.audit_path,
                event="approvers.enroll",
                decision="DENY",
                details={"code": exc.code, "pairing_id": str(payload.get("pairing_id") or "")[:40]},
            )
            content = deny_body(exc.code, exc.reason)
            left = getattr(exc, "attempts_left", None)
            if isinstance(left, int):
                content["attempts_left"] = left
            return JSONResponse(status_code=exc.status, content=content)
        return JSONResponse(status_code=200 if ok else 409, content=body)

    @app.get("/v1/autonomy/runner")
    def get_autonomy_runner() -> dict[str, Any]:
        """Read Phase 2 local Watch Space autonomy runner status, lease validity, and 30s heartbeat remaining (0 PL/SIL)."""
        return runtime.autonomy_runner.status()

    @app.post("/v1/autonomy/runner")
    def post_autonomy_runner(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Control Phase 2 local Watch Space autonomy runner (status, start, step, stop, heartbeat; 0 PL/SIL)."""
        status_code, body = runtime.autonomy_runner.handle_action(payload)
        return JSONResponse(status_code=status_code, content=body)

    @app.get("/v1/gripper/status")
    def get_gripper_status() -> dict[str, Any]:
        """Read current gripper simulated/live state, Trust Ladder eligibility, and calibrated clamps."""
        return runtime.gripper_status()

    @app.post("/v1/gripper/command")
    def post_gripper_command(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Safe, bounded manual gripper control (sim default in L0; strictly clamped ID-6 in L1+)."""
        status_code, body = runtime.command_gripper(
            action=str(payload.get("action") or "set"),
            position_pct=payload.get("position_pct"),
            live_hardware=bool(payload.get("live_hardware", False)),
            confirm_hardware_estop=bool(payload.get("confirm_hardware_estop", False)),
            force_n=payload.get("force_n", 6.0),
            material=str(payload.get("material") or "hdpe_shop_tote"),
            mass_kg=payload.get("mass_kg", 0.10),
            port=payload.get("port"),
            authorization=payload.get("authorization"),
            skill_hash=payload.get("skill_hash"),
            zone_id=payload.get("zone_id") or payload.get("require_zone_lease"),
            actor_id=payload.get("actor_id") or payload.get("robot_id"),
        )
        return JSONResponse(status_code=status_code, content=body)

    @app.post("/v1/chat/command")
    def post_chat_command(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        """Natural-language LLM chat command planner gated by Rust graft-core + Hand HAL + Semantic Guard."""
        msg = str(payload.get("message") or "").strip()
        if not msg:
            raise HTTPException(status_code=422, detail="message is required")
        return runtime.chat_command(
            message=msg,
            provider=str(payload.get("provider") or "auto"),
            execute_if_approved=bool(payload.get("execute_if_approved", False)),
            confirm_hardware_estop=bool(payload.get("confirm_hardware_estop", False)),
            authorization=payload.get("authorization"),
        )

    @app.post("/v1/check")
    def post_check(request: Request, payload: dict[str, Any] = Body(default_factory=dict)) -> Any:
        """Run the gate check and write a signed receipt (``{"live": true}``: read the gate's
        own servo bus on its configured port). One check at a time (409 ``CHECK_NOT_NOW``).

        From a device bearer (a paired phone, through the phone link) only ``live`` is read,
        it must be true, and the check is refused with 409 ``CHECK_NOT_NOW`` while the motors
        are armed, full auto or the autonomy runner is on, or a move is in flight."""
        device = getattr(request.state, "device", None)
        if device is not None:
            if payload.get("live") is not True:
                return JSONResponse(
                    status_code=422,
                    content=deny_body("BODY_INVALID", "a paired phone asks only for the live check: {\"live\": true}"),
                )
            # Only a device whose confirmed key is pinned as an approver may ask: a check can
            # replace the cell's receipt, and other devices cannot approve what follows.
            if not runtime.device_is_approver(device):
                try:
                    runtime.refusal_rows.note(
                        "check.refused", "DEVICE_SCOPE_DENIED", f"device:{device.device_id}", {"reason": "not_an_approver"}
                    )
                except Exception:  # noqa: BLE001 - the refusal is answered either way
                    pass
                return JSONResponse(
                    status_code=403,
                    content=deny_body(
                        "DEVICE_SCOPE_DENIED",
                        "only a phone whose key is pinned as an approver may ask for a live check; "
                        "no check was run",
                    ),
                )
            status, body = runtime.run_check(live=True, device=device)
            return JSONResponse(status_code=status, content=body)
        live = bool(payload.get("live", False))
        port_problem = runtime.port_problem(payload.get("port"))
        if port_problem is not None:
            return JSONResponse(status_code=400, content=deny_body(PORT_NOT_CONFIGURED, port_problem.split(": ", 1)[-1]))
        status, body = runtime.run_check(live=live)
        if status == 200:
            return body
        return JSONResponse(status_code=status, content=body)

    @app.post("/v1/snapshot")
    def post_snapshot(payload: dict[str, Any] = Body(default_factory=dict)) -> Any:
        """Record the baseline hardware_profile.json: ``{"live": true}`` reads the rest pose from
        the gate's own bus on its configured port (read only, nothing moves). Refused with 409
        ``CHECK_NOT_NOW`` while armed, in full auto, with the autonomy runner on, with a move in
        flight, or while a check runs. The new baseline voids the live check (it is a watched
        file), so the live check comes after it."""
        live = bool(payload.get("live", False))
        port_problem = runtime.port_problem(payload.get("port"))
        if port_problem is not None:
            return JSONResponse(status_code=400, content=deny_body(PORT_NOT_CONFIGURED, port_problem.split(": ", 1)[-1]))
        status, body = runtime.capture_baseline(live=live)
        if status == 200:
            return body
        return JSONResponse(status_code=status, content=body)

    @app.post("/v1/drift-dry-run")
    def post_drift_dry_run() -> dict[str, Any]:
        """Simulate a realistic voltage sag + joint drift fault without mutating disk."""
        manifest = load_manifest(workspace_root / config.manifest_path)
        emb = manifest.get_embodiment(config.embodiment)
        prof_path = workspace_root / config.hardware_profile_path
        if not prof_path.exists():
            raise HTTPException(status_code=404, detail="hardware_profile.json not found")
        baseline = HardwareSnapshot.load(prof_path)
        mutated = list(baseline.actuators)
        if mutated:
            a0 = mutated[0]
            mutated[0] = ActuatorReading(
                name=a0.name,
                online=True,
                position_rad=a0.position_rad + emb.max_joint_drift_rad * 2.5,
                voltage_v=max(0.0, emb.min_bus_voltage_v - 1.4),
                temp_c=emb.max_temp_c + 4.5,
                load_ratio=a0.load_ratio,
                measured_damping=a0.measured_damping,
                measured_frictionloss=a0.measured_frictionloss,
            )
        faulty = HardwareSnapshot(
            embodiment=baseline.embodiment,
            source="dry_run_injected_drift",
            captured_at=baseline.captured_at,
            actuators=mutated,
            tcp_mm=(
                (baseline.tcp_mm[0] + emb.max_tcp_drift_mm * 3.0, baseline.tcp_mm[1], baseline.tcp_mm[2])
                if baseline.tcp_mm
                else None
            ),
        )
        res = evaluate_hardware_drift(emb, baseline, faulty)
        return {
            "passed": res.passed,
            "failures": res.failures,
            "max_joint_drift_rad": res.max_joint_drift_rad,
            "tcp_drift_mm": res.tcp_drift_mm,
            "min_voltage_v": res.min_voltage_v,
            "max_temp_c": res.max_temp_c,
        }

    @app.post("/v1/arm")
    def post_arm(payload: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
        """Arm the motors. Needs `authorization`: a signed AUTHORIZE for the pending arm request."""
        ok, msg, code = runtime.arm_with_code(authorization=(payload or {}).get("authorization"))
        if not ok:
            # Preconditions (HOLD, watchdog, live check) answer 412 with their code; a refused
            # approval answers 403 with its HITL_ code, as before.
            status = 403 if (code or "").startswith("HITL_") else (409 if code == CODE_CHECK_NOT_NOW else 412)
            return JSONResponse(
                status_code=status,
                content={"detail": msg, "decision": "DENY", "allowed": False, "code": code, "armed": False},
            )
        return JSONResponse(
            status_code=200,
            content={"armed": True, "mode": runtime.mode, "message": msg, "decision": "ALLOW", "allowed": True},
        )

    @app.post("/v1/disarm")
    def post_disarm() -> dict[str, Any]:
        runtime.disarm()
        return {"armed": False, "mode": runtime.mode}

    @app.post("/v1/estop")
    async def post_estop(request: Request) -> dict[str, Any]:
        return await _run_stop(request, "estop", "operator_estop", runtime.latch_estop)

    @app.post("/v1/estop/clear")
    def post_clear_estop(
        request: Request,
        payload: dict[str, Any] = Body(default_factory=dict),
    ) -> dict[str, Any]:
        tier, operator, phys_ok, sm_ok = _verify_clear_auth_and_attestation(request, payload)
        ok, msg = runtime.clear_estop(
            tier,
            operator=operator,
            physical_estop_verified=phys_ok,
            stop_means_confirmed=sm_ok,
        )
        if not ok:
            raise HTTPException(status_code=403, detail=msg)
        out = {"estop_latched": False, "message": msg, "operator": operator, "physical_estop_verified": phys_ok}
        if sm_ok is not None:
            out["stop_means_confirmed"] = sm_ok
        return out

    @app.post("/v1/invoke")
    def post_invoke(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        raw_xyz = payload.get("target_xyz_m")
        if not isinstance(raw_xyz, (list, tuple)) or len(raw_xyz) != 3:
            raise HTTPException(status_code=422, detail="target_xyz_m must be a 3-element [x, y, z] list")
        try:
            nums = [float(v) for v in (*raw_xyz, payload.get("force_n", 0.0), payload.get("velocity_mps", 0.0))]
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="target_xyz_m, force_n and velocity_mps must be numbers") from None
        if not all(math.isfinite(v) for v in nums):
            raise HTTPException(status_code=422, detail="target_xyz_m, force_n and velocity_mps must be finite numbers")
        return runtime.invoke(
            tool=str(payload.get("tool", "arm.move_bounded")),
            target_xyz_m=(nums[0], nums[1], nums[2]),
            force_n=nums[3],
            velocity_mps=nums[4],
            zone_id=payload.get("zone_id") or payload.get("require_zone_lease"),
            actor_id=payload.get("actor_id") or payload.get("robot_id"),
        )

    @app.get("/v1/audit/tail")
    def get_audit_tail(limit: int = 30) -> dict[str, Any]:
        # Read backward from the end: the cost follows ``limit``, not the size of the log.
        audit_path = workspace_root / config.audit_path
        return {"records": read_audit_tail_records(audit_path, limit=max(0, int(limit)))}

    @app.get("/v1/audit/gate-decisions")
    def get_gate_decisions() -> dict[str, Any]:
        """The Bounded Embodiment gate-decision-0.1 records and their chain check."""
        return runtime._gate_decisions_export()

    @app.get("/v1/audit/verify")
    def get_audit_verify() -> dict[str, Any]:
        res = verify_audit_chain(workspace_root / config.audit_path)
        return {
            "valid": res.valid,
            "record_count": res.record_count,
            "head_hash": res.head_hash,
            "error": res.error,
        }

    # --- Intent Plan -> Sim Dry-Run -> Postcondition Verify -> Skill Freeze ---
    from .intent import (
        DryRunResult,
        IntentPlan,
        dry_run_plan,
        execute_verified_plan,
        frozen_skill_digest,
        frozen_skill_text,
        write_frozen_skill,
    )

    approved_dry_runs: dict[str, DryRunResult] = {}
    approved_dry_run_zones: dict[str, tuple[str | None, str | None]] = {}
    last_verified_state: dict[str, Any] = {}

    def _hold_for_approval(
        request: Request,
        payload: dict[str, Any],
        *,
        plan_kind: str,
        plan: dict[str, Any],
        plan_bytes: bytes,
        display: dict[str, Any],
        extras: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Issue the signed PENDING_AUTH for an allowed dry run (the cell's one pending item)."""
        try:
            item = runtime.hitl.propose_plan(
                plan_kind=plan_kind,
                plan=plan,
                plan_bytes=plan_bytes,
                proposer_id=_proposer_id(request, payload),
                model_id=str(payload.get("model_id") or "unknown"),
                confidence=_confidence(payload.get("confidence")),
                display=display,
                extras=extras,
            )
        except HitlDenied as exc:
            return {
                "pending_auth": None,
                "pending_auth_error": f"{exc.code}: {exc.reason}",
                "canonical_plan_bytes": base64.b64encode(plan_bytes).decode("ascii"),
                "plan_kind": plan_kind,
            }
        if plan_kind == bob_sequence.PLAN_KIND_SEQUENCE:
            runtime.activity.waiting(plan, str(item.plan_hash), item.proposer_id, item.expires_at_ms)
        else:
            # A newer card replaced a sequence card that was waiting: it was not run.
            runtime.activity.card_gone(None, code="CARD_REPLACED", words="A newer card replaced it")
        return item.public_view()

    def _dry_run_sequence(request: Request, payload: dict[str, Any], proposer: str) -> JSONResponse:
        """A ``bob.sequence`` dry run: every step and the path between steps checked; at L2 and
        all ALLOW, one card for the whole chain (see sequence.py)."""
        kind = bob_sequence.PLAN_KIND_SEQUENCE
        if getattr(request.state, "device", None) is not None:
            return JSONResponse(
                status_code=422,
                content=deny_body(
                    bob_sequence.CODE_DEVICE,
                    "a bob.sequence is proposed on the robot (for example by the chess bridge), never through "
                    "the phone link; the phone only approves it",
                    approved=False,
                ),
            )
        try:
            plan_doc = bob_sequence.canonical_sequence(payload)
        except bob_sequence.SequenceInvalid as exc:
            return JSONResponse(status_code=422, content=deny_body(bob_sequence.CODE_INVALID, str(exc), approved=False))
        running = runtime._sequence_run
        if running is not None and running.running:
            # One sequence at a time: no second card (and no /v1/activity change) while one runs.
            return JSONResponse(
                status_code=200,
                content=deny_body(
                    bob_sequence.CODE_RUNNING,
                    "a bob.sequence is running; propose the next one when GET /v1/activity says it is done",
                    approved=False,
                    plan_kind=kind,
                    words=bob_sequence.words_for(bob_sequence.CODE_RUNNING),
                ),
            )
        prov_ok, prov_msg = runtime._verify_manifest_and_envelope_provenance()
        if not prov_ok:
            runtime.hitl.record_outcome(proposer, denied=True)
            return JSONResponse(status_code=200, content=deny_body("MANIFEST_PROVENANCE_INVALID", str(prov_msg), approved=False))
        res = runtime.dry_run_bob_sequence(plan_doc)
        plan_bytes = canonical_bytes(plan_doc)
        p_hash = plan_hash_of(plan_bytes)
        tier = runtime.hitl.trust_tier_name()
        body: dict[str, Any] = {
            "approved": bool(res["approved"]),
            "decision": "ALLOW" if res["approved"] else "DENY",
            "plan_kind": kind,
            "plan_hash": p_hash,
            "goal": plan_doc["goal"],
            "total_steps": len(plan_doc["steps"]),
            "verdicts": res["verdicts"],
            "min_margin_m": res["min_margin_m"],
            "speed_cap_pct": res.get("speed_cap_pct"),
            "torque_cap_pct": res.get("torque_cap_pct"),
            "trust_tier": tier,
            "failures": res["failures"],
        }
        if not res["approved"]:
            runtime.hitl.record_outcome(proposer, denied=True)
            return JSONResponse(status_code=200, content=body)
        if tier != TrustLevel.L2_SUPERVISED_CHAIN.name:
            # Not a preflight DENY of the plan: it does not count toward the proposer pause.
            reason = (
                f"the robot is at {tier}; a bob.sequence runs under one approval only at L2_SUPERVISED_CHAIN "
                "(at L1 each move needs its own approval)"
            )
            body.update(
                approved=False,
                decision="DENY",
                code=bob_sequence.CODE_NEEDS_L2,
                reason=f"{bob_sequence.CODE_NEEDS_L2}: {reason}",
                failures=[f"{bob_sequence.CODE_NEEDS_L2}: {reason}"],
                pending_auth=None,
            )
            return JSONResponse(status_code=200, content=body)
        runtime.hitl.record_outcome(proposer, denied=False)
        body.update(
            _hold_for_approval(
                request,
                payload,
                plan_kind=kind,
                plan=plan_doc,
                plan_bytes=plan_bytes,
                display={
                    "verdict": "ALLOW",
                    "goal": plan_doc["goal"],
                    "steps": len(plan_doc["steps"]),
                    "margin_m": res["min_margin_m"],
                    "trust_tier": tier,
                    "speed_cap_pct": res.get("speed_cap_pct"),
                    "torque_cap_pct": res.get("torque_cap_pct"),
                },
            )
        )
        return JSONResponse(status_code=200, content=body)

    @app.post("/v1/plan/dry-run")
    def post_plan_dry_run(request: Request, payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Dry-run a plan. An allowed dry run becomes the cell's one pending item: a PENDING_AUTH
        signed by the cell key plus `canonical_plan_bytes` (the exact bytes `plan_hash` covers).

        Plans: an intent plan (`goal`, `steps`), or `{"kind": "bob.move", "args": {...}}`, or
        `{"kind": "gripper.command", "args": {...}}`. Nothing moves here.
        """
        proposer = _proposer_id(request, payload)
        try:
            runtime.hitl.throttle_check(proposer)
        except HitlDenied as exc:
            return JSONResponse(status_code=429, content=deny_body(exc.code, exc.reason, approved=False))
        kind = str(payload.get("kind") or PLAN_KIND_INTENT)
        if kind == bob_sequence.PLAN_KIND_SEQUENCE:
            return _dry_run_sequence(request, payload, proposer)
        if kind in (PLAN_KIND_BOB_MOVE, PLAN_KIND_GRIPPER):
            args = dict(payload.get("args")) if isinstance(payload.get("args"), dict) else {}
            if "xyz_m" not in args and "target_xyz_m" in args:
                args["xyz_m"] = args["target_xyz_m"]
            req_zone_id = (
                payload.get("zone_id")
                or payload.get("require_zone_lease")
                or args.get("zone_id")
                or args.get("require_zone_lease")
            )
            req_actor_id = (
                payload.get("actor_id")
                or payload.get("robot_id")
                or args.get("actor_id")
                or args.get("robot_id")
            )
            # No approval card is ever drawn against a ROBOT.md or envelope that no longer verifies.
            prov_ok, prov_msg = runtime._verify_manifest_and_envelope_provenance()
            if not prov_ok:
                runtime.hitl.record_outcome(proposer, denied=True)
                return JSONResponse(
                    status_code=200,
                    content=deny_body("MANIFEST_PROVENANCE_INVALID", str(prov_msg), approved=False),
                )
            try:
                if kind == PLAN_KIND_BOB_MOVE:
                    plan_doc = canonical_bob_move(**{k: args.get(k) for k in _BOB_MOVE_ARG_KEYS if k in args})
                    code, verdict = runtime.move_bob(
                        **bob_move_kwargs(plan_doc),
                        preview_only=True,
                        zone_id=req_zone_id,
                        actor_id=req_actor_id,
                    )
                else:
                    plan_doc = canonical_gripper_command(**{k: args.get(k) for k in _GRIPPER_ARG_KEYS if k in args})
                    code, verdict = runtime.command_gripper(
                        **gripper_kwargs(plan_doc),
                        preview_only=True,
                        zone_id=req_zone_id,
                        actor_id=req_actor_id,
                    )
                plan_bytes = canonical_bytes(plan_doc)
            except (TypeError, ValueError) as exc:
                return JSONResponse(status_code=422, content=deny_body("PLAN_INVALID", str(exc), approved=False))
            approved = code == 200 and verdict.get("decision") == "ALLOW"
            runtime.hitl.record_outcome(proposer, denied=not approved)
            p_hash = plan_hash_of(plan_bytes)
            body: dict[str, Any] = {
                "approved": approved,
                "decision": "ALLOW" if approved else "DENY",
                **({"code": verdict.get("code")} if (not approved and verdict.get("code")) else {}),
                "plan_kind": kind,
                "plan_hash": p_hash,
                "verdict": verdict,
                "failures": [] if approved else [str(verdict.get("reason") or "denied")],
            }
            if approved:
                if req_zone_id is not None or req_actor_id is not None:
                    approved_dry_run_zones[p_hash] = (req_zone_id, req_actor_id)
                runtime.record_gate_run("dry_run", {"plan_kind": kind, "plan_hash": p_hash})
                body.update(
                    _hold_for_approval(
                        request,
                        payload,
                        plan_kind=kind,
                        plan=plan_doc,
                        plan_bytes=plan_bytes,
                        display={
                            "verdict": "ALLOW",
                            "margin_m": verdict.get("margin_m"),
                            "trust_tier": verdict.get("trust_level_name"),
                            "speed_cap_pct": verdict.get("speed_cap_pct"),
                            "torque_cap_pct": verdict.get("torque_cap_pct"),
                        },
                    )
                )
            return JSONResponse(status_code=code if code >= 400 else 200, content=body)
        # An evidence dry run (robot-gate go-live) names the state it expects: the tier, and
        # that no card is waiting. Both are checked again under the runtime lock right before
        # anything is recorded, so a promotion cannot land in between, and a waiting card is
        # never replaced (red-team M5, S19).
        expect_tier = payload.get("expect_tier")
        expect_no_card = payload.get("expect_no_card")
        named = [k for k in ("draw_card", "expect_tier", "expect_no_card") if k in payload]
        if named:
            host = request.client.host if request.client else None
            if getattr(request.state, "device", None) is not None or not _is_loopback_host(host):
                return JSONResponse(
                    status_code=422,
                    content=deny_body(
                        "BODY_INVALID",
                        "draw_card, expect_tier and expect_no_card are taken only from the robot's own "
                        "terminal (robot-gate go-live); leave them out",
                        approved=False,
                    ),
                )
        if expect_tier is not None and (not isinstance(expect_tier, str) or expect_tier not in TrustLevel.__members__):
            return JSONResponse(
                status_code=422, content=deny_body("BODY_INVALID", "expect_tier must name a tier, such as L0_OBSERVE", approved=False)
            )
        if expect_no_card is not None and not isinstance(expect_no_card, bool):
            return JSONResponse(status_code=422, content=deny_body("BODY_INVALID", "expect_no_card must be true or false", approved=False))
        # draw_card false: record the evidence run and draw no card at all, so nothing waits
        # on the phone afterwards (an L0 card can never move the arm; a REJECT needs an
        # approver's signature, which the robot's terminal does not have). Only at L0.
        draw_card = payload.get("draw_card", True)
        if not isinstance(draw_card, bool) or (draw_card is False and expect_tier != TrustLevel.L0_OBSERVE.name):
            return JSONResponse(
                status_code=422,
                content=deny_body(
                    "BODY_INVALID", "draw_card must be true or false, and false needs expect_tier L0_OBSERVE", approved=False
                ),
            )
        guarded = expect_tier is not None or bool(expect_no_card)
        try:
            plan = IntentPlan.from_dict(payload)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        req_zone_id = payload.get("zone_id") or payload.get("require_zone_lease")
        req_actor_id = payload.get("actor_id") or payload.get("robot_id")
        res = dry_run_plan(workspace_root, config, plan)
        fg_ok, fg_code, fg_reason, _ = runtime.evaluate_local_fabric_and_zone_gates(
            actor_id=req_actor_id,
            zone_id=req_zone_id,
        )
        if not fg_ok:
            runtime.hitl.record_outcome(proposer, denied=True)
            append_audit_record(
                workspace_root / config.audit_path,
                event="intent.dry_run",
                decision="DENY",
                details={
                    "goal": plan.goal,
                    "plan_hash": res.plan_hash[:16],
                    "code": fg_code,
                    "reason": fg_reason[:240],
                },
            )
            denied_out = {
                **res.to_dict(),
                "approved": False,
                "allowed": False,
                "decision": "DENY",
                "code": fg_code,
                "reason": f"{fg_code}: {fg_reason}",
                "failures": [*res.failures, f"{fg_code}: {fg_reason}"],
                "plan_kind": PLAN_KIND_INTENT,
            }
            return JSONResponse(status_code=200, content=denied_out)
        runtime.hitl.record_outcome(proposer, denied=not res.approved)
        out: dict[str, Any] = {**res.to_dict(), "decision": "ALLOW" if res.approved else "DENY", "plan_kind": PLAN_KIND_INTENT}
        if res.approved and (req_zone_id is not None or req_actor_id is not None):
            approved_dry_run_zones[res.plan_hash] = (req_zone_id, req_actor_id)
        if res.approved and guarded:
            with runtime._lock:
                problem = runtime.dry_run_state_problem(expect_tier=expect_tier, expect_no_card=bool(expect_no_card))
                if problem is not None:
                    return JSONResponse(
                        status_code=409,
                        content=deny_body(
                            CODE_DRY_RUN_STATE_CHANGED,
                            f"{problem}; nothing was recorded and no card was drawn",
                            approved=False,
                        ),
                    )
                if not draw_card:
                    approved_dry_runs[res.plan_hash] = res
                    runtime.record_gate_run("dry_run", {"plan_kind": PLAN_KIND_INTENT, "plan_hash": res.plan_hash})
                    out.update({"pending_auth": None, "card_drawn": False})
                    return JSONResponse(status_code=200, content=out)
                try:
                    item = runtime.hitl.propose_plan(
                        plan_kind=PLAN_KIND_INTENT,
                        plan=plan.canonical_payload(),
                        plan_bytes=plan.canonical_bytes(),
                        proposer_id=proposer,
                        model_id=str(payload.get("model_id") or "unknown"),
                        confidence=_confidence(payload.get("confidence")),
                        display={
                            "verdict": "ALLOW",
                            "min_cbf_margin_m": res.min_cbf_margin_m,
                            "trust_tier": runtime.hitl.trust_tier_name(),
                        },
                        only_if_none_waiting=bool(expect_no_card),
                    )
                except HitlDenied as exc:
                    status = 409 if exc.code == CODE_DRY_RUN_STATE_CHANGED else 412
                    return JSONResponse(
                        status_code=status,
                        content=deny_body(exc.code, exc.reason, approved=False),
                    )
                approved_dry_runs[res.plan_hash] = res
                runtime.record_gate_run("dry_run", {"plan_kind": PLAN_KIND_INTENT, "plan_hash": res.plan_hash})
            out.update(item.public_view())
            out["card_drawn"] = True
            return JSONResponse(status_code=200, content=out)
        if res.approved:
            approved_dry_runs[res.plan_hash] = res
            runtime.record_gate_run("dry_run", {"plan_kind": PLAN_KIND_INTENT, "plan_hash": res.plan_hash})
            out.update(
                _hold_for_approval(
                    request,
                    payload,
                    plan_kind=PLAN_KIND_INTENT,
                    plan=plan.canonical_payload(),
                    plan_bytes=plan.canonical_bytes(),
                    display={"verdict": "ALLOW", "min_cbf_margin_m": res.min_cbf_margin_m, "trust_tier": runtime.hitl.trust_tier_name()},
                )
            )
        return JSONResponse(status_code=200, content=out)

    @app.post("/v1/plan/execute")
    def post_plan_execute(payload: dict[str, Any] = Body(...)) -> JSONResponse:
        """Run a dry-run-approved plan. `{plan_hash, authorization}` runs the pending item; a full
        intent plan body still works in simulation. Live runs always need `authorization`."""
        authorization = payload.get("authorization")
        req_zone_id = payload.get("zone_id") or payload.get("require_zone_lease")
        req_actor_id = payload.get("actor_id") or payload.get("robot_id")
        if "steps" not in payload and payload.get("plan_hash"):
            item = runtime.hitl.current_pending()
            if item is None or item.plan_hash != str(payload.get("plan_hash")) or item.plan is None:
                return JSONResponse(
                    status_code=200,
                    content=deny_body(
                        "HITL_NO_PENDING_ITEM", "no pending plan with that plan_hash (dry-run it first)", succeeded=False
                    ),
                )
            saved_zone, saved_actor = approved_dry_run_zones.get(item.plan_hash, (None, None))
            eff_zone_id = req_zone_id if req_zone_id is not None else saved_zone
            eff_actor_id = req_actor_id if req_actor_id is not None else saved_actor
            fg_ok, fg_code, fg_reason, _ = runtime.evaluate_local_fabric_and_zone_gates(
                actor_id=eff_actor_id,
                zone_id=eff_zone_id,
            )
            if not fg_ok:
                append_audit_record(
                    workspace_root / config.audit_path,
                    event="intent.execute",
                    decision="DENY",
                    details={"plan_hash": item.plan_hash[:16], "code": fg_code, "reason": fg_reason[:240]},
                )
                return JSONResponse(
                    status_code=200,
                    content=deny_body(
                        fg_code,
                        fg_reason,
                        succeeded=False,
                        plan_hash=item.plan_hash,
                        error=f"{fg_code}: {fg_reason}",
                    ),
                )
            if item.plan_kind == PLAN_KIND_BOB_MOVE:
                code, body = runtime.move_bob(
                    **bob_move_kwargs(item.plan),
                    live_hardware=True,
                    authorization=authorization,
                    zone_id=eff_zone_id,
                    actor_id=eff_actor_id,
                )
                return JSONResponse(status_code=code, content={**body, "plan_hash": item.plan_hash})
            if item.plan_kind == PLAN_KIND_GRIPPER:
                code, body = runtime.command_gripper(
                    **gripper_kwargs(item.plan),
                    live_hardware=True,
                    authorization=authorization,
                    zone_id=eff_zone_id,
                    actor_id=eff_actor_id,
                )
                return JSONResponse(status_code=code, content={**body, "plan_hash": item.plan_hash})
            if item.plan_kind == bob_sequence.PLAN_KIND_SEQUENCE:
                code, body = runtime.start_bob_sequence(item, authorization)
                return JSONResponse(status_code=code, content=body)
            payload = dict(item.plan)
        try:
            plan = IntentPlan.from_dict(payload)
        except Exception as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        p_hash = plan.plan_hash()
        saved_zone, saved_actor = approved_dry_run_zones.get(p_hash, (None, None))
        eff_zone_id = req_zone_id if req_zone_id is not None else saved_zone
        eff_actor_id = req_actor_id if req_actor_id is not None else saved_actor
        fg_ok, fg_code, fg_reason, _ = runtime.evaluate_local_fabric_and_zone_gates(
            actor_id=eff_actor_id,
            zone_id=eff_zone_id,
        )
        if not fg_ok:
            append_audit_record(
                workspace_root / config.audit_path,
                event="intent.execute",
                decision="DENY",
                details={"goal": plan.goal, "plan_hash": p_hash[:16], "code": fg_code, "reason": fg_reason[:240]},
            )
            return JSONResponse(
                status_code=200,
                content=deny_body(
                    fg_code,
                    fg_reason,
                    succeeded=False,
                    plan_hash=p_hash,
                    goal=plan.goal,
                    completed_steps=0,
                    total_steps=len(plan.steps),
                    error=f"{fg_code}: {fg_reason}",
                ),
            )
        dry = approved_dry_runs.get(p_hash)
        if dry is None:
            dry = DryRunResult(
                approved=False,
                plan_hash="",
                embodiment=config.embodiment or "unknown",
                checked_steps=0,
                swept_samples_checked=0,
                failures=["plan has not been dry-run approved"],
            )
        res = execute_verified_plan(
            runtime,
            plan,
            dry_run=dry,
            authorization=authorization,
            zone_id=eff_zone_id,
            actor_id=eff_actor_id,
        )
        if res.succeeded:
            last_verified_state["plan"] = plan
            last_verified_state["exec"] = res
        return JSONResponse(status_code=200, content=res.to_dict())

    def _freeze_refused(status: int, code: str, reason: str, authorization: Any = None) -> JSONResponse:
        """A refused freeze: nothing written, one ``skill.freeze`` DENY row, stable code."""
        with contextlib.suppress(Exception):  # the refusal is answered either way
            runtime.hitl.record_refusal("skill.freeze", code, reason, authorization)
        rec = append_audit_record(
            workspace_root / config.audit_path,
            event="skill.freeze",
            decision="DENY",
            details={"code": code, "reason": reason[:240]},
        )
        return JSONResponse(
            status_code=status,
            content=deny_body(code, reason, ok=False, audit_hash=rec["hash"]),
        )

    def _freeze_candidate(skill_name: str, frozen_at_utc: str | None) -> tuple[str, str, str, str]:
        """``(safe_name, yaml_text, skill_sha256, plan_hash)`` of the file a freeze of the last
        verified plan would write. Raises ValueError (no verified plan, bad name)."""
        if "plan" not in last_verified_state:
            raise LookupError("no verified passing plan to freeze")
        plan = last_verified_state["plan"]
        safe_name, text = frozen_skill_text(
            config, plan, last_verified_state["exec"], skill_name, frozen_at_utc=frozen_at_utc
        )
        return safe_name, text, frozen_skill_digest(f"{safe_name}.yaml", text), plan.plan_hash()

    @app.post("/v1/skills/freeze/request")
    def post_freeze_skill_request(payload: dict[str, Any] = Body(...)) -> Any:  # noqa: B008
        """Hold a ``skill.freeze`` for a person's approval (robot-gate 0.10.0, G2). The card names
        the skill and the digest of the exact file a freeze will write (the digest an L3 lease
        names). Nothing is written here. Send the person's AUTHORIZE to ``POST /v1/skills/freeze``."""
        skill_name = str(payload.get("skill_name", "")).strip()
        if not skill_name:
            raise HTTPException(status_code=422, detail="skill_name is required")
        frozen_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            safe_name, text, digest, p_hash = _freeze_candidate(skill_name, frozen_at)
        except LookupError as exc:
            raise HTTPException(status_code=412, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            item = runtime.hitl.request_skill_freeze(
                skill_name=safe_name,
                skill_sha256=digest,
                plan_hash=p_hash,
                skill_text=text,
                frozen_at_utc=frozen_at,
                proposer_id=str(payload.get("proposer_id") or DEFAULT_PROPOSER)[:128],
            )
        except HitlDenied as exc:
            return JSONResponse(status_code=409 if exc.code == "HITL_PROPOSALS_THROTTLED" else 503,
                                content=deny_body(exc.code, exc.reason))
        return {
            **item.public_view(),
            "skill_name": safe_name,
            "skill_sha256": digest,
            "plan_hash": p_hash,
            "skill_yaml": text,
        }

    @app.post("/v1/skills/freeze")
    def post_freeze_skill(payload: dict[str, Any] = Body(...)) -> Any:
        """Freeze the last verified passing plan as ``skills/<skill_name>.yaml``. Needs a
        person's signed ``skill.freeze`` AUTHORIZE (``POST /v1/skills/freeze/request`` first),
        bound to this skill's name, file digest and verified plan; single use. The master token
        alone is refused with 403 ``SKILL_FREEZE_APPROVAL_REQUIRED``: an L3 lease trusts a frozen
        skill, so no agent may make one on its own (robot-gate 0.10.0, G2)."""
        skill_name = str(payload.get("skill_name", "")).strip()
        if not skill_name:
            raise HTTPException(status_code=422, detail="skill_name is required")
        authorization = payload.get("authorization")
        if authorization is None or authorization == {}:
            return _freeze_refused(
                403,
                CODE_SKILL_FREEZE_REQUIRED,
                "freezing a skill needs a person's signed approval: POST /v1/skills/freeze/request, approve "
                "the card on a pinned approver phone, then send its AUTHORIZE here as `authorization`. "
                "Nothing was frozen.",
            )
        item = runtime.hitl.current_pending()
        frozen_at = (
            str(item.extras.get("frozen_at_utc") or "")
            if item is not None and item.tool_name == TOOL_SKILL_FREEZE
            else None
        )
        try:
            safe_name, text, digest, p_hash = _freeze_candidate(skill_name, frozen_at)
        except LookupError as exc:
            return _freeze_refused(412, "SKILL_FREEZE_NO_VERIFIED_PLAN", f"{exc}; nothing was frozen", authorization)
        except ValueError as exc:
            return _freeze_refused(422, "BODY_INVALID", str(exc), authorization)
        try:
            approval = runtime.hitl.check_skill_freeze(
                authorization, skill_name=safe_name, skill_sha256=digest, plan_hash=p_hash
            )
            if approval.pending.extras.get("skill_text") != text:
                raise HitlDenied(CODE_SKILL_FREEZE_MISMATCH, "the file differs from the one the person approved")
            runtime.hitl.spend(approval)
        except HitlDenied as exc:
            status = 409 if exc.code == CODE_SKILL_FREEZE_MISMATCH else 403
            rec = append_audit_record(
                workspace_root / config.audit_path,
                event="skill.freeze",
                decision="DENY",
                details={"code": exc.code, "reason": exc.reason[:240], "skill": safe_name},
            )
            return JSONResponse(
                status_code=status,
                content=deny_body(exc.code, f"{exc.reason}; nothing was frozen", ok=False, audit_hash=rec["hash"]),
            )
        out_path = write_frozen_skill(
            workspace_root,
            config,
            safe_name,
            text,
            plan_hash=p_hash,
            audit_extra={
                "skill_sha256": digest,
                "principal": approval.principal_id,
                "authority": approval.message_id,
            },
        )
        return {
            "ok": True,
            "skill_path": str(out_path),
            "skill_name": safe_name,
            "skill_sha256": digest,
            "verified_plan_hash": p_hash,
            "principal": approval.principal_id,
        }

    @app.get("/v1/skills")
    def get_skills() -> dict[str, Any]:
        sdir = workspace_root / "skills"
        if not sdir.is_dir():
            return {"skills": []}
        return {"skills": sorted(p.name for p in sdir.glob("*.yaml"))}

    @app.post("/v1/audit/tamper-dry-run")
    def post_audit_tamper_dry_run() -> dict[str, Any]:
        """Prove instant SHA-256 tamper detection on an in-memory temp copy (live log untouched)."""
        audit_path = workspace_root / config.audit_path
        if not audit_path.exists() or not audit_path.read_text(encoding="utf-8").strip():
            return {"valid": False, "error": "no audit records yet; run a check or action first"}
        raw = audit_path.read_text(encoding="utf-8")
        mutated = raw.replace("ALLOW", "ALXOW", 1) if "ALLOW" in raw else raw.replace("PASS", "PXSS", 1)
        if mutated == raw:
            mutated = raw[:-2] + ("0" if raw[-2] != "0" else "1") + "\n"
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td) / "tampered.jsonl"
            tmp.write_text(mutated, encoding="utf-8")
            res = verify_audit_chain(tmp)
        return {"valid": res.valid, "record_count": res.record_count, "error": res.error}

    # --- Tier-1 Signed Cell Swap Memory & Adjustable Adapters (`/api/memory*`, 0 PL/SIL) ---
    from .cell_memory import (
        CELL_MEMORY_SAFETY_NOTICE,
        activate_adapter as _cm_activate_adapter,
        evaluate_micro_head as _cm_evaluate_micro_head,
        export_training_jsonl_in_cell as _cm_export_training_jsonl_in_cell,
        get_active_memory_summary as _cm_summary,
        init_cell_memory as _cm_init,
        list_memory_packs as _cm_list_packs,
        load_cell_memory as _cm_load,
        recall_entry as _cm_recall,
        register_adapter as _cm_register_adapter,
        remember_entry as _cm_remember,
        swap_memory_pack as _cm_swap_pack,
        verify_cell_memory as _cm_verify,
    )

    @app.get("/api/memory")
    def get_api_memory(verify: bool = False, include_entries: bool = True) -> dict[str, Any]:
        summary = _cm_summary(workspace_root, verify=bool(verify))
        packs = _cm_list_packs(workspace_root)
        entries: list[dict[str, Any]] = []
        adapters: list[dict[str, Any]] = []
        if summary.get("present"):
            try:
                doc = _cm_load(workspace_root)
                if include_entries:
                    entries = list(doc.get("entries") or [])
                adapters = list(doc.get("adapters") or [])
            except Exception:
                pass
        return {
            "ok": True,
            **summary,
            "entries": entries,
            "adapters": adapters,
            "packs": packs.get("packs", []),
            "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
            "safety_credit": "0_PL_SIL",
        }

    @app.post("/api/memory/remember")
    def post_api_memory_remember(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        label = str(payload.get("label") or "").strip()
        if not label:
            raise HTTPException(status_code=422, detail="label is required")
        try:
            res = _cm_remember(
                workspace_root,
                label=label,
                entry_id=payload.get("entry_id") or payload.get("id"),
                role=str(payload.get("role") or "object"),
                policy=str(payload.get("policy") or "allow"),
                hazard_tags=payload.get("hazard_tags") or (),
                size_mm=payload.get("size_mm"),
                xyz_m=payload.get("xyz_m"),
                visual_embedding=payload.get("visual_embedding"),
                color_rgb=payload.get("color_rgb"),
                grasp_prior=payload.get("grasp_prior"),
                source_tier=str(payload.get("source_tier") or "T2"),
                confidence=float(payload.get("confidence", 0.90)),
                receipt_sha256=payload.get("receipt_sha256"),
                pack_id=payload.get("pack_id"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        append_audit_record(
            workspace_root / config.audit_path,
            event="memory.remember",
            decision="RECORDED",
            details={
                "entry_id": res["entry"]["id"],
                "policy": res["entry"]["policy"],
                "pack_id": res["pack_id"],
                "pack_sha256": str(res["pack_sha256"])[:16],
            },
        )
        return res

    @app.post("/api/memory/recall")
    def post_api_memory_recall(payload: dict[str, Any] = Body(default_factory=dict)) -> dict[str, Any]:
        try:
            res = _cm_recall(
                workspace_root,
                query_id=payload.get("query_id") or payload.get("id"),
                query_label=str(payload.get("query_label") or payload.get("label") or ""),
                query_role=str(payload.get("query_role") or payload.get("role") or ""),
                query_hazard_tags=payload.get("hazard_tags") or (),
                query_embedding=payload.get("query_embedding"),
                color_rgb=payload.get("color_rgb"),
                size_mm=payload.get("size_mm"),
                xyz_m=payload.get("xyz_m"),
                servo_load_pct=payload.get("servo_load_pct"),
                threshold=payload.get("threshold"),
                top_k=int(payload.get("top_k", 3)),
                pack_id=payload.get("pack_id"),
            )
            if payload.get("evaluate_micro_head"):
                res["micro_head"] = _cm_evaluate_micro_head(
                    workspace_root,
                    visual_embedding=(res.get("matched_entry") or {}).get("visual_embedding"),
                    size_mm=payload.get("size_mm") or (res.get("matched_entry") or {}).get("size_mm"),
                    joints_deg=payload.get("joints_deg"),
                    servo_load_pct=payload.get("servo_load_pct"),
                    following_error_deg=payload.get("following_error_deg"),
                    grasp_prior=res.get("grasp_prior"),
                )
            return res
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/memory/swap")
    def post_api_memory_swap(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        target_pack = str(payload.get("pack_id") or "").strip()
        if not target_pack:
            raise HTTPException(status_code=422, detail="pack_id is required")
        try:
            res = _cm_swap_pack(
                workspace_root,
                target_pack,
                create_if_missing=bool(payload.get("create_if_missing", False)),
                require_pq=bool(payload.get("require_pq", False)),
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        append_audit_record(
            workspace_root / config.audit_path,
            event="memory.swap",
            decision="SWAPPED",
            details={"pack_id": res["pack_id"], "pack_sha256": str(res["pack_sha256"])[:16]},
        )
        return res

    @app.get("/api/memory/adapters")
    def get_api_memory_adapters(verify: bool = False) -> dict[str, Any]:
        summary = _cm_summary(workspace_root, verify=bool(verify))
        adapters: list[dict[str, Any]] = []
        if summary.get("present"):
            try:
                adapters = list(_cm_load(workspace_root).get("adapters") or [])
            except Exception:
                pass
        return {
            "ok": True,
            "pack_id": summary.get("pack_id"),
            "pack_sha256": summary.get("pack_sha256"),
            "signature_valid": summary.get("signature_valid"),
            "adapters": adapters,
            "active_adapters": summary.get("active_adapters", []),
            "t2_local_vlm": (summary.get("cascade_policy") or {}).get("t2_local_vlm"),
            "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
            "safety_credit": "0_PL_SIL",
        }

    @app.post("/api/memory/adapters")
    def post_api_memory_adapters(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        action = str(payload.get("action") or "register").strip().lower()
        try:
            if action in ("activate", "deactivate"):
                aid = str(payload.get("adapter_id") or payload.get("id") or "").strip()
                if not aid:
                    raise HTTPException(status_code=422, detail="adapter_id is required")
                res = _cm_activate_adapter(workspace_root, aid, active=(action == "activate"))
                append_audit_record(
                    workspace_root / config.audit_path,
                    event=f"memory.adapter.{action}",
                    decision="RECORDED",
                    details={"adapter_id": aid, "pack_sha256": str(res["pack_sha256"])[:16]},
                )
                return res
            if action == "verify":
                return _cm_verify(workspace_root, require_pq=bool(payload.get("require_pq", False)))
            if action == "init":
                doc = _cm_init(
                    workspace_root,
                    pack_id=str(payload.get("pack_id") or "default"),
                    overwrite=bool(payload.get("overwrite", False)),
                )
                return {"ok": True, "pack_id": doc["pack_id"], "pack_sha256": doc["pack_sha256"]}
            # Default: register adapter
            aid = str(payload.get("adapter_id") or payload.get("id") or "").strip()
            if not aid:
                raise HTTPException(status_code=422, detail="adapter_id is required")
            res = _cm_register_adapter(
                workspace_root,
                adapter_id=aid,
                kind=str(payload.get("kind") or "lora_vlm"),
                base_model=str(payload.get("base_model") or "gemma4:e2b"),
                backend=str(payload.get("backend") or "ollama"),
                path_or_ref=str(payload.get("path_or_ref") or ""),
                sha256=payload.get("sha256"),
                size_mb=payload.get("size_mb"),
                eval_metrics=payload.get("eval_metrics"),
                active=bool(payload.get("active", False)),
            )
            append_audit_record(
                workspace_root / config.audit_path,
                event="memory.adapter.register",
                decision="RECORDED",
                details={"adapter_id": aid, "sha256": str(res["adapter"]["sha256"])[:16]},
            )
            return res
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.post("/api/memory/export")
    def post_api_memory_export(
        request: Request, payload: dict[str, Any] = Body(default_factory=dict)
    ) -> dict[str, Any]:
        """Console only. The export is written under .robot-gate/memory/exports/ with a
        generated name; a caller never chooses where (the CLI's --out is for the person)."""
        _require_loopback_caller(request, action_label="export cell memory")
        if payload.get("out_path") is not None:
            return JSONResponse(
                status_code=422,
                content=deny_body(
                    "EXPORT_PATH_NOT_ACCEPTED",
                    "the gate writes the export under .robot-gate/memory/exports/ with its own "
                    "name; leave out out_path (robot-gate memory export-dataset --out writes elsewhere)",
                ),
            )
        try:
            return _cm_export_training_jsonl_in_cell(
                workspace_root,
                include_audit_log=bool(payload.get("include_audit_log", True)),
                include_bench_record=bool(payload.get("include_bench_record", True)),
            )
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/api/memory/verify")
    def get_api_memory_verify(pack_id: str | None = None, require_pq: bool = False) -> dict[str, Any]:
        return _cm_verify(workspace_root, pack_id=pack_id, require_pq=bool(require_pq))

    return app
