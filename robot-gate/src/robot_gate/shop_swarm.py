"""Multi-Robot Shop Swarm Coordinator & Equipment Profitability Optimizer.

Provides two deterministic, fail-closed backends for physical-AI job shops:

1. `ShopSwarmBoard` — Multi-Robot Bounded Message Board:
   - Registers heterogeneous shop agents (`cnc-tender`, `material-handler`,
     `qc-inspector`, `safety-gate`, `profit-optimizer`, or custom roles) with
     Envelope 0.2 workspace keep-in boxes, keep-out zones, and `EndEffectorConfig`
     profiles from `robot_gate.mechanics`.
   - Every physical handoff (`propose_handoff`) is deterministically verified by
     `@safety-gate` via Rust `graft-core` `check_swept_path_fast` AND
     `mechanics.evaluate_grasp_intent` BEFORE posting `CLEARED`. Any keep-out
     violation, workspace escape, dynamic obstacle, crush/slip overload,
     spindle-running ATC conflict, or non-finite input posts an automatic
     `HOLD` or `DENY` entry sealed into an RFC 8785 JCS SHA-256 hash chain
     (`prev_hash` -> `entry_hash`).
   - `export_shift_transcript()` exports the tamper-evident shift transcript,
     chain integrity report, and explicit ISO 13850 safety boundary metadata.

2. `ShopProfitabilityPlanner` — Shop Parts & Robot CapEx Optimizer:
   - Structured 20-item `SHOP_CATALOG` across 4 categories (`robots`, `hands`,
     `sensors_compute`, `fixtures`) with honest CapEx, monthly OpEx, spindle
     utilization lift, lights-out unlock flags, and hardware prerequisites
     (e.g., cobot lights-out tending requires `auto_vise` + `auto_door` + a hand).
   - `evaluate_shop(acquired_ids, params)` computes deterministic
     `SpindleUtilization`, `PartsPerWeek`, `MonthlyRevenueLift`,
     `MonthlyNetProfitLift`, `TotalCapEx`, `PaybackMonths`, and
     `ActiveBottlenecks` with strict IEEE-754 `NaN`/`Inf`/negative fail-closed
     validation.
   - `recommend_next_acquisition(acquired_ids, params, max_budget_usd=None)`
     ranks unowned assets by shortest payback and highest monthly net profit
     delta, automatically detecting prerequisite unlocks and posting the
     recommendation onto `ShopSwarmBoard` as `@profit-optimizer`.

Safety & Financial Framing:
  - Software pre-flight gates NEVER replace hardwired ISO 13850 emergency stops,
    ISO 13849-1 safety relays, light curtains, or spindle zero-speed interlocks.
  - Profitability outputs are deterministic planning estimates derived from
    user-supplied shop parameters, not guaranteed financial returns.
"""

from __future__ import annotations

import math
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from .bounded_bridge import (
    build_envelope_doc,
    check_swept_path_fast,
    graft_core_version,
    rust_kernel_active,
    sha256_canonical,
)
from .mechanics import (
    EndEffectorConfig,
    GraspIntent,
    GraspVerdict,
    evaluate_grasp_intent,
)
from .semantic_guard import (
    SemanticActionProposal,
    SemanticGuardVerdict,
    SemanticWorldRegistry,
)

GENESIS_HASH: str = "sha256:" + ("0" * 64)

FACTORY_AGENT_ROLES: frozenset[str] = frozenset(
    {
        "cnc-tender",
        "material-handler",
        "qc-inspector",
        "safety-gate",
        "profit-optimizer",
    }
)

DATACENTER_AGENT_ROLES: frozenset[str] = frozenset(
    {
        "micro_inspector",
        "heavy_manipulator",
        "quadruped_patrol",
        "human_remote_hands",
        "noc_supervisor",
    }
)

SUPPORTED_AGENT_ROLES: frozenset[str] = FACTORY_AGENT_ROLES | DATACENTER_AGENT_ROLES

SWARM_TASK_PRIORITIES: frozenset[str] = frozenset({"critical", "high", "normal", "low"})
GLOBAL_HOLD_SCOPE: str = "*"
_SCOPE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{1,96}$")

SHOP_CATALOG_CATEGORIES: tuple[str, ...] = (
    "robots",
    "hands",
    "sensors_compute",
    "fixtures",
)

ISO_13850_SAFETY_BOUNDARY: dict[str, Any] = {
    "software_pre_flight_gate": True,
    "software_pl_sil_credit": 0,
    "replaces_iso_13850_estop": False,
    "replaces_iso_13849_safety_relays": False,
    "hash_standard": "RFC 8785 JCS + SHA-256",
    "required_hardware_safeguards": [
        "Hardwired ISO 13850 emergency stop pushbuttons",
        "ISO 13849-1 certified safety relays, light curtains, and enclosure door interlocks",
        "Physical CNC spindle zero-speed hardware interlock",
    ],
    "disclosure": (
        "Graft ShopSwarmBoard is a deterministic, fail-closed software pre-flight "
        "verification and audit boundary. It is NOT a safety-rated emergency stop "
        "(ISO 13850) and NEVER replaces hardwired power cutoffs, safety relays "
        "(ISO 13849-1), or machine enclosure interlocks."
    ),
}

PLANNING_ESTIMATE_DISCLOSURE: str = (
    "Deterministic shop planning estimate derived from user-supplied billing rate, "
    "cycle time, wage, and shift assumptions. Actual shop ROI varies by part mix, "
    "fixture setup time, tooling wear, and order backlog."
)

WEEKS_PER_MONTH: float = 52.0 / 12.0
MAX_SPINDLE_UTILIZATION_CAP: float = 0.92


# ==============================================================================
# 1. STRICT IEEE-754 VALIDATION HELPERS (FAIL-CLOSED)
# ==============================================================================
def _is_finite_number(val: Any) -> bool:
    """Return True iff `val` is a real int/float (excluding bool) and finite."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _require_finite_float(
    val: Any,
    field_name: str,
    *,
    min_val: float | None = None,
    max_val: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if not _is_finite_number(val):
        raise ValueError(
            f"NON_FINITE_INPUT: '{field_name}' must be a finite IEEE-754 number (no NaN/Inf/bool), got {val!r}"
        )
    f = float(val)
    if strictly_positive and f <= 0.0:
        raise ValueError(f"INVALID_RANGE: '{field_name}' must be > 0, got {f}")
    if min_val is not None and f < min_val:
        raise ValueError(f"INVALID_RANGE: '{field_name}' must be >= {min_val}, got {f}")
    if max_val is not None and f > max_val:
        raise ValueError(f"INVALID_RANGE: '{field_name}' must be <= {max_val}, got {f}")
    return f


def _require_vec3(val: Any, field_name: str) -> tuple[float, float, float]:
    if not isinstance(val, (list, tuple)) or len(val) != 3:
        raise ValueError(f"INVALID_VEC3: '{field_name}' must be a 3-element [x, y, z] coordinate")
    return (
        _require_finite_float(val[0], f"{field_name}[0]"),
        _require_finite_float(val[1], f"{field_name}[1]"),
        _require_finite_float(val[2], f"{field_name}[2]"),
    )


def _require_box(
    bmin: Sequence[float],
    bmax: Sequence[float],
    field_name: str,
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    lo = _require_vec3(bmin, f"{field_name}.min")
    hi = _require_vec3(bmax, f"{field_name}.max")
    for idx, axis in enumerate(("x", "y", "z")):
        if lo[idx] > hi[idx]:
            raise ValueError(f"INVERTED_BOX: '{field_name}' axis {axis} has min {lo[idx]} > max {hi[idx]}")
    return lo, hi


def _normalize_sha256(raw: str) -> str:
    return raw if raw.startswith("sha256:") else f"sha256:{raw}"


def _normalize_violator_name(violator: str | None) -> str | None:
    """Normalize violator tags across Rust `graft_core` and pure-Python fallback."""
    if violator is None:
        return None
    if violator.startswith("KEEPOUT:"):
        return violator[len("KEEPOUT:") :]
    if violator in ("WORKSPACE_BOUNDARY", "workspace_keep_in"):
        return "workspace_keep_in"
    return violator


def normalize_scope_uri(scope_uri: str | None) -> str | None:
    """Validate and normalize a hierarchical scope URI (`scope://campus/hall/pod/row`).

    Returns None when `scope_uri` is None or empty/whitespace. Raises ValueError on
    malformed schemes, traversal segments (`.` / `..`), empty segments, or unsafe characters.
    """
    if scope_uri is None:
        return None
    if not isinstance(scope_uri, str):
        raise ValueError(f"INVALID_SCOPE_URI: expected string, got {type(scope_uri).__name__}")
    raw = scope_uri.strip()
    if not raw:
        return None
    if len(raw) > 256:
        raise ValueError("INVALID_SCOPE_URI: scope_uri exceeds 256 characters")
    if not raw.startswith("scope://"):
        raise ValueError(f"INVALID_SCOPE_URI: scope_uri must start with 'scope://', got {raw!r}")
    rest = raw[len("scope://") :].rstrip("/")
    if not rest:
        raise ValueError("INVALID_SCOPE_URI: scope_uri must contain at least one path segment after 'scope://'")
    segments = rest.split("/")
    if len(segments) > 16:
        raise ValueError("INVALID_SCOPE_URI: scope_uri exceeds maximum depth of 16 segments")
    for seg in segments:
        if not seg or seg in (".", "..") or not _SCOPE_SEGMENT_RE.fullmatch(seg):
            raise ValueError(f"INVALID_SCOPE_URI: invalid scope segment {seg!r} in {raw!r}")
    return "scope://" + "/".join(segments)


def scope_matches(candidate_scope: str | None, target_scope: str | None) -> bool:
    """Hierarchical prefix match for `scope://...` URIs (fail-closed on missing candidate).

    - `target_scope` of None or `"*"` matches everything.
    - Otherwise, `candidate_scope` must equal `target_scope` or be a strict descendant
      (`candidate_scope.startswith(target_scope + "/")`).
    """
    if target_scope is None or target_scope in (GLOBAL_HOLD_SCOPE, "scope://*"):
        return True
    norm_target = normalize_scope_uri(target_scope)
    if norm_target is None:
        return True
    if candidate_scope is None:
        return False
    try:
        norm_cand = normalize_scope_uri(candidate_scope)
    except ValueError:
        return False
    if norm_cand is None:
        return False
    return norm_cand == norm_target or norm_cand.startswith(norm_target + "/")


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_entry_hash(entry_fields: Mapping[str, Any]) -> str:
    body = {
        "seq": entry_fields["seq"],
        "timestamp_utc": entry_fields["timestamp_utc"],
        "sender": entry_fields["sender"],
        "recipient": entry_fields["recipient"],
        "kind": entry_fields["kind"],
        "status": entry_fields["status"],
        "summary": entry_fields["summary"],
        "payload": entry_fields["payload"],
        "prev_hash": entry_fields["prev_hash"],
    }
    return _normalize_sha256(sha256_canonical(body))


# ==============================================================================
# 2. MULTI-ROBOT BOUNDED MESSAGE BOARD (`ShopSwarmBoard`)
# ==============================================================================
@dataclass(frozen=True)
class KeepOutZone:
    """Axis-aligned Envelope 0.2 keep-out zone (static or dynamic LiDAR obstacle)."""

    name: str
    bmin: tuple[float, float, float]
    bmax: tuple[float, float, float]
    dynamic: bool = False
    source: str = "envelope"

    def to_tuple(self) -> tuple[str, tuple[float, float, float], tuple[float, float, float]]:
        return (self.name, self.bmin, self.bmax)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "min_m": list(self.bmin),
            "max_m": list(self.bmax),
            "dynamic": self.dynamic,
            "source": self.source,
        }


@dataclass
class ShopAgentProfile:
    """Registered shop or datacenter swarm member with Envelope 0.2 geometry & Hand HAL config."""

    agent_id: str
    role: str
    workspace_min: tuple[float, float, float] | None = None
    workspace_max: tuple[float, float, float] | None = None
    keep_out_zones: tuple[KeepOutZone, ...] = ()
    end_effector: EndEffectorConfig | None = None
    current_xyz: tuple[float, float, float] | None = None
    max_tcp_velocity_mps: float = 0.5
    scope_uri: str | None = None

    @property
    def is_actuated(self) -> bool:
        return self.workspace_min is not None and self.workspace_max is not None

    def envelope_doc(self) -> dict[str, Any] | None:
        if not self.is_actuated:
            return None
        assert self.workspace_min is not None and self.workspace_max is not None
        return build_envelope_doc(
            machine_id=self.agent_id,
            workspace_min=self.workspace_min,
            workspace_max=self.workspace_max,
            exclusions=[z.to_tuple() for z in self.keep_out_zones],
            max_tcp_velocity_mps=self.max_tcp_velocity_mps,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "role": self.role,
            "scope_uri": self.scope_uri,
            "is_actuated": self.is_actuated,
            "workspace_min_m": list(self.workspace_min) if self.workspace_min is not None else None,
            "workspace_max_m": list(self.workspace_max) if self.workspace_max is not None else None,
            "keep_out_zones": [z.to_dict() for z in self.keep_out_zones],
            "end_effector": self.end_effector.to_dict() if self.end_effector is not None else None,
            "current_xyz_m": list(self.current_xyz) if self.current_xyz is not None else None,
            "max_tcp_velocity_mps": self.max_tcp_velocity_mps,
        }


@dataclass
class SwarmTask:
    """Scoped task item on `ShopSwarmBoard` (0 PL/SIL orchestration state)."""

    task_id: str
    title: str
    summary: str
    role: str
    scope_uri: str | None = None
    priority: str = "normal"
    status: str = "OPEN"  # OPEN | CLAIMED | COMPLETED | FAILED | HELD
    created_by: str = "operator"
    created_at_utc: str = ""
    claimed_by: str | None = None
    claimer_role: str | None = None
    claimed_at_utc: str | None = None
    completed_at_utc: str | None = None
    outcome: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    payload: dict[str, Any] = field(default_factory=dict)
    hold_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.title,
            "summary": self.summary,
            "role": self.role,
            "scope_uri": self.scope_uri,
            "priority": self.priority,
            "status": self.status,
            "created_by": self.created_by,
            "created_at_utc": self.created_at_utc,
            "claimed_by": self.claimed_by,
            "claimer_role": self.claimer_role,
            "claimed_at_utc": self.claimed_at_utc,
            "completed_at_utc": self.completed_at_utc,
            "outcome": self.outcome,
            "evidence": dict(self.evidence),
            "payload": dict(self.payload),
            "hold_reason": self.hold_reason,
        }


@dataclass(frozen=True)
class SwarmBoardEntry:
    """Immutable hash-chained message on `ShopSwarmBoard`."""

    seq: int
    timestamp_utc: str
    sender: str
    recipient: str
    kind: str
    status: str
    summary: str
    payload: dict[str, Any]
    prev_hash: str
    entry_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp_utc": self.timestamp_utc,
            "sender": self.sender,
            "recipient": self.recipient,
            "kind": self.kind,
            "status": self.status,
            "summary": self.summary,
            "payload": self.payload,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


@dataclass(frozen=True)
class ChainVerificationResult:
    valid: bool
    checked_entries: int
    head_hash: str
    errors: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "genesis_prev_hash": GENESIS_HASH,
            "head_hash": self.head_hash,
            "hash_algorithm": "SHA-256 (RFC 8785 JCS)",
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class SweptPathCheck:
    allowed: bool
    min_margin_m: float
    violator: str | None
    checked_samples: int
    engine: str
    scope: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HandoffOutcome:
    allowed: bool
    status: str  # "CLEARED" | "HOLD" | "DENY"
    sender: str
    recipient: str
    target_xyz: tuple[float, float, float] | None
    reasons: tuple[str, ...]
    swept_path: SweptPathCheck | None
    recipient_zone_check: SweptPathCheck | None
    grasp_verdict: GraspVerdict | None
    recipient_grasp_verdict: GraspVerdict | None
    semantic_verdict: SemanticGuardVerdict | None
    proposal_entry: SwarmBoardEntry
    verdict_entry: SwarmBoardEntry

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status": self.status,
            "sender": self.sender,
            "recipient": self.recipient,
            "target_xyz": list(self.target_xyz) if self.target_xyz is not None else None,
            "reasons": list(self.reasons),
            "swept_path": self.swept_path.to_dict() if self.swept_path is not None else None,
            "recipient_zone_check": (
                self.recipient_zone_check.to_dict() if self.recipient_zone_check is not None else None
            ),
            "grasp_verdict": self.grasp_verdict.to_dict() if self.grasp_verdict is not None else None,
            "recipient_grasp_verdict": (
                self.recipient_grasp_verdict.to_dict() if self.recipient_grasp_verdict is not None else None
            ),
            "semantic_verdict": asdict(self.semantic_verdict) if self.semantic_verdict is not None else None,
            "proposal_entry": self.proposal_entry.to_dict(),
            "verdict_entry": self.verdict_entry.to_dict(),
        }


def verify_transcript_chain(
    entries: Sequence[SwarmBoardEntry | Mapping[str, Any]],
) -> ChainVerificationResult:
    """Verify RFC 8785 JCS SHA-256 linkage (`prev_hash` -> `entry_hash`) across board entries."""
    errors: list[str] = []
    expected_prev = GENESIS_HASH
    checked = 0

    for idx, raw in enumerate(entries, start=1):
        rec = raw.to_dict() if isinstance(raw, SwarmBoardEntry) else dict(raw)
        checked += 1
        seq = rec.get("seq")
        if seq != idx:
            errors.append(f"seq_mismatch at position {idx}: expected {idx}, got {seq!r}")
        prev_hash = rec.get("prev_hash")
        if prev_hash != expected_prev:
            errors.append(
                f"prev_hash_mismatch at seq={seq}: expected {expected_prev}, got {prev_hash!r}"
            )
        try:
            recomputed = _canonical_entry_hash(rec)
        except Exception as exc:
            errors.append(f"canonical_hash_error at seq={seq}: {exc}")
            recomputed = ""
        recorded_hash = rec.get("entry_hash")
        if recomputed and recorded_hash != recomputed:
            errors.append(
                f"entry_hash_tampered at seq={seq}: expected {recomputed}, got {recorded_hash!r}"
            )
        expected_prev = str(recorded_hash or "")

    return ChainVerificationResult(
        valid=len(errors) == 0,
        checked_entries=checked,
        head_hash=expected_prev if checked > 0 else GENESIS_HASH,
        errors=tuple(errors),
    )


class ShopSwarmBoard:
    """Deterministic multi-robot bounded message board gated by Rust `graft-core` + 6-family Hand HAL."""

    def __init__(
        self,
        board_id: str = "shop-swarm-01",
        *,
        clock: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(board_id, str) or not board_id.strip():
            raise ValueError("board_id must be a non-empty string")
        self.board_id = board_id.strip()
        self._clock = clock or _utc_now
        self._lock = threading.RLock()
        self._agents: dict[str, ShopAgentProfile] = {}
        self._entries: list[SwarmBoardEntry] = []
        self._head_hash: str = GENESIS_HASH
        self._dynamic_keep_outs: dict[str, tuple[KeepOutZone, frozenset[str] | None]] = {}
        self._tasks: dict[str, SwarmTask] = {}
        self._segment_holds: dict[str, dict[str, Any]] = {}

    @property
    def agents(self) -> dict[str, ShopAgentProfile]:
        with self._lock:
            return dict(self._agents)

    @property
    def tasks(self) -> dict[str, SwarmTask]:
        with self._lock:
            return dict(self._tasks)

    @property
    def active_holds(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {k: dict(v) for k, v in self._segment_holds.items()}

    @property
    def entries(self) -> tuple[SwarmBoardEntry, ...]:
        with self._lock:
            return tuple(self._entries)

    @property
    def head_hash(self) -> str:
        with self._lock:
            return self._head_hash

    def _append_entry(
        self,
        *,
        sender: str,
        recipient: str,
        kind: str,
        status: str,
        summary: str,
        payload: dict[str, Any],
    ) -> SwarmBoardEntry:
        seq = len(self._entries) + 1
        ts = self._clock()
        prev_hash = self._head_hash
        raw = {
            "seq": seq,
            "timestamp_utc": ts,
            "sender": sender,
            "recipient": recipient,
            "kind": kind,
            "status": status,
            "summary": summary,
            "payload": payload,
            "prev_hash": prev_hash,
        }
        entry_hash = _canonical_entry_hash(raw)
        entry = SwarmBoardEntry(
            seq=seq,
            timestamp_utc=ts,
            sender=sender,
            recipient=recipient,
            kind=kind,
            status=status,
            summary=summary,
            payload=payload,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self._entries.append(entry)
        self._head_hash = entry_hash
        return entry

    def register_agent(
        self,
        agent_id: str,
        *,
        role: str | None = None,
        workspace_min: Sequence[float] | None = None,
        workspace_max: Sequence[float] | None = None,
        keep_out_zones: Sequence[
            KeepOutZone | tuple[str, Sequence[float], Sequence[float]]
        ] = (),
        end_effector: EndEffectorConfig | None = None,
        current_xyz: Sequence[float] | None = None,
        max_tcp_velocity_mps: float = 0.5,
        scope_uri: str | None = None,
    ) -> ShopAgentProfile:
        """Register a heterogeneous shop or datacenter agent with Envelope 0.2 bounds and optional scope URI."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        aid = agent_id.strip()
        resolved_role = (role or aid).strip()
        if not resolved_role:
            raise ValueError("role must be a non-empty string")
        norm_scope = normalize_scope_uri(scope_uri)

        vel = _require_finite_float(
            max_tcp_velocity_mps,
            f"{aid}.max_tcp_velocity_mps",
            strictly_positive=True,
        )

        ws_min: tuple[float, float, float] | None = None
        ws_max: tuple[float, float, float] | None = None
        if workspace_min is not None or workspace_max is not None:
            if workspace_min is None or workspace_max is None:
                raise ValueError(f"Agent '{aid}' must supply both workspace_min and workspace_max")
            ws_min, ws_max = _require_box(workspace_min, workspace_max, f"{aid}.workspace")

        parsed_ko: list[KeepOutZone] = []
        for idx, z in enumerate(keep_out_zones):
            if isinstance(z, KeepOutZone):
                lo, hi = _require_box(z.bmin, z.bmax, f"{aid}.keep_out[{z.name}]")
                parsed_ko.append(
                    KeepOutZone(
                        name=str(z.name),
                        bmin=lo,
                        bmax=hi,
                        dynamic=bool(z.dynamic),
                        source=str(z.source),
                    )
                )
            elif isinstance(z, (list, tuple)) and len(z) == 3:
                zname, zlo, zhi = z
                if not isinstance(zname, str) or not zname.strip():
                    raise ValueError(f"{aid}.keep_out[{idx}] name must be non-empty string")
                lo, hi = _require_box(zlo, zhi, f"{aid}.keep_out[{zname}]")
                parsed_ko.append(KeepOutZone(name=zname.strip(), bmin=lo, bmax=hi))
            else:
                raise ValueError(
                    f"{aid}.keep_out[{idx}] must be KeepOutZone or (name, min_xyz, max_xyz)"
                )

        if current_xyz is not None:
            cur = _require_vec3(current_xyz, f"{aid}.current_xyz")
        elif ws_min is not None and ws_max is not None:
            cur = (
                round(0.5 * (ws_min[0] + ws_max[0]), 4),
                round(0.5 * (ws_min[1] + ws_max[1]), 4),
                round(0.5 * (ws_min[2] + ws_max[2]), 4),
            )
        else:
            cur = None

        profile = ShopAgentProfile(
            agent_id=aid,
            role=resolved_role,
            workspace_min=ws_min,
            workspace_max=ws_max,
            keep_out_zones=tuple(parsed_ko),
            end_effector=end_effector,
            current_xyz=cur,
            max_tcp_velocity_mps=vel,
            scope_uri=norm_scope,
        )
        with self._lock:
            self._agents[aid] = profile
            self._append_entry(
                sender=aid,
                recipient="all",
                kind="REGISTER",
                status="INFO",
                summary=(
                    f"Registered @{aid} ({resolved_role})"
                    + (f" [{norm_scope}]" if norm_scope else "")
                    + (
                        f" | EE={end_effector.family}"
                        if end_effector is not None
                        else " | software-coordinator"
                    )
                ),
                payload=profile.to_dict(),
            )
        return profile

    def add_dynamic_keep_out(
        self,
        name: str,
        bmin: Sequence[float],
        bmax: Sequence[float],
        *,
        target_agents: Sequence[str] | None = None,
        source: str = "lan_lidar_303hz",
    ) -> SwarmBoardEntry:
        """Inject a live dynamic keep-out zone (e.g. stray cart detected by 303 Hz LAN LiDAR)."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Dynamic keep-out zone name must be non-empty")
        zname = name.strip()
        lo, hi = _require_box(bmin, bmax, f"dynamic_keep_out[{zname}]")
        zone = KeepOutZone(name=zname, bmin=lo, bmax=hi, dynamic=True, source=str(source))
        targets = frozenset(target_agents) if target_agents is not None else None
        self._dynamic_keep_outs[zname] = (zone, targets)
        return self._append_entry(
            sender="safety-gate",
            recipient="all",
            kind="DYNAMIC_OBSTACLE",
            status="HOLD",
            summary=f"Dynamic keep-out '{zname}' activated by {source}",
            payload={
                "zone": zone.to_dict(),
                "target_agents": sorted(targets) if targets is not None else "all",
            },
        )

    def clear_dynamic_keep_out(self, name: str, *, source: str = "operator") -> SwarmBoardEntry:
        """Clear a previously registered dynamic keep-out zone once aisle is verified clear."""
        removed = self._dynamic_keep_outs.pop(name, None)
        return self._append_entry(
            sender="safety-gate",
            recipient="all",
            kind="DYNAMIC_OBSTACLE_CLEARED",
            status="INFO",
            summary=f"Dynamic keep-out '{name}' cleared by {source}",
            payload={"zone_name": name, "was_active": removed is not None, "source": source},
        )

    def post_note(
        self,
        sender: str,
        recipient: str,
        summary: str,
        *,
        kind: str = "NOTE",
        status: str = "INFO",
        payload: dict[str, Any] | None = None,
    ) -> SwarmBoardEntry:
        """Post a non-actuating hash-chained board message (e.g., `@profit-optimizer` update)."""
        return self._append_entry(
            sender=str(sender),
            recipient=str(recipient),
            kind=str(kind),
            status=str(status),
            summary=str(summary),
            payload=dict(payload or {}),
        )

    def _effective_keep_outs_for(self, agent: ShopAgentProfile) -> tuple[list[KeepOutZone], set[str]]:
        zones = list(agent.keep_out_zones)
        dynamic_names: set[str] = set()
        for zone, targets in self._dynamic_keep_outs.values():
            if targets is None or agent.agent_id in targets:
                zones.append(zone)
                dynamic_names.add(zone.name)
        return zones, dynamic_names

    def propose_handoff(
        self,
        sender: str,
        recipient: str,
        target_xyz: Sequence[float],
        grasp_intent: GraspIntent,
        *,
        start_xyz: Sequence[float] | None = None,
        waypoints: Sequence[Sequence[float]] | None = None,
        samples_per_segment: int = 12,
        recipient_grasp_intent: GraspIntent | None = None,
        end_effector_override: EndEffectorConfig | None = None,
        note: str = "",
        semantic_proposal: SemanticActionProposal | None = None,
        semantic_registry: SemanticWorldRegistry | None = None,
    ) -> HandoffOutcome:
        """Propose a physical multi-robot handoff and run deterministic `@safety-gate` verification.

        Every proposal is verified by:
          1. Strict IEEE-754 finiteness validation on all coordinates and grasp parameters.
          2. Rust `graft-core` `check_swept_path_fast` across sender's swept trajectory
             against sender's Envelope 0.2 box, static keep-outs, and live dynamic keep-outs,
             plus recipient's Envelope 0.2 box & keep-outs at `target_xyz`.
          3. `mechanics.evaluate_grasp_intent` for end-effector crush, Coulomb slip, payload,
             vacuum/chuck/dexterous/bimanual physics, and CNC spindle-running ATC interlocks.
          4. Optional `semantic_guard` Tier 2/3 verification if `semantic_proposal` &
             `semantic_registry` are provided.

        Posts `CLEARED` ONLY if every check succeeds; otherwise posts an automatic `HOLD` or
        `DENY` entry sealed with an RFC 8785 JCS SHA-256 chain hash.
        """
        # 1. Validate coordinates (fail-closed: never crash, always log DENY on board!)
        parse_errors: list[str] = []
        parsed_target: tuple[float, float, float] | None = None
        parsed_start: tuple[float, float, float] | None = None
        parsed_waypoints: list[tuple[float, float, float]] = []

        try:
            parsed_target = _require_vec3(target_xyz, "target_xyz")
        except ValueError as exc:
            parse_errors.append(str(exc))

        if start_xyz is not None:
            try:
                parsed_start = _require_vec3(start_xyz, "start_xyz")
            except ValueError as exc:
                parse_errors.append(str(exc))

        if waypoints is not None:
            for idx, wp in enumerate(waypoints):
                try:
                    parsed_waypoints.append(_require_vec3(wp, f"waypoints[{idx}]"))
                except ValueError as exc:
                    parse_errors.append(str(exc))

        if isinstance(samples_per_segment, bool) or not isinstance(samples_per_segment, int) or samples_per_segment < 2:
            parse_errors.append(
                f"INVALID_SAMPLES: samples_per_segment must be integer >= 2, got {samples_per_segment!r}"
            )

        proposal_payload: dict[str, Any] = {
            "part_id": getattr(grasp_intent, "part_id", "unknown"),
            "material": getattr(grasp_intent, "material", "unknown"),
            "target_xyz": list(parsed_target) if parsed_target is not None else "INVALID_NON_FINITE",
            "coolant_wet": bool(getattr(grasp_intent, "coolant_wet", False)),
            "note": note,
        }
        proposal_entry = self._append_entry(
            sender=str(sender),
            recipient=str(recipient),
            kind="HANDOFF_PROPOSAL",
            status="INFO",
            summary=(
                f"@{recipient} handoff proposal for '{proposal_payload['part_id']}' "
                f"at {proposal_payload['target_xyz']}"
            ),
            payload=proposal_payload,
        )

        reasons: list[str] = list(parse_errors)
        is_hold_only = False
        swept_result: SweptPathCheck | None = None
        recipient_zone_result: SweptPathCheck | None = None
        grasp_verdict: GraspVerdict | None = None
        recipient_grasp_verdict: GraspVerdict | None = None
        semantic_verdict: SemanticGuardVerdict | None = None

        sender_agent = self._agents.get(sender)
        recipient_agent = self._agents.get(recipient)
        if sender_agent is None:
            reasons.append(f"UNREGISTERED_SENDER: agent '{sender}' is not registered on ShopSwarmBoard")
        if recipient_agent is None:
            reasons.append(f"UNREGISTERED_RECIPIENT: agent '{recipient}' is not registered on ShopSwarmBoard")

        # 1b. Fail-closed active segment HOLD check across global hold or sender/recipient scopes
        for label, prof in (("sender", sender_agent), ("recipient", recipient_agent)):
            if prof is not None:
                held, hold_info = self.is_scope_held(prof.scope_uri)
                if held:
                    is_hold_only = True
                    hscope = (hold_info or {}).get("scope_uri", GLOBAL_HOLD_SCOPE)
                    hreason = (hold_info or {}).get("reason", "segment_hold")
                    reasons.append(
                        f"SEGMENT_HOLD_ACTIVE: {label} '{prof.agent_id}' is blocked by active hold on '{hscope}' ({hreason})"
                    )
                    break

        # 2. Rust `graft-core` swept-path geometry verification
        if not parse_errors and parsed_target is not None and sender_agent is not None:
            if not sender_agent.is_actuated:
                reasons.append(
                    f"NON_ACTUATED_SENDER: agent '{sender}' has no Envelope 0.2 workspace bounds"
                )
            else:
                assert sender_agent.workspace_min is not None and sender_agent.workspace_max is not None
                origin = parsed_start or sender_agent.current_xyz or parsed_target
                path_points: list[tuple[float, float, float]] = [origin]
                if parsed_waypoints:
                    path_points.extend(parsed_waypoints)
                if path_points[-1] != parsed_target:
                    path_points.append(parsed_target)

                sender_zones, sender_dyn_names = self._effective_keep_outs_for(sender_agent)
                allowed_geo, min_margin, raw_violator, checked, engine = check_swept_path_fast(
                    path_points,
                    sender_agent.workspace_min,
                    sender_agent.workspace_max,
                    [z.to_tuple() for z in sender_zones],
                    samples_per_segment=samples_per_segment,
                )
                violator = _normalize_violator_name(raw_violator)
                swept_result = SweptPathCheck(
                    allowed=allowed_geo,
                    min_margin_m=round(min_margin, 5),
                    violator=violator,
                    checked_samples=checked,
                    engine=engine,
                    scope=f"sender:{sender_agent.agent_id}",
                )
                if not allowed_geo:
                    if violator in sender_dyn_names:
                        is_hold_only = True
                        reasons.append(
                            f"DYNAMIC_OBSTACLE_HOLD: path intersects dynamic keep-out '{violator}' (margin={min_margin:.4f}m, engine={engine})"
                        )
                    elif violator == "workspace_keep_in":
                        reasons.append(
                            f"WORKSPACE_ENVELOPE_VIOLATION: sender '{sender}' path exits Envelope 0.2 keep-in box (margin={min_margin:.4f}m)"
                        )
                    else:
                        reasons.append(
                            f"KEEP_OUT_VIOLATION: sender '{sender}' swept path intrudes keep-out '{violator}' (margin={min_margin:.4f}m, engine={engine})"
                        )

            # Check recipient Envelope 0.2 workspace + keep-outs at handoff point `target_xyz`
            if recipient_agent is not None and recipient_agent.is_actuated:
                assert recipient_agent.workspace_min is not None and recipient_agent.workspace_max is not None
                rec_zones, rec_dyn_names = self._effective_keep_outs_for(recipient_agent)
                r_allowed, r_margin, raw_r_violator, r_checked, r_engine = check_swept_path_fast(
                    [parsed_target],
                    recipient_agent.workspace_min,
                    recipient_agent.workspace_max,
                    [z.to_tuple() for z in rec_zones],
                    samples_per_segment=2,
                )
                r_violator = _normalize_violator_name(raw_r_violator)
                recipient_zone_result = SweptPathCheck(
                    allowed=r_allowed,
                    min_margin_m=round(r_margin, 5),
                    violator=r_violator,
                    checked_samples=r_checked,
                    engine=r_engine,
                    scope=f"recipient:{recipient_agent.agent_id}",
                )
                if not r_allowed:
                    if r_violator in rec_dyn_names:
                        is_hold_only = True
                        reasons.append(
                            f"DYNAMIC_OBSTACLE_HOLD: handoff point intersects dynamic keep-out '{r_violator}' in recipient '{recipient}' cell (margin={r_margin:.4f}m)"
                        )
                    elif r_violator == "workspace_keep_in":
                        reasons.append(
                            f"RECIPIENT_WORKSPACE_VIOLATION: handoff target {parsed_target} outside recipient '{recipient}' Envelope 0.2 box (margin={r_margin:.4f}m)"
                        )
                    else:
                        reasons.append(
                            f"KEEP_OUT_VIOLATION: handoff target intrudes recipient '{recipient}' keep-out '{r_violator}' (margin={r_margin:.4f}m)"
                        )

        # 3. Deterministic 6-family Hand HAL mechanics + ATC spindle interlock check
        active_ee = end_effector_override
        if active_ee is None and sender_agent is not None and sender_agent.end_effector is not None:
            active_ee = sender_agent.end_effector
        elif active_ee is None and recipient_agent is not None and recipient_agent.end_effector is not None:
            active_ee = recipient_agent.end_effector

        if active_ee is None:
            reasons.append(
                f"MISSING_END_EFFECTOR_CONFIG: neither '{sender}' nor '{recipient}' has an EndEffectorConfig (fail-closed)"
            )
        else:
            grasp_verdict = evaluate_grasp_intent(active_ee, grasp_intent)
            if not grasp_verdict.allowed:
                is_hold_only = False  # hard physics/interlock denial overrides soft HOLD
                reasons.extend(grasp_verdict.reasons)

        # Cross-agent CNC spindle / ATC hard interlock check when recipient uses `magnetic_atc`
        # or caller flags an active spindle/ATC swap on a non-ATC primary gripper.
        if (
            recipient_agent is not None
            and recipient_agent.end_effector is not None
            and recipient_agent.end_effector.family == "magnetic_atc"
            and active_ee is not recipient_agent.end_effector
        ):
            rec_ee = recipient_agent.end_effector
            if grasp_intent.spindle_enabled:
                is_hold_only = False
                reasons.append("SPINDLE_ENABLED_INTERLOCK: CNC spindle drive is enabled during ATC handoff")
            if (
                grasp_intent.spindle_rpm is not None
                and _is_finite_number(grasp_intent.spindle_rpm)
                and float(grasp_intent.spindle_rpm) > rec_ee.max_spindle_rpm_for_entry
            ):
                is_hold_only = False
                reasons.append(
                    f"SPINDLE_ROTATING_INTERLOCK: spindle_rpm={float(grasp_intent.spindle_rpm):.1f} > max {rec_ee.max_spindle_rpm_for_entry:.1f} RPM"
                )
            if grasp_intent.atc_lock_pin_verified is False:
                is_hold_only = False
                reasons.append("ATC_LOCK_PIN_OPEN: recipient ATC lock-pin sensor reports UNLOCKED")

        if recipient_grasp_intent is not None:
            if recipient_agent is None or recipient_agent.end_effector is None:
                is_hold_only = False
                reasons.append(
                    f"MISSING_RECIPIENT_END_EFFECTOR: recipient '{recipient}' has no EndEffectorConfig for recipient_grasp_intent"
                )
            else:
                recipient_grasp_verdict = evaluate_grasp_intent(
                    recipient_agent.end_effector, recipient_grasp_intent
                )
                if not recipient_grasp_verdict.allowed:
                    is_hold_only = False
                    reasons.extend(recipient_grasp_verdict.reasons)

        # 4. Optional Semantic Guard check (Tier 2/3 monotonic ratchet)
        if semantic_proposal is not None and semantic_registry is not None:
            semantic_verdict = semantic_registry.evaluate_proposal(semantic_proposal)
            if semantic_verdict.decision == "DENY":
                is_hold_only = False
                reasons.extend(semantic_verdict.reasons)
            elif semantic_verdict.decision == "ESCALATE_L1_HUMAN":
                if not reasons:
                    is_hold_only = True
                reasons.extend(semantic_verdict.reasons)

        # 5. Final verdict + board publication sealed into RFC 8785 SHA-256 chain
        hard_reasons = [
            r
            for r in reasons
            if not r.startswith("DYNAMIC_OBSTACLE_HOLD")
            and not r.startswith("SEGMENT_HOLD_ACTIVE")
            and not r.startswith("UNKNOWN_SEMANTIC_PROVENANCE")
        ]
        if not reasons:
            allowed = True
            status = "CLEARED"
            kind = "SAFETY_CLEARED"
            if sender_agent is not None and parsed_target is not None:
                sender_agent.current_xyz = parsed_target
            summary = (
                f"CLEARED @{sender} -> @{recipient} at {list(parsed_target) if parsed_target else None} "
                f"| margin={swept_result.min_margin_m if swept_result else 0.0:.4f}m "
                f"| SF={grasp_verdict.safety_factor if grasp_verdict else 0.0:.2f}"
            )
        elif is_hold_only and not hard_reasons:
            allowed = False
            status = "HOLD"
            kind = "SAFETY_HOLD"
            summary = f"HOLD @{sender} -> @{recipient}: {reasons[0]}"
        else:
            allowed = False
            status = "DENY"
            kind = "SAFETY_DENY"
            summary = f"DENY @{sender} -> @{recipient}: {reasons[0]}"

        verdict_payload: dict[str, Any] = {
            "proposal_seq": proposal_entry.seq,
            "sender": sender,
            "recipient": recipient,
            "target_xyz": list(parsed_target) if parsed_target is not None else None,
            "allowed": allowed,
            "status": status,
            "reasons": reasons,
            "swept_path": swept_result.to_dict() if swept_result is not None else None,
            "recipient_zone_check": (
                recipient_zone_result.to_dict() if recipient_zone_result is not None else None
            ),
            "grasp_verdict_sha256": grasp_verdict.verdict_sha256 if grasp_verdict is not None else None,
            "grasp_safety_factor": grasp_verdict.safety_factor if grasp_verdict is not None else None,
            "recommended_force_n": grasp_verdict.recommended_force_n if grasp_verdict is not None else None,
            "recovery_hint": grasp_verdict.recovery_hint if grasp_verdict is not None else None,
            "semantic_verdict_sha256": (
                semantic_verdict.verdict_sha256 if semantic_verdict is not None else None
            ),
        }
        verdict_entry = self._append_entry(
            sender="safety-gate",
            recipient=str(sender),
            kind=kind,
            status=status,
            summary=summary,
            payload=verdict_payload,
        )

        return HandoffOutcome(
            allowed=allowed,
            status=status,
            sender=sender,
            recipient=recipient,
            target_xyz=parsed_target,
            reasons=tuple(reasons),
            swept_path=swept_result,
            recipient_zone_check=recipient_zone_result,
            grasp_verdict=grasp_verdict,
            recipient_grasp_verdict=recipient_grasp_verdict,
            semantic_verdict=semantic_verdict,
            proposal_entry=proposal_entry,
            verdict_entry=verdict_entry,
        )

    def is_scope_held(self, scope_uri: str | None) -> tuple[bool, dict[str, Any] | None]:
        """Return (True, hold_record) if global hold (`*`) or any covering segment hold matches `scope_uri`."""
        with self._lock:
            if GLOBAL_HOLD_SCOPE in self._segment_holds:
                return True, dict(self._segment_holds[GLOBAL_HOLD_SCOPE])
            if scope_uri is None:
                return False, None
            for hold_scope, info in self._segment_holds.items():
                if scope_matches(scope_uri, hold_scope):
                    return True, dict(info)
            return False, None

    def create_task(
        self,
        *,
        title: str,
        role: str,
        scope_uri: str | None = None,
        priority: str = "normal",
        summary: str | None = None,
        payload: Mapping[str, Any] | None = None,
        created_by: str = "operator",
        task_id: str | None = None,
    ) -> tuple[SwarmTask, SwarmBoardEntry, bool]:
        """Create a scoped task on `ShopSwarmBoard` for a factory or datacenter role (0 PL/SIL)."""
        clean_title = str(title or "").strip()
        if not clean_title:
            raise ValueError("INVALID_TASK: title (or summary) must be a non-empty string")
        clean_summary = str(summary if summary is not None else clean_title).strip() or clean_title
        clean_role = str(role or "").strip()
        if clean_role not in SUPPORTED_AGENT_ROLES:
            raise ValueError(
                f"UNSUPPORTED_ROLE: role {clean_role!r} must be one of {sorted(SUPPORTED_AGENT_ROLES)}"
            )
        clean_priority = str(priority or "normal").strip().lower()
        if clean_priority not in SWARM_TASK_PRIORITIES:
            raise ValueError(
                f"INVALID_PRIORITY: priority {clean_priority!r} must be one of {sorted(SWARM_TASK_PRIORITIES)}"
            )
        norm_scope = normalize_scope_uri(scope_uri)
        clean_creator = str(created_by or "operator").strip()[:96] or "operator"
        if payload is not None and not isinstance(payload, Mapping):
            raise ValueError("INVALID_PAYLOAD: payload must be a JSON object")
        clean_payload = dict(payload or {})

        with self._lock:
            if task_id is not None and str(task_id).strip():
                tid = str(task_id).strip()
                if not _SAFE_ID_RE.fullmatch(tid):
                    raise ValueError(f"INVALID_TASK_ID: {tid!r} contains disallowed characters")
                if tid in self._tasks:
                    raise ValueError(f"DUPLICATE_TASK_ID: task '{tid}' already exists")
            else:
                tid = f"task-{secrets.token_hex(6)}"

            held, hold_info = self.is_scope_held(norm_scope)
            task = SwarmTask(
                task_id=tid,
                title=clean_title[:200],
                summary=clean_summary[:500],
                role=clean_role,
                scope_uri=norm_scope,
                priority=clean_priority,
                status="HELD" if held else "OPEN",
                created_by=clean_creator,
                created_at_utc=self._clock(),
                payload=clean_payload,
                hold_reason=(hold_info or {}).get("reason") if held else None,
            )
            self._tasks[tid] = task
            entry = self._append_entry(
                sender=clean_creator,
                recipient=clean_role,
                kind="TASK_CREATED",
                status="HOLD" if held else "OPEN",
                summary=f"Task {tid} [{clean_role}] ({clean_priority}): {task.title}",
                payload={
                    "task": task.to_dict(),
                    "scope_uri": norm_scope,
                    "scope_held": held,
                    "software_pl_sil_credit": 0,
                },
            )
            return task, entry, held

    def claim_task(
        self,
        task_id: str,
        *,
        agent_id: str,
        role: str | None = None,
    ) -> tuple[bool, str, str, SwarmTask | None, SwarmBoardEntry | None]:
        """Claim an OPEN task. Strictly fails closed if task scope or board is under HOLD."""
        tid = str(task_id or "").strip()
        aid = str(agent_id or "").strip()
        if not aid or not _SAFE_ID_RE.fullmatch(aid):
            return False, "INVALID_AGENT_ID", "agent_id must be a non-empty safe identifier", None, None

        with self._lock:
            task = self._tasks.get(tid)
            if task is None:
                return False, "ERR_TASK_NOT_FOUND", f"task '{tid}' not found", None, None

            held, hold_info = self.is_scope_held(task.scope_uri)
            if held:
                hscope = (hold_info or {}).get("scope_uri", GLOBAL_HOLD_SCOPE)
                hreason = (hold_info or {}).get("reason", "segment_hold")
                detail = f"segment HOLD active on '{hscope}' ({hreason}); cannot claim task '{tid}'"
                entry = self._append_entry(
                    sender="safety-gate",
                    recipient=aid,
                    kind="TASK_CLAIM_DENIED",
                    status="HOLD",
                    summary=f"HOLD claim {tid} by @{aid}: {detail}",
                    payload={
                        "task_id": tid,
                        "agent_id": aid,
                        "scope_uri": task.scope_uri,
                        "hold": hold_info,
                        "code": "ERR_SEGMENT_HOLD_ACTIVE",
                        "software_pl_sil_credit": 0,
                    },
                )
                return False, "ERR_SEGMENT_HOLD_ACTIVE", detail, task, entry

            if task.status != "OPEN":
                return (
                    False,
                    "ERR_TASK_NOT_CLAIMABLE",
                    f"task '{tid}' is in state '{task.status}' and cannot be claimed",
                    task,
                    None,
                )

            resolved_role = str(role).strip() if role is not None and str(role).strip() else None
            if resolved_role is None and aid in self._agents:
                resolved_role = self._agents[aid].role
            if resolved_role is not None and resolved_role != task.role:
                return (
                    False,
                    "ERR_ROLE_MISMATCH",
                    f"task '{tid}' requires role '{task.role}', got '{resolved_role}'",
                    task,
                    None,
                )

            task.status = "CLAIMED"
            task.claimed_by = aid
            task.claimer_role = resolved_role or task.role
            task.claimed_at_utc = self._clock()
            entry = self._append_entry(
                sender=aid,
                recipient="all",
                kind="TASK_CLAIMED",
                status="CLAIMED",
                summary=f"@{aid} claimed task {tid} ({task.role})",
                payload={
                    "task": task.to_dict(),
                    "scope_uri": task.scope_uri,
                    "software_pl_sil_credit": 0,
                },
            )
            return True, "OK", f"task '{tid}' claimed by '{aid}'", task, entry

    def complete_task(
        self,
        task_id: str,
        *,
        agent_id: str,
        outcome: str = "completed",
        evidence: Mapping[str, Any] | None = None,
        note: str = "",
    ) -> tuple[bool, str, str, SwarmTask | None, SwarmBoardEntry | None]:
        """Complete a CLAIMED task with structured evidence. Fails closed if segment HOLD blocks completion."""
        tid = str(task_id or "").strip()
        aid = str(agent_id or "").strip()
        if not aid:
            return False, "INVALID_AGENT_ID", "agent_id is required", None, None
        clean_outcome = str(outcome or "completed").strip().lower()
        if not clean_outcome or len(clean_outcome) > 64:
            return False, "INVALID_OUTCOME", "outcome must be a short non-empty string", None, None
        if evidence is not None and not isinstance(evidence, Mapping):
            return False, "INVALID_EVIDENCE", "evidence must be a JSON object", None, None

        with self._lock:
            task = self._tasks.get(tid)
            if task is None:
                return False, "ERR_TASK_NOT_FOUND", f"task '{tid}' not found", None, None

            held, hold_info = self.is_scope_held(task.scope_uri)
            safe_abort_outcomes = {"held", "aborted", "to_person", "cannot_tell", "escalated"}
            if held and clean_outcome not in safe_abort_outcomes:
                hscope = (hold_info or {}).get("scope_uri", GLOBAL_HOLD_SCOPE)
                hreason = (hold_info or {}).get("reason", "segment_hold")
                detail = f"segment HOLD active on '{hscope}' ({hreason}); cannot complete task '{tid}' as '{clean_outcome}'"
                entry = self._append_entry(
                    sender="safety-gate",
                    recipient=aid,
                    kind="TASK_COMPLETE_DENIED",
                    status="HOLD",
                    summary=f"HOLD complete {tid} by @{aid}: {detail}",
                    payload={
                        "task_id": tid,
                        "agent_id": aid,
                        "outcome": clean_outcome,
                        "scope_uri": task.scope_uri,
                        "code": "ERR_SEGMENT_HOLD_ACTIVE",
                        "software_pl_sil_credit": 0,
                    },
                )
                return False, "ERR_SEGMENT_HOLD_ACTIVE", detail, task, entry

            if task.status not in ("CLAIMED", "HELD"):
                return (
                    False,
                    "ERR_TASK_NOT_CLAIMED",
                    f"task '{tid}' is in state '{task.status}' and must be CLAIMED to complete",
                    task,
                    None,
                )
            if task.claimed_by != aid:
                return (
                    False,
                    "ERR_TASK_NOT_OWNER",
                    f"task '{tid}' is owned by '{task.claimed_by}', not '{aid}'",
                    task,
                    None,
                )

            task.outcome = clean_outcome
            task.evidence = dict(evidence or {})
            task.completed_at_utc = self._clock()
            if clean_outcome in ("failed", "error"):
                task.status = "FAILED"
            elif clean_outcome == "held":
                task.status = "HELD"
            else:
                task.status = "COMPLETED"

            entry = self._append_entry(
                sender=aid,
                recipient="all",
                kind="TASK_COMPLETED",
                status=task.status,
                summary=f"@{aid} completed task {tid} -> {clean_outcome}" + (f" ({note})" if note else ""),
                payload={
                    "task": task.to_dict(),
                    "outcome": clean_outcome,
                    "evidence": dict(task.evidence),
                    "note": str(note or "")[:240],
                    "scope_uri": task.scope_uri,
                    "software_pl_sil_credit": 0,
                },
            )
            return True, "OK", f"task '{tid}' marked {task.status} ({clean_outcome})", task, entry

    def engage_segment_hold(
        self,
        *,
        scope_uri: str | None = None,
        reason: str = "swarm_segment_hold",
        source: str = "operator",
    ) -> dict[str, Any]:
        """Engage a fail-closed scoped segment HOLD on `ShopSwarmBoard` (0 PL/SIL).

        - Valid `scope://...` latches that hierarchical prefix (affecting all descendant tasks/agents).
        - Omitted, empty, or `"*"` latches global `"*"` hold across the whole board.
        - Malformed `scope_uri` FAILS CLOSED by escalating to global `"*"` hold (never silently ignored!).
        """
        clean_reason = str(reason or "swarm_segment_hold").strip()[:240] or "swarm_segment_hold"
        clean_source = str(source or "operator").strip()[:120] or "operator"
        scope_fallback: str | None = None

        raw_scope = scope_uri.strip() if isinstance(scope_uri, str) else scope_uri
        if raw_scope is None or raw_scope == "" or raw_scope in (GLOBAL_HOLD_SCOPE, "scope://*"):
            hold_scope = GLOBAL_HOLD_SCOPE
        else:
            try:
                hold_scope = normalize_scope_uri(raw_scope) or GLOBAL_HOLD_SCOPE
            except ValueError as exc:
                hold_scope = GLOBAL_HOLD_SCOPE
                scope_fallback = f"global_fail_closed:{exc}"

        with self._lock:
            ts = self._clock()
            hold_rec: dict[str, Any] = {
                "scope_uri": hold_scope,
                "reason": clean_reason,
                "source": clean_source,
                "engaged_at_utc": ts,
                "software_pl_sil_credit": 0,
                "is_hardware_estop": False,
                **({"scope_fallback": scope_fallback} if scope_fallback else {}),
            }
            self._segment_holds[hold_scope] = hold_rec

            affected_task_ids: list[str] = []
            for tid, task in self._tasks.items():
                if task.status in ("OPEN", "CLAIMED") and scope_matches(task.scope_uri, hold_scope):
                    task.status = "HELD"
                    task.hold_reason = clean_reason
                    affected_task_ids.append(tid)

            entry = self._append_entry(
                sender="safety-gate",
                recipient="all",
                kind="SEGMENT_HOLD",
                status="HOLD",
                summary=f"Segment HOLD latched on '{hold_scope}' by {clean_source}: {clean_reason}",
                payload={
                    **hold_rec,
                    "affected_task_ids": sorted(affected_task_ids),
                    "scope_uri": hold_scope,
                },
            )
            return {
                "ok": True,
                "decision": "HOLD",
                "hold_latched": True,
                "scope_uri": hold_scope,
                "reason": clean_reason,
                "source": clean_source,
                "engaged_at_utc": ts,
                "affected_task_ids": sorted(affected_task_ids),
                "entry": entry.to_dict(),
                "software_pl_sil_credit": 0,
                "is_hardware_estop": False,
                **({"scope_fallback": scope_fallback} if scope_fallback else {}),
                "iso_13850_safety_boundary": dict(ISO_13850_SAFETY_BOUNDARY),
            }

    def board_snapshot(
        self,
        *,
        scope_uri: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """Return JSON-serializable snapshot of agents, tasks, active holds, and hash-chained entries."""
        raw_filter = scope_uri.strip() if isinstance(scope_uri, str) else scope_uri
        norm_filter = (
            None
            if raw_filter in (None, "", GLOBAL_HOLD_SCOPE, "scope://*")
            else normalize_scope_uri(raw_filter)
        )
        safe_limit = max(1, min(int(limit), 500))
        with self._lock:
            chain = self.verify_chain()
            agents_out = {
                aid: prof.to_dict()
                for aid, prof in self._agents.items()
                if scope_matches(prof.scope_uri, norm_filter)
            }
            tasks_out = [
                task.to_dict()
                for task in self._tasks.values()
                if scope_matches(task.scope_uri, norm_filter)
            ]
            holds_out: dict[str, dict[str, Any]] = {}
            for hscope, hrec in self._segment_holds.items():
                if (
                    norm_filter is None
                    or hscope == GLOBAL_HOLD_SCOPE
                    or scope_matches(hscope, norm_filter)
                    or scope_matches(norm_filter, hscope)
                ):
                    holds_out[hscope] = dict(hrec)

            if norm_filter is None:
                filtered_entries = list(self._entries)
            else:
                filtered_entries = []
                for e in self._entries:
                    p_scope = e.payload.get("scope_uri") if isinstance(e.payload, dict) else None
                    if (
                        p_scope == GLOBAL_HOLD_SCOPE
                        or scope_matches(p_scope, norm_filter)
                        or (isinstance(p_scope, str) and scope_matches(norm_filter, p_scope))
                    ):
                        filtered_entries.append(e)

            return {
                "ok": True,
                "board_id": self.board_id,
                "scope_filter": norm_filter,
                "supported_roles": sorted(SUPPORTED_AGENT_ROLES),
                "factory_roles": sorted(FACTORY_AGENT_ROLES),
                "datacenter_roles": sorted(DATACENTER_AGENT_ROLES),
                "agents": agents_out,
                "tasks": tasks_out,
                "active_holds": holds_out,
                "entries": [e.to_dict() for e in filtered_entries[-safe_limit:]],
                "entry_count": len(self._entries),
                "head_hash": self._head_hash,
                "chain_integrity": chain.to_dict(),
                "software_pl_sil_credit": 0,
                "iso_13850_safety_boundary": dict(ISO_13850_SAFETY_BOUNDARY),
            }

    def verify_chain(self) -> ChainVerificationResult:
        """Verify RFC 8785 JCS SHA-256 chain integrity across all board entries."""
        with self._lock:
            return verify_transcript_chain(self._entries)

    def export_shift_transcript(self) -> dict[str, Any]:
        """Export complete tamper-evident shift transcript, chain audit, and ISO 13850 boundary."""
        chain = self.verify_chain()
        cleared_count = sum(1 for e in self._entries if e.kind == "SAFETY_CLEARED")
        denied_count = sum(1 for e in self._entries if e.kind == "SAFETY_DENY")
        hold_count = sum(1 for e in self._entries if e.kind == "SAFETY_HOLD")
        rec_count = sum(1 for e in self._entries if e.kind == "PROFIT_RECOMMENDATION")

        engine = (
            f"rust:graft_core:{graft_core_version()}"
            if rust_kernel_active()
            else "python:bounded_embodiment"
        )
        body: dict[str, Any] = {
            "schema_version": "graft.shop_swarm_transcript.v1",
            "board_id": self.board_id,
            "exported_at_utc": self._clock(),
            "engine": engine,
            "rust_kernel_active": rust_kernel_active(),
            "agents": {aid: prof.to_dict() for aid, prof in self._agents.items()},
            "dynamic_keep_out_zones": [
                {
                    "zone": z.to_dict(),
                    "target_agents": sorted(targets) if targets is not None else "all",
                }
                for z, targets in self._dynamic_keep_outs.values()
            ],
            "entry_count": len(self._entries),
            "head_hash": self._head_hash,
            "chain_integrity": chain.to_dict(),
            "summary": {
                "cleared_handoffs": cleared_count,
                "denied_handoffs": denied_count,
                "hold_events": hold_count,
                "profit_recommendations": rec_count,
            },
            "safety_boundary": dict(ISO_13850_SAFETY_BOUNDARY),
            "entries": [e.to_dict() for e in self._entries],
        }
        body["transcript_sha256"] = _normalize_sha256(sha256_canonical(body))
        return body


def create_default_shop_swarm(
    board_id: str = "haas-vf2-cell-01",
    *,
    clock: Callable[[], str] | None = None,
) -> ShopSwarmBoard:
    """Create a pre-wired 5-agent CNC job shop swarm board ready for shift simulation & testing."""
    board = ShopSwarmBoard(board_id=board_id, clock=clock)

    board.register_agent(
        "material-handler",
        role="material-handler",
        workspace_min=(-1.2, -0.8, 0.05),
        workspace_max=(0.6, 0.8, 1.2),
        keep_out_zones=(
            KeepOutZone(
                name="operator_aisle_zone",
                bmin=(-1.2, 0.55, 0.05),
                bmax=(-0.6, 0.8, 1.2),
            ),
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="robotiq_2f85_handler",
            max_payload_kg=5.0,
            stroke_mm=(0.0, 85.0),
            force_range_n=(10.0, 235.0),
            slip_safety_factor=1.8,
        ),
        current_xyz=(-0.4, 0.0, 0.4),
        max_tcp_velocity_mps=0.6,
    )

    board.register_agent(
        "cnc-tender",
        role="cnc-tender",
        workspace_min=(0.0, -0.7, 0.05),
        workspace_max=(1.4, 0.7, 1.25),
        keep_out_zones=(
            KeepOutZone(
                name="cnc_spindle_head",
                bmin=(0.75, -0.18, 0.62),
                bmax=(1.10, 0.18, 1.15),
            ),
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="fr5_tend_2f85",
            max_payload_kg=5.0,
            stroke_mm=(0.0, 85.0),
            force_range_n=(10.0, 235.0),
            slip_safety_factor=1.8,
            fragile_mode_cap_n=35.0,
        ),
        current_xyz=(0.45, 0.0, 0.4),
        max_tcp_velocity_mps=0.5,
    )

    board.register_agent(
        "qc-inspector",
        role="qc-inspector",
        workspace_min=(0.9, -0.6, 0.05),
        workspace_max=(1.9, 0.6, 0.9),
        keep_out_zones=(
            KeepOutZone(
                name="optical_camera_rig",
                bmin=(1.45, -0.15, 0.65),
                bmax=(1.75, 0.15, 0.9),
            ),
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="so_arm101_qc_jaw",
            max_payload_kg=2.5,
            stroke_mm=(0.0, 85.0),
            force_range_n=(4.0, 120.0),
            slip_safety_factor=1.8,
            fragile_mode_cap_n=30.0,
        ),
        current_xyz=(1.25, 0.0, 0.35),
        max_tcp_velocity_mps=0.35,
    )

    board.register_agent("safety-gate", role="safety-gate")
    board.register_agent("profit-optimizer", role="profit-optimizer")
    return board


# ==============================================================================
# 3. SHOP EQUIPMENT CATALOG & PROFITABILITY OPTIMIZER (`ShopProfitabilityPlanner`)
# ==============================================================================
@dataclass(frozen=True)
class ShopCatalogItem:
    """Real-world CNC / physical-AI shop asset with honest CapEx, OpEx, and prerequisites."""

    item_id: str
    name: str
    category: str  # "robots" | "hands" | "sensors_compute" | "fixtures"
    capex_usd: float
    monthly_opex_usd: float
    spindle_utilization_lift: float
    cycle_time_reduction_pct: float = 0.0
    scrap_reduction_pct: float = 0.0
    unlocks_lights_out: bool = False
    lights_out_efficiency_bonus: float = 0.0
    prerequisites: tuple[str, ...] = ()
    hand_family: str | None = None
    role_capability: str = ""
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


SHOP_CATALOG: dict[str, ShopCatalogItem] = {
    # --- Category 1: Robots & Cobots (5) ---
    "so_arm101": ShopCatalogItem(
        item_id="so_arm101",
        name="SO-ARM101 Benchtop QC & Kitting Arm",
        category="robots",
        capex_usd=650.0,
        monthly_opex_usd=15.0,
        spindle_utilization_lift=0.03,
        cycle_time_reduction_pct=0.02,
        scrap_reduction_pct=0.012,
        unlocks_lights_out=False,
        role_capability="qc_kitting",
        summary="Low-cost benchtop arm for optical QC tray staging and small-part kitting.",
    ),
    "fairino_fr5": ShopCatalogItem(
        item_id="fairino_fr5",
        name="Fairino FR5 6-Axis Cobot (5 kg)",
        category="robots",
        capex_usd=18500.0,
        monthly_opex_usd=120.0,
        spindle_utilization_lift=0.22,
        cycle_time_reduction_pct=0.06,
        unlocks_lights_out=True,
        lights_out_efficiency_bonus=0.0,
        prerequisites=("auto_vise", "auto_door"),
        role_capability="cnc_tender",
        summary="6-axis CNC machine-tending cobot; unlocks unattended lights-out shifts once auto-vise, auto-door, and gripper are installed.",
    ),
    "ur5e_cobot": ShopCatalogItem(
        item_id="ur5e_cobot",
        name="Universal Robots UR5e Cobot (5 kg)",
        category="robots",
        capex_usd=36000.0,
        monthly_opex_usd=150.0,
        spindle_utilization_lift=0.25,
        cycle_time_reduction_pct=0.08,
        unlocks_lights_out=True,
        lights_out_efficiency_bonus=0.04,
        prerequisites=("auto_vise", "auto_door"),
        role_capability="cnc_tender",
        summary="Industrial-grade 6-axis CNC tending cobot with built-in force sensing and high cycle repeatability.",
    ),
    "asimov_1_humanoid": ShopCatalogItem(
        item_id="asimov_1_humanoid",
        name="Menlo Asimov 1 Bimanual Humanoid (Est.)",
        category="robots",
        capex_usd=28000.0,
        monthly_opex_usd=180.0,
        spindle_utilization_lift=0.24,
        cycle_time_reduction_pct=0.07,
        unlocks_lights_out=True,
        lights_out_efficiency_bonus=0.06,
        prerequisites=("auto_vise", "auto_door"),
        role_capability="cnc_tender_and_handler",
        summary="Bimanual mobile humanoid handling both billet staging and multi-station CNC tending.",
    ),
    "shop_pallet_amr": ShopCatalogItem(
        item_id="shop_pallet_amr",
        name="Shop Pallet AMR (Material Handler)",
        category="robots",
        capex_usd=14000.0,
        monthly_opex_usd=95.0,
        spindle_utilization_lift=0.08,
        cycle_time_reduction_pct=0.03,
        unlocks_lights_out=False,
        lights_out_efficiency_bonus=0.08,
        role_capability="material_handler",
        summary="Autonomous billet replenishment & finished-tote transport; prevents night-shift cell starvation.",
    ),
    # --- Category 2: 6-Family Hands & End-Effectors (6) ---
    "gripper_2f": ShopCatalogItem(
        item_id="gripper_2f",
        name="2F Parallel Gripper (Robotiq 2F-85 Class)",
        category="hands",
        capex_usd=2400.0,
        monthly_opex_usd=15.0,
        spindle_utilization_lift=0.04,
        cycle_time_reduction_pct=0.02,
        hand_family="parallel_2f",
        role_capability="end_effector",
        summary="Versatile 2-finger parallel jaw for prismatic aluminum/steel stock and totes.",
    ),
    "chuck_3f": ShopCatalogItem(
        item_id="chuck_3f",
        name="3-Jaw Concentric CNC Chuck Gripper",
        category="hands",
        capex_usd=3800.0,
        monthly_opex_usd=20.0,
        spindle_utilization_lift=0.05,
        cycle_time_reduction_pct=0.03,
        scrap_reduction_pct=0.01,
        hand_family="concentric_3f",
        role_capability="end_effector",
        summary="High-centering 3-jaw chuck gripper for round billets and coolant-wet turning/milling loads.",
    ),
    "hand_5f": ShopCatalogItem(
        item_id="hand_5f",
        name="5-Finger Dexterous Hand",
        category="hands",
        capex_usd=8500.0,
        monthly_opex_usd=45.0,
        spindle_utilization_lift=0.04,
        cycle_time_reduction_pct=0.02,
        scrap_reduction_pct=0.015,
        hand_family="dexterous_5f",
        role_capability="end_effector",
        summary="Tactile multi-finger hand for high-mix irregular fixtures, fragile inserts, and secondary kitting.",
    ),
    "vacuum_suction": ShopCatalogItem(
        item_id="vacuum_suction",
        name="Vacuum / Bernoulli Suction End-Effector",
        category="hands",
        capex_usd=1900.0,
        monthly_opex_usd=25.0,
        spindle_utilization_lift=0.03,
        cycle_time_reduction_pct=0.02,
        hand_family="vacuum_suction",
        role_capability="end_effector",
        summary="Multi-cup vacuum end-effector for flat sheet plates, cartons, and packaging trays.",
    ),
    "magnetic_atc": ShopCatalogItem(
        item_id="magnetic_atc",
        name="Magnetic Gripper + ATC Quick-Changer",
        category="hands",
        capex_usd=4600.0,
        monthly_opex_usd=30.0,
        spindle_utilization_lift=0.06,
        cycle_time_reduction_pct=0.05,
        hand_family="magnetic_atc",
        role_capability="end_effector",
        summary="Automatic tool-changer + electro-permanent magnet for rapid changeover on ferromagnetic steel batches.",
    ),
    "bimanual_kit": ShopCatalogItem(
        item_id="bimanual_kit",
        name="Bimanual Dual-Arm Coordination Kit",
        category="hands",
        capex_usd=5500.0,
        monthly_opex_usd=35.0,
        spindle_utilization_lift=0.05,
        cycle_time_reduction_pct=0.04,
        hand_family="bimanual_coordinated",
        role_capability="end_effector",
        summary="Synchronized dual-arm wrench-cone controller for heavy totes and dual-hand fixture flips.",
    ),
    # --- Category 3: Sensors & Local AI Compute (5) ---
    "lan_lidar": ShopCatalogItem(
        item_id="lan_lidar",
        name="303 Hz LAN Safety LiDAR Scanner",
        category="sensors_compute",
        capex_usd=950.0,
        monthly_opex_usd=10.0,
        spindle_utilization_lift=0.03,
        lights_out_efficiency_bonus=0.04,
        role_capability="safety_sensor",
        summary="303 Hz area scanner feeding live dynamic keep-out zones for human/cart speed-and-separation holds.",
    ),
    "oak_d_pro": ShopCatalogItem(
        item_id="oak_d_pro",
        name="OAK-D Pro RGB-D Vision Camera",
        category="sensors_compute",
        capex_usd=350.0,
        monthly_opex_usd=5.0,
        spindle_utilization_lift=0.02,
        scrap_reduction_pct=0.015,
        role_capability="vision_sensor",
        summary="Stereo depth + RGB camera for billet orientation verification and bin-pick pose estimation.",
    ),
    "wrist_ft_sensor": ShopCatalogItem(
        item_id="wrist_ft_sensor",
        name="6-DoF Wrist Force/Torque Sensor",
        category="sensors_compute",
        capex_usd=3200.0,
        monthly_opex_usd=15.0,
        spindle_utilization_lift=0.03,
        scrap_reduction_pct=0.025,
        role_capability="force_sensor",
        summary="Precision force-controlled vise seating and datum verification that eliminates mis-clamped scrap.",
    ),
    "mac_mini_m4_mlx": ShopCatalogItem(
        item_id="mac_mini_m4_mlx",
        name="Mac mini M4 (Apple MLX Local AI)",
        category="sensors_compute",
        capex_usd=599.0,
        monthly_opex_usd=8.0,
        spindle_utilization_lift=0.02,
        scrap_reduction_pct=0.01,
        role_capability="local_ai_compute",
        summary="On-prem Apple MLX inference host ($0/mo cloud VLM fees) for local semantic safety critic and QC.",
    ),
    "pi5_edge_box": ShopCatalogItem(
        item_id="pi5_edge_box",
        name="Raspberry Pi 5 Graft Edge Gate Box",
        category="sensors_compute",
        capex_usd=120.0,
        monthly_opex_usd=4.0,
        spindle_utilization_lift=0.01,
        role_capability="edge_gate",
        summary="Dedicated local Linux host running Rust graft-core deterministic pre-flight gate at the CNC cell.",
    ),
    # --- Category 4: CNC Automation Fixtures (4) ---
    "auto_vise": ShopCatalogItem(
        item_id="auto_vise",
        name="Pneumatic CNC Auto-Vise",
        category="fixtures",
        capex_usd=2800.0,
        monthly_opex_usd=25.0,
        spindle_utilization_lift=0.06,
        cycle_time_reduction_pct=0.03,
        unlocks_lights_out=True,
        role_capability="fixture_clamping",
        summary="M-code actuated pneumatic vise; REQUIRED prerequisite for cobot lights-out tending.",
    ),
    "auto_door": ShopCatalogItem(
        item_id="auto_door",
        name="Haas / CNC Pneumatic Auto-Door Kit",
        category="fixtures",
        capex_usd=3500.0,
        monthly_opex_usd=20.0,
        spindle_utilization_lift=0.04,
        cycle_time_reduction_pct=0.02,
        unlocks_lights_out=True,
        role_capability="fixture_enclosure",
        summary="Automatic CNC enclosure door actuator; REQUIRED prerequisite for unattended cobot entry.",
    ),
    "fourth_axis_indexer": ShopCatalogItem(
        item_id="fourth_axis_indexer",
        name="4th-Axis Rotary Indexer",
        category="fixtures",
        capex_usd=6500.0,
        monthly_opex_usd=35.0,
        spindle_utilization_lift=0.07,
        cycle_time_reduction_pct=0.12,
        role_capability="fixture_multi_face",
        summary="Multi-face rotary indexing cuts manual re-fixturing and shrinks cycle time per finished part.",
    ),
    "optical_qc_ring": ShopCatalogItem(
        item_id="optical_qc_ring",
        name="Optical QC Illumination Ring",
        category="fixtures",
        capex_usd=450.0,
        monthly_opex_usd=5.0,
        spindle_utilization_lift=0.0,
        scrap_reduction_pct=0.012,
        role_capability="qc_lighting",
        summary="Consistent shadow-free lighting for automated optical inspection and burr/chamfer checks.",
    ),
}

TENDING_ROBOT_IDS: frozenset[str] = frozenset({"fairino_fr5", "ur5e_cobot", "asimov_1_humanoid"})
HAND_ITEM_IDS: frozenset[str] = frozenset(
    k for k, v in SHOP_CATALOG.items() if v.category == "hands"
)


@dataclass(frozen=True)
class ShopParams:
    """User-supplied CNC job shop economic & schedule parameters."""

    billing_rate_usd_hr: float = 110.0
    cycle_time_min: float = 12.0
    operator_wage_usd_hr: float = 34.0
    base_shifts_per_day: float = 1.0
    target_shifts_per_day: float = 2.0
    hours_per_shift: float = 8.0
    work_days_per_week: float = 5.0
    base_spindle_utilization: float = 0.42
    material_cost_pct: float = 0.25
    graft_software_monthly_usd: float = 49.0
    cnc_machine_count: int = 1

    def validate(self) -> None:
        """Strict IEEE-754 NaN/Inf/bool/range fail-closed validation."""
        _require_finite_float(self.billing_rate_usd_hr, "billing_rate_usd_hr", strictly_positive=True)
        _require_finite_float(self.cycle_time_min, "cycle_time_min", strictly_positive=True)
        _require_finite_float(self.operator_wage_usd_hr, "operator_wage_usd_hr", min_val=0.0)
        base_s = _require_finite_float(
            self.base_shifts_per_day, "base_shifts_per_day", strictly_positive=True, max_val=3.0
        )
        target_s = _require_finite_float(
            self.target_shifts_per_day, "target_shifts_per_day", strictly_positive=True, max_val=3.0
        )
        if target_s < base_s:
            raise ValueError(
                f"INVALID_RANGE: target_shifts_per_day ({target_s}) must be >= base_shifts_per_day ({base_s})"
            )
        _require_finite_float(
            self.hours_per_shift, "hours_per_shift", strictly_positive=True, max_val=24.0
        )
        if base_s * self.hours_per_shift > 24.0 or target_s * self.hours_per_shift > 24.0:
            raise ValueError("INVALID_RANGE: shifts_per_day * hours_per_shift cannot exceed 24.0 hours/day")
        _require_finite_float(
            self.work_days_per_week, "work_days_per_week", strictly_positive=True, max_val=7.0
        )
        _require_finite_float(
            self.base_spindle_utilization,
            "base_spindle_utilization",
            strictly_positive=True,
            max_val=1.0,
        )
        _require_finite_float(
            self.material_cost_pct, "material_cost_pct", min_val=0.0, max_val=0.95
        )
        _require_finite_float(
            self.graft_software_monthly_usd, "graft_software_monthly_usd", min_val=0.0
        )
        if isinstance(self.cnc_machine_count, bool) or not isinstance(self.cnc_machine_count, int) or self.cnc_machine_count < 1:
            raise ValueError(
                f"INVALID_RANGE: cnc_machine_count must be an integer >= 1, got {self.cnc_machine_count!r}"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ShopEvaluation:
    """Deterministic shop throughput, utilization, CapEx, profit lift, payback, and bottlenecks."""

    acquired_ids: tuple[str, ...]
    spindle_utilization: float  # 0.0..0.92 of target schedule capacity
    attended_spindle_utilization: float
    lights_out_unlocked: bool
    parts_per_week: float
    baseline_parts_per_week: float
    monthly_revenue_lift: float
    monthly_net_profit_lift: float
    monthly_opex_usd: float
    total_capex: float
    payback_months: float | None
    active_bottlenecks: tuple[str, ...]
    effective_cycle_time_min: float
    disclosure: str = PLANNING_ESTIMATE_DISCLOSURE

    def to_dict(self) -> dict[str, Any]:
        return {
            "SpindleUtilization": self.spindle_utilization,
            "PartsPerWeek": self.parts_per_week,
            "MonthlyRevenueLift": self.monthly_revenue_lift,
            "MonthlyNetProfitLift": self.monthly_net_profit_lift,
            "TotalCapEx": self.total_capex,
            "PaybackMonths": self.payback_months,
            "ActiveBottlenecks": list(self.active_bottlenecks),
            "acquired_ids": list(self.acquired_ids),
            "attended_spindle_utilization": self.attended_spindle_utilization,
            "lights_out_unlocked": self.lights_out_unlocked,
            "baseline_parts_per_week": self.baseline_parts_per_week,
            "monthly_opex_usd": self.monthly_opex_usd,
            "effective_cycle_time_min": self.effective_cycle_time_min,
            "disclosure": self.disclosure,
        }


@dataclass(frozen=True)
class AcquisitionRecommendation:
    """Single ranked equipment upgrade candidate with incremental ROI and unlock analysis."""

    rank: int
    item_id: str
    name: str
    category: str
    capex_usd: float
    monthly_opex_usd: float
    delta_monthly_revenue_usd: float
    delta_monthly_net_profit_usd: float
    delta_spindle_utilization: float
    incremental_payback_months: float | None
    unlocks_lights_out_now: bool
    resolves_bottlenecks: tuple[str, ...]
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rank": self.rank,
            "item_id": self.item_id,
            "name": self.name,
            "category": self.category,
            "capex_usd": self.capex_usd,
            "monthly_opex_usd": self.monthly_opex_usd,
            "delta_monthly_revenue_usd": self.delta_monthly_revenue_usd,
            "delta_monthly_net_profit_usd": self.delta_monthly_net_profit_usd,
            "delta_spindle_utilization": self.delta_spindle_utilization,
            "incremental_payback_months": self.incremental_payback_months,
            "unlocks_lights_out_now": self.unlocks_lights_out_now,
            "resolves_bottlenecks": list(self.resolves_bottlenecks),
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class RecommendationReport:
    """Full ranked upgrade report + optional `ShopSwarmBoard` entry posted as `@profit-optimizer`."""

    current_evaluation: ShopEvaluation
    max_budget_usd: float | None
    top_recommendation: AcquisitionRecommendation | None
    ranked_candidates: tuple[AcquisitionRecommendation, ...]
    board_entry: SwarmBoardEntry | None = None
    disclosure: str = PLANNING_ESTIMATE_DISCLOSURE

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_evaluation": self.current_evaluation.to_dict(),
            "max_budget_usd": self.max_budget_usd,
            "top_recommendation": (
                self.top_recommendation.to_dict() if self.top_recommendation is not None else None
            ),
            "ranked_candidates": [c.to_dict() for c in self.ranked_candidates],
            "board_entry": self.board_entry.to_dict() if self.board_entry is not None else None,
            "disclosure": self.disclosure,
        }


class ShopProfitabilityPlanner:
    """Deterministic shop asset CapEx/OpEx & ROI optimizer with prerequisite bottleneck detection."""

    def __init__(
        self,
        catalog: Mapping[str, ShopCatalogItem] | None = None,
        *,
        board: ShopSwarmBoard | None = None,
    ) -> None:
        self._catalog: dict[str, ShopCatalogItem] = dict(SHOP_CATALOG if catalog is None else catalog)
        self._board = board

    @property
    def catalog(self) -> dict[str, ShopCatalogItem]:
        return dict(self._catalog)

    def list_catalog(self, category: str | None = None) -> list[ShopCatalogItem]:
        if category is not None and category not in SHOP_CATALOG_CATEGORIES:
            raise ValueError(
                f"UNKNOWN_CATEGORY: '{category}' not in {SHOP_CATALOG_CATEGORIES}"
            )
        items = list(self._catalog.values())
        if category is not None:
            items = [it for it in items if it.category == category]
        return items

    def _validate_acquired(self, acquired_ids: Iterable[str]) -> tuple[str, ...]:
        seen: list[str] = []
        seen_set: set[str] = set()
        for raw_id in acquired_ids:
            if not isinstance(raw_id, str) or raw_id not in self._catalog:
                raise ValueError(
                    f"UNKNOWN_CATALOG_ITEM: {raw_id!r} not in SHOP_CATALOG (fail-closed)"
                )
            if raw_id not in seen_set:
                seen.append(raw_id)
                seen_set.add(raw_id)
        return tuple(seen)

    def evaluate_shop(
        self,
        acquired_ids: Iterable[str],
        params: ShopParams | Mapping[str, Any] | None = None,
    ) -> ShopEvaluation:
        """Deterministically evaluate shop utilization, throughput, profit lift, payback, and bottlenecks."""
        ids = self._validate_acquired(acquired_ids)
        owned = set(ids)
        if params is None:
            p = ShopParams()
        elif isinstance(params, ShopParams):
            p = params
        elif isinstance(params, Mapping):
            p = ShopParams(**dict(params))
        else:
            raise ValueError(f"params must be ShopParams or mapping, got {type(params).__name__}")
        p.validate()

        items = [self._catalog[i] for i in ids]
        has_tending_robot = any(i in TENDING_ROBOT_IDS for i in owned)
        has_hand = any(i in HAND_ITEM_IDS for i in owned)
        has_auto_vise = "auto_vise" in owned
        has_auto_door = "auto_door" in owned
        has_material_handler = ("shop_pallet_amr" in owned) or ("asimov_1_humanoid" in owned)
        has_safety_lidar = "lan_lidar" in owned
        has_local_compute = ("mac_mini_m4_mlx" in owned) or ("pi5_edge_box" in owned)

        lights_out_unlocked = has_tending_robot and has_hand and has_auto_vise and has_auto_door

        # Detect active physical & workflow bottlenecks
        bottlenecks: list[str] = []
        if not has_tending_robot:
            bottlenecks.append(
                "NO_TENDING_ROBOT: Manual CNC loading limits unattended spindle hours (add Fairino FR5, UR5e, or Asimov 1)"
            )
        else:
            if not has_auto_vise:
                bottlenecks.append(
                    "MISSING_AUTO_VISE: Manual vise clamping blocks cobot lights-out shifts (add auto_vise)"
                )
            if not has_auto_door:
                bottlenecks.append(
                    "MISSING_AUTO_DOOR: Manual CNC door blocks cobot lights-out entry (add auto_door)"
                )
            if not has_hand:
                bottlenecks.append(
                    "MISSING_END_EFFECTOR: Tending robot requires a Hand HAL gripper/chuck (e.g. gripper_2f or chuck_3f)"
                )

        if lights_out_unlocked and p.target_shifts_per_day > p.base_shifts_per_day:
            if not has_material_handler:
                bottlenecks.append(
                    "STAGING_STARVATION_RISK: Unattended 2nd shift needs pallet replenishment (consider shop_pallet_amr)"
                )
            if not has_safety_lidar:
                bottlenecks.append(
                    "NO_DYNAMIC_AISLE_LIDAR: Add lan_lidar for 303 Hz dynamic aisle keep-out holds"
                )
        if items and not has_local_compute:
            bottlenecks.append(
                "NO_LOCAL_EDGE_GATE: Add pi5_edge_box or mac_mini_m4_mlx for dedicated local graft-core enforcement"
            )

        # Attended-shift spindle utilization lift (respecting prerequisites!)
        # Only take the best single tending robot's base lift (avoid unrealistic double-counting
        # on a single CNC machine; additional robots help multi-machine or material handling).
        tending_lifts: list[float] = []
        other_util_lift = 0.0
        total_cycle_red = 0.0
        total_scrap_red = 0.0
        lights_out_bonus = 0.0

        for it in items:
            prereqs_met = all(req in owned for req in it.prerequisites)
            if it.item_id in TENDING_ROBOT_IDS:
                # Without auto_vise/auto_door/hand, a tending cobot can only deliver partial attended lift
                if prereqs_met and has_hand:
                    tending_lifts.append(it.spindle_utilization_lift)
                elif has_hand:
                    tending_lifts.append(it.spindle_utilization_lift * 0.35)
                else:
                    tending_lifts.append(it.spindle_utilization_lift * 0.10)
            else:
                factor = 1.0 if prereqs_met else 0.40
                other_util_lift += it.spindle_utilization_lift * factor

            if it.item_id in TENDING_ROBOT_IDS and not (prereqs_met and has_hand):
                total_cycle_red += it.cycle_time_reduction_pct * 0.25
            else:
                total_cycle_red += it.cycle_time_reduction_pct

            total_scrap_red += it.scrap_reduction_pct
            lights_out_bonus += it.lights_out_efficiency_bonus

        best_tending_lift = max(tending_lifts) if tending_lifts else 0.0
        # Multi-machine bonus if owning >1 tending robot and >1 CNC machine
        if len(tending_lifts) > 1 and p.cnc_machine_count > 1:
            best_tending_lift += 0.06

        attended_util = min(
            MAX_SPINDLE_UTILIZATION_CAP,
            p.base_spindle_utilization + best_tending_lift + other_util_lift,
        )
        effective_cycle_min = p.cycle_time_min * (1.0 - min(0.35, total_cycle_red))

        base_hours_wk = p.base_shifts_per_day * p.hours_per_shift * p.work_days_per_week * p.cnc_machine_count
        target_hours_wk = p.target_shifts_per_day * p.hours_per_shift * p.work_days_per_week * p.cnc_machine_count
        base_spindle_hours_wk = base_hours_wk * p.base_spindle_utilization
        baseline_parts_wk = (base_spindle_hours_wk * 60.0) / p.cycle_time_min

        extra_target_hours_wk = max(0.0, target_hours_wk - base_hours_wk)
        if lights_out_unlocked and extra_target_hours_wk > 0.0:
            lights_out_util = min(
                0.88,
                (attended_util * 0.85) + min(0.14, lights_out_bonus),
            )
            lights_out_spindle_hours_wk = extra_target_hours_wk * lights_out_util
        else:
            lights_out_spindle_hours_wk = 0.0

        total_spindle_hours_wk = (base_hours_wk * attended_util) + lights_out_spindle_hours_wk
        overall_spindle_util = min(
            MAX_SPINDLE_UTILIZATION_CAP,
            total_spindle_hours_wk / max(1e-9, target_hours_wk),
        )

        # Effective parts per week accounts for both spindle hours and cycle-time reduction
        parts_per_week = (total_spindle_hours_wk * 60.0) / max(1e-6, effective_cycle_min)
        extra_parts_wk = max(0.0, parts_per_week - baseline_parts_wk)
        revenue_per_part = p.billing_rate_usd_hr * (p.cycle_time_min / 60.0)
        base_monthly_revenue = baseline_parts_wk * revenue_per_part * WEEKS_PER_MONTH

        scrap_savings_monthly = base_monthly_revenue * min(0.10, total_scrap_red) * 0.50
        monthly_revenue_lift = (extra_parts_wk * revenue_per_part * WEEKS_PER_MONTH) + scrap_savings_monthly

        gross_margin_factor = 1.0 - p.material_cost_pct
        gross_profit_lift = (
            extra_parts_wk * revenue_per_part * gross_margin_factor * WEEKS_PER_MONTH
        ) + scrap_savings_monthly

        monthly_hw_opex = sum(it.monthly_opex_usd for it in items)
        monthly_sw_opex = p.graft_software_monthly_usd if items else 0.0
        # Unattended lights-out shifts still incur ~12% supervisory check/reset labor overhead
        lights_out_supervision_monthly = (
            (extra_target_hours_wk * 0.12 * p.operator_wage_usd_hr * WEEKS_PER_MONTH)
            if lights_out_unlocked and extra_target_hours_wk > 0.0
            else 0.0
        )
        monthly_total_opex = monthly_hw_opex + monthly_sw_opex + lights_out_supervision_monthly
        monthly_net_profit_lift = gross_profit_lift - monthly_total_opex

        total_capex = sum(it.capex_usd for it in items)
        if total_capex == 0.0:
            payback_months: float | None = 0.0
        elif monthly_net_profit_lift > 0.0:
            payback_months = round(total_capex / monthly_net_profit_lift, 2)
        else:
            payback_months = None

        return ShopEvaluation(
            acquired_ids=ids,
            spindle_utilization=round(overall_spindle_util, 4),
            attended_spindle_utilization=round(attended_util, 4),
            lights_out_unlocked=lights_out_unlocked,
            parts_per_week=round(parts_per_week, 2),
            baseline_parts_per_week=round(baseline_parts_wk, 2),
            monthly_revenue_lift=round(monthly_revenue_lift, 2),
            monthly_net_profit_lift=round(monthly_net_profit_lift, 2),
            monthly_opex_usd=round(monthly_total_opex, 2),
            total_capex=round(total_capex, 2),
            payback_months=payback_months,
            active_bottlenecks=tuple(bottlenecks),
            effective_cycle_time_min=round(effective_cycle_min, 2),
        )

    def recommend_next_acquisition(
        self,
        acquired_ids: Iterable[str],
        params: ShopParams | Mapping[str, Any] | None = None,
        max_budget_usd: float | None = None,
        *,
        board: ShopSwarmBoard | None = None,
        top_n: int = 5,
    ) -> RecommendationReport:
        """Rank unowned catalog items by shortest payback & highest monthly net profit delta.

        Automatically recognizes prerequisite unlocks (e.g., `auto_vise` unlocking lights-out
        shifts) and posts the top recommendation onto `ShopSwarmBoard` as `@profit-optimizer`
        when a board is provided or attached.
        """
        ids = self._validate_acquired(acquired_ids)
        owned = set(ids)
        if max_budget_usd is not None:
            budget = _require_finite_float(max_budget_usd, "max_budget_usd", min_val=0.0)
        else:
            budget = None
        if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
            raise ValueError(f"top_n must be integer >= 1, got {top_n!r}")

        current_eval = self.evaluate_shop(ids, params)
        current_bottlenecks = set(current_eval.active_bottlenecks)

        scored: list[tuple[tuple[Any, ...], AcquisitionRecommendation]] = []
        for item_id, item in self._catalog.items():
            if item_id in owned:
                continue
            if budget is not None and item.capex_usd > budget:
                continue

            cand_eval = self.evaluate_shop([*ids, item_id], params)
            delta_rev = round(cand_eval.monthly_revenue_lift - current_eval.monthly_revenue_lift, 2)
            delta_profit = round(
                cand_eval.monthly_net_profit_lift - current_eval.monthly_net_profit_lift, 2
            )
            delta_util = round(cand_eval.spindle_utilization - current_eval.spindle_utilization, 4)
            unlocks_now = (not current_eval.lights_out_unlocked) and cand_eval.lights_out_unlocked
            resolved = tuple(
                b for b in current_eval.active_bottlenecks if b not in set(cand_eval.active_bottlenecks)
            )
            inc_payback = round(item.capex_usd / delta_profit, 2) if delta_profit > 0.0 else None

            if unlocks_now:
                rationale = (
                    f"Unlocks lights-out shifts! +${delta_profit:,.2f}/mo net profit "
                    f"({inc_payback} mo payback on ${item.capex_usd:,.0f} CapEx)."
                )
            elif resolved and delta_profit > 0.0:
                rationale = (
                    f"Resolves bottleneck ({resolved[0].split(':')[0]}) with "
                    f"+${delta_profit:,.2f}/mo net profit ({inc_payback} mo payback)."
                )
            elif delta_profit > 0.0:
                rationale = (
                    f"+${delta_profit:,.2f}/mo net profit lift, "
                    f"{inc_payback} mo incremental payback on ${item.capex_usd:,.0f} CapEx."
                )
            else:
                rationale = (
                    f"Enabler / safety asset (${item.capex_usd:,.0f} CapEx); "
                    f"net monthly delta ${delta_profit:,.2f}/mo until paired with tending robot/fixtures."
                )

            rec = AcquisitionRecommendation(
                rank=0,
                item_id=item_id,
                name=item.name,
                category=item.category,
                capex_usd=item.capex_usd,
                monthly_opex_usd=item.monthly_opex_usd,
                delta_monthly_revenue_usd=delta_rev,
                delta_monthly_net_profit_usd=delta_profit,
                delta_spindle_utilization=delta_util,
                incremental_payback_months=inc_payback,
                unlocks_lights_out_now=unlocks_now,
                resolves_bottlenecks=resolved,
                rationale=rationale,
            )

            # Deterministic sort key:
            # 1. Immediate lights-out prerequisite unlock with positive profit
            # 2. Positive net monthly profit delta
            # 3. Shortest incremental payback months
            # 4. Highest monthly net profit delta
            # 5. Deterministic tie-breaker on item_id
            sort_key = (
                0 if (unlocks_now and delta_profit > 0.0) else 1,
                0 if delta_profit > 0.0 else 1,
                inc_payback if inc_payback is not None else 1e12,
                -delta_profit,
                item.capex_usd,
                item_id,
            )
            scored.append((sort_key, rec))

        scored.sort(key=lambda pair: pair[0])
        ranked: list[AcquisitionRecommendation] = []
        for idx, (_, rec) in enumerate(scored[:top_n], start=1):
            ranked.append(
                AcquisitionRecommendation(
                    rank=idx,
                    item_id=rec.item_id,
                    name=rec.name,
                    category=rec.category,
                    capex_usd=rec.capex_usd,
                    monthly_opex_usd=rec.monthly_opex_usd,
                    delta_monthly_revenue_usd=rec.delta_monthly_revenue_usd,
                    delta_monthly_net_profit_usd=rec.delta_monthly_net_profit_usd,
                    delta_spindle_utilization=rec.delta_spindle_utilization,
                    incremental_payback_months=rec.incremental_payback_months,
                    unlocks_lights_out_now=rec.unlocks_lights_out_now,
                    resolves_bottlenecks=rec.resolves_bottlenecks,
                    rationale=rec.rationale,
                )
            )

        top_rec = ranked[0] if ranked else None
        target_board = board if board is not None else self._board
        board_entry: SwarmBoardEntry | None = None
        if target_board is not None:
            if "profit-optimizer" not in target_board.agents:
                target_board.register_agent("profit-optimizer", role="profit-optimizer")
            if top_rec is not None:
                summary = (
                    f"Recommend next acquisition: {top_rec.name} ({top_rec.item_id}) | "
                    f"CapEx=${top_rec.capex_usd:,.0f} | "
                    f"Delta=${top_rec.delta_monthly_net_profit_usd:+,.2f}/mo | "
                    f"Payback={top_rec.incremental_payback_months} mo"
                    + (" [UNLOCKS LIGHTS-OUT]" if top_rec.unlocks_lights_out_now else "")
                )
            else:
                summary = (
                    f"No unowned shop assets fit within max_budget_usd={budget}"
                    if budget is not None
                    else "All catalog assets are already acquired."
                )
            board_entry = target_board.post_note(
                sender="profit-optimizer",
                recipient="all",
                kind="PROFIT_RECOMMENDATION",
                status="RECOMMENDED" if top_rec is not None else "INFO",
                summary=summary,
                payload={
                    "max_budget_usd": budget,
                    "current_spindle_utilization": current_eval.spindle_utilization,
                    "current_monthly_net_profit_lift": current_eval.monthly_net_profit_lift,
                    "active_bottlenecks": list(current_eval.active_bottlenecks),
                    "top_recommendation": top_rec.to_dict() if top_rec is not None else None,
                    "shortlist": [c.to_dict() for c in ranked],
                    "disclosure": PLANNING_ESTIMATE_DISCLOSURE,
                },
            )

        return RecommendationReport(
            current_evaluation=current_eval,
            max_budget_usd=budget,
            top_recommendation=top_rec,
            ranked_candidates=tuple(ranked),
            board_entry=board_entry,
        )


__all__ = [
    "AcquisitionRecommendation",
    "ChainVerificationResult",
    "DATACENTER_AGENT_ROLES",
    "FACTORY_AGENT_ROLES",
    "GENESIS_HASH",
    "GLOBAL_HOLD_SCOPE",
    "HAND_ITEM_IDS",
    "HandoffOutcome",
    "ISO_13850_SAFETY_BOUNDARY",
    "KeepOutZone",
    "MAX_SPINDLE_UTILIZATION_CAP",
    "PLANNING_ESTIMATE_DISCLOSURE",
    "RecommendationReport",
    "SHOP_CATALOG",
    "SHOP_CATALOG_CATEGORIES",
    "SUPPORTED_AGENT_ROLES",
    "SWARM_TASK_PRIORITIES",
    "ShopAgentProfile",
    "ShopCatalogItem",
    "ShopEvaluation",
    "ShopParams",
    "ShopProfitabilityPlanner",
    "ShopSwarmBoard",
    "SwarmBoardEntry",
    "SwarmTask",
    "SweptPathCheck",
    "TENDING_ROBOT_IDS",
    "WEEKS_PER_MONTH",
    "create_default_shop_swarm",
    "normalize_scope_uri",
    "scope_matches",
    "verify_transcript_chain",
]
