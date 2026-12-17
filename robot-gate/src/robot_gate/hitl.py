"""Human approval (RCAN AUTHORIZE) checked inside robot-gate before anything moves.

An agent may do almost everything on its own: read the cell, propose, dry-run,
hold. Three things need a person's signed decision:

* a real move (anything that writes the servo bus),
* arming the motors,
* a trust promotion.

The decision is an RCAN AUTHORIZE (message type 45) signed by an approver key
pinned in the signed ROBOT.md (``safety.hitl_approvers``). It names one exact
pending item through ``thought_id`` (robot-md-gateway's ``invoke_thought_id``
rule, shared through ``rcan.hitl``). The pending item is an RCAN PENDING_AUTH
(type 10) the gate issued and signed with the cell key. The gate recomputes the
bound arguments (plan hash, trust tier, ROBOT.md and envelope hashes, E-stop
attestation id) from its own state at the moment of use, so a demotion, bounds
change, re-sign or new plan voids the approval. Each approval is single use;
spent approvals are written to the audit chain before they are accepted and
rebuilt from it on start, so a restart does not reopen replay.

The checks run at the choke point: inside ``move_bob``, ``command_gripper``,
the plan executor, arming and promotion. As a backstop the servo bus write
methods refuse to run unless an accepted approval is being dispatched on the
same thread.

A software HOLD (``/v1/hold``, ``/v1/estop``) never needs any approval.

Every check here is software with no safety rating (0 PL/SIL). None of it
replaces the stop means ROBOT.md declares (a hardwired ISO 13850 E-stop where the
risk assessment calls for one; see ``robot_gate.stop_means``). The E-stop
attestation (the stop statement) is a signed human statement, not machine
verification of the stop.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import math
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Iterator, Mapping

from . import stop_means as _sm
from .audit import append_audit_record, scan_audit_lines
from .gate_decisions import (
    ALLOW as _GD_ALLOW,
    DEFAULT_LOG_REL as _GD_LOG_REL,
    GATE_PRINCIPAL_BUS_GUARD,
    GATE_PRINCIPAL_HOLD,
    REJECT as _GD_REJECT,
    STOP as _GD_STOP,
    UNAUTHENTICATED_PRINCIPAL,
    GateDecisionLog,
)

try:  # rcan>=3.11 ships rcan.hitl; robot-gate keeps working (fail closed) without it.
    from rcan import hitl as _rh
except Exception:  # pragma: no cover - exercised only when rcan is missing
    _rh = None  # type: ignore[assignment]

if TYPE_CHECKING:  # pragma: no cover
    from .server import RobotGateRuntime


# --- Deny codes (stable strings, also used by clients) -----------------------
CODE_REQUIRED = "HITL_AUTHORIZATION_REQUIRED"
CODE_INVALID = "HITL_AUTHORIZATION_INVALID"
CODE_REPLAYED = "HITL_AUTHORIZATION_REPLAYED"
CODE_REJECTED = "HITL_AUTHORIZATION_REJECTED"
CODE_NO_PENDING = "HITL_NO_PENDING_ITEM"
CODE_PLAN_MISMATCH = "HITL_PLAN_MISMATCH"
CODE_WRONG_ACTION = "HITL_WRONG_ACTION"
CODE_ESTOP_ATTESTATION_REQUIRED = "HITL_ESTOP_ATTESTATION_REQUIRED"
CODE_APPROVERS_UNAVAILABLE = "HITL_APPROVERS_UNAVAILABLE"
CODE_UNAVAILABLE = "HITL_UNAVAILABLE"
CODE_THROTTLED = "HITL_PROPOSALS_THROTTLED"
CODE_SPENT_JOURNAL = "HITL_SPENT_JOURNAL_FAILED"
CODE_BUS_GUARD = "HITL_BUS_GUARD"
CODE_HOLD_DURING_DISPATCH = "SOFTWARE_HOLD_LATCHED"
CODE_CELL_KEY = "HITL_CELL_KEY_UNAVAILABLE"
CODE_L3_NOT_OFFERED = "HITL_L3_NOT_OFFERED"
CODE_DECISION_LOG = "HITL_DECISION_LOG_FAILED"
#: A skill freeze sent without a person's signed ``skill.freeze`` approval (robot-gate 0.10.0, G2).
CODE_SKILL_FREEZE_REQUIRED = "SKILL_FREEZE_APPROVAL_REQUIRED"
#: A ``skill.freeze`` approval sent for another skill (name, file digest or verified plan).
CODE_SKILL_FREEZE_MISMATCH = "SKILL_FREEZE_MISMATCH"
#: An evidence dry run asked for no card to be waiting, and one was (nothing was drawn).
CODE_DRY_RUN_STATE_CHANGED = "DRY_RUN_STATE_CHANGED"
#: gate.yaml ``hold_motion_on_open_changes: true`` and ``robot-gate change status`` is not OK:
#: the cell changed and the change is not recorded, or its record waits for a person, or it is
#: blocked. Nothing moves until it is. Stops are never held.
CODE_CELL_CHANGE_HOLD = "CELL_CHANGE_HOLD"

# --- Plan kinds the gate can hold for approval --------------------------------
PLAN_KIND_INTENT = "intent.plan"
PLAN_KIND_BOB_MOVE = "bob.move"
PLAN_KIND_GRIPPER = "gripper.command"
PLAN_KINDS = (PLAN_KIND_INTENT, PLAN_KIND_BOB_MOVE, PLAN_KIND_GRIPPER)

# Same values as rcan.hitl; repeated so this module imports without rcan.
TOOL_PLAN_EXECUTE = "plan.execute"
TOOL_TRUST_PROMOTE = "trust.promote"
TOOL_ESTOP_ATTEST = "safety.estop_attest"
#: Freezing a verified plan as a skill the L3 lease may then trust (robot-gate 0.10.0, G2).
TOOL_SKILL_FREEZE = "skill.freeze"
REQUIRES_AUTH_FROM_ROLE = 3

#: Consecutive DENYs (preflight refusals or human REJECTs) before an agent's
#: proposals are paused, and for how long. The threshold is a starting value,
#: not a measured one.
THROTTLE_DENIES = 3
THROTTLE_COOLDOWN_S = 60.0

SPENT_AUDIT_EVENT = "hitl.spent"
DEFAULT_PROPOSER = "agent:unknown"

_RURI_RE = re.compile(
    r"^rcan://[a-z0-9][a-z0-9.-]*[a-z0-9]/[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9-]*/[0-9a-f-]{8,36}(:[0-9]+)?(/[a-z][a-z0-9/-]*)?$"
)


class HitlDenied(Exception):
    """An approval was refused. ``code`` is one of the ``CODE_*`` strings."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code = code
        self.reason = reason


class HitlBusGuardError(RuntimeError):
    """A servo bus write was attempted without an accepted approval being dispatched."""


# ---------------------------------------------------------------------------
# Canonical plan bytes
# ---------------------------------------------------------------------------


def canonical_bytes(obj: Any) -> bytes:
    """The exact bytes a plan hash is taken over: sorted keys, no spaces, no NaN.

    A client never re-serializes: it hashes the ``canonical_plan_bytes`` the gate
    returns, checks that equals the plan hash, then draws the card from those
    same bytes.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def plan_hash_of(plan_bytes: bytes) -> str:
    return hashlib.sha256(plan_bytes).hexdigest()


def _num(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a number")
    out = float(value)
    if not math.isfinite(out):
        raise ValueError(f"{name} must be finite")
    return out


def canonical_bob_move(
    *,
    pose: Any = None,
    joints_deg: Any = None,
    xyz_m: Any = None,
    gripper_pct: Any = None,
    speed_pct: Any = None,
    force_n: Any = 6.0,
    skill_hash: Any = None,
    port: Any = None,
) -> dict[str, Any]:
    """The plan for one Bob arm move, normalized so the same request always gives the same bytes."""
    args: dict[str, Any] = {}
    if pose is not None and str(pose).strip():
        args["pose"] = str(pose).strip().lower().replace("-", "_").replace(" ", "_")
    if joints_deg is not None:
        if isinstance(joints_deg, Mapping):
            args["joints_deg"] = {str(k): _num(v, f"joints_deg.{k}") for k, v in joints_deg.items()}
        elif isinstance(joints_deg, (list, tuple)):
            args["joints_deg"] = [_num(v, "joints_deg[]") for v in joints_deg]
        else:
            raise ValueError("joints_deg must be a mapping or a list")
    if xyz_m is not None:
        if not isinstance(xyz_m, (list, tuple)) or len(xyz_m) != 3:
            raise ValueError("xyz_m must be [x, y, z]")
        args["xyz_m"] = [_num(v, "xyz_m[]") for v in xyz_m]
    if gripper_pct is not None:
        args["gripper_pct"] = _num(gripper_pct, "gripper_pct")
    if speed_pct is not None:
        args["speed_pct"] = _num(speed_pct, "speed_pct")
    args["force_n"] = _num(6.0 if force_n is None else force_n, "force_n")
    if skill_hash:
        args["skill_hash"] = str(skill_hash)
    if port:
        args["port"] = str(port)
    return {"kind": PLAN_KIND_BOB_MOVE, "args": args}


def canonical_gripper_command(
    *,
    action: Any = "set",
    position_pct: Any = None,
    force_n: Any = 6.0,
    material: Any = "hdpe_shop_tote",
    mass_kg: Any = 0.10,
    port: Any = None,
) -> dict[str, Any]:
    """The plan for one gripper command, normalized like :func:`canonical_bob_move`."""
    act = str(action or "set").strip().lower()
    args: dict[str, Any] = {"action": act}
    if position_pct is None:
        position_pct = 100.0 if act == "open" else (0.0 if act == "close" else None)
    if position_pct is not None:
        args["position_pct"] = _num(position_pct, "position_pct")
    args["force_n"] = _num(6.0 if force_n is None else force_n, "force_n")
    args["material"] = str(material or "hdpe_shop_tote")
    args["mass_kg"] = _num(0.10 if mass_kg is None else mass_kg, "mass_kg")
    if port:
        args["port"] = str(port)
    return {"kind": PLAN_KIND_GRIPPER, "args": args}


def bob_move_kwargs(plan: Mapping[str, Any]) -> dict[str, Any]:
    """``move_bob`` keyword arguments from a stored ``bob.move`` plan."""
    a = dict(plan.get("args") or {})
    return {
        "pose": a.get("pose"),
        "joints_deg": a.get("joints_deg"),
        "xyz_m": a.get("xyz_m"),
        "gripper_pct": a.get("gripper_pct"),
        "speed_pct": a.get("speed_pct"),
        "force_n": a.get("force_n", 6.0),
        "skill_hash": a.get("skill_hash"),
        "port": a.get("port"),
    }


def gripper_kwargs(plan: Mapping[str, Any]) -> dict[str, Any]:
    """``command_gripper`` keyword arguments from a stored ``gripper.command`` plan."""
    a = dict(plan.get("args") or {})
    return {
        "action": a.get("action", "set"),
        "position_pct": a.get("position_pct"),
        "force_n": a.get("force_n", 6.0),
        "material": a.get("material", "hdpe_shop_tote"),
        "mass_kg": a.get("mass_kg", 0.10),
        "port": a.get("port"),
    }


# ---------------------------------------------------------------------------
# State records
# ---------------------------------------------------------------------------


@dataclass
class PendingItem:
    """One held action: the signed PENDING_AUTH plus what the gate needs to run it."""

    message: dict[str, Any]
    tool_name: str
    tool_args: dict[str, Any]
    proposer_id: str
    model_id: str
    plan_kind: str | None = None
    plan: dict[str, Any] | None = None
    plan_bytes: bytes | None = None
    plan_hash: str | None = None
    extras: dict[str, Any] = field(default_factory=dict)

    @property
    def message_id(self) -> str:
        return str(self.message.get("message_id"))

    @property
    def expires_at_ms(self) -> int:
        return int(self.message.get("expires_at_ms") or 0)

    def public_view(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "pending_auth": self.message,
            "tool_name": self.tool_name,
            "proposer_id": self.proposer_id,
            "model_id": self.model_id,
            "expires_at_ms": self.expires_at_ms,
        }
        if self.plan_bytes is not None:
            out["canonical_plan_bytes"] = base64.b64encode(self.plan_bytes).decode("ascii")
            out["plan_hash"] = self.plan_hash
            out["plan_kind"] = self.plan_kind
        return out


@dataclass
class Attestation:
    """A signed E-stop attestation (``safety.estop_attest``) the gate accepted."""

    attest_id: str
    principal_id: str
    stop_device_id: str
    statement_version: str
    expires_at_ms: int
    robot_md_sha256: str
    accepted_at_ms: int
    voided_reason: str | None = None
    #: The stop means ROBOT.md declared when the statement was signed (robot_gate.stop_means).
    stop_means_kind: str = _sm.HARDWIRED
    #: The stop means in one plain sentence (with the reason and who decided, for ``none``).
    stop_means_sentence: str | None = None
    #: The exact words signed, for a stop means other than a hardwired E-stop.
    statement: str | None = None

    def public_view(self) -> dict[str, Any]:
        out = {
            "estop_attest_id": self.attest_id,
            "principal_id": self.principal_id,
            "stop_device_id": self.stop_device_id,
            "statement_version": self.statement_version,
            "expires_at_ms": self.expires_at_ms,
            "kind": "signed_human_statement",
            "stop_means_kind": self.stop_means_kind,
            "stop_means": self.stop_means_sentence,
            "note": "A signed statement by a person, not machine verification of the stop.",
        }
        if self.statement is not None:
            out["statement"] = self.statement
        return out


@dataclass
class Approval:
    """An AUTHORIZE that passed every check and is ready to be spent."""

    result: Any  # rcan.hitl.AuthorizeResult
    pending: PendingItem

    @property
    def principal_id(self) -> str | None:
        return getattr(self.result, "principal_id", None)

    @property
    def message_id(self) -> str | None:
        return getattr(self.result, "message_id", None)

    @property
    def thought_id(self) -> str | None:
        return getattr(self.result, "thought_id", None)


def _jsonable(value: Any) -> Any:
    """A JSON value RFC 8785 can canonicalize: mappings with string keys, lists, finite numbers."""
    if isinstance(value, Mapping):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, bool) or value is None or isinstance(value, (str, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    return str(value)


def deny_body(code: str, reason: str, **extra: Any) -> dict[str, Any]:
    """The body every HITL refusal carries: clients read ``decision``, never only the HTTP status."""
    return {
        "decision": "DENY",
        "allowed": False,
        "code": code,
        "reason": f"{code}: {reason}",
        "detail": f"{code}: {reason}",
        "executed_on_hardware": False,
        **extra,
    }


# ---------------------------------------------------------------------------
# The gate-side verifier
# ---------------------------------------------------------------------------


class HitlGate:
    """Pending items, E-stop attestation, spent approvals and the bus guard for one runtime."""

    def __init__(self, runtime: "RobotGateRuntime", *, clock_ms: Callable[[], int] | None = None) -> None:
        self.runtime = runtime
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._lock = threading.RLock()
        self._tls = threading.local()
        self._pending: dict[str, PendingItem] = {}
        self._estop_request: dict[str, PendingItem] = {}
        self._attestation: dict[str, Attestation] = {}
        self._throttle: dict[str, dict[str, float]] = {}
        #: Approved or lease moves being dispatched right now, on any thread (gate-wide).
        self._dispatches_in_flight = 0
        self.spent_error: str | None = None
        #: Torn audit lines skipped when the spent set was rebuilt (line numbers).
        self.spent_torn_lines: list[int] = []
        self.spent: Any = None
        self.decisions = GateDecisionLog(runtime.root / _GD_LOG_REL)
        self._load_spent()

    # --- basics ----------------------------------------------------------
    @property
    def available(self) -> bool:
        return _rh is not None

    def now_ms(self) -> int:
        return int(self._clock_ms())

    @property
    def audit_path(self) -> Path:
        return self.runtime.root / self.runtime.config.audit_path

    def _audit(self, event: str, decision: str, details: dict[str, Any]) -> dict[str, Any]:
        return append_audit_record(self.audit_path, event=event, decision=decision, details=details)

    def cell_id(self) -> str:
        return self.runtime._active_robot_id()

    def _manifest_path(self) -> Path:
        return self.runtime.root / self.runtime.config.manifest_path

    def _manifest_data(self) -> dict[str, Any]:
        from .manifest import load_manifest

        return dict(load_manifest(self._manifest_path()).data)

    def ruri(self) -> str:
        """The cell's RURI: ROBOT.md ``ruri`` / ``metadata.ruri`` / ``network.ruri``, or a local one."""
        try:
            data = self._manifest_data()
        except Exception:
            data = {}
        for cand in (
            data.get("ruri"),
            (data.get("metadata") or {}).get("ruri") if isinstance(data.get("metadata"), dict) else None,
            (data.get("network") or {}).get("ruri") if isinstance(data.get("network"), dict) else None,
        ):
            if isinstance(cand, str) and _RURI_RE.match(cand):
                return cand
        digest = hashlib.sha256(self.cell_id().encode("utf-8")).hexdigest()[:16]
        return f"rcan://local.rcan/graft/robot-gate/{digest}"

    def manifest_hashes(self) -> tuple[str, str]:
        """SHA-256 of the ROBOT.md bytes and of the envelope.json bytes ("absent" when none)."""
        md = self._manifest_path()
        md_sha = hashlib.sha256(md.read_bytes()).hexdigest() if md.exists() else "absent"
        env_sha = "absent"
        for env_path in (self.runtime.root / "envelope.json", self.runtime.root / ".robot-gate" / "envelope.json"):
            if env_path.exists():
                env_sha = hashlib.sha256(env_path.read_bytes()).hexdigest()
                break
        return md_sha, env_sha

    def trust_tier_name(self) -> str:
        return self.runtime.trust_ladder.get(self.cell_id()).level.name

    def trust_tier(self) -> int:
        return int(self.runtime.trust_ladder.get(self.cell_id()).level)

    # --- Bounded Embodiment gate-decision-0.1 records --------------------
    def envelope_digest(self) -> str:
        """BE ``envelope``: sha256 of the envelope's canonical JSON with ``signature`` removed
        (of JSON ``null`` when the cell has no readable envelope)."""
        from bounded_embodiment.canonical import sha256_jcs

        for env_path in (self.runtime.root / "envelope.json", self.runtime.root / ".robot-gate" / "envelope.json"):
            if env_path.exists():
                try:
                    doc = json.loads(env_path.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    break
                if isinstance(doc, dict):
                    doc = {k: v for k, v in doc.items() if k != "signature"}
                try:
                    return sha256_jcs(doc)
                except Exception:  # noqa: BLE001 - a non-canonicalizable envelope is "unreadable"
                    break
        return sha256_jcs(None)

    def state_digest(self) -> str:
        """BE ``state_digest``: the gate state this decision was made on."""
        from bounded_embodiment.canonical import sha256_jcs

        md_sha, env_sha = self.manifest_hashes()
        with self._lock:
            pending = self._pending.get(self.cell_id())
            att = self._attestation.get(self.cell_id())
        return sha256_jcs(
            {
                "robot_id": self.cell_id(),
                "trust_tier": self.trust_tier_name(),
                "mode": str(getattr(self.runtime, "mode", "")),
                "software_hold": bool(getattr(self.runtime, "estop_latched", False)),
                "robot_md_sha256": md_sha,
                "envelope_sha256": env_sha,
                "pending_message_id": pending.message_id if pending else None,
                "estop_attest_id": att.attest_id if att and att.voided_reason is None else None,
            }
        )

    def record_decision(
        self,
        *,
        principal: str | None,
        authority: str | None,
        cmd: Mapping[str, Any] | None,
        decision: str,
        applied: Mapping[str, Any] | None = None,
        reason: str | None = None,
        strict: bool = False,
    ) -> dict[str, Any] | None:
        """Write one BE ``gate-decision-0.1`` record. With ``strict`` a failed write raises
        :class:`HitlDenied` (used for allows: no allow without its record); otherwise a failed
        write is audited and the refusal or stop it describes goes ahead."""
        try:
            return self.decisions.append(
                principal=principal or UNAUTHENTICATED_PRINCIPAL,
                authority=authority,
                cmd=_jsonable(cmd) if cmd is not None else None,
                decision=decision,
                applied=_jsonable(applied) if applied is not None else None,
                reason=reason,
                envelope=self.envelope_digest(),
                state_digest=self.state_digest(),
                t_ms=self.now_ms(),
            )
        except Exception as exc:  # noqa: BLE001 - a hold or refusal must never fail on its record
            try:
                self._audit("gate_decision.write", "ERROR", {"decision": decision, "error": str(exc)[:240]})
            except Exception:  # noqa: BLE001 - never mask the original decision
                pass
            if strict:
                raise HitlDenied(CODE_DECISION_LOG, f"gate-decision record not written: {exc}") from exc
            return None

    def record_refusal(
        self,
        action: str,
        code: str,
        reason: str,
        authorization: Any = None,
        *,
        extra: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """A ``reject`` record for an authority-gated action. ``authority`` is the message_id of
        whatever AUTHORIZE was presented (null when none was)."""
        auth = authorization if isinstance(authorization, Mapping) else {}
        mid = auth.get("message_id") if isinstance(auth.get("message_id"), str) and auth.get("message_id") else None
        pid = auth.get("principal_id") if isinstance(auth.get("principal_id"), str) and auth.get("principal_id") else None
        item = self.current_pending()
        cmd: dict[str, Any] = {"tool_name": action, "code": code}
        if item is not None:
            cmd.update(
                {
                    "pending_message_id": item.message_id,
                    "pending_tool_name": item.tool_name,
                    "plan_hash": item.plan_hash,
                    "model_id": item.model_id,
                    "proposer_id": item.proposer_id,
                }
            )
        if extra:
            cmd.update(dict(extra))
        return self.record_decision(
            principal=pid,
            authority=mid,
            cmd=cmd,
            decision=_GD_REJECT,
            applied=None,
            reason=f"{code}: {reason}",
        )

    def record_stop(self, reason: str, *, kind: str = "software_hold") -> dict[str, Any] | None:
        """A ``stop`` record for a software hold. A stop needs no authority and is never refused."""
        return self.record_decision(
            principal=GATE_PRINCIPAL_HOLD,
            authority=None,
            cmd=None,
            decision=_GD_STOP,
            applied={"action": kind, "mode": "sim", "is_hardware_estop": False},
            reason=reason or kind,
        )

    # --- approvers and keys ---------------------------------------------
    def approvers(self) -> tuple[Any, ...]:
        """Approvers pinned in the signed ROBOT.md. Raises :class:`HitlDenied` unless the
        manifest is signed, its signature verifies, and the envelope has not drifted."""
        approvers, _entries, problem, reason = self.approvers_detail()
        if problem is not None:
            raise HitlDenied(
                CODE_UNAVAILABLE if problem == "not_installed" else CODE_APPROVERS_UNAVAILABLE, reason
            )
        if not approvers:
            raise HitlDenied(CODE_APPROVERS_UNAVAILABLE, "the signed ROBOT.md declares no safety.hitl_approvers")
        return approvers

    def approvers_detail(self) -> tuple[tuple[Any, ...], list[dict[str, Any]], str | None, str]:
        """``(approvers, raw entries, problem word, reason)`` from the signed ROBOT.md, never raising.

        The problem word is None when the manifest verified (an empty list is then the normal
        state before the first enrollment), else one of ``not_installed`` (rcan.hitl missing),
        ``missing`` (no ROBOT.md or no public key to check it) or ``failed`` (the signature,
        the envelope or the approver list did not verify). The reason is the full sentence for
        logs and refusals; the word is what status screens show.
        """
        if _rh is None:
            return (), [], "not_installed", "rcan>=3.11 (rcan.hitl) is not installed; live actions stay refused"
        from .gate import resolve_key_file
        from .manifest import load_manifest, verify_manifest_signature

        cfg = self.runtime.config
        md_path = self._manifest_path()
        if not md_path.exists():
            return (), [], "missing", "ROBOT.md not found"
        pub_path = resolve_key_file(self.runtime.root / cfg.public_key_path) if cfg.public_key_path else None
        if pub_path is None or not pub_path.exists():
            return (), [], "missing", (
                "approvers are read only from a signed ROBOT.md, and no public key is configured to check it"
            )
        try:
            sig = verify_manifest_signature(md_path, pub_path, expected_kid=cfg.signing_kid)
        except Exception as exc:  # noqa: BLE001 - a broken key file is a failed check
            return (), [], "failed", f"ROBOT.md signature could not be checked ({type(exc).__name__})"
        if not sig.valid:
            return (), [], "failed", f"ROBOT.md signature did not verify ({sig.reason})"
        prov_ok, prov_msg = self.runtime._verify_manifest_and_envelope_provenance()
        if not prov_ok:
            return (), [], "failed", prov_msg
        try:
            safety = load_manifest(md_path).data.get("safety")
            approvers = _rh.approvers_from_manifest(safety)
        except ValueError as exc:
            return (), [], "failed", f"safety.hitl_approvers is malformed ({exc})"
        raw = safety.get("hitl_approvers") if isinstance(safety, dict) else None
        entries = [dict(e) for e in raw if isinstance(e, dict)] if isinstance(raw, list) else []
        return tuple(approvers), entries, None, "approvers_verified"

    def stop_means(self) -> _sm.StopMeans:
        """``safety.stop_means`` from ROBOT.md. A missing entry (or a ROBOT.md that cannot be
        read) is the hardwired E-stop, as before this field existed."""
        try:
            data = self._manifest_data()
        except Exception:
            return _sm.StopMeans()
        return _sm.from_manifest_data(data)

    def estop_devices(self) -> list[dict[str, str]]:
        """``safety.estop.devices`` entries that carry an id: ``{"id", "label", "location"}``."""
        try:
            data = self._manifest_data()
        except Exception:
            return []
        # robot-md: safety.estop.devices[].id. RCAN hardware_safety.physical_estop is a
        # boolean (rcan-config, Protocol 66) and never carries device ids.
        safety = data.get("safety")
        estop = safety.get("estop") if isinstance(safety, dict) else None
        raw = estop.get("devices") if isinstance(estop, dict) else None
        if not isinstance(raw, list):
            return []
        out: list[dict[str, str]] = []
        for e in raw:
            if isinstance(e, dict) and isinstance(e.get("id"), str) and e["id"]:
                out.append(
                    {
                        "id": str(e["id"]),
                        "label": str(e.get("label") or ""),
                        "location": str(e.get("location") or ""),
                    }
                )
        return out

    @staticmethod
    def estop_location_is_placeholder(location: str) -> bool:
        """A location still starting with "TODO" (robot-md's scaffold writes one) is not a
        declaration: nobody has said yet where the red button is."""
        return str(location or "").lstrip().startswith("TODO")

    def estop_device_ids(self) -> list[str]:
        """Ids of the declared E-stop devices. A device whose location still starts with "TODO"
        does not count (see :meth:`estop_placeholder_ids`)."""
        return [d["id"] for d in self.estop_devices() if not self.estop_location_is_placeholder(d["location"])]

    def estop_placeholder_ids(self) -> list[str]:
        """Ids of E-stop devices whose location still starts with "TODO"."""
        return [d["id"] for d in self.estop_devices() if self.estop_location_is_placeholder(d["location"])]

    def cell_key(self) -> Any:
        """The cell's signing key as an ``rcan.hitl.HybridKey``. Raises :class:`HitlDenied`."""
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        from . import pqsig
        from .gate import _resolve_signing_key_path

        path, _src = _resolve_signing_key_path(self.runtime.root, self.runtime.config.private_key_path)
        if path is None or not path.exists():
            raise HitlDenied(CODE_CELL_KEY, "no cell signing key is configured to sign PENDING_AUTH")
        try:
            key = pqsig.load_signing_key(path)
        except Exception as exc:
            raise HitlDenied(CODE_CELL_KEY, f"cell signing key unreadable ({type(exc).__name__})") from exc
        if key.ml_dsa is None:
            raise HitlDenied(
                CODE_CELL_KEY,
                "the cell key has no ML-DSA-65 seed (Ed25519 only or expanded key); run `robot-gate keys upgrade`",
            )
        return _rh.HybridKey.from_seeds(key.ml_dsa.private_bytes_raw(), key.ed25519_raw_secret())

    def cell_public(self) -> dict[str, Any] | None:
        try:
            key = self.cell_key()
        except HitlDenied:
            return None
        return {
            "pq_kid": key.pq_kid,
            "ed25519_pub": base64.b64encode(key.ed25519_public).decode("ascii"),
            "ml_dsa_pub": base64.b64encode(key.ml_dsa_public).decode("ascii"),
            "ml_dsa_pub_sha256": key.pq_pub_sha256,
        }

    # --- single use ------------------------------------------------------
    def _journal(self, record: dict[str, Any]) -> None:
        self._audit(SPENT_AUDIT_EVENT, "SPENT", dict(record))

    def _load_spent(self) -> None:
        if _rh is None:
            self.spent_error = "rcan.hitl unavailable"
            return
        records: list[dict[str, Any]] = []
        try:
            if self.audit_path.exists():
                # A torn line (a write cut short by a power cut or a full disk) is skipped and
                # reported: it cannot hold an approval that could be used again, because pending
                # approvals live only in memory and are gone after a restart. Any other damage
                # still fails closed.
                scan = scan_audit_lines(self.audit_path.read_bytes())
                if scan.problem is not None:
                    raise ValueError(scan.problem)
                self.spent_torn_lines = list(scan.torn_lines)
                for _idx, rec in scan.records:
                    if rec.get("event") == SPENT_AUDIT_EVENT:
                        records.append(rec.get("details") or {})
            self.spent = _rh.SpentApprovals.rebuild(records, now_ms=self.now_ms(), journal=self._journal)
        except Exception as exc:
            # Fail closed: with no trustworthy spent set every approval is refused.
            self.spent = None
            self.spent_error = f"spent approvals could not be rebuilt from the audit chain ({type(exc).__name__}: {exc})"

    def _is_spent(self, authorization: Any) -> bool:
        if self.spent is None or not isinstance(authorization, Mapping):
            return False
        now = self.now_ms()
        mid = authorization.get("message_id")
        tid = authorization.get("thought_id")
        return bool(
            (isinstance(mid, str) and self.spent.is_spent(f"authorize:{mid}", now_ms=now))
            or (isinstance(tid, str) and self.spent.is_spent(f"thought:{tid}", now_ms=now))
        )

    # --- throttle --------------------------------------------------------
    def throttle_check(self, proposer_id: str) -> None:
        with self._lock:
            st = self._throttle.get(proposer_id)
            now = self.now_ms()
            if st and st.get("until_ms", 0) > now:
                remaining = int((st["until_ms"] - now) / 1000) + 1
                raise HitlDenied(
                    CODE_THROTTLED,
                    f"{THROTTLE_DENIES} DENYs in a row from {proposer_id}; proposals paused for {remaining} s",
                )

    def record_outcome(self, proposer_id: str, *, denied: bool) -> None:
        with self._lock:
            st = self._throttle.setdefault(proposer_id, {"denies": 0, "until_ms": 0})
            if not denied:
                st["denies"] = 0
                return
            st["denies"] = st.get("denies", 0) + 1
            if st["denies"] >= THROTTLE_DENIES:
                st["denies"] = 0
                st["until_ms"] = self.now_ms() + int(THROTTLE_COOLDOWN_S * 1000)
                self._audit(
                    "hitl.throttle",
                    "DENY",
                    {"proposer_id": proposer_id, "cooldown_s": THROTTLE_COOLDOWN_S, "threshold": THROTTLE_DENIES},
                )

    # --- E-stop attestation ----------------------------------------------
    def current_attestation(self) -> Attestation | None:
        with self._lock:
            att = self._attestation.get(self.cell_id())
            if att is None or att.voided_reason is not None:
                return None
            if self.now_ms() > att.expires_at_ms:
                att.voided_reason = "expired"
                return None
            md_sha, _ = self.manifest_hashes()
            if md_sha != att.robot_md_sha256:
                att.voided_reason = "robot_md_changed"
                return None
            return att

    def current_attestation_id(self) -> str | None:
        att = self.current_attestation()
        return att.attest_id if att else None

    def attestation_is_current(self, attest_id: str | None, robot_md_sha256: str) -> bool:
        """True when ``attest_id`` names the E-stop statement that is current now (not voided, not
        expired, for this ROBOT.md). Takes no lock: plain reads only, so a running sequence can ask
        before every step without waiting on (or holding up) anything a HOLD takes."""
        if not attest_id:
            return False
        att = self._attestation.get(self.cell_id())
        return bool(
            att is not None
            and att.attest_id == attest_id
            and att.voided_reason is None
            and self.now_ms() <= att.expires_at_ms
            and att.robot_md_sha256 == robot_md_sha256
        )

    def void_attestation(self, reason: str) -> None:
        with self._lock:
            att = self._attestation.get(self.cell_id())
            if att is not None and att.voided_reason is None:
                att.voided_reason = reason
                self._audit("hitl.estop_attest.void", "VOID", {"estop_attest_id": att.attest_id, "reason": reason})

    def request_estop_attestation(
        self, *, stop_device_id: str | None, auth_qr_session_id: str | None
    ) -> PendingItem:
        """Issue the gate's PENDING_AUTH asking a person to sign the stop statement for the stop
        means ROBOT.md declares: the hardwired E-stop (rcan.hitl's statement version "1", as
        before), or the words of ``robot_gate.stop_means`` for any other kind. The kind comes
        from the signed ROBOT.md only; nothing in the request can choose it."""
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        sm = self.stop_means()
        if not sm.usable:
            raise HitlDenied(
                CODE_ESTOP_ATTESTATION_REQUIRED,
                f"the stop means in ROBOT.md cannot be used ({sm.problem}); at the robot, run "
                "robot-gate stop-means set",
            )
        if not sm.hardwired:
            return self._request_stop_means_statement(sm, auth_qr_session_id=auth_qr_session_id)
        ids = self.estop_device_ids()
        placeholders = self.estop_placeholder_ids()
        if stop_device_id and stop_device_id in placeholders:
            raise HitlDenied(
                CODE_ESTOP_ATTESTATION_REQUIRED,
                f"E-stop {stop_device_id!r} has no location yet (it still starts with TODO); "
                "at the robot, run robot-gate go-live to declare where the red E-stop is",
            )
        if not ids:
            if placeholders:
                raise HitlDenied(
                    CODE_ESTOP_ATTESTATION_REQUIRED,
                    "the E-stop in ROBOT.md has no location yet (it still starts with TODO); "
                    "at the robot, run robot-gate go-live to declare where the red E-stop is",
                )
            raise HitlDenied(
                CODE_ESTOP_ATTESTATION_REQUIRED,
                "ROBOT.md declares no safety.estop.devices; at the robot, run robot-gate go-live "
                "to declare the hardwired E-stop",
            )
        device = stop_device_id or ids[0]
        if device not in ids:
            raise HitlDenied(CODE_ESTOP_ATTESTATION_REQUIRED, f"stop_device_id {device!r} is not in ROBOT.md")
        key = self.cell_key()
        msg = _rh.build_estop_attestation_pending(
            ruri=self.ruri(),
            stop_device_id=device,
            auth_qr_session_id=auth_qr_session_id,
            session_token=self._session_token(),
            timestamp_ms=self.now_ms(),
        )
        signed = key.sign(msg)
        item = PendingItem(
            message=signed,
            tool_name=TOOL_ESTOP_ATTEST,
            tool_args=dict(msg["original_command"]["parameters"]["tool_args"]),
            proposer_id="gate:robot-gate",
            model_id="none",
        )
        with self._lock:
            self._estop_request[self.cell_id()] = item
        self._audit(
            "hitl.estop_attest.request",
            "PENDING",
            {"message_id": item.message_id, "stop_device_id": device, "thought_id": signed["thought_id"]},
        )
        return item

    def _request_stop_means_statement(self, sm: _sm.StopMeans, *, auth_qr_session_id: str | None) -> PendingItem:
        """The PENDING_AUTH for a stop means other than a hardwired E-stop. Its ``tool_args``
        (bound by the approval) name the kind and the SHA-256 of the exact words shown."""
        key = self.cell_key()
        args = _sm.tool_args(sm, auth_qr_session_id=auth_qr_session_id)
        msg = _rh.build_pending_auth(
            ruri=self.ruri(),
            tool_name=TOOL_ESTOP_ATTEST,
            tool_args=args,
            proposer_id="gate:robot-gate",
            model_id="none",
            confidence=1.0,
            session_token=self._session_token(),
            display={"statement": _sm.statement_text(sm), "stop_means": _sm.record_sentence(sm)},
            timestamp_ms=self.now_ms(),
        )
        signed = key.sign(msg)
        item = PendingItem(
            message=signed,
            tool_name=TOOL_ESTOP_ATTEST,
            tool_args=dict(args),
            proposer_id="gate:robot-gate",
            model_id="none",
        )
        with self._lock:
            self._estop_request[self.cell_id()] = item
        self._audit(
            "hitl.estop_attest.request",
            "PENDING",
            {"message_id": item.message_id, "stop_means_kind": sm.kind, "thought_id": signed["thought_id"]},
        )
        return item

    def _verify_stop_means_statement(self, authorization: Any, item: PendingItem, approvers: Any,
                                     now: int) -> tuple[Any, _sm.StopMeans, str]:
        """Check a signed stop statement for a stop means other than a hardwired E-stop: the
        stop means ROBOT.md declares now must still give the exact ``tool_args`` the person
        signed (same kind, same words). Returns (result, stop means, statement text)."""
        sm = self.stop_means()
        if not sm.usable or sm.hardwired:
            raise HitlDenied(CODE_INVALID, "the stop means in ROBOT.md changed after the statement was asked for")
        now_args = _sm.tool_args(sm, auth_qr_session_id=item.tool_args.get("auth_qr_session_id"))
        if now_args != item.tool_args:
            raise HitlDenied(CODE_INVALID, "the stop means in ROBOT.md changed after the statement was asked for")
        res = _rh.verify_against_pending(
            authorization,
            pending=item.message,
            approvers=approvers,
            now_ms=now,
            current_tool_args=now_args,
            tool_name=TOOL_ESTOP_ATTEST,
        )
        if not res.accepted:
            raise HitlDenied(self._code_for(res.reason), res.reason)
        return res, sm, str(_sm.statement_text(sm))

    def submit_estop_attestation(self, authorization: Any) -> Attestation:
        """Check and record a signed stop statement (the E-stop attestation, or the statement
        for the declared stop means). Raises :class:`HitlDenied`."""
        cell = self.cell_id()
        try:
            self._precheck(authorization)
            with self._lock:
                item = self._estop_request.get(cell)
            if item is None:
                raise HitlDenied(CODE_NO_PENDING, "no E-stop attestation request is outstanding")
            approvers = self.approvers()
            if item.tool_args.get("statement_version") == _sm.STATEMENT_VERSION:
                now = self.now_ms()
                res, sm, text = self._verify_stop_means_statement(authorization, item, approvers, now)
                assert res.timestamp_ms is not None
                expires = int(res.timestamp_ms + _rh.ESTOP_ATTEST_VALID_S * 1000)
                if now > expires:
                    raise HitlDenied(CODE_INVALID, "the stop statement has expired")
                self._consume(res)
                att_cmd = {"tool_name": TOOL_ESTOP_ATTEST, "pending_message_id": item.message_id,
                           "tool_args": item.tool_args}
                self.record_decision(
                    principal=str(res.principal_id),
                    authority=str(res.message_id),
                    cmd=att_cmd,
                    decision=_GD_ALLOW,
                    applied={**att_cmd, "record": "self-attested", "stop_means": _sm.record_sentence(sm),
                             "statement": text},
                    strict=True,
                )
                return self._accept_attestation(
                    cell, item,
                    attest_id=str(res.message_id), principal_id=str(res.principal_id),
                    stop_device_id=str(item.tool_args.get("stop_device_id")),
                    statement_version=_sm.STATEMENT_VERSION, expires_at_ms=expires, now=now,
                    sm=sm, statement=text,
                )
            sm = self.stop_means()
            if not sm.hardwired:
                raise HitlDenied(CODE_INVALID, "the stop means in ROBOT.md changed after the statement was asked for")
            ids = self.estop_device_ids()
            device = str(item.tool_args.get("stop_device_id") or "")
            if device not in ids:
                raise HitlDenied(CODE_INVALID, "the requested E-stop is no longer in ROBOT.md")
            now = self.now_ms()
            res = _rh.verify_estop_attestation(
                authorization, pending=item.message, approvers=approvers, now_ms=now, stop_device_id=device
            )
            if not res.accepted:
                raise HitlDenied(self._code_for(res.reason), res.reason)
            self._consume(res)
            att_cmd = {"tool_name": TOOL_ESTOP_ATTEST, "pending_message_id": item.message_id, "tool_args": item.tool_args}
            self.record_decision(
                principal=str(res.principal_id),
                authority=str(res.message_id),
                cmd=att_cmd,
                decision=_GD_ALLOW,
                applied={**att_cmd, "record": "self-attested"},
                strict=True,
            )
        except HitlDenied as exc:
            self._audit_deny("safety.estop_attest", exc, authorization)
            raise
        return self._accept_attestation(
            cell, item,
            attest_id=str(res.message_id), principal_id=str(res.principal_id),
            stop_device_id=str(res.stop_device_id), statement_version=str(res.statement_version),
            expires_at_ms=int(res.expires_at_ms or 0), now=now, sm=sm, statement=None,
        )

    def _accept_attestation(self, cell: str, item: PendingItem, *, attest_id: str, principal_id: str,
                            stop_device_id: str, statement_version: str, expires_at_ms: int, now: int,
                            sm: _sm.StopMeans, statement: str | None) -> Attestation:
        md_sha, _ = self.manifest_hashes()
        device_ids = [stop_device_id] if sm.hardwired else None
        att = Attestation(
            attest_id=attest_id,
            principal_id=principal_id,
            stop_device_id=stop_device_id,
            statement_version=statement_version,
            expires_at_ms=expires_at_ms,
            robot_md_sha256=md_sha,
            accepted_at_ms=now,
            stop_means_kind=sm.kind,
            stop_means_sentence=_sm.record_sentence(sm, device_ids),
            statement=statement,
        )
        with self._lock:
            self._attestation[cell] = att
            self._estop_request.pop(cell, None)
        self._audit(
            "hitl.estop_attest",
            "ALLOW",
            {
                **att.public_view(),
                "authority": att.attest_id,
                "observed_stop_circuit": None,
                "record": "self-attested",
            },
        )
        return att

    # --- pending items ---------------------------------------------------
    def _session_token(self) -> str:
        # Opaque, non-secret value required by the COMMAND schema (16-512 chars). Never a bearer.
        return "robot-gate-hitl-" + hashlib.sha256(self.ruri().encode("utf-8")).hexdigest()[:24]

    def current_estop_request(self) -> PendingItem | None:
        """The outstanding E-stop statement request, or None (also once it expired)."""
        with self._lock:
            est = self._estop_request.get(self.cell_id())
        if est is not None and self.now_ms() > est.expires_at_ms:
            return None
        return est

    def current_pending(self) -> PendingItem | None:
        with self._lock:
            item = self._pending.get(self.cell_id())
            if item is not None and self.now_ms() > item.expires_at_ms:
                self._pending.pop(self.cell_id(), None)
                return None
            return item

    def _issue(
        self,
        *,
        tool_name: str,
        tool_args: dict[str, Any],
        proposer_id: str,
        model_id: str,
        confidence: float,
        display: dict[str, Any],
        plan_kind: str | None = None,
        plan: dict[str, Any] | None = None,
        plan_bytes: bytes | None = None,
        extras: dict[str, Any] | None = None,
        scope: str | None = None,
        ttl_s: float | None = None,
        only_if_none_waiting: bool = False,
    ) -> PendingItem:
        key = self.cell_key()
        msg = _rh.build_pending_auth(
            ruri=self.ruri(),
            tool_name=tool_name,
            tool_args=tool_args,
            proposer_id=proposer_id,
            model_id=model_id or "unknown",
            confidence=max(0.0, min(1.0, float(confidence))),
            session_token=self._session_token(),
            display=display,
            requires_auth_from_role=REQUIRES_AUTH_FROM_ROLE,
            timestamp_ms=self.now_ms(),
            ttl_s=ttl_s,
        )
        if scope is not None and msg["original_command"].get("scope") != scope:
            # rcan.hitl owns the scope of every reserved tool (autonomy.lease is admin there).
            # A mismatch means an rcan without that rule: refuse rather than re-derive the binding.
            raise HitlDenied(
                CODE_UNAVAILABLE,
                f"rcan.hitl gives {tool_name!r} scope {msg['original_command'].get('scope')!r}, not {scope!r}; "
                "install an rcan with autonomy.lease",
            )
        signed = key.sign(msg)
        item = PendingItem(
            message=signed,
            tool_name=tool_name,
            tool_args=dict(tool_args),
            proposer_id=proposer_id,
            model_id=model_id or "unknown",
            plan_kind=plan_kind,
            plan=plan,
            plan_bytes=plan_bytes,
            plan_hash=plan_hash_of(plan_bytes) if plan_bytes is not None else None,
            extras=dict(extras or {}),
        )
        with self._lock:
            replaced = self._pending.get(self.cell_id())
            if (
                only_if_none_waiting
                and replaced is not None
                and self.now_ms() <= replaced.expires_at_ms
            ):
                raise HitlDenied(
                    CODE_DRY_RUN_STATE_CHANGED,
                    "a card is already waiting on the phone; this dry run drew none and recorded nothing",
                )
            self._pending[self.cell_id()] = item  # one pending item per cell: newest wins
        self._audit(
            "hitl.pending",
            "PENDING",
            {
                "message_id": item.message_id,
                "thought_id": signed["thought_id"],
                "tool_name": tool_name,
                "plan_kind": plan_kind,
                "plan_hash": item.plan_hash,
                "proposer_id": proposer_id,
                "model_id": item.model_id,
                "replaced_message_id": replaced.message_id if replaced else None,
                "expires_at_ms": item.expires_at_ms,
            },
        )
        return item

    def plan_tool_args_now(self, plan_hash: str, *, attest_id: str | None) -> dict[str, Any]:
        md_sha, env_sha = self.manifest_hashes()
        return _rh.plan_tool_args(
            plan_hash=plan_hash,
            robot_id=self.cell_id(),
            trust_tier=self.trust_tier_name(),
            robot_md_sha256=md_sha,
            envelope_sha256=env_sha,
            estop_attest_id=attest_id,
        )

    def propose_plan(
        self,
        *,
        plan_kind: str,
        plan: dict[str, Any],
        plan_bytes: bytes,
        proposer_id: str,
        model_id: str,
        confidence: float,
        display: dict[str, Any],
        extras: dict[str, Any] | None = None,
        only_if_none_waiting: bool = False,
    ) -> PendingItem:
        """Hold a dry-run-approved plan for a person's approval (``plan.execute``).

        With ``only_if_none_waiting`` a card that is already waiting is never replaced:
        :class:`HitlDenied` ``DRY_RUN_STATE_CHANGED`` instead (checked under the card lock)."""
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        # No card for a move the execute step would refuse (spares the person a Face ID).
        self.refuse_if_cell_changed("propose_plan")
        p_hash = plan_hash_of(plan_bytes)
        tool_args = self.plan_tool_args_now(p_hash, attest_id=self.current_attestation_id())
        return self._issue(
            tool_name=TOOL_PLAN_EXECUTE,
            tool_args=tool_args,
            proposer_id=proposer_id,
            model_id=model_id,
            confidence=confidence,
            display={"plan_kind": plan_kind, "plan_hash": p_hash, "plan": plan, **display},
            plan_kind=plan_kind,
            plan=plan,
            plan_bytes=plan_bytes,
            extras=extras,
            only_if_none_waiting=only_if_none_waiting,
        )

    def evidence_audit_hashes(self) -> list[str]:
        """Audit hashes of the gate-recorded clean runs at the current tier (newest last)."""
        rid = self.cell_id()
        rec = self.runtime.trust_ladder.get(rid)
        need = int(rec.clean_runs_at_level)
        if need <= 0 or not self.audit_path.exists():
            return []
        hashes: list[str] = []
        for line in self.audit_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            d = row.get("details") or {}
            if row.get("event") == "trust.verified_run" and d.get("robot_id") == rid and d.get("level") == rec.level.name:
                hashes.append(str(row.get("hash")))
        return hashes[-need:]

    def request_promotion(
        self,
        *,
        arm: bool,
        to_level: int | None,
        auth_qr_session_id: str | None,
        proposer_id: str,
    ) -> PendingItem:
        """Hold a ``trust.promote`` for a person's approval. ``to_level`` equal to the current
        tier with ``arm=True`` is an arm-only request."""
        from .trust import TrustLevel

        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        cur = self.trust_tier()
        target = cur + 1 if to_level is None else int(to_level)
        if target not in (cur, cur + 1):
            raise HitlDenied(CODE_WRONG_ACTION, f"promotion is one step at a time (L{cur} to L{cur + 1})")
        if target == cur and not arm:
            raise HitlDenied(CODE_WRONG_ACTION, "a request at the current tier must arm (arm=true)")
        if target >= int(TrustLevel.L3_AUTONOMOUS_FROZEN):
            raise HitlDenied(CODE_L3_NOT_OFFERED, "L3 is not offered through approvals; use the Workbench lease")
        attest = self.current_attestation_id()
        if attest is None:
            raise HitlDenied(
                CODE_ESTOP_ATTESTATION_REQUIRED,
                "arming and promotion need a current signed E-stop attestation",
            )
        tool_args = _rh.promote_tool_args(
            robot_id=self.cell_id(),
            from_tier=TrustLevel(cur).name,
            to_tier=TrustLevel(target).name,
            arm=bool(arm),
            evidence_audit_hashes=self.evidence_audit_hashes(),
            estop_attest_id=attest,
            auth_qr_session_id=auth_qr_session_id,
        )
        caps_note = {
            1: "30% speed, 50% force, approve each move",
            2: "60% speed, 75% force, one approval per chain",
        }.get(target, "")
        return self._issue(
            tool_name=TOOL_TRUST_PROMOTE,
            tool_args=tool_args,
            proposer_id=proposer_id,
            model_id="none",
            confidence=1.0,
            display={
                "summary": (
                    f"{'Arm motors' if arm else 'Promote'} at {TrustLevel(target).name}"
                    + (f" ({caps_note})" if caps_note else "")
                ),
                "is_hardware_estop": False,
            },
        )

    def skill_freeze_tool_args_now(self, *, skill_name: str, skill_sha256: str, plan_hash: str) -> dict[str, Any]:
        """``tool_args`` of a ``skill.freeze`` approval, from the gate's own state now: the skill
        file's digest (the value the L3 lease names), the verified plan, the tier and both
        manifest hashes. A different skill, plan, tier or a re-sign voids the approval."""
        md_sha, env_sha = self.manifest_hashes()
        return {
            "robot_id": self.cell_id(),
            "skill_name": skill_name,
            "skill_sha256": skill_sha256,
            "plan_hash": plan_hash,
            "trust_tier": self.trust_tier_name(),
            "robot_md_sha256": md_sha,
            "envelope_sha256": env_sha,
        }

    def request_skill_freeze(
        self,
        *,
        skill_name: str,
        skill_sha256: str,
        plan_hash: str,
        skill_text: str,
        frozen_at_utc: str,
        proposer_id: str,
    ) -> PendingItem:
        """Hold a ``skill.freeze`` for a person's approval: the card names the skill and the
        digest of the exact file that will be written (robot-gate 0.10.0, G2)."""
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        tool_args = self.skill_freeze_tool_args_now(
            skill_name=skill_name, skill_sha256=skill_sha256, plan_hash=plan_hash
        )
        return self._issue(
            tool_name=TOOL_SKILL_FREEZE,
            tool_args=tool_args,
            proposer_id=proposer_id,
            model_id="none",
            confidence=1.0,
            display={
                "summary": f"Freeze this exact run as the skill {skill_name!r} so the robot can repeat it",
                "skill_name": skill_name,
                "skill_sha256": skill_sha256,
                "plan_hash": plan_hash,
                "is_hardware_estop": False,
            },
            extras={"skill_text": skill_text, "frozen_at_utc": frozen_at_utc},
        )

    # --- verification ----------------------------------------------------
    def refuse_if_cell_changed(self, where: str, *, max_age_s: float = 0.0) -> None:
        """Raise :class:`HitlDenied` ``CELL_CHANGE_HOLD`` when the cell's change hold is on and
        ``robot-gate change status`` is not OK (gate.yaml ``hold_motion_on_open_changes``).
        ``max_age_s`` 0 (every approval and dispatch) reads the change records now; a status
        read may reuse a read that young."""
        problem_of = getattr(self.runtime, "change_hold_problem", None)
        if problem_of is None:
            return
        problem = problem_of(max_age_s=max_age_s)
        if isinstance(problem, str):
            raise HitlDenied(CODE_CELL_CHANGE_HOLD, problem)

    @staticmethod
    def _code_for(reason: str) -> str:
        low = reason.lower()
        if "reject" in low:
            return CODE_REJECTED
        if "expired" in low or "older than" in low:
            return CODE_INVALID
        return CODE_INVALID

    def _precheck(self, authorization: Any) -> None:
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed; live actions stay refused")
        if self.spent is None:
            raise HitlDenied(CODE_SPENT_JOURNAL, self.spent_error or "spent approvals unavailable")
        if authorization is None or authorization == {}:
            raise HitlDenied(CODE_REQUIRED, "a signed RCAN AUTHORIZE from a pinned approver is required")
        if not isinstance(authorization, Mapping):
            raise HitlDenied(CODE_INVALID, "authorization must be an RCAN AUTHORIZE object")
        if self._is_spent(authorization):
            raise HitlDenied(CODE_REPLAYED, "this AUTHORIZE (or another for the same item) was already used")

    def _audit_deny(self, action: str, exc: HitlDenied, authorization: Any) -> dict[str, Any]:
        auth = authorization if isinstance(authorization, Mapping) else {}
        self.record_refusal(action, exc.code, exc.reason, authorization)
        return self._audit(
            "hitl.verify",
            "DENY",
            {
                "action": action,
                "code": exc.code,
                "reason": exc.reason[:240],
                "authorize_message_id": auth.get("message_id") if isinstance(auth.get("message_id"), str) else None,
                "principal_id": auth.get("principal_id") if isinstance(auth.get("principal_id"), str) else None,
                "authority": None,
            },
        )

    def check_plan(self, authorization: Any, *, plan_kind: str, plan_bytes: bytes) -> Approval:
        """Verify an AUTHORIZE for a real move of ``plan_bytes``. Does not spend it.
        Raises :class:`HitlDenied` (and audits the refusal)."""
        try:
            # Before the approval is looked at, so a held cell never uses one up.
            self.refuse_if_cell_changed("check_plan")
            self._precheck(authorization)
            item = self.current_pending()
            if item is None:
                raise HitlDenied(CODE_NO_PENDING, "no pending item is outstanding (dry-run the plan first)")
            if item.tool_name != TOOL_PLAN_EXECUTE:
                raise HitlDenied(CODE_WRONG_ACTION, f"the pending item is {item.tool_name!r}, not a move")
            p_hash = plan_hash_of(plan_bytes)
            if item.plan_kind != plan_kind or item.plan_hash != p_hash:
                raise HitlDenied(CODE_PLAN_MISMATCH, "this request is not the plan the person was shown")
            approvers = self.approvers()
            attest = self.current_attestation_id()
            if attest is None:
                raise HitlDenied(CODE_ESTOP_ATTESTATION_REQUIRED, "no current signed E-stop attestation")
            res = _rh.verify_against_pending(
                authorization,
                pending=item.message,
                approvers=approvers,
                now_ms=self.now_ms(),
                current_tool_args=self.plan_tool_args_now(p_hash, attest_id=attest),
                tool_name=TOOL_PLAN_EXECUTE,
            )
            if not res.accepted:
                raise HitlDenied(self._code_for(res.reason), res.reason)
            return Approval(result=res, pending=item)
        except HitlDenied as exc:
            self._audit_deny(TOOL_PLAN_EXECUTE, exc, authorization)
            raise

    def check_promotion(self, authorization: Any, *, arm_only: bool) -> Approval:
        """Verify an AUTHORIZE for the pending ``trust.promote`` (or arm-only) item. Does not spend it."""
        from .trust import TrustLevel

        try:
            self.refuse_if_cell_changed("check_promotion")
            self._precheck(authorization)
            item = self.current_pending()
            if item is None or item.tool_name != TOOL_TRUST_PROMOTE:
                raise HitlDenied(CODE_NO_PENDING, "no pending trust.promote item (POST /v1/trust/request-promotion)")
            args = item.tool_args
            same_tier = args.get("from_tier") == args.get("to_tier")
            if arm_only and not (same_tier and args.get("arm")):
                raise HitlDenied(CODE_WRONG_ACTION, "the pending item promotes; send it to /v1/trust/promote")
            if not arm_only and same_tier:
                raise HitlDenied(CODE_WRONG_ACTION, "the pending item only arms; send it to /v1/arm")
            approvers = self.approvers()
            attest = self.current_attestation_id()
            if attest is None:
                raise HitlDenied(CODE_ESTOP_ATTESTATION_REQUIRED, "no current signed E-stop attestation")
            current = _rh.promote_tool_args(
                robot_id=self.cell_id(),
                from_tier=TrustLevel(self.trust_tier()).name,
                to_tier=str(args.get("to_tier")),
                arm=bool(args.get("arm")),
                evidence_audit_hashes=self.evidence_audit_hashes(),
                estop_attest_id=attest,
                auth_qr_session_id=args.get("auth_qr_session_id"),
            )
            res = _rh.verify_against_pending(
                authorization,
                pending=item.message,
                approvers=approvers,
                now_ms=self.now_ms(),
                current_tool_args=current,
                tool_name=TOOL_TRUST_PROMOTE,
            )
            if not res.accepted:
                raise HitlDenied(self._code_for(res.reason), res.reason)
            return Approval(result=res, pending=item)
        except HitlDenied as exc:
            self._audit_deny(TOOL_TRUST_PROMOTE, exc, authorization)
            raise

    def check_skill_freeze(
        self, authorization: Any, *, skill_name: str, skill_sha256: str, plan_hash: str
    ) -> Approval:
        """Verify an AUTHORIZE for the pending ``skill.freeze`` item, for this skill only: the
        name, the file digest and the verified plan must be the ones the person was shown.
        Does not spend it. Raises :class:`HitlDenied` (and audits the refusal)."""
        try:
            self._precheck(authorization)
            item = self.current_pending()
            if item is None or item.tool_name != TOOL_SKILL_FREEZE:
                raise HitlDenied(CODE_NO_PENDING, "no pending skill.freeze item (POST /v1/skills/freeze/request)")
            args = item.tool_args
            if (
                args.get("skill_name") != skill_name
                or args.get("skill_sha256") != skill_sha256
                or args.get("plan_hash") != plan_hash
            ):
                raise HitlDenied(
                    CODE_SKILL_FREEZE_MISMATCH,
                    "this approval is for another skill (its name, file digest or verified plan differ); "
                    "nothing was frozen",
                )
            res = _rh.verify_against_pending(
                authorization,
                pending=item.message,
                approvers=self.approvers(),
                now_ms=self.now_ms(),
                current_tool_args=self.skill_freeze_tool_args_now(
                    skill_name=skill_name, skill_sha256=skill_sha256, plan_hash=plan_hash
                ),
                tool_name=TOOL_SKILL_FREEZE,
            )
            if not res.accepted:
                raise HitlDenied(self._code_for(res.reason), res.reason)
            return Approval(result=res, pending=item)
        except HitlDenied as exc:
            self._audit_deny(TOOL_SKILL_FREEZE, exc, authorization)
            raise

    def _consume(self, result: Any) -> None:
        try:
            ok = _rh.consume_authorization(self.spent, result, now_ms=self.now_ms())
        except _rh.SpentJournalError as exc:
            raise HitlDenied(CODE_SPENT_JOURNAL, str(exc)) from exc
        if not ok:
            raise HitlDenied(CODE_REPLAYED, "this AUTHORIZE (or another for the same item) was already used")

    def spend(self, approval: Approval) -> None:
        """Spend an accepted approval (write-ahead to the audit chain) and retire its pending item."""
        cmd = {
            "tool_name": approval.pending.tool_name,
            "thought_id": approval.thought_id,
            "pending_message_id": approval.pending.message_id,
            "plan_kind": approval.pending.plan_kind,
            "plan_hash": approval.pending.plan_hash,
            "model_id": approval.pending.model_id,
            "proposer_id": approval.pending.proposer_id,
            "tool_args": approval.pending.tool_args,
        }
        try:
            self._consume(approval.result)
            # No allow without its gate-decision record (principal + authority).
            self.record_decision(
                principal=approval.principal_id,
                authority=approval.message_id,
                cmd=cmd,
                decision=_GD_ALLOW,
                applied=cmd,
                strict=True,
            )
        except HitlDenied as exc:
            self._audit_deny(
                approval.pending.tool_name,
                exc,
                {"message_id": approval.message_id, "principal_id": approval.principal_id},
            )
            raise
        with self._lock:
            cur = self._pending.get(self.cell_id())
            if cur is approval.pending:
                self._pending.pop(self.cell_id(), None)
        self.record_outcome(approval.pending.proposer_id, denied=False)
        self._audit(
            "hitl.authorize",
            "ALLOW",
            {
                "tool_name": approval.pending.tool_name,
                "principal": approval.principal_id,
                "authority": approval.message_id,
                "thought_id": approval.thought_id,
                "pending_message_id": approval.pending.message_id,
                "plan_hash": approval.pending.plan_hash,
                "model_id": approval.pending.model_id,
                "proposer_id": approval.pending.proposer_id,
            },
        )

    def void_approval(self, approval: Approval, reason: str) -> None:
        """Use up an accepted approval that will not run (a ``bob.sequence`` refused before its
        first step moved): it is journaled as spent, so it can never be sent again, and its card
        is taken down. No ALLOW gate decision is written: nothing was allowed. Never raises."""
        try:
            self._consume(approval.result)
            consumed = True
        except Exception:  # noqa: BLE001 - already spent, or the journal failed: the card still goes
            consumed = False
        with self._lock:
            if self._pending.get(self.cell_id()) is approval.pending:
                self._pending.pop(self.cell_id(), None)
        try:
            self._audit(
                "hitl.approval_void",
                "VOID",
                {
                    "tool_name": approval.pending.tool_name,
                    "principal": approval.principal_id,
                    "authority": approval.message_id,
                    "pending_message_id": approval.pending.message_id,
                    "plan_hash": approval.pending.plan_hash,
                    "journaled_spent": consumed,
                    "reason": str(reason)[:240],
                },
            )
        except Exception:  # noqa: BLE001
            pass

    def stop_problem(self) -> str | None:
        """Why no write may reach the bus right now (a HOLD/E-stop latch or unarmed motors)."""
        rt = self.runtime
        if getattr(rt, "estop_latched", False):
            return f"Software HOLD latched ({getattr(rt, 'estop_reason', None) or 'hold'})"
        if getattr(rt, "mode", None) != "armed":
            return f"motors are not armed (mode={getattr(rt, 'mode', None)!r})"
        return None

    def _refuse_if_stopped(self, where: str) -> None:
        problem = self.stop_problem()
        if problem is not None:
            self._audit("hitl.dispatch", "DENY", {"where": where, "code": CODE_HOLD_DURING_DISPATCH, "reason": problem})
            raise HitlDenied(CODE_HOLD_DURING_DISPATCH, f"{problem}; nothing was written to the bus")
        # The cell's change hold, last before any write is let through (every approved move,
        # every sequence step, every full-auto lease move). Read now, never from a cache: it
        # costs about 15 ms on a Raspberry Pi 5 for a small cell, once per move.
        try:
            self.refuse_if_cell_changed(where)
        except HitlDenied as exc:
            self._audit("hitl.dispatch", "DENY", {"where": where, "code": exc.code, "reason": exc.reason[:240]})
            raise HitlDenied(exc.code, f"{exc.reason}; nothing was written to the bus") from None

    @contextlib.contextmanager
    def dispatch(self, approval: Approval) -> Iterator[None]:
        """Spend ``approval`` and allow servo bus writes on this thread for the block.

        The approval is spent first, so a HOLD that arrived during the preflight both refuses
        the write and uses up the approval (it cannot be replayed after the hold is released)."""
        self.spend(approval)
        self._refuse_if_stopped("dispatch")
        self._tls.ticket = approval.thought_id
        self._enter_dispatch()
        try:
            yield
        finally:
            self._tls.ticket = None
            self._leave_dispatch()

    @contextlib.contextmanager
    def lease_dispatch(self, *, lease_id: str, principal: str, authority: str, cmd: dict[str, Any]) -> Iterator[None]:
        """Allow servo bus writes on this thread for one move inside an active full-auto lease.

        The lease was issued on a signed AUTHORIZE (``authority`` is its message_id), so the
        gate-decision record of every lease move names a person and a non-null authority. If
        that record cannot be written the move is refused."""
        if not authority:
            raise HitlDenied(CODE_REQUIRED, "a lease move needs the AUTHORIZE that issued the lease")
        self._refuse_if_stopped("lease_dispatch")
        try:
            self.record_decision(
                principal=principal,
                authority=authority,
                cmd={**cmd, "lease_id": lease_id},
                decision=_GD_ALLOW,
                applied={**cmd, "lease_id": lease_id},
                strict=True,
            )
        except HitlDenied:
            raise
        except Exception as exc:  # pragma: no cover - record_decision(strict) raises HitlDenied
            raise HitlDenied(CODE_DECISION_LOG, str(exc)) from exc
        self._tls.ticket = f"lease:{lease_id}"
        self._enter_dispatch()
        try:
            yield
        finally:
            self._tls.ticket = None
            self._leave_dispatch()

    def dispatch_active(self) -> bool:
        return bool(getattr(self._tls, "ticket", None))

    def _enter_dispatch(self) -> None:
        with self._lock:
            self._dispatches_in_flight += 1

    def _leave_dispatch(self) -> None:
        with self._lock:
            self._dispatches_in_flight = max(0, self._dispatches_in_flight - 1)

    def moves_in_flight(self) -> int:
        """How many approved or lease moves are being dispatched right now, on any thread."""
        return int(self._dispatches_in_flight)

    def reject(self, authorization: Any) -> dict[str, Any]:
        """A person's REJECT of the pending item: verify the signature, then drop the item."""
        from rcan.message_signing import verify_message_v1

        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        item = self.current_pending()
        if item is None:
            raise HitlDenied(CODE_NO_PENDING, "no pending item is outstanding")
        if not isinstance(authorization, Mapping) or authorization.get("decision") != "REJECT":
            raise HitlDenied(CODE_INVALID, "a REJECT must be an AUTHORIZE with decision REJECT")
        if authorization.get("thought_id") != item.message.get("thought_id"):
            raise HitlDenied(CODE_INVALID, "the REJECT does not name the pending item")
        approvers = self.approvers()
        try:
            sig = authorization.get("sig") or {}
            ed_pub = base64.b64decode(sig.get("ed25519_pub") or "", validate=True)
            pq_pub = base64.b64decode(authorization.get("pq_signing_pub") or "", validate=True)
            pq_hash = hashlib.sha256(pq_pub).hexdigest()
            approver = next(
                (a for a in approvers if a.ed25519_pub == ed_pub and a.pq_pub_sha256 == pq_hash), None
            )
            ok = approver is not None and verify_message_v1(
                dict(authorization), pq_pub, expected_ed25519_public=approver.ed25519_pub
            )
        except Exception:
            ok = False
        if not ok:
            raise HitlDenied(CODE_INVALID, "the REJECT is not signed by a pinned approver")
        with self._lock:
            if self._pending.get(self.cell_id()) is item:
                self._pending.pop(self.cell_id(), None)
        self.record_outcome(item.proposer_id, denied=True)
        self.record_decision(
            principal=approver.principal_id if approver else None,
            authority=str(authorization.get("message_id") or "") or None,
            cmd={
                "tool_name": item.tool_name,
                "pending_message_id": item.message_id,
                "plan_hash": item.plan_hash,
                "model_id": item.model_id,
                "proposer_id": item.proposer_id,
            },
            decision=_GD_REJECT,
            reason="rejected by the approver",
        )
        rec = self._audit(
            "hitl.reject",
            "DENY",
            {
                "pending_message_id": item.message_id,
                "principal": approver.principal_id if approver else None,
                "authority": authorization.get("message_id"),
                "proposer_id": item.proposer_id,
            },
        )
        return {"decision": "DENY", "allowed": False, "code": CODE_REJECTED, "audit_hash": rec["hash"]}

    # --- bus guard -------------------------------------------------------
    def guard_bus(self, bus: Any) -> None:
        """Wrap the bus write methods so they refuse unless an approval is being dispatched."""
        for name in ("write_arm_goal_positions", "write_gripper_goal_position"):
            orig = getattr(bus, name, None)
            if orig is None or getattr(orig, "_hitl_guarded", False):
                continue
            setattr(bus, name, self._guarded(orig, name))

    def _guarded(self, orig: Callable[..., Any], name: str) -> Callable[..., Any]:
        def guarded(*args: Any, **kwargs: Any) -> Any:
            # The check and the write run under the runtime lock, which the rest of a HOLD
            # (latch_estop, engage_hold) also takes. The HOLD's latch flag is set first, without
            # that lock, so it can land between this check and this write: then this one
            # goal-position write, already checked, is still sent, and every write after it
            # sees the latch and is refused.
            lock = getattr(self.runtime, "_lock", None) or contextlib.nullcontext()
            with lock:
                problem: str | None = None
                if not self.dispatch_active():
                    problem = "no accepted AUTHORIZE is being dispatched"
                else:
                    stop = self.stop_problem()
                    if stop is not None:
                        problem = stop
                if problem is None:
                    # The dispatch's own last check (a running bob.sequence: its stop reasons),
                    # under this lock, right before the packets. It raises HitlDenied to refuse.
                    pre_write = getattr(self._tls, "pre_write", None)
                    if pre_write is not None:
                        pre_write()
                    return orig(*args, **kwargs)
            self._audit("hitl.bus_guard", "DENY", {"method": name, "code": CODE_BUS_GUARD, "reason": problem})
            self.record_decision(
                principal=GATE_PRINCIPAL_BUS_GUARD,
                authority=None,
                cmd={"bus_method": name},
                decision=_GD_REJECT,
                reason=f"{CODE_BUS_GUARD}: {problem}",
            )
            raise HitlBusGuardError(f"{CODE_BUS_GUARD}: {name} refused: {problem}")

        guarded._hitl_guarded = True  # type: ignore[attr-defined]
        guarded.__wrapped__ = orig  # type: ignore[attr-defined]
        return guarded

    # --- status ----------------------------------------------------------
    def status(self) -> dict[str, Any]:
        item = self.current_pending()
        with self._lock:
            est = self._estop_request.get(self.cell_id())
        if est is not None and self.now_ms() > est.expires_at_ms:
            est = None
        att = self.current_attestation()
        try:
            n_approvers: int | None = len(self.approvers())
            approver_problem = None
        except HitlDenied as exc:
            n_approvers = None
            approver_problem = exc.reason
        return {
            "cell_id": self.cell_id(),
            "ruri": self.ruri(),
            "trust_level": self.trust_tier(),
            "trust_tier": self.trust_tier_name(),
            "mode": self.runtime.mode,
            "available": self.available,
            "pending": item.public_view() if item else None,
            "estop_attestation_request": est.public_view() if est else None,
            "estop_attestation": att.public_view() if att else None,
            "approvers": n_approvers,
            "approvers_problem": approver_problem,
            "cell_key": self.cell_public(),
            "requires_auth_from_role": REQUIRES_AUTH_FROM_ROLE,
            "spent_set_ok": self.spent is not None,
            "safety_note": (
                "Approvals are software checks with no safety rating (0 PL/SIL) and never replace "
                "the hardwired ISO 13850 E-stop."
            ),
        }
