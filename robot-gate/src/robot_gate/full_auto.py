"""Full auto (L3_AUTONOMOUS_FROZEN) unlocked from the phone with a fresh signed AUTHORIZE.

Full auto is robot-gate's existing ``graft.autonomy_lease/0.1`` (see
``robot_gate.autonomy_runner``: lease verification, 4 h ceiling, 30 s dead-man
heartbeat, ROBOT.md and envelope.json digest binding, HOLD_WATCHDOG and demotion
to L0 on any fault). This module only decides when the gate may issue that lease,
and keeps it alive while the phone says the person is there.

**Unlock.** ``POST /v1/autonomy/full-auto/request`` holds an RCAN PENDING_AUTH for
the tool ``autonomy.lease`` (scope ``admin``, 30 s). Its bound arguments name the
cell, the trust step L2 to L3, the ROBOT.md and envelope.json digests, the frozen
skill hashes, the lease length (default 60 min, at most robot-gate's ceiling of
240), the 30 s heartbeat window, the phone's heartbeat key, the approver, the
current E-stop attestation and the clean-run evidence. The approver signs an
AUTHORIZE with Face ID on the phone at that moment. ``POST .../activate`` verifies
it against the gate's own stored item (age at most 30 s, single use, the signer
must be the named approver pinned in the signed ROBOT.md), then promotes L2 to L3
on the existing evidence and mints the lease, signed by the cell key with
``authFactor: rcan_authorize``. A move approval, an older lease approval or a
reused one cannot do this: each AUTHORIZE names one pending item.

**Offered only when earned.** The request is refused unless the cell is at L2 with
the L2 evidence the Trust Ladder needs, a frozen skill is on disk, the motors are
armed, the E-stop attestation is current, no hold is latched and the Watch Space
watchdogs are clear. The AUTHORIZE does not skip the ladder.

**Inside the lease.** A live move or gripper command with no ``authorization`` is
allowed only while a lease is active, only for a ``skill_hash`` in the lease's
frozen set, only when the motion itself (pose, joint target, xyz or gripper
position) is one step of that frozen skill as the file on disk says now, and only
after every other gate check (envelope, latch, servo health) has passed. Anything
outside the lease is refused; the lease never widens a bound.
Each such move writes a gate-decision record whose authority is the AUTHORIZE that
issued the lease.

**Presence.** The phone is the dead-man. It sends a signed heartbeat in the shape
of robot-md-pendant's ``PENDANT_HEARTBEAT`` (Ed25519 over the JCS of the other
members) with two added members, ``lease_id`` and ``seq`` (an RRF proposal). The
key is a per-lease session key whose public half is bound into the signed unlock.
Only a paired phone (device bearer with the authorize scope) may request the lease,
the device id comes from its bearer, and the phone must refuse to sign a card whose
heartbeat key is not its own (:func:`lease_card_problems`); the card shows the key
fingerprint. Together these keep other devices and agents from keeping it alive. A missed window ends the lease with
HOLD_WATCHDOG and L0. ``operator_present: false`` or a tripped E-stop wire ends it
at once. Any HOLD (phone, glasses, Watch, agent) ends it. A gate restart ends it.
Re-entry after any end needs a new request and a new Face ID AUTHORIZE.

Every check here is software with no safety rating (0 PL/SIL). None of it is an
E-stop; the hardwired ISO 13850 emergency stop stays within reach.
"""

from __future__ import annotations

import base64
import hashlib
import math
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Mapping

from .audit import append_audit_record
from .autonomy_runner import (
    AUTONOMY_LEASE_REL,
    DEFAULT_HEARTBEAT_TIMEOUT_S,
    DEFAULT_L3_LEASE_MIN,
    FULL_AUTO_AUTH_FACTOR,
    MAX_L3_LEASE_MIN,
    _safe_read_json,
    mint_autonomy_lease,
    refresh_autonomy_lease_heartbeat,
    revoke_autonomy_lease,
)
from .bounded_bridge import canonical_json_bytes, sha256_canonical
from .hitl import (
    CODE_ESTOP_ATTESTATION_REQUIRED,
    CODE_NO_PENDING,
    CODE_UNAVAILABLE,
    CODE_WRONG_ACTION,
    HitlDenied,
    _rh,
)
from .trust import TRUST_POLICIES, TrustLevel

if TYPE_CHECKING:  # pragma: no cover
    from .server import RobotGateRuntime

TOOL_AUTONOMY_LEASE = "autonomy.lease"
LEASE_SCOPE = "admin"
#: The unlock is as fresh as a move approval.
LEASE_AUTHORIZE_MAX_AGE_S = 30.0
LEASE_PENDING_TTL_S = 30.0

HEARTBEAT_TYPE = "PENDANT_HEARTBEAT"
HEARTBEAT_SCHEMA_VERSION = "1.0"
#: How far a heartbeat's own timestamp may sit from the gate clock.
HEARTBEAT_MAX_SKEW_S = 10.0
ESTOP_WIRE_STATES = ("normal", "tripped", "unknown")
#: Members of the P8 presence heartbeat (rcan-spec schemas/hitl-presence-heartbeat.json,
#: closed): PENDANT_HEARTBEAT 1.0 plus lease_id and seq. Anything else is refused.
HEARTBEAT_MEMBERS = frozenset(
    {
        "type", "schema_version", "pendant_id", "timestamp_ms", "operator_present", "lease_id", "seq", "sig",
        "approve_pressed", "estop_wire_state", "battery_pct", "fw_version",
    }
)

CODE_NOT_EARNED = "FULL_AUTO_NOT_EARNED"
#: The same code the runtime uses (server.CODE_SOFTWARE_HOLD_LATCHED).
CODE_SOFTWARE_HOLD_LATCHED = "SOFTWARE_HOLD_LATCHED"
CODE_NOT_ACTIVE = "FULL_AUTO_NOT_ACTIVE"
CODE_OUTSIDE_LEASE = "FULL_AUTO_OUTSIDE_LEASE"
CODE_HEARTBEAT_INVALID = "FULL_AUTO_HEARTBEAT_INVALID"
CODE_BAD_REQUEST = "FULL_AUTO_BAD_REQUEST"
CODE_WRONG_APPROVER = "FULL_AUTO_WRONG_APPROVER"
CODE_DEVICE_REQUIRED = "FULL_AUTO_DEVICE_REQUIRED"
CODE_REQUEST_HELD = "FULL_AUTO_REQUEST_HELD_BY_ANOTHER_DEVICE"

#: How close a lease move must be to a step of the frozen skill.
LEASE_XYZ_TOL_M = 0.001
LEASE_JOINT_TOL_DEG = 0.5
LEASE_GRIPPER_TOL_PCT = 1.0
#: A frozen skill's named gripper steps, as position ranges in percent open.
GRIPPER_NAMED_RANGES: dict[str, tuple[float, float]] = {"close": (0.0, 10.0), "open": (90.0, 100.0)}

SAFETY_NOTE = (
    "Full auto is a software lease with no safety rating (0 PL/SIL). It is not an E-stop. "
    "Keep the hardwired ISO 13850 E-stop within reach; HOLD on any surface ends full auto."
)


def heartbeat_signing_bytes(message: Mapping[str, Any]) -> bytes:
    """RFC 8785 JCS of every member except ``sig``: the bytes the phone signs."""
    return canonical_json_bytes({k: v for k, v in message.items() if k != "sig"})


def normalize_skill_hash(raw: Any) -> str:
    s = str(raw or "").strip().lower()
    return s[7:] if s.startswith("sha256:") else s


def heartbeat_key_fingerprint(pub_b64: str) -> str:
    """What the phone card shows for the heartbeat key: the first 16 hex digits of the
    SHA-256 of the raw Ed25519 public key, in groups of four."""
    raw = base64.b64decode(pub_b64, validate=True)
    h = hashlib.sha256(raw).hexdigest()[:16]
    return " ".join(h[i : i + 4] for i in range(0, 16, 4))


def lease_card_problems(view: Mapping[str, Any], *, heartbeat_pub_b64: str, device_id: str) -> list[str]:
    """The check a phone MUST run before it signs an ``autonomy.lease`` card.

    ``heartbeat_pub_b64`` is the public half of the session key the phone generated for
    this lease, and ``device_id`` is the id the gate gave the phone at pairing. The card
    must bind exactly that key and device, or someone else could keep the lease alive.
    An empty list means the card may be shown for Face ID."""
    out: list[str] = []
    if view.get("tool_name") != TOOL_AUTONOMY_LEASE:
        return [f"not an {TOOL_AUTONOMY_LEASE} card"]
    try:
        cmd = view["pending_auth"]["original_command"]
        args = cmd["parameters"]["tool_args"]
    except (KeyError, TypeError):
        return ["the card has no bound tool_args"]
    if cmd.get("action") not in (None, TOOL_AUTONOMY_LEASE):
        out.append("the bound action is not autonomy.lease")
    if args.get("heartbeat_ed25519_pub") != heartbeat_pub_b64:
        out.append("the heartbeat key on the card is not this phone's key for this lease")
    if args.get("heartbeat_device_id") != device_id:
        out.append("the card names another device")
    return out


def _num_or_none(v: Any) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    f = float(v)
    return f if math.isfinite(f) else None


def _xyz(v: Any) -> tuple[float, float, float] | None:
    if isinstance(v, (list, tuple)) and len(v) == 3:
        nums = [_num_or_none(x) for x in v]
        if all(n is not None for n in nums):
            return (nums[0], nums[1], nums[2])  # type: ignore[return-value]
    return None


def _norm_pose(v: Any) -> str:
    return str(v).strip().lower().replace("-", "_").replace(" ", "_")


def _gripper_range(v: Any) -> tuple[float, float] | None:
    if isinstance(v, str) and v.strip().lower() in GRIPPER_NAMED_RANGES:
        return GRIPPER_NAMED_RANGES[v.strip().lower()]
    n = _num_or_none(v)
    if n is not None:
        return (n - LEASE_GRIPPER_TOL_PCT, n + LEASE_GRIPPER_TOL_PCT)
    return None


def skill_motion_steps(doc: Any) -> list[dict[str, Any]]:
    """The motions a frozen skill YAML allows, one dict per step.

    Read from ``steps`` (each with ``pose``, ``joints_deg``, ``xyz_m`` or ``target_xyz_m``,
    and/or ``gripper`` / ``gripper_pct``) and from a top-level ``waypoints`` list of
    ``[x, y, z]``. A step the gate cannot read allows nothing."""
    out: list[dict[str, Any]] = []
    if not isinstance(doc, Mapping):
        return out
    for raw in doc.get("steps") or []:
        if not isinstance(raw, Mapping):
            continue
        step: dict[str, Any] = {}
        if raw.get("pose") is not None and str(raw.get("pose")).strip():
            step["pose"] = _norm_pose(raw["pose"])
        jd = raw.get("joints_deg")
        if isinstance(jd, Mapping) and jd and all(_num_or_none(x) is not None for x in jd.values()):
            step["joints_deg"] = {str(k): float(x) for k, x in jd.items()}
        xyz = _xyz(raw.get("xyz_m")) or _xyz(raw.get("target_xyz_m"))
        if xyz is not None:
            step["xyz_m"] = xyz
        grip = raw.get("gripper", raw.get("gripper_pct"))
        rng = _gripper_range(grip) if grip is not None else None
        if rng is not None:
            step["gripper"] = rng
        if step:
            out.append(step)
    for wp in doc.get("waypoints") or []:
        xyz = _xyz(wp)
        if xyz is not None:
            out.append({"xyz_m": xyz})
    return out


def lease_motion_problem(steps: list[dict[str, Any]], kind: str, args: Mapping[str, Any]) -> str | None:
    """None when the requested motion is one step of the frozen skill; otherwise why not.

    ``kind`` is ``bob.move`` or ``gripper.command`` and ``args`` the canonical plan args."""
    if not steps:
        return "the frozen skill has no motion steps the gate can check"

    def grip_ok(step: dict[str, Any], pct: float) -> bool:
        lo, hi = step.get("gripper") or (math.inf, -math.inf)
        return lo <= pct <= hi

    if kind == "gripper.command":
        pct = _num_or_none(args.get("position_pct"))
        if pct is None:
            return "a gripper command inside a lease needs a position the skill names"
        if any("gripper" in st and grip_ok(st, pct) for st in steps):
            return None
        return f"gripper position {pct:g}% is not a step of the frozen skill"

    targets = [k for k in ("pose", "joints_deg", "xyz_m") if args.get(k) is not None]
    if len(targets) != 1:
        return "a lease move must name exactly one target (pose, joints_deg or xyz_m)"
    t = targets[0]
    req_grip = _num_or_none(args.get("gripper_pct")) if args.get("gripper_pct") is not None else None
    if args.get("gripper_pct") is not None and req_grip is None:
        return "gripper_pct is not a number"
    for st in steps:
        if t == "pose":
            hit = st.get("pose") == _norm_pose(args["pose"])
        elif t == "joints_deg":
            want = args["joints_deg"]
            have = st.get("joints_deg")
            hit = (
                isinstance(want, Mapping)
                and isinstance(have, dict)
                and set(map(str, want)) == set(have)
                and all(
                    (_num_or_none(want[k]) is not None)
                    and abs(float(want[k]) - have[str(k)]) <= LEASE_JOINT_TOL_DEG
                    for k in want
                )
            )
        else:
            want_xyz = _xyz(args["xyz_m"])
            have_xyz = st.get("xyz_m")
            hit = (
                want_xyz is not None
                and have_xyz is not None
                and all(abs(a - b) <= LEASE_XYZ_TOL_M for a, b in zip(want_xyz, have_xyz))
            )
        if hit and (req_grip is None or grip_ok(st, req_grip)):
            return None
    return f"this {t} is not a step of the frozen skill; a lease runs only the skill's own steps"


@dataclass
class FullAutoSession:
    lease_id: str
    principal_id: str
    authority: str
    pending_message_id: str
    device_id: str
    heartbeat_pub: bytes
    skills: tuple[str, ...]
    lease_minutes: int
    heartbeat_timeout_s: int
    started_s: float
    expires_s: float
    last_heartbeat_s: float
    #: The E-stop attestation the lease AUTHORIZE bound; the lease ends when it lapses.
    estop_attest_id: str | None = None
    #: Last accepted heartbeat seq; P8 numbers beats from 1.
    last_seq: int = 0


@dataclass
class LeaseTicket:
    session: FullAutoSession
    skill_hash: str


@dataclass
class _LeaseRequest:
    lease_minutes: int
    skills: tuple[str, ...]
    heartbeat_pub_b64: str
    approver_principal_id: str
    device_id: str


@dataclass
class FullAutoController:
    runtime: "RobotGateRuntime"
    session: FullAutoSession | None = None
    last_end: dict[str, Any] | None = None
    _request: _LeaseRequest | None = None
    _stop: threading.Event = field(default_factory=threading.Event)

    # --- clock and plumbing ------------------------------------------------
    def now(self) -> float:
        return float(self.runtime.autonomy_runner._now())

    @property
    def _lock(self) -> Any:
        return self.runtime._lock

    def _audit(self, event: str, decision: str, details: dict[str, Any]) -> dict[str, Any]:
        return append_audit_record(self.runtime.root / self.runtime.config.audit_path, event=event, decision=decision, details=details)

    def _rid(self) -> str:
        return str(self.runtime._active_robot_id())

    def _priv_key_path(self) -> Any:
        return self.runtime.autonomy_runner._private_key_path()

    def retire_stale_lease(self) -> None:
        """At start: a full-auto lease from an earlier run is revoked, never resumed."""
        doc = _safe_read_json(self.runtime.root / AUTONOMY_LEASE_REL)
        if not isinstance(doc, dict) or doc.get("revoked") is True:
            return
        if doc.get("authFactor") != FULL_AUTO_AUTH_FACTOR:
            return
        revoke_autonomy_lease(
            self.runtime.root, reason="gate_restart:full_auto_never_resumes", private_key_path=self._priv_key_path()
        )
        rid = self._rid()
        if self.runtime.trust_ladder.get(rid).level >= TrustLevel.L3_AUTONOMOUS_FROZEN:
            self.runtime.trust_ladder.demote_on_fault(rid, reason="gate_restart:full_auto_ended", target_level=TrustLevel.L0_OBSERVE)
        self._audit("autonomy.full_auto.end", "DENY", {"code": "GATE_RESTART", "lease_id": doc.get("leaseId")})

    # --- offer -------------------------------------------------------------
    def frozen_skills(self) -> list[dict[str, str]]:
        return self.runtime._discover_frozen_skills()

    def offer_blockers(self) -> list[str]:
        """Why full auto is not offered now (empty when it is)."""
        rt = self.runtime
        out: list[str] = []
        rec = rt.trust_ladder.get(self._rid())
        if rec.level != TrustLevel.L2_SUPERVISED_CHAIN:
            out.append(f"the cell is at {rec.level.name}; full auto is offered only from L2_SUPERVISED_CHAIN")
        else:
            need = TRUST_POLICIES[TrustLevel.L2_SUPERVISED_CHAIN].runs_needed_to_graduate
            if rec.clean_runs_at_level < need:
                out.append(f"L2 evidence: {rec.clean_runs_at_level}/{need} gate-recorded clean runs")
        if not self.frozen_skills():
            out.append("no frozen skill under skills/*.yaml")
        if rt.estop_latched:
            out.append("a software HOLD is latched")
        if rt.mode != "armed":
            out.append("the motors are not armed")
        if rt.hitl.current_attestation_id() is None:
            out.append("no current signed E-stop attestation")
        md_sha, env_sha = rt.hitl.manifest_hashes()
        if md_sha == "absent":
            out.append("no signed ROBOT.md")
        if env_sha == "absent":
            out.append("no envelope.json; a lease is bound to a signed envelope")
        hold, _ = rt.autonomy_runner._is_software_hold_active()
        ws = _safe_read_json(rt.root / ".robot-gate" / "watch_space.json") or {}
        if hold or ws.get("handIntrusion") is True or str(ws.get("status") or "").startswith("HOLD_"):
            out.append("a Watch Space watchdog is active")
        if self.session is not None:
            out.append("full auto is already on")
        change_problem = getattr(rt, "change_hold_problem", None)
        problem = change_problem(max_age_s=2.0) if change_problem is not None else None
        if isinstance(problem, str):
            out.append(f"the cell changed and the change is not cleared ({problem})")
        return out

    # --- request -----------------------------------------------------------
    def _tool_args(self, req: _LeaseRequest) -> dict[str, Any]:
        hitl = self.runtime.hitl
        md_sha, env_sha = hitl.manifest_hashes()
        return {
            "robot_id": hitl.cell_id(),
            "from_tier": TrustLevel(hitl.trust_tier()).name,
            "to_tier": TrustLevel.L3_AUTONOMOUS_FROZEN.name,
            "robot_md_sha256": md_sha,
            "envelope_sha256": env_sha,
            "frozen_skill_hashes": list(req.skills),
            "lease_minutes": int(req.lease_minutes),
            "heartbeat_timeout_s": int(DEFAULT_HEARTBEAT_TIMEOUT_S),
            "heartbeat_ed25519_pub": req.heartbeat_pub_b64,
            "heartbeat_device_id": req.device_id,
            "approver_principal_id": req.approver_principal_id,
            "estop_attest_id": hitl.current_attestation_id(),
            "evidence_audit_hashes": hitl.evidence_audit_hashes(),
        }

    def request(
        self,
        payload: Mapping[str, Any],
        *,
        proposer_id: str,
        device_id: str,
        device_principal_id: str | None = None,
    ) -> Any:
        """Hold the ``autonomy.lease`` card for the approver. Raises :class:`HitlDenied`.

        ``device_id`` comes from the paired phone's device bearer (the route refuses a caller
        without one), never from the body, so the heartbeat key the card binds belongs to the
        device that asked. A pending request from another device is not replaced."""
        if _rh is None:
            raise HitlDenied(CODE_UNAVAILABLE, "rcan>=3.11 (rcan.hitl) is not installed")
        device_id = str(device_id or "").strip()[:96]
        if not device_id:
            raise HitlDenied(CODE_DEVICE_REQUIRED, "full auto is requested by a paired phone (device bearer with the authorize scope)")
        with self._lock:
            held = self._request
            cur = self.runtime.hitl.current_pending()
            if (
                held is not None
                and held.device_id != device_id
                and cur is not None
                and cur.tool_name == TOOL_AUTONOMY_LEASE
            ):
                raise HitlDenied(
                    CODE_REQUEST_HELD,
                    "another device's full-auto request is waiting for its Face ID; it is not replaced",
                )
            blockers = self.offer_blockers()
            if blockers:
                raise HitlDenied(CODE_NOT_EARNED, "full auto is not offered: " + "; ".join(blockers))
            raw_min = payload.get("lease_minutes", DEFAULT_L3_LEASE_MIN)
            try:
                minutes = int(raw_min)
            except (TypeError, ValueError):
                raise HitlDenied(CODE_BAD_REQUEST, "lease_minutes must be a whole number") from None
            if not 1 <= minutes <= MAX_L3_LEASE_MIN:
                raise HitlDenied(CODE_BAD_REQUEST, f"lease_minutes must be 1 to {MAX_L3_LEASE_MIN}")
            on_disk = {normalize_skill_hash(s["sha256"]): s for s in self.frozen_skills()}
            wanted = payload.get("frozen_skill_hashes")
            if wanted is None:
                skills = tuple(sorted(on_disk))
            else:
                if not isinstance(wanted, list) or not wanted:
                    raise HitlDenied(CODE_BAD_REQUEST, "frozen_skill_hashes must be a non-empty list")
                norm = sorted({normalize_skill_hash(h) for h in wanted})
                unknown = [h for h in norm if h not in on_disk]
                if unknown:
                    raise HitlDenied(CODE_BAD_REQUEST, f"not a frozen skill on disk: {unknown[0][:16]}")
                skills = tuple(norm)
            hb_pub = str(payload.get("heartbeat_ed25519_pub") or "")
            try:
                if len(base64.b64decode(hb_pub, validate=True)) != 32:
                    raise ValueError
            except ValueError:
                raise HitlDenied(CODE_BAD_REQUEST, "heartbeat_ed25519_pub must be a base64 Ed25519 public key") from None
            principal = str(payload.get("approver_principal_id") or "").strip()
            pinned = {a.principal_id for a in self.runtime.hitl.approvers()}
            if principal not in pinned:
                raise HitlDenied(CODE_WRONG_APPROVER, "approver_principal_id must name an approver pinned in ROBOT.md")
            if device_principal_id and principal != device_principal_id:
                raise HitlDenied(CODE_WRONG_APPROVER, "this phone was paired for another approver")
            req = _LeaseRequest(minutes, skills, hb_pub, principal, device_id)
            fp = heartbeat_key_fingerprint(hb_pub)
            tool_args = self._tool_args(req)
            names = {normalize_skill_hash(s["sha256"]): s["name"] for s in self.frozen_skills()}
            item = self.runtime.hitl._issue(
                tool_name=TOOL_AUTONOMY_LEASE,
                tool_args=tool_args,
                proposer_id=proposer_id,
                model_id="none",
                confidence=1.0,
                display={
                    "summary": (
                        f"Turn on FULL AUTO for {minutes} min: frozen skills only "
                        f"({', '.join(names[h] for h in skills)}), only their own steps, inside the "
                        f"signed bounds, while this phone stays in reach (heartbeat key {fp}). "
                        "HOLD ends it."
                    ),
                    "heartbeat_key_fingerprint": fp,
                    "heartbeat_device_id": device_id,
                    "skills": [{"name": names[h], "sha256": h} for h in skills],
                    "lease_minutes": minutes,
                    "heartbeat_timeout_s": int(DEFAULT_HEARTBEAT_TIMEOUT_S),
                    "is_hardware_estop": False,
                    "safety_note": SAFETY_NOTE,
                },
                scope=LEASE_SCOPE,
                ttl_s=LEASE_PENDING_TTL_S,
            )
            self._request = req
            return item

    # --- activate ----------------------------------------------------------
    def activate(self, authorization: Any) -> dict[str, Any]:
        """Verify the fresh AUTHORIZE, promote L2 to L3 and mint the lease. Raises :class:`HitlDenied`."""
        hitl = self.runtime.hitl
        rt = self.runtime
        with self._lock:
            try:
                # A cell whose change is not recorded (or waits for a person) is never promoted.
                hitl.refuse_if_cell_changed("full_auto_activate")
                hitl._precheck(authorization)
                item = hitl.current_pending()
                if item is None:
                    raise HitlDenied(CODE_NO_PENDING, "no pending full-auto request (POST /v1/autonomy/full-auto/request)")
                if item.tool_name != TOOL_AUTONOMY_LEASE or self._request is None:
                    raise HitlDenied(CODE_WRONG_ACTION, f"the pending item is {item.tool_name!r}, not a full-auto lease")
                req = self._request
                blockers = self.offer_blockers()
                if blockers:
                    raise HitlDenied(CODE_NOT_EARNED, "full auto is no longer offered: " + "; ".join(blockers))
                if hitl.current_attestation_id() is None:
                    raise HitlDenied(CODE_ESTOP_ATTESTATION_REQUIRED, "no current signed E-stop attestation")
                res = _rh.verify_against_pending(
                    authorization,
                    pending=item.message,
                    approvers=hitl.approvers(),
                    now_ms=hitl.now_ms(),
                    current_tool_args=self._tool_args(req),
                    tool_name=TOOL_AUTONOMY_LEASE,
                    max_age_s=LEASE_AUTHORIZE_MAX_AGE_S,
                )
                if not res.accepted:
                    raise HitlDenied(hitl._code_for(res.reason), res.reason)
                if res.principal_id != req.approver_principal_id:
                    raise HitlDenied(CODE_WRONG_APPROVER, "signed by a different approver than the one the lease names")
                if rt._servos_unhealthy(rt.servo_bus.read_all_servos()):
                    raise HitlDenied(CODE_NOT_EARNED, "servo health check failed")
                latch_ok, latch_msg, _ = rt.validate_latch()
                if not latch_ok:
                    raise HitlDenied(CODE_NOT_EARNED, f"receipt latch: {latch_msg}")
            except HitlDenied as exc:
                hitl._audit_deny(TOOL_AUTONOMY_LEASE, exc, authorization)
                raise

            from .hitl import Approval

            bound_attest_id = self._tool_args(req).get("estop_attest_id")
            approval = Approval(result=res, pending=item)
            hitl.spend(approval)  # single use, gate-decision allow record first
            self._request = None
            if rt.estop_latched:
                # A HOLD latched during the checks above (its flag is set without this lock):
                # the latch wins. Nothing is promoted and no lease is minted; the approval is
                # used up, so it cannot turn full auto on after the HOLD is released.
                held = HitlDenied(
                    CODE_SOFTWARE_HOLD_LATCHED,
                    f"a software HOLD latched while full auto was being turned on ({rt.estop_reason or 'hold'})",
                )
                hitl._audit_deny(TOOL_AUTONOMY_LEASE, held, authorization)
                raise held
            rid = self._rid()
            ok, prom = rt.trust_ladder.promote(rid, operator=str(res.principal_id))
            if not ok:
                raise HitlDenied(CODE_NOT_EARNED, str(prom.get("error") or "promotion refused"))
            now = self.now()
            lease = mint_autonomy_lease(
                rt.root,
                auth_factor=FULL_AUTO_AUTH_FACTOR,
                operator=str(res.principal_id),
                lease_minutes=req.lease_minutes,
                heartbeat_timeout_s=DEFAULT_HEARTBEAT_TIMEOUT_S,
                reason="full_auto_unlock:rcan_authorize",
                now_s=now,
                private_key_path=self._priv_key_path(),
                manifest_path=rt.autonomy_runner._manifest_rel(),
                envelope_path=rt.autonomy_runner._envelope_rel(),
                extra_fields={
                    "robotId": rid,
                    "frozenSkillHashes": list(req.skills),
                    "authority": res.message_id,
                    "principal": res.principal_id,
                    "pendingMessageId": item.message_id,
                    "heartbeatKey": {"alg": "Ed25519", "pub": req.heartbeat_pub_b64, "deviceId": req.device_id},
                },
            )
            self.session = FullAutoSession(
                lease_id=str(lease["leaseId"]),
                principal_id=str(res.principal_id),
                authority=str(res.message_id),
                pending_message_id=item.message_id,
                device_id=req.device_id,
                heartbeat_pub=base64.b64decode(req.heartbeat_pub_b64),
                skills=req.skills,
                lease_minutes=req.lease_minutes,
                heartbeat_timeout_s=int(lease.get("heartbeatTimeoutS") or DEFAULT_HEARTBEAT_TIMEOUT_S),
                started_s=now,
                expires_s=now + req.lease_minutes * 60.0,
                last_heartbeat_s=now,
                estop_attest_id=str(bound_attest_id) if bound_attest_id else None,
            )
            self.last_end = None
            rec = self._audit(
                "autonomy.full_auto.start",
                "ALLOW",
                {
                    "lease_id": self.session.lease_id,
                    "principal": res.principal_id,
                    "authority": res.message_id,
                    "skills": list(req.skills),
                    "lease_minutes": req.lease_minutes,
                    "trust_promote_sha256": prom.get("sha256"),
                },
            )
            return {**self.status(), "audit_hash": rec["hash"], "decision": "ALLOW", "allowed": True}

    # --- heartbeat ---------------------------------------------------------
    def heartbeat(self, message: Any) -> dict[str, Any]:
        """Verify the phone's signed heartbeat and refresh the lease. Raises :class:`HitlDenied`.

        A bad heartbeat is refused and does not end the lease; the missed window does."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        with self._lock:
            self.tick()
            sess = self.session
            if sess is None:
                raise HitlDenied(CODE_NOT_ACTIVE, "full auto is not on")
            try:
                if not isinstance(message, Mapping):
                    raise ValueError("heartbeat must be an object")
                if message.get("type") != HEARTBEAT_TYPE or message.get("schema_version") != HEARTBEAT_SCHEMA_VERSION:
                    raise ValueError("not a PENDANT_HEARTBEAT 1.0")
                if message.get("lease_id") != sess.lease_id:
                    raise ValueError("heartbeat names another lease")
                if message.get("pendant_id") != sess.device_id:
                    raise ValueError("heartbeat comes from another device")
                extra = set(message) - HEARTBEAT_MEMBERS
                if extra:
                    raise ValueError(f"heartbeat has members outside the profile: {sorted(extra)[:4]}")
                seq = message.get("seq")
                ts = message.get("timestamp_ms")
                if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
                    raise ValueError("seq must be an integer starting at 1")
                if seq <= sess.last_seq:
                    raise ValueError("seq must increase")
                if not isinstance(ts, int) or isinstance(ts, bool):
                    raise ValueError("timestamp_ms must be an integer")
                if not isinstance(message.get("operator_present"), bool):
                    raise ValueError("operator_present must be a boolean")
                if message.get("estop_wire_state", "unknown") not in ESTOP_WIRE_STATES:
                    raise ValueError("estop_wire_state is not normal, tripped or unknown")
                if "approve_pressed" in message and not isinstance(message["approve_pressed"], bool):
                    raise ValueError("approve_pressed must be a boolean")
                bp = message.get("battery_pct")
                if "battery_pct" in message and (
                    isinstance(bp, bool) or not isinstance(bp, (int, float)) or not 0 <= bp <= 100
                ):
                    raise ValueError("battery_pct must be a number from 0 to 100")
                if "fw_version" in message and not isinstance(message["fw_version"], str):
                    raise ValueError("fw_version must be a string")
                now = self.now()
                if abs(ts / 1000.0 - now) > HEARTBEAT_MAX_SKEW_S:
                    raise ValueError("heartbeat timestamp is too far from the gate clock")
                sig = base64.b64decode(str(message.get("sig") or ""), validate=True)
                Ed25519PublicKey.from_public_bytes(sess.heartbeat_pub).verify(sig, heartbeat_signing_bytes(message))
            except (ValueError, InvalidSignature) as exc:
                reason = str(exc) or "signature did not verify"
                self._audit("autonomy.full_auto.heartbeat", "DENY", {"lease_id": sess.lease_id, "reason": reason[:200]})
                raise HitlDenied(CODE_HEARTBEAT_INVALID, reason) from None
            sess.last_seq = seq
            if message.get("operator_present") is False or message.get("estop_wire_state") == "tripped":
                why = "operator_absent" if message.get("operator_present") is False else "estop_wire_tripped"
                return self._end_fault("L3_OPERATOR_ABSENT", f"phone heartbeat reported {why}")
            if not refresh_autonomy_lease_heartbeat(self.runtime.root, now_s=now, private_key_path=self._priv_key_path()):
                return self._end_fault("L3_LEASE_INVALID", "the lease could not be refreshed")
            sess.last_heartbeat_s = now
            return {**self.status(), "decision": "ALLOW", "allowed": True}

    # --- watchdog ----------------------------------------------------------
    def tick(self) -> dict[str, Any] | None:
        """Check the active lease; end it fail closed on a missed heartbeat, expiry or any fault.
        Called by the background watchdog, every status read and every lease move."""
        with self._lock:
            sess = self.session
            if sess is None:
                return None
            now = self.now()
            if self.runtime.estop_latched:
                return self._end_after_hold(self.runtime.estop_reason or "hold")
            hb_age = now - sess.last_heartbeat_s
            if hb_age > sess.heartbeat_timeout_s:
                return self._end_fault(
                    "L3_HEARTBEAT_EXPIRED",
                    f"no signed phone heartbeat for {hb_age:.1f}s (limit {sess.heartbeat_timeout_s}s)",
                )
            if now >= sess.expires_s:
                return self._end_fault("L3_LEASE_EXPIRED", "the full-auto lease ran out")
            if sess.estop_attest_id is None or self.runtime.hitl.current_attestation_id() != sess.estop_attest_id:
                # The lease never outlives the E-stop attestation its AUTHORIZE bound (at most
                # 30 min, earlier on a hold, fault, demotion, disarm or manifest change).
                return self._end_fault(
                    "L3_ESTOP_ATTESTATION_LAPSED",
                    "the signed E-stop attestation this lease is bound to is no longer current",
                )
            doc = _safe_read_json(self.runtime.root / AUTONOMY_LEASE_REL) or {}
            if doc.get("leaseId") != sess.lease_id or doc.get("authFactor") != FULL_AUTO_AUTH_FACTOR:
                return self._end_fault("L3_LEASE_INVALID", "the lease on disk is not the one the gate issued")
            lease = self.runtime.autonomy_runner._verify_lease(now_s=now, check_watchdogs=True)
            if not lease.get("valid"):
                return self._end_fault(str(lease.get("code") or "L3_LEASE_INVALID"), str(lease.get("reason") or ""))
            return None

    def _clear(self, code: str, reason: str) -> dict[str, Any]:
        sess = self.session
        self.session = None
        self._request = None
        self.last_end = {"code": code, "reason": reason[:240], "at_s": self.now(), "lease_id": sess.lease_id if sess else None}
        return self.last_end

    def _end_fault(self, code: str, reason: str) -> dict[str, Any]:
        """HOLD_WATCHDOG, lease revoked, L0, disarmed (the runner's existing fail-closed path)."""
        rt = self.runtime
        end = self._clear(code, reason)
        _, body = rt.autonomy_runner._fail_closed_hold(action="full_auto", code=code, reason=reason, now_s=self.now())
        rt.hitl.void_attestation(f"full_auto_end:{code}")
        rt.hitl.record_stop(f"full_auto_end:{code}", kind="full_auto_end")
        if rt.mode == "armed":
            rt.disarm()
        rec = self._audit("autonomy.full_auto.end", "DENY", {**end, "stage": body.get("stage")})
        return {**self.status(), "ended": True, "code": code, "reason": reason, "audit_hash": rec["hash"], "decision": "DENY", "allowed": False}

    def _end_after_hold(self, reason: str) -> dict[str, Any]:
        rt = self.runtime
        end = self._clear("SOFTWARE_HOLD", f"HOLD: {reason}")
        # latch_estop already ran the runner's fail-closed hold (lease revoked, L0); make sure.
        revoke_autonomy_lease(rt.root, reason=f"full_auto_hold:{reason}"[:160], private_key_path=self._priv_key_path())
        rid = self._rid()
        if rt.trust_ladder.get(rid).level > TrustLevel.L0_OBSERVE:
            rt.trust_ladder.demote_on_fault(rid, reason=f"full_auto_hold:{reason}", target_level=TrustLevel.L0_OBSERVE)
        rec = self._audit("autonomy.full_auto.end", "DENY", end)
        return {**self.status(), "ended": True, "code": "SOFTWARE_HOLD", "audit_hash": rec["hash"]}

    def on_hold(self, reason: str) -> None:
        """Called by the runtime when any software HOLD latches."""
        with self._lock:
            try:
                if self.session is not None:
                    self._end_after_hold(reason)
            finally:
                # The session is cleared before any record is written, so a failed audit write
                # still leaves full auto ended; the request is dropped either way.
                self._request = None

    def end(self, reason: str = "operator_ended") -> dict[str, Any]:
        """A person turns full auto off: lease revoked, back to L2 (not a fault)."""
        rt = self.runtime
        with self._lock:
            if self.tick() is not None or self.session is None:
                return {**self.status(), "ended": self.last_end is not None}
            end = self._clear("ENDED", reason)
            revoke_autonomy_lease(rt.root, reason=f"full_auto_end:{reason}"[:160], private_key_path=self._priv_key_path())
            rt.autonomy_runner.stop(reason=f"full_auto_end:{reason}")
            rid = self._rid()
            rt.trust_ladder.demote_on_fault(rid, reason=f"full_auto_end:{reason}", target_level=TrustLevel.L2_SUPERVISED_CHAIN)
            rt.hitl.record_stop(f"full_auto_end:{reason}", kind="full_auto_end")
            rec = self._audit("autonomy.full_auto.end", "ALLOW", end)
            return {**self.status(), "ended": True, "audit_hash": rec["hash"]}

    # --- moves inside the lease ------------------------------------------
    def _skill_steps(self, h: str) -> list[dict[str, Any]] | None:
        """The motion steps of the frozen skill whose hash is ``h``, read now from disk, or None
        when no file on disk has that hash."""
        import yaml

        sdir = self.runtime.root / "skills"
        for p in sorted(sdir.glob("*.yaml")) if sdir.is_dir() else []:
            try:
                raw = p.read_text(encoding="utf-8")
            except OSError:
                continue
            if normalize_skill_hash(sha256_canonical({"file": p.name, "content": raw})) != h:
                continue
            try:
                return skill_motion_steps(yaml.safe_load(raw))
            except yaml.YAMLError:
                return []
        return None

    def lease_ticket(
        self, skill_hash: Any, *, action: str, motion: tuple[str, Mapping[str, Any]] | None = None
    ) -> LeaseTicket | None:
        """None when full auto is off (the caller then needs a per-move AUTHORIZE). Raises
        :class:`HitlDenied` for a move outside the lease.

        ``motion`` is ``(plan_kind, canonical args)`` of the requested move. The lease checks
        the motion itself, not only the label: it must be one step of the leased frozen skill
        as the file on disk says now. Without ``motion`` nothing runs under the lease."""
        with self._lock:
            self.tick()
            sess = self.session
            if sess is None:
                return None
            # The caller (move_bob / command_gripper) writes the refusal records.
            h = normalize_skill_hash(skill_hash)
            if not h:
                raise HitlDenied(CODE_OUTSIDE_LEASE, f"{action} under full auto must name a frozen skill_hash")
            if h not in sess.skills:
                raise HitlDenied(CODE_OUTSIDE_LEASE, "this skill is not in the full-auto lease; the lease never widens")
            steps = self._skill_steps(h)
            if steps is None:
                raise HitlDenied(CODE_OUTSIDE_LEASE, "the frozen skill file changed or is gone")
            if motion is None:
                raise HitlDenied(CODE_OUTSIDE_LEASE, f"{action} gave the lease no motion to check")
            problem = lease_motion_problem(steps, motion[0], motion[1])
            if problem is not None:
                raise HitlDenied(CODE_OUTSIDE_LEASE, problem)
            return LeaseTicket(session=sess, skill_hash=h)

    def dispatch(self, ticket: LeaseTicket, cmd: dict[str, Any]) -> Any:
        s = ticket.session
        return self.runtime.hitl.lease_dispatch(
            lease_id=s.lease_id,
            principal=s.principal_id,
            authority=s.authority,
            cmd={"tool_name": "autonomy.lease.move", "skill_hash": ticket.skill_hash, **cmd},
        )

    # --- status ------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        sess = self.session
        now = self.now()
        blockers = [] if sess is not None else self.offer_blockers()
        out: dict[str, Any] = {
            "full_auto_on": sess is not None,
            "offered": sess is None and not blockers,
            "offer_blockers": blockers,
            "tier": TrustLevel(self.runtime.hitl.trust_tier()).name,
            "hold": {"route": "/v1/hold", "needs_auth": False, "label": "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."},
            "last_end": self.last_end,
            "is_hardware_estop": False,
            "safety_credit": "0_PL_SIL",
            "safety_note": SAFETY_NOTE,
        }
        if sess is not None:
            hb_age = max(0.0, now - sess.last_heartbeat_s)
            left = max(0, round(sess.expires_s - now))
            out.update(
                {
                    "lease_id": sess.lease_id,
                    "principal_id": sess.principal_id,
                    "authority": sess.authority,
                    "device_id": sess.device_id,
                    "frozen_skill_hashes": list(sess.skills),
                    "time_left_s": left,
                    "heartbeat_age_s": round(hb_age, 1),
                    "heartbeat_timeout_s": sess.heartbeat_timeout_s,
                    "heartbeat_remaining_s": round(max(0.0, sess.heartbeat_timeout_s - hb_age), 1),
                    "last_seq": sess.last_seq,
                    "display_line": f"FULL AUTO ON · {max(0, left // 60)} min left · phone {hb_age:.0f}s ago · HOLD ends it",
                }
            )
        else:
            out["display_line"] = "FULL AUTO OFF"
        return out

    # --- background watchdog ---------------------------------------------
    def start_watchdog(self, interval_s: float = 1.0) -> threading.Thread:
        def loop() -> None:
            while not self._stop.wait(interval_s):
                try:
                    self.tick()
                except Exception:  # noqa: BLE001 - the watchdog must keep running
                    pass

        t = threading.Thread(target=loop, name="full-auto-deadman", daemon=True)
        t.start()
        return t

    def stop_watchdog(self) -> None:
        self._stop.set()


__all__ = [
    "CODE_HEARTBEAT_INVALID",
    "CODE_NOT_ACTIVE",
    "CODE_NOT_EARNED",
    "CODE_OUTSIDE_LEASE",
    "CODE_WRONG_APPROVER",
    "FullAutoController",
    "HEARTBEAT_TYPE",
    "LEASE_AUTHORIZE_MAX_AGE_S",
    "TOOL_AUTONOMY_LEASE",
    "heartbeat_signing_bytes",
]
