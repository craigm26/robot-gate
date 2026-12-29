"""Transport authentication for robot-gate serve (RG-4): TLS, per-device bearers, stop routes.

A bearer here is transport authentication, never human authority. No bearer moves
the arm: a real move, arming and a trust promotion still need a signed RCAN
AUTHORIZE (see ``robot_gate.hitl``). A bearer only decides which routes a paired
device may call at all.

* **Per-device bearers.** Issued at console pairing, one per device, with a fixed
  set of scopes. Only the SHA-256 of each token is stored (``.robot-gate/
  device_bearers.json``, mode 0600). Revocable at the console.
* **Stop routes.** ``POST /v1/hold`` and ``POST /v1/estop`` need no bearer. They
  are rate-limited per source, but a stop that would change the latch (the latch
  is clear) is always honoured, and every stop is audited. A stop is never
  refused.
* **TLS.** ``robot-gate serve --tls`` makes a self-signed certificate on first
  run. Its SHA-256 fingerprint is printed on the gate console only; the phone
  pins it from the pairing QR shown on that console.
* **Provisional bearers.** A phone that paired with a match-code client gets a
  provisional bearer. The gate honours it for nothing that changes state until a
  person at the robot types the phone's match code; then it becomes a full
  bearer. The gate revokes it when its enrollment expires, locks, or a new
  pairing starts.
* **Key file modes.** ``robot-gate serve`` refuses to start when a secret file
  (cell signing key, TLS key, phone link key, bearer store, clear token file) is
  readable by its group or by others.

All of this is software with no safety rating (0 PL/SIL). None of it replaces
the hardwired ISO 13850 emergency stop.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Iterator

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]

DEVICE_BEARERS_REL = ".robot-gate/device_bearers.json"
DEVICE_BEARERS_SCHEMA = "robot-gate.device_bearers/1"
TOKEN_PREFIX = "rgd_"

# --- Session Modes (Local Physical-Presence LAN vs. Remote-NOC L0_OBSERVE) ---
SESSION_MODE_LOCAL_LAN = "local_lan"
SESSION_MODE_REMOTE_NOC_OBSERVE = "remote_noc_observe"
VALID_SESSION_MODES: frozenset[str] = frozenset(
    {SESSION_MODE_LOCAL_LAN, SESSION_MODE_REMOTE_NOC_OBSERVE}
)
ERR_REMOTE_ACTUATION_DENIED = "ERR_REMOTE_ACTUATION_DENIED"
SESSION_MODE_HEADER = "X-Graft-Session-Mode"
SESSION_PROOF_HEADER = "X-Graft-Session-Proof"

#: Routes strictly denied with 403 ERR_REMOTE_ACTUATION_DENIED in Remote-NOC L0_OBSERVE
#: mode unless the cell holds a verified local physical-presence E-stop attestation or
#: verified hardware-interlock attestation. Remote E-stop self-attestation is ALWAYS denied.
REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES: frozenset[str] = frozenset(
    {
        "/v1/plan/dry-run",
        "/v1/plan/execute",
        "/v1/bob/move",
        "/v1/gripper/command",
        "/v1/invoke",
        "/v1/chat/command",
        "/v1/autonomy/runner",
        "/v1/interop/propose",
        "/v1/microduck/propose",
        "/v1/microduck/execute",
        "/v1/microduck/thermal",
        "/v1/arm",
        "/v1/trust/promote",
        "/v1/trust/request-promotion",
        "/v1/autonomy/full-auto/request",
        "/v1/autonomy/full-auto/activate",
        "/v1/autonomy/full-auto/heartbeat",
        "/v1/skills/freeze",
        "/v1/skills/freeze/request",
        "/v1/hitl/estop-attest/request",
        "/v1/hitl/estop-attest",
    }
)
#: Remote sessions may NEVER self-attest physical E-stop reach, even when interlocked.
REMOTE_NOC_NEVER_ALLOWED_ROUTES: frozenset[str] = frozenset(
    {
        "/v1/hitl/estop-attest/request",
        "/v1/hitl/estop-attest",
    }
)


def normalize_session_mode(mode: str | None) -> str:
    """Validate and return a canonical session_mode (`local_lan` or `remote_noc_observe`)."""
    if mode is None:
        return SESSION_MODE_LOCAL_LAN
    clean = str(mode).strip().lower()
    if clean not in VALID_SESSION_MODES:
        raise ValueError(
            f"INVALID_SESSION_MODE: expected one of {sorted(VALID_SESSION_MODES)}, got {mode!r}"
        )
    return clean


def sign_session_mode_proof(
    secret: bytes,
    *,
    session_mode: str,
    device_id: str | None = None,
) -> str:
    """Compute an HMAC-SHA256 cryptographic session-mode proof tag."""
    norm = normalize_session_mode(session_mode)
    msg = f"graft.session_mode.v1:{norm}:{device_id or '-'}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def verify_session_mode_proof(
    secret: bytes,
    proof: str | None,
    *,
    session_mode: str,
    device_id: str | None = None,
) -> bool:
    """Verify a cryptographic session-mode proof tag in constant time."""
    if not isinstance(proof, str) or not proof:
        return False
    expected = sign_session_mode_proof(secret, session_mode=session_mode, device_id=device_id)
    return hmac.compare_digest(proof.strip().lower(), expected)

# --- Scopes ------------------------------------------------------------------
#: GET routes. (Today GETs need no bearer on loopback; the scope is recorded for
#: non-loopback deployments and future use.)
SCOPE_READ = "read"
#: Propose and dry-run plans, read and reject the pending item, request an
#: E-stop attestation or a promotion card.
SCOPE_PROPOSE = "propose"
#: Submit a signed AUTHORIZE (moves, arming, promotion, attestation, full auto).
#: The bearer only lets the request in; the AUTHORIZE decides.
SCOPE_AUTHORIZE = "authorize"
#: Send the signed full-auto dead-man heartbeat.
SCOPE_HEARTBEAT = "heartbeat"
#: Software hold. Listed for completeness: stop routes need no bearer at all.
SCOPE_HOLD = "hold"
#: Any camera route (GET /v1/camera/frame.jpg, stream.mjpg, status). A frame of a home is more than a status
#: read, so it has its own scope, given by default only to the phone kind (0.9.1).
SCOPE_CAMERA = "camera"

ALL_DEVICE_SCOPES = (SCOPE_READ, SCOPE_PROPOSE, SCOPE_AUTHORIZE, SCOPE_HEARTBEAT, SCOPE_HOLD, SCOPE_CAMERA)

#: GET routes that need the camera scope instead of read: every route under /v1/camera/ (the
#: frame, the MJPEG stream and the camera's status), on every bind.
CAMERA_ROUTES = frozenset({"/v1/camera/frame.jpg", "/v1/camera/stream.mjpg", "/v1/camera/status"})
CAMERA_ROUTE_PREFIX = "/v1/camera/"

#: The phone's scopes as robot-gate 0.9.0 wrote them, before the camera scope existed. A phone
#: record holding exactly these is given the camera scope when the file is read
#: (``DeviceBearerStore._read_file``), so a phone paired under 0.9.0 needs no new pairing. A phone
#: record with fewer scopes (narrowed on purpose) is left as it is.
PHONE_SCOPES_090 = frozenset({SCOPE_READ, SCOPE_PROPOSE, SCOPE_AUTHORIZE, SCOPE_HEARTBEAT, SCOPE_HOLD})

#: Scope sets handed out at pairing, by device kind. Glasses and the Watch are
#: screens and stop buttons: they never submit an approval, and get no camera frame.
DEVICE_KIND_SCOPES: dict[str, tuple[str, ...]] = {
    "phone": (SCOPE_READ, SCOPE_PROPOSE, SCOPE_AUTHORIZE, SCOPE_HEARTBEAT, SCOPE_HOLD, SCOPE_CAMERA),
    "glasses": (SCOPE_READ, SCOPE_HOLD),
    "watch": (SCOPE_READ, SCOPE_HOLD),
    "agent": (SCOPE_READ, SCOPE_PROPOSE, SCOPE_HOLD),
    # Remote-NOC L0_OBSERVE: read-only supervision + immediate HOLD over non-LAN/ZTNA links.
    "remote_noc": (SCOPE_READ, SCOPE_HOLD),
}

#: Routes a device bearer may never call, whatever its scopes: they need the
#: console clear token (a person at the cell). GRAFT_API_TOKEN does not stand in for it.
CONSOLE_ONLY_ROUTES = frozenset(
    {
        "/v1/estop/clear",
        "/v1/release",
        "/v1/interop/peers",
        "/v1/pair/begin",
        "/v1/pair/revoke",
        "/v1/approvers/enroll",
    }
)

#: Stop routes: no bearer, rate-limited, always audited, never refused.
STOP_ROUTES = frozenset({"/v1/hold", "/v1/estop"})

#: A device without a bearer yet may call only this, and only with a live one-time code.
PAIRING_COMPLETE_ROUTE = "/v1/pair/complete"

#: Mutating routes a device bearer may call, and the scope each needs. Any other
#: mutating /v1/* route is refused to device bearers (fail closed); the master
#: GRAFT_API_TOKEN still works for agents and the Workbench.
ROUTE_SCOPES: dict[str, str] = {
    "/v1/plan/dry-run": SCOPE_PROPOSE,
    "/v1/pending/reject": SCOPE_PROPOSE,
    "/v1/hitl/estop-attest/request": SCOPE_PROPOSE,
    "/v1/trust/request-promotion": SCOPE_PROPOSE,
    "/v1/skills/freeze/request": SCOPE_PROPOSE,
    "/v1/chat/command": SCOPE_PROPOSE,
    "/v1/trust/demote": SCOPE_PROPOSE,
    "/v1/disarm": SCOPE_PROPOSE,
    "/v1/autonomy/full-auto/end": SCOPE_PROPOSE,
    "/v1/plan/execute": SCOPE_AUTHORIZE,
    "/v1/bob/move": SCOPE_AUTHORIZE,
    "/v1/gripper/command": SCOPE_AUTHORIZE,
    "/v1/arm": SCOPE_AUTHORIZE,
    "/v1/trust/promote": SCOPE_AUTHORIZE,
    # robot-gate 0.10.0 (G2): a freeze carries a person's signed skill.freeze approval.
    "/v1/skills/freeze": SCOPE_AUTHORIZE,
    "/v1/hitl/estop-attest": SCOPE_AUTHORIZE,
    "/v1/autonomy/full-auto/request": SCOPE_AUTHORIZE,
    "/v1/autonomy/full-auto/activate": SCOPE_AUTHORIZE,
    "/v1/autonomy/full-auto/heartbeat": SCOPE_HEARTBEAT,
    # The live check is a request to read the gate's own hardware, never an approval.
    "/v1/check": SCOPE_PROPOSE,
    # Scoped segment HOLD on ShopSwarmBoard (0 PL/SIL, always safety-direction).
    "/v1/swarm/hold": SCOPE_HOLD,
    # Single-bus-owner MicroDuck routes (propose vs execute authority split).
    "/v1/microduck/propose": SCOPE_PROPOSE,
    "/v1/microduck/execute": SCOPE_AUTHORIZE,
}

#: The reply types a device bearer (a paired phone, straight or through the phone link) may get:
#: JSON, a JPEG or PNG frame, and the MJPEG camera stream. Every other reply (a zip, the HTML
#: console, text, bytes) is refused with :data:`DEVICE_REPLY_TYPE_REFUSED`: only JSON is scrubbed
#: of device names, and a frame or stream carries pixels, not words (robot-gate 0.10.0, H1).
DEVICE_REPLY_TYPES = frozenset({"application/json", "image/jpeg", "image/png", "multipart/x-mixed-replace"})

#: Paths whose reply is for the robot's own screen: refused to a device bearer before they run,
#: whatever the method. The compliance pack is a zip holding the signed gate receipt (with the
#: servo port's by-id name), gate.yaml and the audit log; the console page names serial ports.
DEVICE_REFUSED_PATHS = frozenset({"/", "/console", "/v1/compliance-pack"})

#: The stable code for a reply a device bearer may not get.
DEVICE_REPLY_TYPE_REFUSED = "DEVICE_REPLY_TYPE_REFUSED"
#: The plain words that go with it.
DEVICE_REPLY_TYPE_REFUSED_WORDS = (
    "this reply is for the robot's own screen, not for a paired phone. Open it on the robot itself."
)


def device_reply_type_allowed(content_type: str | None) -> bool:
    """True when a reply of ``content_type`` may go to a device bearer (:data:`DEVICE_REPLY_TYPES`)."""
    media = (content_type or "").split(";", 1)[0].strip().lower()
    return media in DEVICE_REPLY_TYPES


#: The one route a provisional bearer (paired, match code not yet typed at the robot) may
#: call. Stops need no bearer at all. Every other route the gate checks a bearer on answers
#: 403 ``DEVICE_PROVISIONAL`` for it.
PROVISIONAL_ALLOWED: frozenset[tuple[str, str]] = frozenset({("GET", "/v1/ready")})


def provisional_allows(method: str, path: str) -> bool:
    """True when a provisional bearer may call ``method path`` (only ``GET /v1/ready``)."""
    return (method.upper(), path) in PROVISIONAL_ALLOWED


def required_scope(method: str, path: str) -> str | None:
    """The scope a device bearer needs for ``method path``, or None if no device bearer may call it."""
    if method.upper() == "GET":
        return SCOPE_CAMERA if path in CAMERA_ROUTES or path.startswith(CAMERA_ROUTE_PREFIX) else SCOPE_READ
    if path in CONSOLE_ONLY_ROUTES:
        return None
    if path in STOP_ROUTES:
        return SCOPE_HOLD
    return ROUTE_SCOPES.get(path)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _write_private_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(payload, indent=2, sort_keys=True).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


@dataclass
class DeviceRecord:
    device_id: str
    label: str
    kind: str
    scopes: tuple[str, ...]
    token_sha256: str
    issued_at_utc: str
    revoked: bool = False
    revoked_at_utc: str | None = None
    revoke_reason: str | None = None
    principal_id: str | None = None
    last_used_at_utc: str | None = None
    #: The pairing session this device completed (public; ``phone pair`` waits for it).
    pairing_id: str | None = None
    #: True until a person at the robot confirmed the device's match code. A provisional
    #: bearer changes nothing at the gate (see ``PROVISIONAL_ALLOWED``).
    provisional: bool = False
    #: The fingerprint of the approver key the gate pinned (or found pinned) for this device
    #: when a person confirmed it at the robot. None until then, and for older records.
    approver_fingerprint: str | None = None
    #: Cryptographically bound session mode (`local_lan` or `remote_noc_observe`).
    session_mode: str = SESSION_MODE_LOCAL_LAN

    def public_view(self) -> dict[str, Any]:
        """Everything except the token hash."""
        return {
            "device_id": self.device_id,
            "label": self.label,
            "kind": self.kind,
            "scopes": list(self.scopes),
            "issued_at_utc": self.issued_at_utc,
            "revoked": self.revoked,
            "revoked_at_utc": self.revoked_at_utc,
            "revoke_reason": self.revoke_reason,
            "principal_id": self.principal_id,
            "last_used_at_utc": self.last_used_at_utc,
            "pairing_id": self.pairing_id,
            "provisional": self.provisional,
            "approver_fingerprint": self.approver_fingerprint,
            "session_mode": self.session_mode,
        }


def _utc(epoch_s: float | None = None) -> str:
    ts = time.time() if epoch_s is None else epoch_s
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DeviceBearerStore:
    """Per-device bearers. Tokens are shown once at issue and stored only as SHA-256.

    The file is the record every process shares (the gate, the phone link, older commands).
    Before every check and every change the store reads the file again when its (inode, size,
    mtime_ns, ctime_ns) changed, and merges it with what it holds: a device revoked on either
    side stays revoked, and a device provisional on either side stays provisional until the
    gate itself confirms it. Changes are written under an exclusive ``flock`` on
    ``device_bearers.lock`` beside the file, then replace the file in one step.

    ``read_only=True`` (any runtime that is not the serving gate) never writes the file: a
    change raises :class:`PermissionError`."""

    def __init__(self, path: Path, *, read_only: bool = False) -> None:
        self.path = Path(path)
        self.read_only = bool(read_only)
        self._lock = threading.RLock()
        self._devices: dict[str, DeviceRecord] = {}
        self._file_key: tuple[int, int, int, int] | None = None
        # A subclass that supplies its records through its own ``_load`` (the phone link parses
        # text it has already read) is a snapshot: the store never opens the file itself.
        self._snapshot_only = type(self)._load is not DeviceBearerStore._load
        self._load()

    # --- the file ----------------------------------------------------------------

    def _stat_key(self) -> tuple[int, int, int, int] | None:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        return (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

    #: A bearer file larger than this is not read (it is not one this gate wrote).
    MAX_FILE_BYTES = 8 * 1024 * 1024

    def _read_text(self) -> str | None:
        """The file's text, or None when it is missing, not a regular file, too large or
        unreadable. Never blocks on a FIFO or a device."""
        if not isinstance(self.path, Path):  # a text-only source (see ``_snapshot_only``)
            try:
                return self.path.read_text(encoding="utf-8") if self.path.exists() else None
            except (OSError, ValueError):
                return None
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
        try:
            fd = os.open(str(self.path), flags)
        except OSError:
            return None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > self.MAX_FILE_BYTES:
                return None
            chunks: list[bytes] = []
            total = 0
            while total <= self.MAX_FILE_BYTES:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > self.MAX_FILE_BYTES:
                return None
            return b"".join(chunks).decode("utf-8")
        except (OSError, ValueError):
            return None
        finally:
            os.close(fd)

    def _read_file(self) -> dict[str, DeviceRecord]:
        text = self._read_text()
        if text is None:
            return {}
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            return {}
        out: dict[str, DeviceRecord] = {}
        for raw in (data.get("devices") or []) if isinstance(data, dict) else []:
            try:
                scopes = tuple(s for s in raw.get("scopes") or () if s in ALL_DEVICE_SCOPES)
                kind = str(raw.get("kind") or "phone")
                if kind == "phone" and set(scopes) == PHONE_SCOPES_090:
                    # Written by 0.9.0, before the camera scope: the phone kind's default now has it.
                    scopes = scopes + (SCOPE_CAMERA,)
                rec = DeviceRecord(
                    device_id=str(raw["device_id"]),
                    label=str(raw.get("label") or ""),
                    kind=kind,
                    scopes=scopes,
                    token_sha256=str(raw["token_sha256"]),
                    issued_at_utc=str(raw.get("issued_at_utc") or ""),
                    revoked=bool(raw.get("revoked")),
                    revoked_at_utc=raw.get("revoked_at_utc"),
                    revoke_reason=raw.get("revoke_reason"),
                    principal_id=raw.get("principal_id"),
                    last_used_at_utc=raw.get("last_used_at_utc"),
                    pairing_id=raw.get("pairing_id") if isinstance(raw.get("pairing_id"), str) else None,
                    # Files written before 0.9.0 have no member: those devices are full.
                    provisional=raw.get("provisional") is True,
                    approver_fingerprint=(
                        raw.get("approver_fingerprint") if isinstance(raw.get("approver_fingerprint"), str) else None
                    ),
                    session_mode=(
                        SESSION_MODE_REMOTE_NOC_OBSERVE
                        if kind == "remote_noc"
                        else (
                            SESSION_MODE_LOCAL_LAN
                            if raw.get("session_mode") is None
                            or (
                                isinstance(raw.get("session_mode"), str)
                                and raw.get("session_mode").strip().lower() == SESSION_MODE_LOCAL_LAN
                            )
                            else SESSION_MODE_REMOTE_NOC_OBSERVE
                        )
                    ),
                )
            except (KeyError, TypeError, AttributeError, ValueError):
                continue
            out[rec.device_id] = rec
        return out

    def _sync(self) -> None:
        """Read the file again when it changed, and merge (the caller holds ``_lock``)."""
        if self._snapshot_only:
            return
        key = self._stat_key()
        if key is None or key == self._file_key:
            return
        disk = self._read_file()
        for dev_id, frec in disk.items():
            mine = self._devices.get(dev_id)
            if mine is None:
                self._devices[dev_id] = frec
                continue
            if frec.revoked and not mine.revoked:
                mine.revoked = True
                mine.revoked_at_utc = frec.revoked_at_utc
                mine.revoke_reason = frec.revoke_reason
            # Provisional on either side stays provisional; only confirm() ends it.
            mine.provisional = bool(mine.provisional or frec.provisional)
            if mine.principal_id is None and frec.principal_id is not None:
                mine.principal_id = frec.principal_id
            if mine.approver_fingerprint is None and frec.approver_fingerprint is not None:
                mine.approver_fingerprint = frec.approver_fingerprint
            if mine.pairing_id is None and frec.pairing_id is not None:
                mine.pairing_id = frec.pairing_id
            if frec.session_mode != SESSION_MODE_LOCAL_LAN:
                mine.session_mode = SESSION_MODE_REMOTE_NOC_OBSERVE
        self._file_key = key

    @contextlib.contextmanager
    def _changing(self) -> Iterator[None]:
        """Hold the thread lock and the file lock, with the file read again, for one change."""
        if self.read_only:
            raise PermissionError(
                "this device bearer store is read-only: only the gate that serves the cell changes it"
            )
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = self.path.with_name(self.path.name.rsplit(".", 1)[0] + ".lock")
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0), 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                self._sync()
                yield
            finally:
                os.close(fd)  # closing the descriptor lets go of the flock

    def change_problem(self) -> str | None:
        """None when this store can be changed now (its lock file opens and locks, and its file
        is read); otherwise the error's type name. Changes no record."""
        try:
            with self._changing():
                pass
        except OSError as exc:  # PermissionError for a read-only store included
            return type(exc).__name__
        return None

    def _load(self) -> None:
        """Load the records. Subclasses may override it to supply their own source through
        ``self.path`` (``exists()`` and ``read_text()``); the store is then a snapshot."""
        with self._lock:
            if self._snapshot_only or not isinstance(self.path, Path):
                self._devices.update(self._read_file())
            else:
                self._sync()

    def _save(self) -> None:
        payload = {
            "schema": DEVICE_BEARERS_SCHEMA,
            "note": "Token hashes only. Bearers are transport authentication, never human authority.",
            "devices": [
                {**rec.public_view(), "token_sha256": rec.token_sha256} for rec in self._devices.values()
            ],
        }
        _write_private_json(self.path, payload)
        self._file_key = self._stat_key()

    def issue(
        self,
        *,
        label: str,
        kind: str = "phone",
        scopes: Iterable[str] | None = None,
        principal_id: str | None = None,
        pairing_id: str | None = None,
        provisional: bool = False,
        session_mode: str | None = None,
    ) -> tuple[DeviceRecord, str]:
        """Issue a new bearer. Returns (record, token); the token is not stored and not shown again.

        ``provisional=True`` issues a bearer the gate honours for nothing that changes state
        until :meth:`confirm` makes it full."""
        if kind not in DEVICE_KIND_SCOPES:
            raise ValueError(f"unknown device kind {kind!r} (expected one of {sorted(DEVICE_KIND_SCOPES)})")
        if session_mode is None:
            resolved_mode = (
                SESSION_MODE_REMOTE_NOC_OBSERVE if kind == "remote_noc" else SESSION_MODE_LOCAL_LAN
            )
        else:
            resolved_mode = normalize_session_mode(session_mode)
            if kind == "remote_noc" and resolved_mode != SESSION_MODE_REMOTE_NOC_OBSERVE:
                raise ValueError(
                    "remote_noc devices must use session_mode='remote_noc_observe' (fail-closed)"
                )
        allowed = DEVICE_KIND_SCOPES[kind]
        chosen = tuple(scopes) if scopes is not None else allowed
        bad = [s for s in chosen if s not in allowed]
        if bad:
            raise ValueError(f"scopes {bad} are not allowed for a {kind}")
        clean_label = (label or kind).strip()[:64] or kind
        if not clean_label.isprintable():
            raise ValueError("device_label has a character that is not printable")
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        rec = DeviceRecord(
            device_id="dev-" + secrets.token_hex(6),
            label=clean_label,
            kind=kind,
            scopes=tuple(dict.fromkeys(chosen)),
            token_sha256=_token_hash(token),
            issued_at_utc=_utc(),
            principal_id=principal_id,
            pairing_id=pairing_id,
            provisional=bool(provisional),
            session_mode=resolved_mode,
        )
        with self._changing():
            self._devices[rec.device_id] = rec
            self._save()
        return rec, token

    def verify(self, token: str) -> DeviceRecord | None:
        """The live (not revoked) device for ``token``, compared in constant time."""
        if not token or not token.startswith(TOKEN_PREFIX):
            return None
        want = _token_hash(token)
        found: DeviceRecord | None = None
        with self._lock:
            self._sync()
            for rec in self._devices.values():
                if hmac.compare_digest(rec.token_sha256, want) and not rec.revoked:
                    found = rec
        return found

    def revoke(self, device_id: str, *, reason: str = "revoked_at_console") -> DeviceRecord | None:
        with self._changing():
            rec = self._devices.get(device_id)
            if rec is None:
                return None
            if not rec.revoked:
                rec.revoked = True
                rec.revoked_at_utc = _utc()
                rec.revoke_reason = reason[:120]
                self._save()
            return rec

    def set_principal(self, device_id: str, principal_id: str, *, approver_fingerprint: str | None = None) -> None:
        with self._changing():
            rec = self._devices.get(device_id)
            if rec is not None and not rec.revoked:
                rec.principal_id = principal_id
                if approver_fingerprint is not None:
                    rec.approver_fingerprint = approver_fingerprint
                self._save()

    def confirm(
        self, device_id: str, principal_id: str, *, approver_fingerprint: str | None = None
    ) -> DeviceRecord | None:
        """Make a device's bearer full and give it its principal (after the match code), and
        record the fingerprint of the approver key the gate pinned for it.

        Returns the record, or None when the device is unknown or revoked."""
        with self._changing():
            rec = self._devices.get(device_id)
            if rec is None or rec.revoked:
                return None
            rec.principal_id = principal_id
            if approver_fingerprint is not None:
                rec.approver_fingerprint = approver_fingerprint
            # Last: a reader that holds this record never sees a full bearer whose key is not
            # recorded yet. Until this line it reads as provisional.
            rec.provisional = False
            self._save()
            return rec

    def get(self, device_id: str) -> DeviceRecord | None:
        with self._lock:
            self._sync()
            return self._devices.get(device_id)

    def provisional_device_ids(self) -> list[str]:
        """Devices whose bearer is live and still provisional."""
        with self._lock:
            self._sync()
            return [r.device_id for r in self._devices.values() if r.provisional and not r.revoked]

    def devices(self) -> list[dict[str, Any]]:
        with self._lock:
            self._sync()
            return [rec.public_view() for rec in self._devices.values()]


# --- Stop route rate limit ---------------------------------------------------


@dataclass
class HoldRateLimiter:
    """Per-source sliding window for the stop routes.

    ``admit`` never refuses a stop: when the latch is clear the stop is always
    honoured (the first one in any burst changes the latch), and a limited
    request still reports the latch as held. Over the limit, only the audit rows
    and the repeated work are skipped.
    """

    max_events: int = 5
    window_s: float = 10.0
    _events: dict[str, deque[float]] = field(default_factory=dict)
    _suppressed: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def admit(self, source: str, *, latch_clear: bool, now_s: float | None = None) -> tuple[bool, int]:
        """Return (process_fully, suppressed_since_last_admit)."""
        now = time.monotonic() if now_s is None else now_s
        with self._lock:
            q = self._events.setdefault(source, deque())
            while q and now - q[0] > self.window_s:
                q.popleft()
            if latch_clear or len(q) < self.max_events:
                q.append(now)
                return True, self._suppressed.pop(source, 0)
            self._suppressed[source] = self._suppressed.get(source, 0) + 1
            return False, 0


# --- TLS -----------------------------------------------------------------------

TLS_DIR_REL = ".robot-gate/tls"
TLS_CERT_NAME = "robot-gate-tls.crt"
TLS_KEY_NAME = "robot-gate-tls.key"


def cert_fingerprint_sha256(cert_path: Path) -> str:
    """SHA-256 of the certificate's DER bytes, hex. This is the value the phone pins."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def format_fingerprint(fp: str) -> str:
    fp = fp.lower()
    return ":".join(fp[i : i + 2] for i in range(0, len(fp), 2)).upper()


def ensure_self_signed_cert(
    tls_dir: Path,
    *,
    hostnames: Iterable[str] = ("localhost",),
    ip_addresses: Iterable[str] = ("127.0.0.1",),
    valid_days: int = 825,
) -> tuple[Path, Path, str, bool]:
    """Make a self-signed P-256 certificate on first run; reuse it afterwards.

    Returns (cert_path, key_path, sha256_fingerprint_hex, created). The key file is
    written with mode 0600.
    """
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    tls_dir = Path(tls_dir)
    cert_path = tls_dir / TLS_CERT_NAME
    key_path = tls_dir / TLS_KEY_NAME
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path, cert_fingerprint_sha256(cert_path), False

    from .secret_modes import make_private_dir

    make_private_dir(tls_dir)
    try:
        os.chmod(tls_dir, 0o700)
    except OSError:
        pass
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "robot-gate cell console")])
    sans: list[x509.GeneralName] = [x509.DNSName(h) for h in hostnames if h]
    for ip in ip_addresses:
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(ip)))
        except ValueError:
            continue
    now = _dt.datetime.now(_dt.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=int(valid_days)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(key, hashes.SHA256())

    key_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key_bytes)
    finally:
        os.close(fd)
    os.chmod(key_path, 0o600)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, cert_fingerprint_sha256(cert_path), True


# --- Secret file modes ---------------------------------------------------------


def secret_file_problems(paths: Iterable[Path | None]) -> list[str]:
    """One message per existing secret file that its group or others can read or write."""
    problems: list[str] = []
    seen: set[Path] = set()
    for p in paths:
        if p is None:
            continue
        path = Path(p)
        if not path.exists() or path in seen:
            continue
        seen.add(path)
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError:
            continue
        if mode & 0o077:
            problems.append(
                f"{path} has mode {mode:04o}; it must be readable only by its owner (chmod 600 {path.name})"
            )
    return problems


CLEAR_TOKEN_FILE_NAME = "graft-clear.token"


def clear_token_paths(environ: Any = None) -> list[Path]:
    """Where the gate writes its per-boot clear token, in the order it tries them.

    The one list: the gate's writer (``server._write_ephemeral_clear_token``) writes the token
    to the first of these it can create; ``gate_secret_paths`` lists them all for the mode
    check; a console command that needs the token looks here. This function returns paths
    only. It never reads, creates or lists a file.

    1. ``$XDG_RUNTIME_DIR/graft-clear.token`` when ``XDG_RUNTIME_DIR`` is set;
    2. ``/run/user/<uid>/graft-clear.token`` when it is not set (a systemd user service has it
       set to that folder, so a shell without it still finds the service's file);
    3. ``<temp dir>/graft-clear-<uid>.token``.
    """
    import tempfile

    env = os.environ if environ is None else environ
    out: list[Path] = []
    xdg = (env.get("XDG_RUNTIME_DIR") or "").strip()
    uid_part = str(os.getuid()) if hasattr(os, "getuid") else str(os.getpid())
    if xdg:
        out.append(Path(xdg) / CLEAR_TOKEN_FILE_NAME)
    elif hasattr(os, "getuid"):
        out.append(Path("/run/user") / uid_part / CLEAR_TOKEN_FILE_NAME)
    out.append(Path(tempfile.gettempdir()) / f"graft-clear-{uid_part}.token")
    return out


def gate_secret_paths(root: Path, config: Any) -> list[Path]:
    """The secret files robot-gate serve checks before it starts (and ``secret_modes``
    reports): cell keys, the TLS key, the phone link's key, the bearer store and the clear
    token files."""
    from .gate import _resolve_signing_key_path
    from .network_token import NETWORK_TOKEN_REL

    root = Path(root)
    out: list[Path] = []
    try:
        key_path, _src = _resolve_signing_key_path(root, getattr(config, "private_key_path", None))
    except Exception:
        key_path = None
    if key_path is not None:
        out.append(Path(key_path))
    keys_dir = root / ".robot-gate" / "keys"
    for name in ("robot_gate.key.json", "cell.key", "robot_gate.key.pem"):
        out.append(keys_dir / name)
    out.append(root / ".robot-gate" / "autonomy_totp.key")
    out.append(root / TLS_DIR_REL / TLS_KEY_NAME)
    out.append(root / NETWORK_TOKEN_REL)
    out.extend(phone_link_secret_paths(root))
    out.append(root / DEVICE_BEARERS_REL)
    out.extend(clear_token_paths())
    return out


# --- The phone link (robot_gate.phone_link) ------------------------------------

#: The phone link's own state under the cell: its TLS certificate and key, listen.json and the
#: pairing window. Mode 0700.
PHONE_LINK_DIR_REL = ".robot-gate/phone"
PHONE_LINK_CERT_NAME = "cert.pem"
PHONE_LINK_KEY_NAME = "key.pem"


def verify_device_bearer_file(path: Path, token: str) -> DeviceRecord | None:
    """Check ``token`` against the gate's bearer store file as it is on disk now.

    For a process other than the gate, such as the phone link. The gate writes this file on
    every issue and every revoke before it answers, so reading it again on each request means
    a device revoked at the gate is refused here on the next request. The file is parsed by
    ``DeviceBearerStore`` itself and compared with its constant-time ``verify``, so the two can
    never disagree about the format. A missing, unreadable or corrupt file accepts nothing.
    """
    return DeviceBearerStore(Path(path), read_only=True).verify(token)


def phone_link_secret_paths(root: Path) -> list[Path]:
    """The phone link's secret files under the cell ``root`` (its TLS private key)."""
    return [Path(root) / PHONE_LINK_DIR_REL / PHONE_LINK_KEY_NAME]


__all__ = [
    "ALL_DEVICE_SCOPES",
    "CLEAR_TOKEN_FILE_NAME",
    "CONSOLE_ONLY_ROUTES",
    "DEVICE_BEARERS_REL",
    "DEVICE_KIND_SCOPES",
    "DeviceBearerStore",
    "DeviceRecord",
    "HoldRateLimiter",
    "PAIRING_COMPLETE_ROUTE",
    "PHONE_LINK_CERT_NAME",
    "PHONE_LINK_DIR_REL",
    "PHONE_LINK_KEY_NAME",
    "PROVISIONAL_ALLOWED",
    "ROUTE_SCOPES",
    "SCOPE_AUTHORIZE",
    "SCOPE_HEARTBEAT",
    "SCOPE_HOLD",
    "SCOPE_PROPOSE",
    "SCOPE_READ",
    "STOP_ROUTES",
    "TLS_CERT_NAME",
    "TLS_DIR_REL",
    "TLS_KEY_NAME",
    "cert_fingerprint_sha256",
    "clear_token_paths",
    "ensure_self_signed_cert",
    "format_fingerprint",
    "gate_secret_paths",
    "phone_link_secret_paths",
    "provisional_allows",
    "required_scope",
    "secret_file_problems",
    "verify_device_bearer_file",
]
