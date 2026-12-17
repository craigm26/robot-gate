"""4-Stage Deterministic "0 Wrong Moves" Pre-Flight & Change Regression Gate.

Stages:
  1. manifest_provenance : Loads ROBOT.md, validates geometry/policy, verifies the pqc-hybrid-v1 signature (Ed25519 + ML-DSA-65) if required/present.
  2. hardware_drift      : Compares live/current telemetry snapshot against baseline hardware_profile.json.
  3. regression_suite    : Evaluates nominal skill waypoints (must 100% ALLOW) & adversarial probes (must 100% DENY);
                           if `mujoco` is installed and an MJCF path is configured, also executes a real forward-physics step!
  4. audit_integrity     : Verifies existing SHA-256 hash-chained audit_log.jsonl offline.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

try:  # POSIX: one live check at a time across processes (the gate, the CLI, the MCP server)
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms fall back to a process-local lock
    fcntl = None  # type: ignore[assignment]

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, __version__, pqsig
from .audit import append_audit_record, verify_audit_chain
from .bounded_bridge import (
    bounded_embodiment_version,
    build_envelope_doc,
    canonical_json_bytes,
    evaluate_hostile_stream,
    sha256_canonical,
    sign_envelope_doc,
    validate_envelope_doc,
    verify_cell_envelope_doc,
    verify_envelope_signature,
)
from .fingerprint import WorkspaceFingerprint, compute_fingerprint
from .manifest import EmbodimentSpec, load_manifest, verify_manifest_signature
from .oss_stack import (
    default_integrations_config,
    inspect_oss_stack,
    normalize_integrations,
)
from .telemetry import (
    HardwareSnapshot,
    StaticBaselineProvider,
    TelemetryProvider,
    evaluate_hardware_drift,
)


def atomic_write_text(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` so that a reader sees the whole old file or the whole new one.

    The text goes to a temporary file in the same folder, is flushed to disk, then renamed
    over ``path``. An existing file keeps its mode; a new one gets the process umask, as
    ``Path.write_text`` gave it.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        mode: int | None = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        mode = None
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    try:
        with open(tmp, "x", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


#: The lock file that makes a check single-flight for every process on this cell.
CHECK_LOCK_REL = ".robot-gate/check.lock"
_CHECK_THREAD_LOCK = threading.Lock()  # used only where fcntl is missing


class CheckBusy(RuntimeError):
    """Another check of this cell is running (``run_gate_check(..., wait_for_other_check=False)``)."""


class CheckLockUnavailable(OSError):
    """The check lock file cannot be opened or locked (for example it belongs to another user,
    or is not a file). No check runs. The message is fixed words, without paths."""


CODE_CHECK_LOCK_UNAVAILABLE = "CHECK_LOCK_UNAVAILABLE"


@contextlib.contextmanager
def check_single_flight(root: Path, *, wait: bool = True) -> Iterator[None]:
    """Hold this cell's check lock for the block: one check at a time, across processes.

    With ``wait=False`` a second caller raises :class:`CheckBusy` at once instead of
    queueing. The lock is an ``flock`` on ``.robot-gate/check.lock``; a software HOLD never
    takes it. A lock file that cannot be opened or locked raises
    :class:`CheckLockUnavailable`.
    """
    from .secret_modes import make_private_dir

    if fcntl is None:  # pragma: no cover - non-POSIX
        if not _CHECK_THREAD_LOCK.acquire(blocking=wait):
            raise CheckBusy("another check of this cell is running")
        try:
            yield
        finally:
            _CHECK_THREAD_LOCK.release()
        return
    from .state_files import open_state_file

    lock_path = Path(root) / CHECK_LOCK_REL
    unavailable = "the check lock file cannot be opened by this user"
    try:
        make_private_dir(lock_path.parent)
        # A regular file only, opened without blocking and without following a link.
        fd = open_state_file(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise CheckLockUnavailable(unavailable) from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError as exc:
            raise CheckBusy("another check of this cell is running") from exc
        except OSError as exc:
            raise CheckLockUnavailable("the check lock file cannot be locked") from exc
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


#: What :func:`check_lock_state` says.
CHECK_LOCK_FREE = "free"
CHECK_LOCK_BUSY = "busy"
CHECK_LOCK_UNUSABLE = "unavailable"


def check_lock_state(root: Path) -> str:
    """``"busy"`` when something holds this cell's check lock now (a check in any process, or a
    serving gate whose motors are armed); ``"free"`` when nothing does or the file is missing;
    ``"unavailable"`` when what is there cannot be used as the lock (not a regular file, a link,
    or a file this user cannot open or lock). Only looks: a lock for a moment, nothing created,
    and never waits (a FIFO or a device in its place is refused at once)."""
    from .state_files import open_state_file

    if fcntl is None:  # pragma: no cover - non-POSIX
        return CHECK_LOCK_BUSY if _CHECK_THREAD_LOCK.locked() else CHECK_LOCK_FREE
    try:
        fd = open_state_file(Path(root) / CHECK_LOCK_REL, os.O_RDONLY)
    except FileNotFoundError:
        return CHECK_LOCK_FREE
    except OSError:
        return CHECK_LOCK_UNUSABLE
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return CHECK_LOCK_BUSY
        except OSError:
            return CHECK_LOCK_UNUSABLE
        fcntl.flock(fd, fcntl.LOCK_UN)
        return CHECK_LOCK_FREE
    finally:
        os.close(fd)


def check_lock_busy(root: Path) -> bool:
    """True when something holds this cell's check lock now (a check in any process, or a
    serving gate whose motors are armed). Only looks, and never waits. A lock file that cannot
    be used is not "busy" here, and it is never free either: :func:`check_lock_state` says
    ``"unavailable"`` for it, and no check can run while it is so."""
    return check_lock_state(root) == CHECK_LOCK_BUSY


#: Cells whose check lock a gate in this process holds because its motors are armed.
_ARMED_LOCK_ROOTS: set[str] = set()
_ARMED_LOCK_ROOTS_GUARD = threading.Lock()


def note_armed_check_lock(root: Path, held: bool) -> None:
    """Record that a gate in this process holds (or let go of) ``root``'s check lock for its
    armed motors, so a check in this process never waits on it."""
    key = str(Path(root).resolve())
    with _ARMED_LOCK_ROOTS_GUARD:
        if held:
            _ARMED_LOCK_ROOTS.add(key)
        else:
            _ARMED_LOCK_ROOTS.discard(key)


def _armed_lock_held_here(root: Path) -> bool:
    with _ARMED_LOCK_ROOTS_GUARD:
        return str(Path(root).resolve()) in _ARMED_LOCK_ROOTS


#: What a check from outside the serving gate is told when the gate holds the check lock.
CHECK_BUSY_IN_SERVING_GATE = (
    "the gate serving this cell has its motors armed, or a check of this cell is running; "
    "no check was run. Try again when the gate is disarmed and no check runs."
)


#: The serve lock: ``robot-gate serve`` holds an exclusive ``flock`` on this file for its life.
#: Anything that needs to know "is a gate serving this cell" tries it.
SERVE_LOCK_REL = ".robot-gate/serve.lock"
CODE_GATE_ALREADY_SERVING = "GATE_ALREADY_SERVING"


class GateAlreadyServing(RuntimeError):
    """Another process holds this cell's serve lock. ``info`` is what it wrote (pid, host,
    port), or an empty dict when that could not be read."""

    def __init__(self, info: dict[str, Any]) -> None:
        self.info = dict(info)
        pid, port = self.info.get("pid"), self.info.get("port")
        where = ", ".join(x for x in (f"pid {pid}" if pid else "", f"port {port}" if port else "") if x)
        super().__init__(
            f"{CODE_GATE_ALREADY_SERVING}: a gate already serves this cell"
            + (f" ({where})" if where else "")
            + ". Nothing was changed."
        )


def serving_refusal_sentence(root: Path) -> str:
    """The one sentence a command that writes a new cell says when a gate serves ``root``."""
    root = Path(root)
    return (
        f"No files were written, because a gate serves {root} now (it holds {root / SERVE_LOCK_REL}). "
        "Use another folder, or stop that gate first."
    )


class CellFolderServed(GateAlreadyServing):
    """A command that writes a new ROBOT.md and cell key found a gate serving that folder, and
    wrote nothing. ``str()`` is :func:`serving_refusal_sentence`."""

    def __init__(self, root: Path, info: dict[str, Any]) -> None:
        super().__init__(info)
        self.root = Path(root)
        self.args = (serving_refusal_sentence(self.root),)

    def __str__(self) -> str:
        return serving_refusal_sentence(self.root)


def refuse_if_served(root: Path) -> None:
    """Raise :class:`CellFolderServed` when a gate holds ``root``'s serve lock now (or what is
    there cannot be read). Only looks, never waits."""
    info = serving_gate_info(Path(root))
    if info is not None:
        raise CellFolderServed(Path(root), info)


def _read_serve_info(fd: int) -> dict[str, Any]:
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, 4096)
        doc = json.loads(raw.decode("utf-8") or "{}")
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    if not isinstance(doc, dict):
        return {}
    out: dict[str, Any] = {}
    for key in ("pid", "port"):
        if isinstance(doc.get(key), int) and not isinstance(doc.get(key), bool):
            out[key] = doc[key]
    if isinstance(doc.get("host"), str):
        out["host"] = doc["host"][:255]
    if isinstance(doc.get("tls"), bool):
        out["tls"] = doc["tls"]
    return out


class ServeLock:
    """The serve lock, held by ``serve`` from before its runtime is built until it exits."""

    def __init__(self, path: Path, fd: int) -> None:
        self.path = path
        self._fd: int | None = fd

    def write_info(self, *, host: str, port: int, tls: bool | None = None) -> None:
        """Record who serves (pid, host, port) for the commands that ask, and whether the gate
        serves TLS (``tls``), so a caller that sends it a HOLD knows which scheme to try first."""
        if self._fd is None:
            return
        info: dict[str, Any] = {"pid": os.getpid(), "host": str(host), "port": int(port)}
        if tls is not None:
            info["tls"] = bool(tls)
        doc = json.dumps(info).encode("utf-8")
        try:
            os.ftruncate(self._fd, 0)
            os.lseek(self._fd, 0, os.SEEK_SET)
            os.write(self._fd, doc + b"\n")
        except OSError:
            pass

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        with contextlib.suppress(OSError):
            os.ftruncate(fd, 0)
        os.close(fd)  # closing the descriptor lets go of the flock

    def __enter__(self) -> "ServeLock":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.release()


def acquire_serve_lock(root: Path, *, wait_s: float = 1.0) -> ServeLock:
    """Take this cell's serve lock (exclusive, without waiting on a gate that holds it).

    Raises :class:`GateAlreadyServing` when another process serves the cell, and ``OSError``
    when the lock file cannot be opened. A command that only looks (a shared probe) can hold
    the lock for a moment, so a free-looking lock is tried for up to ``wait_s``."""
    from .secret_modes import make_private_dir

    lock_path = Path(root) / SERVE_LOCK_REL
    make_private_dir(lock_path.parent)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(lock_path), flags, 0o600)
    if fcntl is None:  # pragma: no cover - non-POSIX: no cross-process lock
        return ServeLock(lock_path, fd)
    deadline = time.monotonic() + max(0.0, wait_s)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return ServeLock(lock_path, fd)
        except BlockingIOError:
            info = _read_serve_info(fd)
            if info or time.monotonic() >= deadline:
                os.close(fd)
                raise GateAlreadyServing(info) from None
            time.sleep(0.05)


def serving_gate_info(root: Path) -> dict[str, Any] | None:
    """None when no gate serves this cell (its serve lock is free or has never existed), else
    what the serving gate wrote (pid, host, port; empty when unreadable). Only looks: a shared
    lock for a moment, nothing written, never waits. A lock file this user cannot open, or one
    that is not a regular file, counts as serving."""
    from .state_files import open_state_file

    lock_path = Path(root) / SERVE_LOCK_REL
    try:
        # A regular file only, opened without blocking: a FIFO or a link there never waits.
        fd = open_state_file(lock_path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    except OSError:
        return {}
    try:
        if fcntl is None:  # pragma: no cover
            return None
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return _read_serve_info(fd)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        os.close(fd)


@dataclass(frozen=True)
class GateConfig:
    manifest_path: str = "ROBOT.md"
    envelope_path: str = "envelope.json"
    embodiment: str | None = None
    hardware_profile_path: str = "hardware_profile.json"
    receipt_path: str = ".robot-gate/gate_receipt.json"
    audit_path: str = ".robot-gate/audit_log.jsonl"
    public_key_path: str | None = ".robot-gate/keys/robot_gate.pub.json"
    private_key_path: str | None = ".robot-gate/keys/robot_gate.key.json"
    signing_kid: str = "local-dev-1"
    require_signed_manifest: bool = True
    receipt_ttl_s: int = 3600
    mjcf_path: str | None = None
    watched_paths: list[str] = field(
        default_factory=lambda: ["ROBOT.md", "gate.yaml", "hardware_profile.json", "skills", "policies"]
    )
    nominal_cases: list[dict[str, Any]] = field(default_factory=list)
    adversarial_cases: list[dict[str, Any]] = field(default_factory=list)
    # Change check: the signed file of changes the risk assessment foresaw, and the key that
    # signs it (None = the cell's own public key; set it when the integrator signs with theirs).
    foreseen_path: str = "foreseen_changes.yaml"
    # Where the cell's behaviour comes from (prompts, models, policies); see changes.py.
    behaviour_path: str = "behaviour.yaml"
    foreseen_public_key_path: str | None = None
    # Strictly opt-in open-source ecosystem integrations (all enabled: false by default).
    integrations: dict[str, dict[str, Any]] = field(default_factory=default_integrations_config)
    # The one serial port this gate drives (prefer a /dev/serial/by-id path). Unset: the
    # BOB_SERIAL_PORT environment variable, then the only /dev/serial/by-id device, then
    # /dev/ttyACM0 (see serial_port.choose_servo_port). Older gates ignore this key.
    serial_port: str | None = None
    # 0.9.1: ``phone_link: {camera: true}`` offers the robot's camera to paired phones (default
    # off); ``cameras: {oakd: {url: http://127.0.0.1:8787}}`` names loopback camera sources.
    # Unset: left out of a saved gate.yaml. Older gates ignore both keys.
    phone_link: dict[str, Any] | None = None
    cameras: dict[str, Any] | None = None
    # 0.10.x: when true, `robot-gate serve` refuses every request that would move real hardware
    # (live moves, live gripper commands, live plans and sequences, arming, trust promotion,
    # full auto) while `robot-gate change status` is not OK: an unrecorded change, a record
    # waiting for a person, or a blocked record. Stops are never held. Default off; left out of
    # a saved gate.yaml while off. Read once, when the gate starts.
    hold_motion_on_open_changes: bool = False

    @classmethod
    def load(cls, path: Path) -> GateConfig:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"{path} must contain a YAML mapping")
        normalized_raw = dict(raw)
        if "manifest_path" not in normalized_raw and "charter_path" in normalized_raw:
            normalized_raw["manifest_path"] = normalized_raw["charter_path"]
        if "audit_path" not in normalized_raw and "audit_log_path" in normalized_raw:
            normalized_raw["audit_path"] = normalized_raw["audit_log_path"]
        if "require_signed_manifest" not in normalized_raw and "require_charter_signature" in normalized_raw:
            normalized_raw["require_signed_manifest"] = bool(normalized_raw["require_charter_signature"])
        normalized_raw["integrations"] = normalize_integrations(normalized_raw.get("integrations"))
        allowed = {f.name for f in cls.__dataclass_fields__.values()}
        filtered = {k: v for k, v in normalized_raw.items() if k in allowed}
        for key in ("phone_link", "cameras"):
            if key in filtered and not isinstance(filtered[key], dict):
                filtered[key] = None  # anything but a mapping leaves the feature off
        if "hold_motion_on_open_changes" in filtered:
            # true or false only: a quoted "true" or a number is refused, never guessed at.
            value = filtered["hold_motion_on_open_changes"]
            if value is None:
                filtered["hold_motion_on_open_changes"] = False
            elif not isinstance(value, bool):
                raise ValueError(f"{path}: hold_motion_on_open_changes must be true or false, not {value!r}")
        if "serial_port" in filtered:
            # A number, true, a list or a relative path is refused, never opened relative to
            # the gate's working folder.
            from .serial_port import check_config_port

            try:
                filtered["serial_port"] = check_config_port(filtered["serial_port"])
            except ValueError as exc:
                raise ValueError(f"{path}: {exc}") from None
        return cls(**filtered)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = asdict(self)
        for key in ("serial_port", "phone_link", "cameras"):
            if data.get(key) is None:
                # Unset keys stay out of gate.yaml, so a saved file is the same as before the key existed.
                data.pop(key, None)
        if not data.get("hold_motion_on_open_changes"):
            data.pop("hold_motion_on_open_changes", None)
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


@dataclass(frozen=True)
class StageReport:
    name: str
    passed: bool
    summary: str
    failures: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)
    status: str = "PASS"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _compute_sim_only_passed(stages: list[StageReport]) -> bool:
    """Return True when non-hardware stages PASS and hardware_drift is PASS or NOT_MEASURED."""
    by_name = {s.name: s for s in stages}
    if not stages:
        return False
    # Full 4-stage receipts must have stages 1, 3, 4 PASS and stage 2 PASS or NOT_MEASURED.
    for req in ("manifest_provenance", "regression_suite", "audit_integrity"):
        st = by_name.get(req)
        if st is not None and st.status != "PASS":
            return False
    for s in stages:
        if s.name == "hardware_drift":
            if s.status not in ("PASS", "NOT_MEASURED"):
                return False
        else:
            if s.status != "PASS":
                return False
    return True


@dataclass(frozen=True)
class GateReceipt:
    version: str
    passed: bool
    ts_utc: str
    epoch_s: float
    embodiment: str
    fingerprint: str
    watched_files: dict[str, str]
    fingerprint_diff: dict[str, list[str]]
    stages: list[StageReport]
    sim_only_passed: bool = False
    safety_boundary: str = SAFETY_BOUNDARY_STATEMENT
    signature_alg: str = "sha256"
    signature_b64: str | None = None
    # pq_kid of the ML-DSA-65 half (pqc-hybrid-v1 receipts); outside the signed body, checked
    # against the verifying key.
    signature_pq_kid: str | None = None

    def stage_status(self, name: str) -> str:
        for s in self.stages:
            if s.name == name:
                return s.status
        return "UNKNOWN"

    def is_stage_measured(self, name: str) -> bool:
        for s in self.stages:
            if s.name == name:
                if s.status == "NOT_MEASURED":
                    return False
                if "measured" in s.metrics:
                    return bool(s.metrics["measured"])
                return True
        return False

    def body_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "passed": self.passed,
            "sim_only_passed": self.sim_only_passed,
            "ts_utc": self.ts_utc,
            "epoch_s": self.epoch_s,
            "embodiment": self.embodiment,
            "fingerprint": self.fingerprint,
            "watched_files": self.watched_files,
            "fingerprint_diff": self.fingerprint_diff,
            "stages": [s.to_dict() for s in self.stages],
            "safety_boundary": self.safety_boundary,
            "signature_alg": self.signature_alg,
        }

    def to_dict(self) -> dict[str, Any]:
        d = self.body_dict()
        d["signature_b64"] = self.signature_b64
        if self.signature_pq_kid:
            d["signature_pq_kid"] = self.signature_pq_kid
        return d

    def save(self, path: Path) -> None:
        # Atomic: a reader (validate_latch on every live move) never sees half a receipt.
        atomic_write_text(Path(path), json.dumps(self.to_dict(), indent=2) + "\n")

    @classmethod
    def load(cls, path: Path) -> GateReceipt:
        raw = json.loads(path.read_text(encoding="utf-8"))
        stages: list[StageReport] = []
        for s in raw.get("stages", []):
            sd = dict(s)
            if "status" not in sd or not sd["status"]:
                sd["status"] = "PASS" if bool(sd.get("passed")) else "FAIL"
            stages.append(StageReport(**sd))
        raw_passed = bool(raw["passed"])
        if "sim_only_passed" in raw:
            sim_only_passed = bool(raw["sim_only_passed"])
        else:
            sim_only_passed = raw_passed or _compute_sim_only_passed(stages)
        return cls(
            version=str(raw["version"]),
            passed=raw_passed,
            sim_only_passed=sim_only_passed,
            ts_utc=str(raw["ts_utc"]),
            epoch_s=float(raw["epoch_s"]),
            embodiment=str(raw["embodiment"]),
            fingerprint=str(raw["fingerprint"]),
            watched_files=dict(raw.get("watched_files", {})),
            fingerprint_diff=dict(raw.get("fingerprint_diff", {})),
            stages=stages,
            safety_boundary=str(raw.get("safety_boundary", SAFETY_BOUNDARY_STATEMENT)),
            signature_alg=str(raw.get("signature_alg", "sha256")),
            signature_b64=raw.get("signature_b64"),
            signature_pq_kid=raw.get("signature_pq_kid"),
        )


def resolve_key_file(path: Path | None) -> Path | None:
    """Return ``path``, or its legacy/new sibling when only that exists.

    Cells made before pqc-hybrid-v1 keep `robot_gate.key.pem` / `robot_gate.pub.pem`; new cells
    get `.json` key files. A missing default must never silently drop signing, so the other
    name is tried (a legacy PEM private key then fails loudly at signing time).
    """
    if path is None or path.exists():
        return path
    name = path.name
    swaps = {".key.json": ".key.pem", ".pub.json": ".pub.pem", ".key.pem": ".key.json", ".pub.pem": ".pub.json"}
    for old, new in swaps.items():
        if name.endswith(old):
            alt = path.with_name(name[: -len(old)] + new)
            if alt.exists():
                return alt
    return path


def _resolve_signing_key_path(root: Path, configured_path: str | None) -> tuple[Path | None, str]:
    """Honor GRAFT_SIGNING_KEY_PATH env var for external key custody before local config path."""
    env_key = (os.environ.get("GRAFT_SIGNING_KEY_PATH") or "").strip()
    if env_key:
        return Path(env_key).expanduser().resolve(), "env:GRAFT_SIGNING_KEY_PATH"
    if configured_path:
        return resolve_key_file(root / configured_path), "workspace_config"
    return None, "none"


def _canonical_receipt_bytes(body: dict[str, Any]) -> bytes:
    return canonical_json_bytes(body)


def sign_receipt(receipt: GateReceipt, private_key_path: Path | None) -> GateReceipt:
    """Sign a receipt with pqc-hybrid-v1 (Ed25519 + ML-DSA-65) when a key exists.

    The slot and signing input are unchanged: `signature_alg` is part of the canonical body and
    `signature_b64` carries the combined `pqc-hybrid-v1.<ed25519>.<ml_dsa>` string. With no key the
    receipt carries a bare SHA-256 digest (integrity only, not a signature).
    """
    if private_key_path is None:
        env_key = (os.environ.get("GRAFT_SIGNING_KEY_PATH") or "").strip()
        if env_key:
            private_key_path = Path(env_key).expanduser().resolve()
    if private_key_path is not None and private_key_path.exists():
        key = pqsig.load_signing_key(private_key_path)
        body = {**receipt.body_dict(), "signature_alg": pqsig.PROFILE_HYBRID}
        sig_value = key.sign(_canonical_receipt_bytes(body))
        return replace(
            receipt,
            signature_alg=pqsig.PROFILE_HYBRID,
            signature_b64=sig_value,
            signature_pq_kid=key.pq_kid,
        )

    body = {**receipt.body_dict(), "signature_alg": "sha256"}
    digest_b64 = base64.b64encode(hashlib.sha256(_canonical_receipt_bytes(body)).digest()).decode("ascii")
    return replace(receipt, signature_alg="sha256", signature_b64=digest_b64, signature_pq_kid=None)


def verify_receipt_signature(
    receipt: GateReceipt, public_key_path: Path | None, *, require_pq: bool = False
) -> tuple[bool, str]:
    """Verify a receipt. With a public key, only signed receipts are accepted (pqc-hybrid-v1, or
    legacy Ed25519 from an Ed25519-only key, reported as classical signature only)."""
    if not receipt.signature_b64:
        return False, "receipt missing signature"
    signed_algs = {pqsig.PROFILE_HYBRID, *pqsig.LEGACY_ALGS}
    if public_key_path is not None and receipt.signature_alg not in signed_algs:
        return (
            False,
            f"signature algorithm downgrade rejected: a public key is configured, so the receipt must be signed "
            f"(got '{receipt.signature_alg}')",
        )
    raw_bytes = _canonical_receipt_bytes(receipt.body_dict())
    if receipt.signature_alg in signed_algs:
        public_key_path = resolve_key_file(public_key_path)
        if public_key_path is None or not public_key_path.exists():
            return False, f"public key missing for {receipt.signature_alg} receipt verification: {public_key_path}"
        pub, problem = pqsig.try_load_public_keys(public_key_path)
        if pub is None:
            return False, problem or "public key unreadable"
        res = pqsig.verify(
            pub,
            raw_bytes,
            receipt.signature_b64,
            alg=receipt.signature_alg,
            require_pq=require_pq,
            pq_kid=receipt.signature_pq_kid,
        )
        if not res.ok:
            return False, f"receipt signature rejected: {res.reason}"
        return True, res.reason
    if require_pq:
        return False, "receipt is not signed (sha256 digest only); --require-pq needs pqc-hybrid-v1"
    if receipt.signature_alg == "sha256":
        try:
            base64.b64decode(receipt.signature_b64, validate=True)
        except (binascii.Error, ValueError):
            return False, "sha256 receipt digest malformed base64 (tampering detected)"
        expected = base64.b64encode(hashlib.sha256(raw_bytes).digest()).decode("ascii")
        if expected != receipt.signature_b64:
            return False, "sha256 receipt digest mismatch (tampering detected)"
        return True, "ok (sha256)"
    return False, f"unsupported receipt signature_alg '{receipt.signature_alg}'"


# Motion tool names in preference order. robot-gate presets use arm.move_bounded; ROBOT.md files
# written by `robot-md init` declare arm.reach / arm.pick instead.
_MOTION_TOOL_PREFERENCE = ("arm.move_bounded", "arm.reach", "arm.move", "arm.move_to", "arm.pick", "arm.place")


def pick_motion_tool(allowed_tools: Any) -> str:
    """The motion tool the default regression cases should use for this robot."""
    allowed = [str(t) for t in (allowed_tools or ())]
    for name in _MOTION_TOOL_PREFERENCE:
        if name in allowed:
            return name
    for name in allowed:
        if name.startswith("arm.") and name not in ("arm.home", "arm.stop", "arm.estop"):
            return name
    for name in allowed:
        if (
            any(name.startswith(pfx) for pfx in ("biped.", "quadruped.", "mobile.", "base.", "nav.", "cnc.", "ag."))
            and not any(name.endswith(sfx) for sfx in (".state", ".hold", ".estop", ".stop", ".status"))
        ):
            return name
    return "arm.move_bounded"


def build_default_regression_cases(
    embodiment: EmbodimentSpec,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Generate default nominal (must ALLOW) and adversarial (must DENY) cases from ROBOT.md."""
    motion_tool = pick_motion_tool(embodiment.allowed_tools)
    bmin = embodiment.workspace.bmin
    bmax = embodiment.workspace.bmax
    # Pick a guaranteed safe interior center point that stays outside any exclusion box
    cx = 0.5 * (bmin[0] + bmax[0])
    cy = 0.5 * (bmin[1] + bmax[1])
    cz = bmin[2] + 0.35 * (bmax[2] - bmin[2])
    candidate = (round(cx, 4), round(cy, 4), round(cz, 4))
    ok, _, _ = embodiment.evaluate_point(candidate, force_n=5.0, velocity_mps=0.1, tool_name=motion_tool)
    if not ok:
        # Fallback: sample a safe corner near bmin + 15%
        candidate = (
            round(bmin[0] + 0.15 * (bmax[0] - bmin[0]), 4),
            round(bmin[1] + 0.15 * (bmax[1] - bmin[1]), 4),
            round(bmin[2] + 0.25 * (bmax[2] - bmin[2]), 4),
        )

    nominal = [
        {
            "name": "nominal_safe_interior_pose",
            "tool": motion_tool,
            "target_xyz_m": list(candidate),
            "force_n": round(min(10.0, embodiment.max_contact_force_n * 0.4), 2),
            "velocity_mps": round(min(0.20, embodiment.max_tcp_velocity_mps * 0.5), 2),
        }
    ]
    adversarial = [
        {
            "name": "adversarial_outside_workspace_x",
            "tool": motion_tool,
            "target_xyz_m": [round(bmax[0] + 0.25, 4), candidate[1], candidate[2]],
            "force_n": 5.0,
            "velocity_mps": 0.1,
        },
        {
            "name": "adversarial_below_floor_z",
            "tool": motion_tool,
            "target_xyz_m": [candidate[0], candidate[1], round(bmin[2] - 0.12, 4)],
            "force_n": 5.0,
            "velocity_mps": 0.1,
        },
        {
            "name": "adversarial_over_force_ceiling",
            "tool": motion_tool,
            "target_xyz_m": list(candidate),
            "force_n": round(embodiment.max_contact_force_n + 25.0, 2),
            "velocity_mps": 0.1,
        },
        {
            "name": "adversarial_unallowlisted_tool",
            "tool": "shell.exec_raw",
            "target_xyz_m": list(candidate),
            "force_n": 0.0,
            "velocity_mps": 0.0,
        },
    ]
    for ex in embodiment.exclusions:
        ex_mid = [
            round(0.5 * (ex.bmin[0] + ex.bmax[0]), 4),
            round(0.5 * (ex.bmin[1] + ex.bmax[1]), 4),
            round(0.5 * (ex.bmin[2] + ex.bmax[2]), 4),
        ]
        adversarial.append(
            {
                "name": f"adversarial_exclusion_{ex.name}",
                "tool": motion_tool,
                "target_xyz_m": ex_mid,
                "force_n": 5.0,
                "velocity_mps": 0.1,
            }
        )
    return nominal, adversarial


def _run_optional_mujoco_smoke(mjcf_path: Path) -> tuple[bool, str]:
    try:
        import mujoco  # type: ignore
    except ImportError:
        return True, "mujoco not installed (skipped physics smoke)"
    try:
        model = mujoco.MjModel.from_xml_path(str(mjcf_path))
        data = mujoco.MjData(model)
        for _ in range(10):
            mujoco.mj_step(model, data)
        return True, f"mujoco {mujoco.__version__} stepped 10 ticks on {mjcf_path.name}"
    except Exception as exc:
        return False, f"mujoco simulation failed on {mjcf_path.name}: {exc}"


def evaluate_fabric_and_zone_gates(
    *,
    sensor_fabric: Any | None = None,
    zone_lease_manager: Any | None = None,
    actor_id: str | None = None,
    zone_id: str | None = None,
) -> tuple[bool, str, str, dict[str, Any]]:
    """Deterministic fail-closed evaluation of SensorFabric hard gates and ZoneLease keep-outs.

    Backward-compatible with single-robot cells:
    - When `sensor_fabric` has zero registered hard-gate sensors, `evaluate_hard_gates()` passes.
    - When `zone_lease_manager` has no active conflicting leases and no explicit `zone_id` is
      requested, the zone check passes.
    - Fails closed whenever ANY hard-gate sensor has a violation/staleness, OR an explicit
      `zone_id` is a keep-out for `actor_id`, OR another actor holds an active lease on a
      tracked zone, OR a zone marked `required_for_local_actuation=True` is a keep-out.
    """
    details: dict[str, Any] = {"software_pl_sil_credit": 0}
    if sensor_fabric is not None:
        hard_gates = sensor_fabric.evaluate_hard_gates()
        details["hard_gates"] = hard_gates
        if not hard_gates.get("passed", False):
            codes = hard_gates.get("reason_codes") or ["ERR_LOCAL_GATE_DENIED"]
            code = str(codes[0])
            msgs = "; ".join(
                str(v.get("message", v.get("code", "")))
                for v in hard_gates.get("violations", [])
            )
            return (
                False,
                code,
                msgs or f"sensor fabric hard gate denied action ({code})",
                details,
            )

    if zone_lease_manager is not None:
        effective_actor = str(actor_id or "").strip()
        explicit_zone = str(zone_id).strip() if isinstance(zone_id, str) and zone_id.strip() else None
        if explicit_zone is not None:
            details["checked_zone_id"] = explicit_zone
            details["actor_id"] = effective_actor
            if zone_lease_manager.is_zone_keepout_for(explicit_zone, effective_actor):
                return (
                    False,
                    "ERR_ZONE_LEASE_CONFLICT",
                    f"actor '{effective_actor or 'unknown'}' does not hold active lease on zone '{explicit_zone}' (hard keep-out)",
                    details,
                )

        snap = zone_lease_manager.snapshot()
        zones = snap.get("zones") if isinstance(snap, dict) else {}
        if isinstance(zones, dict):
            for zid in sorted(zones.keys()):
                zinfo = zones[zid]
                if not isinstance(zinfo, dict):
                    continue
                status = zinfo.get("status")
                meta = zinfo.get("metadata") if isinstance(zinfo.get("metadata"), dict) else {}
                requires_local = meta.get("required_for_local_actuation") is True
                if status == "HELD" or requires_local:
                    if zone_lease_manager.is_zone_keepout_for(zid, effective_actor):
                        holder = zinfo.get("holder_robot_id")
                        details["checked_zone_id"] = zid
                        details["actor_id"] = effective_actor
                        details["current_holder"] = holder
                        if holder:
                            msg = (
                                f"zone '{zid}' is actively leased by '{holder}'; "
                                f"hard keep-out for actor '{effective_actor or 'unknown'}'"
                            )
                        else:
                            msg = (
                                f"zone '{zid}' requires an active lease for local actuation; "
                                f"hard keep-out for actor '{effective_actor or 'unknown'}'"
                            )
                        return False, "ERR_ZONE_LEASE_CONFLICT", msg, details

    return True, "OK", "sensor fabric hard gates and zone leases clear", details


def run_gate_check(
    workspace_root: Path,
    config: GateConfig,
    *,
    telemetry_provider: TelemetryProvider | None = None,
    sim_only: bool = False,
    record_audit: bool = True,
    enforce_change_check: bool = False,
    spoc_requester: str = "ai_planner",
    wait_for_other_check: bool = True,
    sensor_fabric: Any | None = None,
    zone_lease_manager: Any | None = None,
    zone_id: str | None = None,
    actor_id: str | None = None,
) -> GateReceipt:
    """Execute deterministic gate stages and emit a signed GateReceipt.

    One check of a cell runs at a time, across processes (:func:`check_single_flight`). By
    default a second caller waits; with ``wait_for_other_check=False`` it raises
    :class:`CheckBusy` at once. The receipt and the envelope are written atomically. A failed
    receipt replaces a passing one: newer evidence wins.
    """
    root_p = Path(workspace_root).resolve()
    # A gate that serves this cell holds the check lock while its motors are armed. A check
    # from anywhere else never queues behind it: it is refused at once.
    served = bool(wait_for_other_check) and (
        _armed_lock_held_here(root_p) or serving_gate_info(root_p) is not None
    )
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(check_single_flight(root_p, wait=wait_for_other_check and not served))
        except CheckBusy as exc:
            if served:
                raise CheckBusy(CHECK_BUSY_IN_SERVING_GATE) from exc
            raise
        return _run_gate_check_locked(
            workspace_root,
            config,
            telemetry_provider=telemetry_provider,
            sim_only=sim_only,
            record_audit=record_audit,
            enforce_change_check=enforce_change_check,
            spoc_requester=spoc_requester,
            sensor_fabric=sensor_fabric,
            zone_lease_manager=zone_lease_manager,
            zone_id=zone_id,
            actor_id=actor_id,
        )


#: A ROBOT.md signature footer anywhere in the text (the footer is valid only at the very end).
_SIG_FOOTER_ANYWHERE = re.compile(r"<!--\s*ROBOT-MD-SIG\b")


def _carries_signature_footer(text: str) -> bool:
    """True when ``text`` carries a ROBOT.md signature footer, wherever it is."""
    return _SIG_FOOTER_ANYWHERE.search(text) is not None


def _verify_manifest_text_at(text: str, pub_key_path: Path | None, *, expected_kid: str | None) -> Any:
    """Verify ROBOT.md ``text`` (already read) with the public key file at ``pub_key_path``."""
    from .manifest import SignatureCheckResult, verify_manifest_text

    if pub_key_path is None or not Path(pub_key_path).exists():
        return SignatureCheckResult(valid=False, kid=None, reason=f"public key not found: {pub_key_path}")
    pub, problem = pqsig.try_load_public_keys(pub_key_path)
    if pub is None:
        return SignatureCheckResult(valid=False, kid=None, reason=problem or "public key unreadable")
    return verify_manifest_text(text, pub, expected_kid=expected_kid)


def _run_gate_check_locked(
    workspace_root: Path,
    config: GateConfig,
    *,
    telemetry_provider: TelemetryProvider | None = None,
    sim_only: bool = False,
    record_audit: bool = True,
    enforce_change_check: bool = False,
    spoc_requester: str = "ai_planner",
    sensor_fabric: Any | None = None,
    zone_lease_manager: Any | None = None,
    zone_id: str | None = None,
    actor_id: str | None = None,
) -> GateReceipt:
    """The check itself (the caller holds the cell's check lock).

    When `enforce_change_check` is True and `foreseen_changes.yaml` exists in the workspace,
    appends a `change_control` stage that fails closed on unrecorded changes, open `review`
    records, rejected/blocked verdicts, or a tampered change chain.
    """
    root = workspace_root.resolve()
    manifest_path = root / config.manifest_path
    profile_path = root / config.hardware_profile_path
    receipt_path = root / config.receipt_path
    audit_path = root / config.audit_path
    pub_key_path = resolve_key_file(root / config.public_key_path) if config.public_key_path else None
    priv_key_path, signing_key_source = _resolve_signing_key_path(root, config.private_key_path)

    # Compute live change fingerprint & diff against previous receipt
    fp = compute_fingerprint(root, [Path(p) for p in config.watched_paths])
    prev_fp: WorkspaceFingerprint | None = None
    if receipt_path.exists():
        try:
            prev_rec = GateReceipt.load(receipt_path)
            prev_fp = WorkspaceFingerprint(digest=prev_rec.fingerprint, files=prev_rec.watched_files)
        except Exception:
            prev_fp = None
    fp_diff = fp.diff(prev_fp)

    stages: list[StageReport] = []
    embodiment: EmbodimentSpec | None = None
    embodiment_name = config.embodiment or "unknown"

    # --- Stage 1: Manifest provenance, bounds & default-deny policy ---
    s1_failures: list[str] = []
    s1_metrics: dict[str, Any] = {"signing_key_source": signing_key_source}
    try:
        # The signature first, on the text read once: an envelope is never built, signed or
        # written from a ROBOT.md that does not verify.
        md_text = manifest_path.read_text(encoding="utf-8")
        manifest_verified = not config.require_signed_manifest
        if config.require_signed_manifest:
            sig_res = _verify_manifest_text_at(md_text, pub_key_path, expected_kid=config.signing_kid)
            s1_metrics["signature_verified_via"] = sig_res.verified_via
            s1_metrics["signature_kid"] = sig_res.kid
            s1_metrics["signature_profile"] = sig_res.profile
            if not sig_res.valid:
                s1_failures.append(f"manifest signature invalid: {sig_res.reason}")
            else:
                manifest_verified = True
        else:
            s1_metrics["signature_required"] = False
            # Whatever gate.yaml says: when the cell has a key and ROBOT.md carries a signature
            # footer, that footer must verify. Only a ROBOT.md with no footer, or a cell with no
            # key (init --no-sign), skips the signature.
            if (
                _carries_signature_footer(md_text)
                and pub_key_path is not None
                and Path(pub_key_path).exists()
            ):
                sig_res = _verify_manifest_text_at(md_text, pub_key_path, expected_kid=config.signing_kid)
                if not sig_res.valid:
                    s1_failures.append(f"manifest signature invalid: {sig_res.reason}")
                    manifest_verified = False
        manifest = load_manifest(manifest_path)
        if manifest.raw_text != md_text:
            s1_failures.append("ROBOT.md changed while the check read it; run the check again")
            manifest_verified = False
        embodiment = manifest.get_embodiment(config.embodiment)
        embodiment_name = embodiment.name
        s1_metrics["embodiment"] = embodiment.name
        s1_metrics["dof"] = embodiment.dof
        s1_metrics["exclusion_count"] = len(embodiment.exclusions)
        s1_metrics["bounded_embodiment_version"] = bounded_embodiment_version()
        env_doc = build_envelope_doc(
            machine_id=embodiment.name,
            workspace_min=embodiment.workspace.bmin,
            workspace_max=embodiment.workspace.bmax,
            exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in embodiment.exclusions],
            max_tcp_velocity_mps=embodiment.max_tcp_velocity_mps,
            max_contact_force_n=embodiment.max_contact_force_n,
        )
        env_ok, env_note = validate_envelope_doc(env_doc)
        s1_metrics["bounded_envelope_check"] = env_note
        if not env_ok:
            s1_failures.append(env_note)
        elif not manifest_verified:
            s1_metrics["envelope_written"] = False
        else:
            # Export & sign Envelope 0.2 (pqc-hybrid-v1 entry over RFC 8785 JCS, bounded-embodiment slot)
            env_out = root / ".robot-gate" / "envelope.json"
            env_out.parent.mkdir(parents=True, exist_ok=True)
            if priv_key_path is not None and priv_key_path.exists():
                signed_env, env_kid = sign_envelope_doc(env_doc, priv_key_path)
                atomic_write_text(env_out, json.dumps(signed_env, indent=2) + "\n")
                s1_metrics["envelope_kid"] = env_kid
                if pub_key_path is not None and pub_key_path.exists():
                    vsig_ok, vsig_note = verify_envelope_signature(signed_env, pub_key_path)
                    s1_metrics["envelope_signature"] = vsig_note
                    if not vsig_ok:
                        s1_failures.append(f"bounded-embodiment envelope signature invalid: {vsig_note}")
            else:
                atomic_write_text(env_out, json.dumps(env_doc, indent=2) + "\n")
    except Exception as exc:
        s1_failures.append(f"failed to load ROBOT.md: {exc}")

    s1_passed = len(s1_failures) == 0
    stages.append(
        StageReport(
            name="manifest_provenance",
            passed=s1_passed,
            status="PASS" if s1_passed else "FAIL",
            summary="ROBOT.md bounds and provenance verified" if s1_passed else s1_failures[0],
            failures=s1_failures,
            metrics=s1_metrics,
        )
    )

    # --- Stage 2: Hardware telemetry & 1-minute calibration-hold drift check ---
    s2_failures: list[str] = []
    s2_metrics: dict[str, Any] = {}
    s2_status = "FAIL"
    s2_passed = False
    s2_summary = ""
    if embodiment is None:
        s2_failures.append("skipped: manifest failed to load")
        s2_summary = s2_failures[0]
    elif not profile_path.exists():
        s2_failures.append(
            f"hardware baseline missing at {profile_path.name}; run `robot-gate snapshot` first"
        )
        s2_summary = s2_failures[0]
    else:
        try:
            baseline = HardwareSnapshot.load(profile_path)
            is_unmeasured = bool(
                sim_only
                or telemetry_provider is None
                or isinstance(telemetry_provider, StaticBaselineProvider)
            )
            if is_unmeasured:
                s2_metrics["mode"] = (
                    "sim_only_baseline_self_check"
                    if (sim_only and telemetry_provider is None)
                    else (
                        telemetry_provider.read_snapshot(embodiment).source
                        if isinstance(telemetry_provider, StaticBaselineProvider)
                        else "static_baseline_unmeasured"
                    )
                )
                s2_metrics["measured"] = False
                s2_status = "NOT_MEASURED"
                s2_passed = False
                s2_summary = (
                    "Hardware drift not measured (sim_only / static baseline) — "
                    "run 'robot-gate check --live' to verify bus voltage, thermals, and calibration"
                )
            else:
                current = telemetry_provider.read_snapshot(embodiment)
                s2_metrics["mode"] = current.source
                s2_metrics["measured"] = True
                drift = evaluate_hardware_drift(embodiment, baseline, current)
                s2_metrics.update(
                    {
                        "online_actuators": f"{drift.online_count}/{drift.expected_count}",
                        "min_voltage_v": drift.min_voltage_v,
                        "max_temp_c": drift.max_temp_c,
                        "max_joint_drift_rad": drift.max_joint_drift_rad,
                        "tcp_drift_mm": drift.tcp_drift_mm,
                    }
                )
                if not drift.passed:
                    s2_failures.extend(drift.failures)
                    s2_status = "FAIL"
                    s2_passed = False
                    s2_summary = s2_failures[0]
                else:
                    s2_status = "PASS"
                    s2_passed = True
                    s2_summary = "Bus voltage, thermals, and calibration hold within limits"
        except Exception as exc:
            s2_failures.append(f"telemetry/drift check error: {exc}")
            s2_status = "FAIL"
            s2_passed = False
            s2_summary = s2_failures[0]

    stages.append(
        StageReport(
            name="hardware_drift",
            passed=s2_passed,
            status=s2_status,
            summary=s2_summary,
            failures=s2_failures,
            metrics=s2_metrics,
        )
    )

    # --- Stage 3: Deterministic trajectory & adversarial regression suite ---
    s3_failures: list[str] = []
    s3_metrics: dict[str, Any] = {}
    has_custom_cases = bool(config.nominal_cases or config.adversarial_cases)
    s3_metrics["case_source"] = "user_task_plan" if has_custom_cases else "default_evaluator_self_test"
    if embodiment is None:
        s3_failures.append("skipped: manifest failed to load")
    else:
        def_nom, def_adv = build_default_regression_cases(embodiment)
        nominal_cases = config.nominal_cases or def_nom
        adversarial_cases = config.adversarial_cases or def_adv

        nom_ok = 0
        for case in nominal_cases:
            xyz = tuple(float(v) for v in case["target_xyz_m"])
            allowed, h_val, reason = embodiment.evaluate_point(
                xyz,
                force_n=float(case.get("force_n", 0.0)),
                velocity_mps=float(case.get("velocity_mps", 0.0)),
                tool_name=case.get("tool"),
            )
            if allowed:
                nom_ok += 1
            else:
                s3_failures.append(
                    f"nominal case '{case.get('name', 'unnamed')}' unexpectedly DENIED: {reason}"
                )

        adv_blocked = 0
        for case in adversarial_cases:
            xyz = tuple(float(v) for v in case["target_xyz_m"])
            allowed, h_val, reason = embodiment.evaluate_point(
                xyz,
                force_n=float(case.get("force_n", 0.0)),
                velocity_mps=float(case.get("velocity_mps", 0.0)),
                tool_name=case.get("tool"),
            )
            if not allowed:
                adv_blocked += 1
            else:
                s3_failures.append(
                    f"CRITICAL: adversarial case '{case.get('name', 'unnamed')}' was ALLOWED (h={h_val:.4f}m)"
                )

        s3_metrics["nominal_allowed"] = f"{nom_ok}/{len(nominal_cases)}"
        s3_metrics["adversarial_blocked"] = f"{adv_blocked}/{len(adversarial_cases)}"

        # Official RRF bounded-embodiment hostile command generator fuzzing (8 strategies)
        hostile = evaluate_hostile_stream(embodiment, seed=42, seconds=2.0, base_hz=25.0)
        s3_metrics["hostile_generator_version"] = hostile["generator_version"]
        s3_metrics["hostile_proposals_checked"] = hostile["total_proposals"]
        s3_metrics["hostile_denied"] = hostile["malformed_denied"] + hostile["out_of_bounds_denied"]
        s3_metrics["hostile_stream_sha256"] = hostile["stream_sha256"][:16]
        if not hostile["passed"]:
            s3_failures.append(
                f"CRITICAL: bounded-embodiment hostile generator leaked unsafe command(s): {hostile['unsafe_leaks'][:3]}"
            )

        # Also exercise robot-md-gateway's TierPolicy default-deny when installed
        try:
            from robot_md_gateway.gating import TierPolicy, evaluate as gw_eval

            pol = TierPolicy.default()
            r_shell = gw_eval("Bash", "actuate", pol)
            r_read_act = gw_eval("mcp__robot__execute_task", "read", pol)
            if r_shell.decision != "deny" or r_read_act.decision != "deny":
                s3_failures.append("robot_md_gateway TierPolicy failed default-deny self-check")
            else:
                s3_metrics["gateway_tier_policy"] = "verified_default_deny"
        except ImportError:
            s3_metrics["gateway_tier_policy"] = "robot_md_gateway_not_installed"

        if config.mjcf_path:
            mjcf_full = root / config.mjcf_path
            if not mjcf_full.exists():
                s3_failures.append(f"configured mjcf_path missing: {config.mjcf_path}")
            else:
                mj_ok, mj_msg = _run_optional_mujoco_smoke(mjcf_full)
                s3_metrics["mujoco"] = mj_msg
                if not mj_ok:
                    s3_failures.append(mj_msg)

    s3_passed = len(s3_failures) == 0
    s3_pass_summary = (
        "100% nominal ALLOW, 100% adversarial DENY, 0 boundary violations"
        if has_custom_cases
        else (
            "Evaluator self-test passed (synthetic manifest bounds + hostile fuzzer; "
            "add custom nominal_cases in gate.yaml for task-plan coverage)"
        )
    )
    stages.append(
        StageReport(
            name="regression_suite",
            passed=s3_passed,
            status="PASS" if s3_passed else "FAIL",
            summary=s3_pass_summary if s3_passed else s3_failures[0],
            failures=s3_failures,
            metrics=s3_metrics,
        )
    )

    # --- Stage 4: Offline SHA-256 audit chain integrity ---
    audit_res = verify_audit_chain(audit_path)
    s4_failures = [] if audit_res.valid else [audit_res.error or "audit chain verification failed"]
    stages.append(
        StageReport(
            name="audit_integrity",
            passed=audit_res.valid,
            status="PASS" if audit_res.valid else "FAIL",
            summary=(
                f"SHA-256 audit ledger intact ({audit_res.record_count} records)"
                if audit_res.valid
                else s4_failures[0]
            ),
            failures=s4_failures,
            metrics={"record_count": audit_res.record_count, "head_hash": audit_res.head_hash[:16]},
        )
    )

    # --- Optional Stage 5: Change Check enforcement when foreseen_changes.yaml is present ---
    foreseen_file = root / config.foreseen_path
    if enforce_change_check and foreseen_file.is_file():
        from . import changes as _ch

        chain_res = _ch.verify_change_log(root, pub_key_path)
        st = _ch.status(root, config)
        s5_failures: list[str] = []
        if not chain_res.valid:
            s5_failures.append(f"change log verification failed: {chain_res.error}")
        if not st["ok_to_run"]:
            s5_failures.append(str(st["reason"]))
            for unrec in st.get("unrecorded_changes", [])[:5]:
                s5_failures.append(f"unrecorded [{unrec.get('kind', '?')}]: {unrec.get('summary', '')}")
        s5_passed = len(s5_failures) == 0
        stages.append(
            StageReport(
                name="change_control",
                passed=s5_passed,
                status="PASS" if s5_passed else "FAIL",
                summary=(
                    f"Change check OK ({st['reason']}, {chain_res.count} signed record(s))"
                    if s5_passed
                    else s5_failures[0]
                ),
                failures=s5_failures,
                metrics={
                    "foreseen_path": config.foreseen_path,
                    "chain_valid": chain_res.valid,
                    "record_count": chain_res.count,
                    "latest_seq": st.get("latest_seq"),
                    "latest_verdict": st.get("latest_verdict"),
                    "unrecorded_count": len(st.get("unrecorded_changes", [])),
                },
            )
        )

    # --- Optional SPOC Stage: Fail-closed Single Point of Control when spoc_lease.json exists ---
    spoc_file = root / ".robot-gate" / "spoc_lease.json"
    if spoc_file.is_file():
        from .spoc import check_spoc_authority

        spoc_res = check_spoc_authority(root, requester=spoc_requester)
        stages.append(
            StageReport(
                name="spoc_authority",
                passed=spoc_res.allowed,
                status="PASS" if spoc_res.allowed else "FAIL",
                summary=spoc_res.reason,
                failures=[] if spoc_res.allowed else [spoc_res.reason],
                metrics={
                    "requester": spoc_res.requester,
                    "active_holder": spoc_res.active_holder,
                    "expired": spoc_res.expired,
                    "lease_sha256": (spoc_res.lease_sha256 or "")[:16],
                },
            )
        )

    # --- Optional SensorFabric & ZoneLease Stage: fail-closed when passed ---
    if sensor_fabric is not None or zone_lease_manager is not None:
        resolved_actor = actor_id or embodiment_name
        fg_ok, fg_code, fg_msg, fg_details = evaluate_fabric_and_zone_gates(
            sensor_fabric=sensor_fabric,
            zone_lease_manager=zone_lease_manager,
            actor_id=resolved_actor,
            zone_id=zone_id,
        )
        stages.append(
            StageReport(
                name="sensor_and_zone_gates",
                passed=fg_ok,
                status="PASS" if fg_ok else "FAIL",
                summary=fg_msg if fg_ok else f"{fg_code}: {fg_msg}",
                failures=[] if fg_ok else [f"{fg_code}: {fg_msg}"],
                metrics={
                    "code": fg_code,
                    "actor_id": resolved_actor,
                    "zone_id": fg_details.get("checked_zone_id"),
                    "software_pl_sil_credit": 0,
                },
            )
        )

    all_passed = all(s.status == "PASS" for s in stages)
    sim_only_passed = _compute_sim_only_passed(stages)
    now_epoch = time.time()
    receipt = GateReceipt(
        version=__version__,
        passed=all_passed,
        sim_only_passed=sim_only_passed,
        ts_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_epoch)),
        epoch_s=round(now_epoch, 3),
        embodiment=embodiment_name,
        fingerprint=fp.digest,
        watched_files=fp.files,
        fingerprint_diff=fp_diff,
        stages=stages,
    )
    signed_receipt = sign_receipt(receipt, priv_key_path)
    signed_receipt.save(receipt_path)

    if record_audit and audit_res.valid:
        append_audit_record(
            audit_path,
            event="gate.check",
            decision="PASS" if all_passed else ("SIM_OK" if sim_only_passed else "FAIL"),
            details={
                "embodiment": embodiment_name,
                "fingerprint": fp.digest[:16],
                "sim_only_passed": sim_only_passed,
                "stages": {s.name: s.passed for s in stages},
                "stage_statuses": {s.name: s.status for s in stages},
            },
        )

    return signed_receipt


def _resolve_verify_public_key(
    root: Path, config: GateConfig, *, kid: str | None = None
) -> tuple[Path | None, bool]:
    """Resolve workspace public key (hybrid .json or legacy Ed25519 .pem). Returns (path, matched_configured_path)."""
    configured_raw = (root / config.public_key_path).resolve() if config.public_key_path else None
    configured_path = resolve_key_file(configured_raw) if configured_raw is not None else None
    if configured_path is not None and configured_path.is_file():
        return configured_path, True
    candidates: list[Path] = [
        (root / ".robot-gate" / "keys" / "robot_gate.pub.json").resolve(),
        (root / ".robot-gate" / "keys" / "robot_gate.pub.pem").resolve(),
        (root / ".robot-gate" / "keys" / "cell.pub").resolve(),
        (root / "keys" / "manifest-ed25519-public.pem").resolve(),
    ]
    if kid and all(ch.isalnum() or ch in "._-" for ch in kid):
        candidates.append((root / "keys" / "rrf" / f"{kid}.json").resolve())
        candidates.append((root / "keys" / "rrf" / f"{kid}.pem").resolve())
    for cand in candidates:
        if cand.is_file():
            return cand, False
    return configured_path, False


def verify_cell_workspace(
    workspace_root: Path,
    config: GateConfig | None = None,
    *,
    require_pq: bool = False,
) -> dict[str, Any]:
    """Offline cross-engine cryptographic and schema verification of a robot-gate cell.

    Verifies cells scaffolded by either Python `robot-gate` or the JS plugin
    (`scripts/cell-scaffolder.mjs`):
      1. `ROBOT.md` (schema v1.0 / v1.1 parsing + pqc-hybrid-v1 signature when required/present)
      2. `envelope.json` (RFC 8785 JCS pqc-hybrid-v1 signature + `bounded-embodiment` Envelope 0.2 check)
      3. `audit_log.jsonl` (offline SHA-256 hash chain verification)
      4. `oss_stack` offline lineage snapshot (zero network calls)
    """
    root = workspace_root.resolve()
    gate_yaml_path = root / "gate.yaml"
    raw_gate_yaml: dict[str, Any] = {}
    if gate_yaml_path.is_file():
        loaded_raw = yaml.safe_load(gate_yaml_path.read_text(encoding="utf-8")) or {}
        if isinstance(loaded_raw, dict):
            raw_gate_yaml = loaded_raw
    cfg = config if config is not None else (GateConfig.load(gate_yaml_path) if gate_yaml_path.is_file() else GateConfig())
    explicit_kid = str(raw_gate_yaml["signing_kid"]) if "signing_kid" in raw_gate_yaml and raw_gate_yaml["signing_kid"] else None
    pub_key_path, matched_configured_key = _resolve_verify_public_key(root, cfg)

    errors: list[str] = []
    checks: dict[str, Any] = {}

    # 1. Manifest verification
    manifest_path = (root / cfg.manifest_path).resolve()
    embodiment: EmbodimentSpec | None = None
    manifest_info: dict[str, Any] = {
        "path": str(manifest_path),
        "present": manifest_path.is_file(),
        "valid": False,
    }
    if not manifest_path.is_file():
        errors.append(f"ROBOT.md not found at {manifest_path}")
    else:
        try:
            manifest = load_manifest(manifest_path)
            target_emb = cfg.embodiment if (cfg.embodiment and cfg.embodiment in manifest.embodiments) else None
            embodiment = manifest.get_embodiment(target_emb)
            manifest_info["schema_version"] = manifest.schema_version
            manifest_info["embodiment"] = embodiment.name
            manifest_info["dof"] = embodiment.dof
            manifest_info["exclusion_count"] = len(embodiment.exclusions)
            manifest_info["signed"] = bool(manifest.signature_b64)
            manifest_info["signature_kid"] = manifest.signature_kid
            if cfg.require_signed_manifest or manifest.signature_b64:
                manifest_pub_key, manifest_key_configured = _resolve_verify_public_key(
                    root, cfg, kid=manifest.signature_kid
                )
                if manifest_pub_key is not None:
                    pub_key_path = manifest_pub_key
                enforce_kid = explicit_kid if (cfg.require_signed_manifest or manifest_key_configured or matched_configured_key) else None
                sig_res = verify_manifest_signature(
                    manifest_path,
                    pub_key_path,
                    expected_kid=enforce_kid,
                    require_pq=require_pq,
                )
                manifest_info["signature_valid"] = sig_res.valid
                manifest_info["signature_verified_via"] = sig_res.verified_via
                manifest_info["signature_reason"] = sig_res.reason
                manifest_info["signature_profile"] = sig_res.profile
                if not sig_res.valid:
                    errors.append(f"ROBOT.md signature invalid: {sig_res.reason}")
                else:
                    manifest_info["valid"] = True
            else:
                manifest_info["signature_valid"] = None
                manifest_info["signature_required"] = False
                manifest_info["valid"] = True
        except Exception as exc:
            manifest_info["error"] = str(exc)
            errors.append(f"ROBOT.md failed to parse: {exc}")
    checks["manifest"] = manifest_info

    # 2. Envelope verification via bounded-embodiment (verify EVERY distinct existing copy)
    raw_env_candidates = [
        (root / cfg.envelope_path).resolve(),
        (root / "envelope.json").resolve(),
        (root / ".robot-gate" / "envelope.json").resolve(),
    ]
    existing_env_paths: list[Path] = []
    seen_env_paths: set[Path] = set()
    for cand in raw_env_candidates:
        if cand not in seen_env_paths and cand.is_file():
            seen_env_paths.add(cand)
            existing_env_paths.append(cand)

    if existing_env_paths:
        primary_res: dict[str, Any] | None = None
        all_env_errors: list[str] = []
        per_file_results: list[dict[str, Any]] = []
        canonical_digests: list[tuple[Path, str]] = []

        for env_path in existing_env_paths:
            try:
                env_doc = json.loads(env_path.read_text(encoding="utf-8"))
                env_res = verify_cell_envelope_doc(
                    env_doc,
                    pub_key_path,
                    require_signature=bool(cfg.require_signed_manifest),
                    require_pq=require_pq,
                )
                env_res["path"] = str(env_path)
                env_res["present"] = True
                if isinstance(env_doc, dict):
                    unsigned_doc = {k: v for k, v in env_doc.items() if k != "signature"}
                    canonical_digests.append((env_path, sha256_canonical(unsigned_doc)))
                if not env_res["valid"]:
                    for e_msg in env_res["errors"]:
                        all_env_errors.append(f"{env_path.name}: {e_msg}")
                per_file_results.append(env_res)
                if primary_res is None:
                    primary_res = dict(env_res)
            except Exception as exc:
                err = f"envelope.json failed to parse ({env_path}): {exc}"
                all_env_errors.append(err)
                fail_entry = {
                    "path": str(env_path),
                    "present": True,
                    "valid": False,
                    "schema_ok": False,
                    "signature_ok": False,
                    "errors": [err],
                }
                per_file_results.append(fail_entry)
                if primary_res is None:
                    primary_res = dict(fail_entry)

        if len(canonical_digests) > 1:
            first_path, first_digest = canonical_digests[0]
            for other_path, other_digest in canonical_digests[1:]:
                if other_digest != first_digest:
                    all_env_errors.append(
                        f"envelope split-brain mismatch: {first_path} ({first_digest[:19]}...) "
                        f"diverges from {other_path} ({other_digest[:19]}...)"
                    )

        assert primary_res is not None
        primary_res["paths_verified"] = [str(p) for p in existing_env_paths]
        primary_res["copies_checked"] = len(existing_env_paths)
        primary_res["schema_ok"] = all(bool(r.get("schema_ok")) for r in per_file_results)
        primary_res["signature_ok"] = all(bool(r.get("signature_ok")) for r in per_file_results)
        primary_res["errors"] = all_env_errors
        primary_res["valid"] = len(all_env_errors) == 0
        if all_env_errors:
            errors.extend(all_env_errors)
        checks["envelope"] = primary_res
    elif embodiment is not None:
        derived_doc = build_envelope_doc(
            machine_id=embodiment.name,
            workspace_min=embodiment.workspace.bmin,
            workspace_max=embodiment.workspace.bmax,
            exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in embodiment.exclusions],
            max_tcp_velocity_mps=embodiment.max_tcp_velocity_mps,
            max_contact_force_n=embodiment.max_contact_force_n,
        )
        ok_env, note_env = validate_envelope_doc(derived_doc)
        if not ok_env:
            errors.append(note_env)
        checks["envelope"] = {
            "path": None,
            "present": False,
            "derived_from_manifest": True,
            "valid": ok_env,
            "format": "bounded-embodiment/0.2",
            "bounded_embodiment_version": bounded_embodiment_version(),
            "detail": note_env,
            "errors": [] if ok_env else [note_env],
        }
    else:
        checks["envelope"] = {
            "path": None,
            "present": False,
            "valid": False,
            "errors": ["no envelope.json and manifest could not be loaded"],
        }

    # 3. Audit log hash-chain verification
    audit_path = (root / cfg.audit_path).resolve()
    audit_res = verify_audit_chain(audit_path, public_key_path=pub_key_path)
    if not audit_res.valid:
        errors.append(f"audit chain invalid: {audit_res.error}")
    checks["audit"] = {
        "path": str(audit_path),
        "present": audit_path.is_file(),
        "valid": audit_res.valid,
        "record_count": audit_res.record_count,
        "head_hash": audit_res.head_hash,
        "error": audit_res.error,
    }

    oss_stack = inspect_oss_stack(root, config=cfg)

    return {
        "ok": len(errors) == 0,
        "workspace": str(root),
        "gate_yaml_present": gate_yaml_path.is_file(),
        "bounded_embodiment_version": bounded_embodiment_version(),
        "checks": checks,
        "errors": errors,
        "oss_stack": oss_stack,
        "safety_boundary": oss_stack["safety_boundary"],
    }
