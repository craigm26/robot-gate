"""ROBOT.md manifest parsing, workspace/exclusion geometry, and provenance signing.

The signature footer is the one robot-md (`robot_md.manifest_sig`) writes and robot-md-gateway
(`robot_md_gateway.manifest_provenance`) verifies, byte for byte:

    <!-- ROBOT-MD-SIG v=3 kid=<kid> pq_kid=<8 hex> sig=pqc-hybrid-v1.<ed25519>.<ml_dsa> -->
    <!-- ROBOT-MD-SIG v=2 kid=<kid> sig=<base64> -->

v=3 is pqc-hybrid-v1: Ed25519 and ML-DSA-65 (FIPS 204) over the same bytes, both base64url
without padding; both must verify. v=2 is Ed25519 only (classical signature only); it is
rejected when the signer's key has an ML-DSA-65 half (no downgrade) or `require_pq` is set.
Both sign ``MANIFEST_SIG_CONTEXT`` + the body, where the body is the file content up to (not
including) the newline immediately before the footer. robot-gate always writes v=3.

The older unversioned footer (``ROBOT-MD-SIG kid=.. sig=..``, Ed25519 over the bare body, which
robot-gate wrote before) still verifies here as legacy, classical signature only, under the same
no-downgrade and `require_pq` rules. robot-md-gateway refuses it; re-sign to v=3.
"""

from __future__ import annotations

import base64
import contextlib
import math
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:  # POSIX: one writer of ROBOT.md at a time across processes
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms fall back to a process-local lock
    fcntl = None  # type: ignore[assignment]

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, microduck_facts, pqsig
from .bounded_bridge import (
    box_signed_distance_inside,
    build_envelope_doc,
    validate_envelope_doc,
)
from .mechanics import EndEffectorConfig, parse_end_effectors_block

#: Domain-separation prefix of the manifest signature pre-image (v=2 and v=3). Must match
#: robot_md.manifest_sig.MANIFEST_SIG_CONTEXT and robot_md_gateway's byte for byte.
MANIFEST_SIG_CONTEXT = b"robot-md/manifest-signature/v2\n"
MANIFEST_SIG_V2_CONTEXT = MANIFEST_SIG_CONTEXT
MANIFEST_SIG_VERSION_HYBRID = "3"
MANIFEST_SIG_VERSION_CLASSICAL = "2"

# Must match robot_md.manifest_sig._SIG_RE / robot_md_gateway.manifest_provenance._SIG_RE byte for
# byte. The optional ``v=`` group also matches the legacy unversioned footer.
SIG_RE = re.compile(
    r"\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?P<v>\d+)\s+)?kid=(?P<kid>\S+)"
    r"(?:\s+pq_kid=(?P<pq_kid>[0-9a-f]{8}))?"
    r"\s+sig=(?P<sig>[A-Za-z0-9+/=._-]+)\s*-->\s*\Z",
)


def manifest_preimage(body: str) -> bytes:
    """The exact bytes a v=2 or v=3 footer signs: ``MANIFEST_SIG_CONTEXT`` + the body."""
    return MANIFEST_SIG_CONTEXT + body.encode("utf-8")
_FRONTMATTER_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*(?:\n|\Z)", re.S)


@dataclass(frozen=True)
class Box3D:
    name: str
    bmin: tuple[float, float, float]
    bmax: tuple[float, float, float]

    def signed_distance_outside(self, p: tuple[float, float, float]) -> float:
        """Positive outside the box, negative inside (penetration depth)."""
        return -self.signed_distance_inside(p)

    def signed_distance_inside(self, p: tuple[float, float, float]) -> float:
        """Positive inside the workspace box (margin to nearest wall), negative outside."""
        return box_signed_distance_inside(self.bmin, self.bmax, p)


@dataclass(frozen=True)
class EmbodimentSpec:
    name: str
    hal_driver: str
    dof: int
    workspace: Box3D
    exclusions: tuple[Box3D, ...] = ()
    max_tcp_velocity_mps: float = 0.50
    max_contact_force_n: float = 60.0
    allowed_tools: tuple[str, ...] = (
        "status.report",
        "arm.state",
        "arm.move_bounded",
        "arm.estop",
        "arm.estop.clear",
        "tool.grip",
        "tool.release",
    )
    min_bus_voltage_v: float = 10.5
    max_temp_c: float = 65.0
    max_joint_drift_rad: float = 0.04
    max_tcp_drift_mm: float = 0.50
    end_effector: EndEffectorConfig | None = None
    end_effectors: tuple[EndEffectorConfig, ...] = ()

    def get_end_effector(self, name: str | None = None) -> EndEffectorConfig | None:
        """Resolve a configured end-effector by name (searching tool_bay entries too)."""
        if name is None:
            if self.end_effector is not None:
                return self.end_effector
            return self.end_effectors[0] if self.end_effectors else None
        candidates = list(self.end_effectors)
        if self.end_effector is not None and self.end_effector not in candidates:
            candidates.insert(0, self.end_effector)
        for ee in candidates:
            if ee.name == name:
                return ee
            if name in ee.tool_bay:
                return ee.tool_bay[name]
        return None

    def evaluate_point(
        self,
        xyz_m: tuple[float, float, float],
        *,
        force_n: float = 0.0,
        velocity_mps: float = 0.0,
        tool_name: str | None = None,
    ) -> tuple[bool, float, str]:
        """Deterministic default-deny spatial + force + velocity + tool check.

        Returns `(allowed, h_margin_m, reason)`.
        """
        if tool_name is not None and tool_name not in self.allowed_tools:
            return False, -1.0, f"tool '{tool_name}' not in ROBOT.md allowed_tools"

        if (
            len(xyz_m) != 3
            or not all(isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)) for v in xyz_m)
            or not math.isfinite(float(force_n))
            or not math.isfinite(float(velocity_mps))
        ):
            return False, -1.0, f"NON_FINITE_COMMAND: target={xyz_m}, force={force_n}, vel={velocity_mps}"

        ws_margin = self.workspace.signed_distance_inside(xyz_m)
        min_h = ws_margin
        if ws_margin < 0.0:
            return (
                False,
                ws_margin,
                f"target {xyz_m} violates workspace bounds (h={ws_margin:.4f}m)",
            )

        for ex in self.exclusions:
            ex_margin = ex.signed_distance_outside(xyz_m)
            min_h = min(min_h, ex_margin)
            if ex_margin < 0.0:
                return (
                    False,
                    ex_margin,
                    f"target {xyz_m} penetrates exclusion zone '{ex.name}' (h={ex_margin:.4f}m)",
                )

        if force_n > self.max_contact_force_n:
            return (
                False,
                min_h,
                f"contact force {force_n:.1f}N exceeds limit {self.max_contact_force_n:.1f}N",
            )

        if velocity_mps > self.max_tcp_velocity_mps:
            return (
                False,
                min_h,
                f"TCP velocity {velocity_mps:.2f}m/s exceeds limit {self.max_tcp_velocity_mps:.2f}m/s",
            )

        return True, min_h, "ok"


@dataclass(frozen=True)
class RobotManifest:
    path: Path
    raw_text: str
    data: dict[str, Any]
    embodiments: dict[str, EmbodimentSpec] = field(default_factory=dict)
    signature_kid: str | None = None
    signature_b64: str | None = None
    schema_version: str = "1.0"
    end_effectors: tuple[EndEffectorConfig, ...] = ()
    memory_policy: dict[str, Any] = field(default_factory=dict)

    def get_embodiment(self, name: str | None = None) -> EmbodimentSpec:
        if not self.embodiments:
            raise ValueError(f"No embodiments declared in {self.path}")
        if name is None:
            return next(iter(self.embodiments.values()))
        if name not in self.embodiments:
            raise KeyError(
                f"Embodiment '{name}' not found in {self.path}; "
                f"available: {sorted(self.embodiments)}"
            )
        return self.embodiments[name]


@dataclass(frozen=True)
class SignatureCheckResult:
    valid: bool
    kid: str | None
    reason: str
    verified_via: str = "robot_gate.pqsig"
    profile: str | None = None
    #: "3", "2", or "legacy" (unversioned footer) when a footer was found.
    footer_version: str | None = None


def _strip_sig_footer(text: str) -> tuple[str, str | None, str | None]:
    match = SIG_RE.search(text)
    if match is None:
        return text, None, None
    return text[: match.start()], match.group("kid"), match.group("sig")


def _parse_yaml_body(body: str) -> dict[str, Any]:
    fm = _FRONTMATTER_RE.match(body)
    yaml_src = fm.group(1) if fm else body
    parsed = yaml.safe_load(yaml_src)
    if not isinstance(parsed, dict):
        raise ValueError("ROBOT.md YAML body did not parse to a mapping")
    return parsed


def _parse_embodiment(name: str, cfg: dict[str, Any]) -> EmbodimentSpec:
    ws = cfg.get("workspace_box_m")
    if not isinstance(ws, dict) or not all(k in ws for k in ("x", "y", "z")):
        raise ValueError(f"Embodiment '{name}' missing workspace_box_m with x/y/z ranges")
    workspace = Box3D(
        name=f"{name}_workspace",
        bmin=(float(ws["x"][0]), float(ws["y"][0]), float(ws["z"][0])),
        bmax=(float(ws["x"][1]), float(ws["y"][1]), float(ws["z"][1])),
    )
    exclusions = []
    for idx, ex in enumerate(cfg.get("exclusion_boxes_m", []) or []):
        ex_name = str(ex.get("name") or ex.get("id") or f"keepout_{idx + 1}")
        ex_min = ex.get("min") if ex.get("min") is not None else ex.get("min_m")
        ex_max = ex.get("max") if ex.get("max") is not None else ex.get("max_m")
        if ex_min is None or ex_max is None:
            raise ValueError(f"Exclusion zone '{ex_name}' missing min/max coordinates")
        exclusions.append(
            Box3D(
                name=ex_name,
                bmin=(float(ex_min[0]), float(ex_min[1]), float(ex_min[2])),
                bmax=(float(ex_max[0]), float(ex_max[1]), float(ex_max[2])),
            )
        )
    allowed_tools = cfg.get("allowed_tools")
    tools_tuple = (
        tuple(str(t) for t in allowed_tools)
        if allowed_tools
        else EmbodimentSpec.allowed_tools
    )
    ee_primary, ee_all = parse_end_effectors_block(
        raw_single=cfg.get("end_effector"),
        raw_multi=cfg.get("end_effectors"),
    )
    limits_block = cfg.get("limits") if isinstance(cfg.get("limits"), dict) else {}

    def _limit_val(key: str, default: float) -> float:
        if cfg.get(key) is not None:
            return float(cfg[key])
        if limits_block.get(key) is not None:
            return float(limits_block[key])
        return default

    return EmbodimentSpec(
        name=name,
        hal_driver=str(cfg.get("hal_driver", "castor_hal.drivers.generic")),
        dof=int(cfg.get("dof", 6)),
        workspace=workspace,
        exclusions=tuple(exclusions),
        max_tcp_velocity_mps=_limit_val("max_tcp_velocity_mps", 0.50),
        max_contact_force_n=_limit_val("max_contact_force_n", 60.0),
        allowed_tools=tools_tuple,
        min_bus_voltage_v=_limit_val("min_bus_voltage_v", 10.5),
        max_temp_c=_limit_val("max_temp_c", 65.0),
        max_joint_drift_rad=_limit_val("max_joint_drift_rad", 0.04),
        max_tcp_drift_mm=_limit_val("max_tcp_drift_mm", 0.50),
        end_effector=ee_primary,
        end_effectors=ee_all,
    )


def _parse_rcan_v1_embodiment(data: dict[str, Any]) -> EmbodimentSpec | None:
    """Parse official robotmd.dev/schema/v1 RCAN frontmatter (e.g. ~/myarm/ROBOT.md)."""
    physics = data.get("physics")
    if not isinstance(physics, dict):
        return None
    ws = physics.get("workspace")
    bounds_mm = ws.get("bounds_mm") if isinstance(ws, dict) else None
    if not isinstance(bounds_mm, dict) or not all(k in bounds_mm for k in ("x", "y", "z")):
        return None

    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    name = str(meta.get("robot_name") or meta.get("model") or "robot")
    workspace = Box3D(
        name=f"{name}_workspace",
        bmin=(
            float(bounds_mm["x"][0]) / 1000.0,
            float(bounds_mm["y"][0]) / 1000.0,
            float(bounds_mm["z"][0]) / 1000.0,
        ),
        bmax=(
            float(bounds_mm["x"][1]) / 1000.0,
            float(bounds_mm["y"][1]) / 1000.0,
            float(bounds_mm["z"][1]) / 1000.0,
        ),
    )
    caps = data.get("capabilities")
    if isinstance(caps, list) and caps:
        tools_tuple = tuple(str(c) for c in caps)
    else:
        tools_tuple = EmbodimentSpec.allowed_tools

    drivers = data.get("drivers")
    hal_driver = "castor_hal.drivers.generic"
    if isinstance(drivers, list) and drivers and isinstance(drivers[0], dict):
        proto = drivers[0].get("protocol", "generic")
        model = drivers[0].get("model", "actuator")
        hal_driver = f"castor_hal.drivers.{proto}_{str(model).lower()}"

    ee_primary, ee_all = parse_end_effectors_block(
        raw_single=data.get("end_effector"),
        raw_multi=data.get("end_effectors"),
    )
    return EmbodimentSpec(
        name=name,
        hal_driver=hal_driver,
        dof=int(physics.get("dof", 6)),
        workspace=workspace,
        exclusions=(),
        allowed_tools=tools_tuple,
        end_effector=ee_primary,
        end_effectors=ee_all,
    )


def extract_memory_policy(data: dict[str, Any]) -> dict[str, Any]:
    """Parse optional `cell_memory` / `memory` metadata block from ROBOT.md frontmatter.

    Strictly opt-in (defaults enabled=False) and non-widening: cell memory and adjustable
    weights carry 0 PL/SIL credit and can NEVER widen ROBOT.md / Envelope 0.2 limits.
    """
    raw = data.get("cell_memory") or data.get("memory")
    if not isinstance(raw, dict):
        return {
            "enabled": False,
            "pack_id": None,
            "pack_sha256": None,
            "allowed_adapters": [],
            "safety_credit": "0_PL_SIL",
            "can_override_deterministic_deny": False,
        }
    allowed = raw.get("allowed_adapters")
    return {
        "enabled": bool(raw.get("enabled", False)),
        "pack_id": str(raw["pack_id"]).strip() if isinstance(raw.get("pack_id"), str) and raw["pack_id"].strip() else None,
        "pack_sha256": str(raw["pack_sha256"]).strip() if isinstance(raw.get("pack_sha256"), str) and raw["pack_sha256"].strip() else None,
        "allowed_adapters": [str(a).strip() for a in allowed if str(a).strip()] if isinstance(allowed, list) else [],
        "safety_credit": "0_PL_SIL",
        "can_override_deterministic_deny": False,
    }


def load_manifest(path: Path) -> RobotManifest:
    raw = path.read_text(encoding="utf-8")
    body, kid, sig = _strip_sig_footer(raw)
    data = _parse_yaml_body(body)
    raw_embs = data.get("embodiments")
    embodiments: dict[str, EmbodimentSpec] = {}
    top_level_ee_consumed = False
    if isinstance(raw_embs, dict) and raw_embs:
        for emb_name, cfg in raw_embs.items():
            if isinstance(cfg, dict):
                embodiments[str(emb_name)] = _parse_embodiment(str(emb_name), cfg)
    elif "workspace_box_m" in data:
        emb_name = str(
            data.get("robot_name")
            or data.get("embodiment")
            or data.get("cell_name")
            or data.get("robot_id")
            or "default"
        )
        embodiments[emb_name] = _parse_embodiment(emb_name, data)
        top_level_ee_consumed = True
    else:
        rcan_emb = _parse_rcan_v1_embodiment(data)
        if rcan_emb is not None:
            embodiments[rcan_emb.name] = rcan_emb
            top_level_ee_consumed = True
        elif str(data.get("driver", "")).strip().lower() == "microduck" or isinstance(data.get("microduck"), dict):
            # Compatibility with OpenCastor `castor duck` ROBOT.md manifests
            # (flat `robot_name: duck / driver: microduck / microduck: {transport, host, port}`).
            md_preset = dict(PRESET_EMBODIMENTS["microduck"])
            md_preset["allowed_tools"] = list(_PRESET_ALLOWED_TOOLS["microduck"])
            emb_name = str(data.get("robot_name") or "microduck")
            embodiments[emb_name] = _parse_embodiment(emb_name, md_preset)
            top_level_ee_consumed = True

    all_ees: list[EndEffectorConfig] = []
    for emb in embodiments.values():
        all_ees.extend(emb.end_effectors)
    if not top_level_ee_consumed and ("end_effector" in data or "end_effectors" in data):
        _, top_ees = parse_end_effectors_block(
            raw_single=data.get("end_effector"),
            raw_multi=data.get("end_effectors"),
        )
        all_ees.extend(top_ees)

    return RobotManifest(
        path=path,
        raw_text=raw,
        data=data,
        embodiments=embodiments,
        signature_kid=kid,
        signature_b64=sig,
        schema_version=str(data.get("schema_version", "1.0")),
        end_effectors=tuple(all_ees),
        memory_policy=extract_memory_policy(data),
    )


def generate_signing_keypair(private_key_path: Path, public_key_path: Path) -> tuple[bytes, bytes]:
    """Mint a pqc-hybrid-v1 key (Ed25519 + ML-DSA-65) and write the JSON key files.

    Returns the (private, public) file bytes. The private file is mode 0600.
    """
    pqsig.generate_keypair_files(private_key_path, public_key_path)
    return private_key_path.read_bytes(), public_key_path.read_bytes()


# Kept for callers of the old name: it now mints a hybrid key too.
generate_ed25519_keypair = generate_signing_keypair


#: The manifest lock: an exclusive ``flock`` on this file (relative to the cell folder) is held
#: around every read, change, sign and replace of ROBOT.md, by the gate and by the commands that
#: change a cell's ROBOT.md (estop add, stop-means set, sign, init, connect, demo --ros2).
MANIFEST_LOCK_REL = ".robot-gate/manifest.lock"
#: How long a writer waits for the manifest lock before it gives up (seconds).
MANIFEST_LOCK_WAIT_S = 10.0


class ManifestLockBusy(TimeoutError):
    """Another process (or thread) is changing ROBOT.md; nothing was changed."""


class ManifestWriteError(OSError):
    """ROBOT.md could not be signed or written; the file is as it was. No path in the text."""


class ManifestChangedError(ManifestWriteError):
    """ROBOT.md on disk is no longer the text that was read and signed; it was not replaced."""


def _read_manifest_now(path: Path) -> str | None:
    """ROBOT.md's text as ``Path.read_text`` reads it (UTF-8, universal newlines), or None when it
    is missing or is not a regular file. Opened without blocking."""
    import io

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        return io.TextIOWrapper(io.BytesIO(b"".join(chunks)), encoding="utf-8").read()
    except (UnicodeDecodeError, ValueError):
        return None


class _ManifestLock:
    """One per lock file in this process: a thread lock plus the ``flock``, re-entrant for the
    thread that holds it (so a caller that holds the lock can call ``sign_manifest``)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.rlock = threading.RLock()
        self.depth = 0
        self.fd: int | None = None


_MANIFEST_LOCKS: dict[str, _ManifestLock] = {}
_MANIFEST_LOCKS_GUARD = threading.Lock()


def manifest_lock_path(cell_root: Path) -> Path:
    return Path(cell_root) / MANIFEST_LOCK_REL


@contextlib.contextmanager
def manifest_lock(cell_root: Path, *, timeout_s: float | None = None) -> Iterator[None]:
    """Hold the cell's manifest lock. Waits up to ``timeout_s`` (default
    ``MANIFEST_LOCK_WAIT_S``), then raises :class:`ManifestLockBusy`. ``OSError`` when the
    lock file cannot be opened."""
    from .secret_modes import make_private_dir

    path = manifest_lock_path(cell_root)
    key = os.path.abspath(path)
    with _MANIFEST_LOCKS_GUARD:
        lock = _MANIFEST_LOCKS.setdefault(key, _ManifestLock(path))
    wait = MANIFEST_LOCK_WAIT_S if timeout_s is None else max(0.0, float(timeout_s))
    deadline = time.monotonic() + wait
    if not lock.rlock.acquire(timeout=wait):
        raise ManifestLockBusy("another command is changing ROBOT.md")
    try:
        if lock.depth == 0:
            make_private_dir(path.parent)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(str(path), flags, 0o600)
            if fcntl is not None:
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            os.close(fd)
                            raise ManifestLockBusy("another command is changing ROBOT.md") from None
                        time.sleep(0.05)
            lock.fd = fd
        lock.depth += 1
    except BaseException:
        lock.rlock.release()
        raise
    try:
        yield
    finally:
        lock.depth -= 1
        if lock.depth == 0 and lock.fd is not None:
            fd, lock.fd = lock.fd, None
            os.close(fd)  # closing the descriptor lets go of the flock
        lock.rlock.release()


def sign_manifest_text(text: str, private_key_path: Path, kid: str) -> tuple[str, str]:
    """``(signed text, signature value)``: ``text`` with any old footer replaced by a v=3
    (pqc-hybrid-v1) footer, exactly as `robot-md sign-manifest` writes it. Touches no file."""
    body, _, _ = _strip_sig_footer(text)
    body = body.rstrip("\n")
    key = pqsig.load_signing_key(private_key_path)
    sig_value = key.sign(manifest_preimage(body))
    signed_text = f"{body}\n<!-- ROBOT-MD-SIG v=3 kid={kid} pq_kid={key.pq_kid} sig={sig_value} -->\n"
    return signed_text, sig_value


def write_manifest_text(manifest_path: Path, text: str, *, expected_current: str | None = None) -> None:
    """Put ``text`` in place of ROBOT.md in one step: a temporary file beside it, flushed to
    disk, then renamed over it. A reader sees the whole old file or the whole new one; on any
    failure the file is as it was and :class:`ManifestWriteError` says why in plain words.
    The caller holds the manifest lock.

    ``expected_current``: the text the caller read and signed from. Just before the rename
    ROBOT.md is read again; when it is no longer that text (another writer that takes no lock
    changed it meanwhile), nothing is replaced and :class:`ManifestChangedError` is raised."""
    path = Path(manifest_path)
    try:
        mode: int | None = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        mode = None
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        if expected_current is not None and _read_manifest_now(path) != expected_current:
            with contextlib.suppress(OSError):
                tmp.unlink()
            raise ManifestChangedError("ROBOT.md changed while it was being signed")
        os.replace(tmp, path)
    except ManifestChangedError:
        raise
    except OSError as exc:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise ManifestWriteError(f"ROBOT.md could not be written ({type(exc).__name__})") from None
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    with contextlib.suppress(OSError):  # the rename itself to disk; best effort
        dfd = os.open(str(path.parent), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def sign_manifest(manifest_path: Path, private_key_path: Path, kid: str) -> str:
    """Sign a ROBOT.md with a v=3 (pqc-hybrid-v1) footer, exactly as `robot-md sign-manifest`
    does, and return the signature value. It signs what is in the file: read once, sign in
    memory, then :func:`write_manifest_text`. On any failure ROBOT.md is as it was.

    A caller that changes a cell's ROBOT.md holds the cell's manifest lock around the read, the
    change and this call (:func:`manifest_lock`); this function does not take it, so a caller
    that holds the lock its own way never waits on itself."""
    raw = Path(manifest_path).read_text(encoding="utf-8")
    signed_text, sig_value = sign_manifest_text(raw, private_key_path, kid)
    write_manifest_text(Path(manifest_path), signed_text)
    return sig_value


def verify_manifest_text(
    text: str,
    pub: pqsig.PublicKeys,
    *,
    expected_kid: str | None = None,
    require_pq: bool = False,
) -> SignatureCheckResult:
    """Verify a ROBOT.md footer (v=3, v=2 or legacy unversioned) against ``pub``.

    v=3: both halves over ``MANIFEST_SIG_CONTEXT`` + body, ``pq_kid`` must match the key.
    v=2 and legacy: Ed25519 only (profile "ed25519", classical signature only); rejected when the
    key has an ML-DSA-65 half or ``require_pq`` is set.
    """
    match = SIG_RE.search(text)
    if match is None:
        return SignatureCheckResult(valid=False, kid=None, reason="no ROBOT-MD-SIG footer (signature absent)")
    kid = match.group("kid")
    version = match.group("v")
    fv = version if version is not None else "legacy"

    def fail(reason: str, profile: str | None = None) -> SignatureCheckResult:
        return SignatureCheckResult(valid=False, kid=kid, reason=reason, profile=profile, footer_version=fv)

    if expected_kid is not None and kid != expected_kid:
        return fail(f"signing kid '{kid}' does not match expected '{expected_kid}'")
    sig = match.group("sig").strip()
    pq_kid = match.group("pq_kid")
    body = text[: match.start()]
    if version == MANIFEST_SIG_VERSION_HYBRID:
        if pq_kid is None:
            return fail("v=3 footer carries no pq_kid")
        res = pqsig.verify(pub, manifest_preimage(body), sig, alg=pqsig.PROFILE_HYBRID,
                           require_pq=require_pq, pq_kid=pq_kid)
    elif version == MANIFEST_SIG_VERSION_CLASSICAL:
        if pq_kid is not None or pqsig.is_hybrid_value(sig):
            return fail("v=2 footer carries a hybrid signature")
        res = pqsig.verify(pub, manifest_preimage(body), sig, alg="ed25519", require_pq=require_pq)
    elif version is None:
        if pq_kid is not None or pqsig.is_hybrid_value(sig):
            return fail("unversioned footer carries a hybrid signature; re-sign (robot-gate sign writes v=3)")
        # Legacy robot-gate footer: Ed25519 over the bare body (with or without the newline
        # before the footer).
        res = pqsig.verify_any(
            pub,
            [body.encode("utf-8"), text[: match.start() + 1].encode("utf-8")],
            sig,
            alg="ed25519",
            require_pq=require_pq,
        )
        if res.ok:
            return SignatureCheckResult(
                valid=True, kid=kid, profile=res.profile, footer_version=fv,
                reason=f"{res.reason}; legacy unversioned footer (robot-md-gateway refuses it; re-sign to v=3)",
            )
    else:
        return fail(f"unknown ROBOT-MD-SIG footer version v={version}")
    if res.ok:
        return SignatureCheckResult(valid=True, kid=kid, reason=res.reason, profile=res.profile, footer_version=fv)
    return fail(res.reason, res.profile)


def verify_manifest_signature(
    manifest_path: Path,
    public_key_path: Path | None = None,
    *,
    expected_kid: str | None = None,
    require_pq: bool = False,
) -> SignatureCheckResult:
    """Verify the ROBOT.md footer at ``manifest_path`` with the key at ``public_key_path``.

    See `verify_manifest_text` for the v=3 / v=2 / legacy rules (no downgrade).
    """
    if public_key_path is None or not public_key_path.exists():
        return SignatureCheckResult(
            valid=False,
            kid=None,
            reason=f"public key not found: {public_key_path}",
        )
    pub, problem = pqsig.try_load_public_keys(public_key_path)
    if pub is None:
        return SignatureCheckResult(valid=False, kid=None, reason=problem or "public key unreadable")
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        return SignatureCheckResult(valid=False, kid=None, reason=f"manifest unreadable: {exc}")
    return verify_manifest_text(text, pub, expected_kid=expected_kid, require_pq=require_pq)


PRESET_EMBODIMENTS: dict[str, dict[str, Any]] = {
    "so-arm101": {
        "hal_driver": "castor_hal.drivers.feetech_sts3215",
        "dof": 6,
        "workspace_box_m": {"x": [-0.20, 0.34], "y": [-0.34, 0.34], "z": [0.00, 0.25]},
        "exclusion_boxes_m": [
            {"name": "table_surface_keepout", "min": [-0.50, -0.50, -0.20], "max": [0.50, 0.50, 0.00]}
        ],
        # The owner's choice for new cells (2026-12-26). Set-up signs the same pair
        # (SIGNED_LIMITS in scripts/cell-scaffolder.mjs). A cell that is signed keeps its own limits.
        "max_tcp_velocity_mps": 0.15,
        "max_contact_force_n": 15.0,
        "min_bus_voltage_v": 10.5,
        "max_temp_c": 65.0,
        "max_joint_drift_rad": 0.04,
        "max_tcp_drift_mm": 1.0,
    },
    "fairino-fr5": {
        "hal_driver": "castor_hal.drivers.fairino_fr5",
        "dof": 6,
        "workspace_box_m": {"x": [-0.65, 0.85], "y": [-0.55, 0.55], "z": [0.05, 0.92]},
        "exclusion_boxes_m": [
            {"name": "cnc_spindle_head", "min": [0.32, -0.25, 0.55], "max": [0.85, 0.25, 1.15]}
        ],
        "max_tcp_velocity_mps": 0.50,
        "max_contact_force_n": 60.0,
        "min_bus_voltage_v": 44.0,
        "max_temp_c": 65.0,
        "max_joint_drift_rad": 0.015,
        "max_tcp_drift_mm": 0.15,
    },
    "ur5e": {
        "hal_driver": "castor_hal.drivers.ur_rtde",
        "dof": 6,
        "workspace_box_m": {"x": [-0.75, 0.75], "y": [-0.65, 0.65], "z": [0.05, 0.95]},
        "exclusion_boxes_m": [
            {"name": "operator_front_keepout", "min": [-0.80, -0.80, 0.00], "max": [-0.55, 0.80, 1.20]}
        ],
        "max_tcp_velocity_mps": 0.50,
        "max_contact_force_n": 65.0,
        "min_bus_voltage_v": 46.0,
        "max_temp_c": 60.0,
        "max_joint_drift_rad": 0.01,
        "max_tcp_drift_mm": 0.10,
    },
    "xarm6": {
        "hal_driver": "castor_hal.drivers.ufactory_xarm",
        "dof": 6,
        "workspace_box_m": {"x": [-0.60, 0.65], "y": [-0.55, 0.55], "z": [0.05, 0.85]},
        "exclusion_boxes_m": [],
        "max_tcp_velocity_mps": 0.50,
        "max_contact_force_n": 50.0,
        "min_bus_voltage_v": 22.0,
        "max_temp_c": 65.0,
        "max_joint_drift_rad": 0.015,
        "max_tcp_drift_mm": 0.20,
    },
    "asimov-1": {
        "hal_driver": "castor_hal.drivers.menlo_asimov_radxa_pi5",
        "dof": 25,
        "workspace_box_m": {"x": [-0.80, 0.80], "y": [-0.70, 0.70], "z": [0.10, 1.35]},
        "exclusion_boxes_m": [
            {"name": "door_pinch_zone", "min": [0.35, -0.35, 0.60], "max": [0.95, 0.35, 1.40]}
        ],
        "max_tcp_velocity_mps": 0.40,
        "max_contact_force_n": 45.0,
        "min_bus_voltage_v": 44.0,
        "max_temp_c": 65.0,
        "max_joint_drift_rad": 0.025,
        "max_tcp_drift_mm": 0.50,
    },
    "microduck": {
        "hal_driver": "castor.drivers.microduck_driver",
        "dof": microduck_facts.DOF_COUNT,
        "workspace_box_m": {"x": [-0.60, 0.60], "y": [-0.60, 0.60], "z": [0.00, 0.35]},
        "exclusion_boxes_m": [
            {"name": "floor_plane", "min": [-0.65, -0.65, -0.05], "max": [0.65, 0.65, 0.00]},
            {"name": "bench_edge", "min": [0.55, -0.65, -0.05], "max": [0.75, 0.65, 0.35]},
        ],
        "max_tcp_velocity_mps": microduck_facts.MAX_VX_MPS,
        "max_contact_force_n": 8.0,
        "min_bus_voltage_v": microduck_facts.MIN_BATTERY_V,
        "max_temp_c": 55.0,
        "max_joint_drift_rad": 0.05,
        "max_tcp_drift_mm": 2.0,
    },
}

_PRESET_ALLOWED_TOOLS: dict[str, tuple[str, ...]] = {
    "microduck": (
        "status.report",
        "biped.state",
        "camera.observe",
        "map.segment_zones",
        "biped.walk_waypoint_bounded",
        "biped.hold",
        "biped.estop",
    ),
}


def render_preset_manifest(preset: str, organization: str = "Graft Robotics") -> str:
    if preset not in PRESET_EMBODIMENTS:
        raise ValueError(f"Unknown preset '{preset}'. Choose from: {sorted(PRESET_EMBODIMENTS)}")
    allowed_tools = list(_PRESET_ALLOWED_TOOLS.get(preset, EmbodimentSpec.allowed_tools))
    doc = {
        "schema_version": "1.1",
        "organization": organization,
        "hardware_safety_boundary": {"statement": SAFETY_BOUNDARY_STATEMENT},
        "embodiments": {
            preset.replace("-", "_"): {
                **PRESET_EMBODIMENTS[preset],
                "allowed_tools": allowed_tools,
            }
        },
    }
    return yaml.safe_dump(doc, sort_keys=False)
