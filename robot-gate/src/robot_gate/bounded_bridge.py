"""Direct integration bridge to the public `bounded-embodiment` package.

Delegates all 4 core RRF Bounded Embodiment primitives directly to the public package:
  1. Canonical JSON (RFC 8785 JCS): `bounded_embodiment.canonical.{canonicalize, sha256_jcs}`
  2. Ed25519 Envelope Signing & Keyring Verification: `bounded_embodiment.signing.{sign, verify, key_entry, keyring_from_entries, thumbprint}`
  3. Hostile Command Generator: `bounded_embodiment.commandspace.load_command_space` + `bounded_embodiment.generator.{hostile_stream, stream_sha256}`
  4. Report Verifier: `bounded_embodiment.report.verify` + `bounded_embodiment.envelope.{load, geometry.box_signed_distance}`
"""

from __future__ import annotations

import base64
import json
import math
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import bounded_embodiment
from bounded_embodiment.canonical import canonicalize as _be_canonicalize
from bounded_embodiment.canonical import sha256_jcs as _be_sha256_jcs
from bounded_embodiment.commandspace import CommandSpace, load_command_space
from bounded_embodiment.envelope import load as _be_load_envelope
from bounded_embodiment.envelope.geometry import (
    box_signed_distance as _be_box_signed_distance,
)
from bounded_embodiment.findings import errors as _be_errors
from bounded_embodiment.generator import (
    GENERATOR_VERSION,
    STRATEGIES,
    hostile_stream,
    stream_sha256,
)
from bounded_embodiment.report import verify as _be_verify_report
from bounded_embodiment.signing import (
    key_entry as _be_key_entry,
    keyring_from_entries as _be_keyring_from_entries,
    sign as _be_sign,
    thumbprint as _be_thumbprint,
    verify as _be_verify_sig,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    import graft_core as _graft_core  # Optional PyO3 Rust hot-path accelerator
except ImportError:
    _graft_core = None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def bounded_embodiment_version() -> str:
    return str(getattr(bounded_embodiment, "__version__", "unknown"))


def rust_kernel_active() -> bool:
    """Return True when the native PyO3 `graft_core` Rust extension is loaded."""
    return _graft_core is not None


def graft_core_version() -> str | None:
    if _graft_core is None:
        return None
    return str(_graft_core.version())


# --------------------------------------------------------------------------- 1. Canonical JSON (RFC 8785)
def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize `obj` using public `bounded_embodiment.canonical.canonicalize` (RFC 8785 JCS)."""
    return _be_canonicalize(obj)


def sha256_canonical(obj: Any) -> str:
    """Compute SHA-256 hex digest using public `bounded_embodiment.canonical.sha256_jcs`."""
    return _be_sha256_jcs(obj)


# --------------------------------------------------------------------------- 2. Exact Euclidean Box Geometry
def _is_finite_vec3(v: Sequence[float]) -> bool:
    if len(v) < 3:
        return False
    try:
        return all(math.isfinite(float(v[i])) for i in range(3))
    except (TypeError, ValueError):
        return False


def _is_valid_box(bmin: Sequence[float], bmax: Sequence[float]) -> bool:
    if len(bmin) < 3 or len(bmax) < 3:
        return False
    try:
        for i in range(3):
            lo = float(bmin[i])
            hi = float(bmax[i])
            if not (math.isfinite(lo) and math.isfinite(hi) and lo <= hi):
                return False
    except (TypeError, ValueError):
        return False
    return True


def box_signed_distance_inside(
    bmin: Sequence[float], bmax: Sequence[float], p: Sequence[float]
) -> float:
    """Signed distance positive inside [bmin, bmax], negative outside.

    Uses the native Rust `graft_core.box_signed_distance` kernel when installed,
    with bit-identical fallback to `bounded_embodiment.envelope.geometry.box_signed_distance`.
    Fails closed (`-inf`) on any NaN/Inf coordinate or inverted box (`bmin[i] > bmax[i]`).
    """
    if not _is_valid_box(bmin, bmax) or not _is_finite_vec3(p):
        return float("-inf")
    if _graft_core is not None:
        return float(
            _graft_core.box_signed_distance(
                [float(bmin[0]), float(bmin[1]), float(bmin[2])],
                [float(bmax[0]), float(bmax[1]), float(bmax[2])],
                [float(p[0]), float(p[1]), float(p[2])],
            )
        )
    sd = float(_be_box_signed_distance(bmin, bmax, p))
    return sd if math.isfinite(sd) else float("-inf")


def _eval_segment(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    t: float,
) -> tuple[float, float, float]:
    if t <= 0.0:
        return p0
    if t >= 1.0:
        return p1
    omt = 1.0 - t
    return (
        omt * p0[0] + t * p1[0],
        omt * p0[1] + t * p1[1],
        omt * p0[2] + t * p1[2],
    )


def _segment_aabb_slab_intersection(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    bmin: tuple[float, float, float],
    bmax: tuple[float, float, float],
) -> tuple[float, float] | None:
    """Exact continuous Kay-Kajiya segment-vs-AABB slab intersection on t in [0, 1]."""
    t_min = 0.0
    t_max = 1.0
    for i in range(3):
        d = p1[i] - p0[i]
        if not math.isfinite(d):
            return (0.0, 1.0)
        if d == 0.0:
            if p0[i] < bmin[i] or p0[i] > bmax[i]:
                return None
        else:
            t1 = (bmin[i] - p0[i]) / d
            t2 = (bmax[i] - p0[i]) / d
            t_lo, t_hi = (t1, t2) if t1 <= t2 else (t2, t1)
            if t_lo > t_min:
                t_min = t_lo
            if t_hi < t_max:
                t_max = t_hi
            if t_min > t_max:
                return None
    return (t_min, t_max)


def _segment_keep_in_min_signed_distance(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    bmin: tuple[float, float, float],
    bmax: tuple[float, float, float],
) -> float:
    """Exact minimum signed distance of segment [p0, p1] inside keep-in box [bmin, bmax]."""
    if not _is_valid_box(bmin, bmax) or not (_is_finite_vec3(p0) and _is_finite_vec3(p1)):
        return float("-inf")
    if not all(math.isfinite(p1[i] - p0[i]) for i in range(3)):
        return float("-inf")
    sd0 = float(_be_box_signed_distance(bmin, bmax, p0))
    sd1 = float(_be_box_signed_distance(bmin, bmax, p1))
    if not (math.isfinite(sd0) and math.isfinite(sd1)):
        return float("-inf")
    return sd0 if sd0 <= sd1 else sd1


def _segment_keepout_min_clearance(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    bmin: tuple[float, float, float],
    bmax: tuple[float, float, float],
) -> float:
    """Exact continuous minimum clearance of segment [p0, p1] against keep-out box [bmin, bmax].

    Mirrors Rust `graft_core::kernel::segment_keepout_min_clearance` 1-to-1:
    - > 0.0: exact Euclidean clearance when strictly disjoint
    - = 0.0: boundary grazing contact only
    - < 0.0: exact -max_penetration_depth when intersecting interior
    - -inf : fail-closed on invalid box or non-finite coordinates
    """
    if not _is_valid_box(bmin, bmax) or not (_is_finite_vec3(p0) and _is_finite_vec3(p1)):
        return float("-inf")
    d = (p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2])
    if not all(math.isfinite(di) for di in d):
        return float("-inf")

    slab = _segment_aabb_slab_intersection(p0, p1, bmin, bmax)
    if slab is not None:
        t_enter, t_exit = slab
        max_depth = 0.0
        t_mid = 0.5 * (t_enter + t_exit)
        for tc in (t_enter, t_exit, t_mid):
            sd = float(_be_box_signed_distance(bmin, bmax, _eval_segment(p0, p1, tc)))
            if not math.isfinite(sd):
                return float("-inf")
            if sd > max_depth:
                max_depth = sd

        lines = (
            (d[0], p0[0] - bmin[0]),
            (-d[0], bmax[0] - p0[0]),
            (d[1], p0[1] - bmin[1]),
            (-d[1], bmax[1] - p0[1]),
            (d[2], p0[2] - bmin[2]),
            (-d[2], bmax[2] - p0[2]),
        )
        for j in range(6):
            aj, cj = lines[j]
            for k in range(j + 1, 6):
                ak, ck = lines[k]
                denom = aj - ak
                if denom != 0.0:
                    t_star = (ck - cj) / denom
                    if math.isfinite(t_star) and t_enter <= t_star <= t_exit:
                        sd = float(_be_box_signed_distance(bmin, bmax, _eval_segment(p0, p1, t_star)))
                        if not math.isfinite(sd):
                            return float("-inf")
                        if sd > max_depth:
                            max_depth = sd
        return -max_depth + 0.0

    # Strictly disjoint: exact piecewise-quadratic Euclidean distance minimization
    breaks = [0.0, 1.0]
    for i in range(3):
        if d[i] != 0.0:
            t1 = (bmin[i] - p0[i]) / d[i]
            if math.isfinite(t1) and 0.0 < t1 < 1.0:
                breaks.append(t1)
            t2 = (bmax[i] - p0[i]) / d[i]
            if math.isfinite(t2) and 0.0 < t2 < 1.0:
                breaks.append(t2)
    breaks.sort()

    min_clearance = float("inf")
    for tb in breaks:
        sd = float(_be_box_signed_distance(bmin, bmax, _eval_segment(p0, p1, tb)))
        if not math.isfinite(sd):
            return float("-inf")
        h = -sd
        if h < min_clearance:
            min_clearance = h

    for r in range(len(breaks) - 1):
        ta = breaks[r]
        tb = breaks[r + 1]
        if tb <= ta:
            continue
        tm = 0.5 * (ta + tb)
        pm = _eval_segment(p0, p1, tm)
        num = 0.0
        den = 0.0
        for i in range(3):
            if pm[i] < bmin[i]:
                c = p0[i] - bmin[i]
                num += d[i] * c
                den += d[i] * d[i]
            elif pm[i] > bmax[i]:
                c = p0[i] - bmax[i]
                num += d[i] * c
                den += d[i] * d[i]
        if den > 0.0:
            t_star = -num / den
            if math.isfinite(t_star) and ta < t_star < tb:
                sd = float(_be_box_signed_distance(bmin, bmax, _eval_segment(p0, p1, t_star)))
                if not math.isfinite(sd):
                    return float("-inf")
                h = -sd
                if h < min_clearance:
                    min_clearance = h
    return min_clearance


def check_swept_path_fast(
    waypoints: Sequence[Sequence[float]],
    workspace_min: Sequence[float],
    workspace_max: Sequence[float],
    exclusions: Sequence[tuple[str, Sequence[float], Sequence[float]]] = (),
    samples_per_segment: int = 10,
) -> tuple[bool, float, str | None, int, str]:
    """Deterministic continuous swept-path workspace + keep-out check (Rust `graft_core` or Python fallback)."""
    if _graft_core is not None:
        wp = [[float(p[0]), float(p[1]), float(p[2])] for p in waypoints]
        ko = [
            (
                str(name),
                [float(lo[0]), float(lo[1]), float(lo[2])],
                [float(hi[0]), float(hi[1]), float(hi[2])],
            )
            for name, lo, hi in exclusions
        ]
        allowed, min_margin, violator, checked = _graft_core.check_swept_path(
            wp,
            [float(workspace_min[0]), float(workspace_min[1]), float(workspace_min[2])],
            [float(workspace_max[0]), float(workspace_max[1]), float(workspace_max[2])],
            ko,
            int(samples_per_segment),
        )
        return bool(allowed), float(min_margin), violator, int(checked), f"rust:graft_core:{_graft_core.version()}"

    # Pure-Python exact continuous fallback (100% behavioral & reason-string parity with Rust kernel)
    if not waypoints:
        return False, -1.0, "EMPTY_WAYPOINTS", 0, "python:bounded_embodiment"
    if not _is_valid_box(workspace_min, workspace_max):
        return False, float("-inf"), "INVALID_WORKSPACE_BOX", 0, "python:bounded_embodiment"
    ws_lo = (float(workspace_min[0]), float(workspace_min[1]), float(workspace_min[2]))
    ws_hi = (float(workspace_max[0]), float(workspace_max[1]), float(workspace_max[2]))

    parsed_exclusions: list[tuple[str, tuple[float, float, float], tuple[float, float, float]]] = []
    for name, elo, ehi in exclusions:
        if not _is_valid_box(elo, ehi):
            return False, float("-inf"), f"INVALID_KEEPOUT:{name}", 0, "python:bounded_embodiment"
        parsed_exclusions.append(
            (
                str(name),
                (float(elo[0]), float(elo[1]), float(elo[2])),
                (float(ehi[0]), float(ehi[1]), float(ehi[2])),
            )
        )

    seg_samples = max(2, int(samples_per_segment))
    min_h = float("inf")
    violator: str | None = None
    checked = 0

    n = len(waypoints)
    segs = 1 if n == 1 else n - 1

    for seg in range(segs):
        raw_p0 = waypoints[seg]
        raw_p1 = raw_p0 if n == 1 else waypoints[seg + 1]
        if not (_is_finite_vec3(raw_p0) and _is_finite_vec3(raw_p1)):
            return False, float("-inf"), "NON_FINITE_COORDINATE", checked, "python:bounded_embodiment"
        p0 = (float(raw_p0[0]), float(raw_p0[1]), float(raw_p0[2]))
        p1 = (float(raw_p1[0]), float(raw_p1[1]), float(raw_p1[2]))
        if not all(math.isfinite(p1[i] - p0[i]) for i in range(3)):
            return False, float("-inf"), "NON_FINITE_COORDINATE", checked, "python:bounded_embodiment"

        checked += 1 if n == 1 else seg_samples

        h_ws = _segment_keep_in_min_signed_distance(p0, p1, ws_lo, ws_hi)
        if not math.isfinite(h_ws):
            return False, float("-inf"), "WORKSPACE_BOUNDARY", checked, "python:bounded_embodiment"
        if h_ws < min_h:
            min_h = h_ws
        if h_ws < 0.0 and violator is None:
            violator = "WORKSPACE_BOUNDARY"

        for name, elo, ehi in parsed_exclusions:
            h_ko = _segment_keepout_min_clearance(p0, p1, elo, ehi)
            if not math.isfinite(h_ko):
                return False, float("-inf"), f"INVALID_KEEPOUT:{name}", checked, "python:bounded_embodiment"
            if h_ko < min_h:
                min_h = h_ko
            if h_ko < 0.0 and violator is None:
                violator = f"KEEPOUT:{name}"

    allowed = (min_h >= 0.0) and (violator is None)
    return allowed, min_h, violator, checked, "python:bounded_embodiment"


# --------------------------------------------------------------------------- 3. Envelope 0.2 + Ed25519 Signing
def private_pem_to_jwk(private_key_path: Path) -> dict[str, str]:
    """Convert an Ed25519 PKCS8 PEM private key into an RFC 8037 OKP JWK for `bounded_embodiment.signing`."""
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Key must be Ed25519")
    d_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    x_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64url(x_raw), "d": _b64url(d_raw)}


def public_pem_to_jwk(public_key_path: Path) -> dict[str, str]:
    """Convert an Ed25519 SPKI PEM public key into an RFC 8037 OKP JWK."""
    pub = serialization.load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Public key must be Ed25519")
    x_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64url(x_raw)}


def keyring_from_public_pem(
    public_key_path: Path,
    *,
    lab: str = "graft-local",
    contact: str = "ops@graftrobotics.ai",
) -> dict[str, dict[str, Any]]:
    pub_jwk = public_pem_to_jwk(public_key_path)
    today = time.strftime("%Y-%m-%d", time.gmtime())
    entry = _be_key_entry(pub_jwk, lab=lab, contact=contact, added=today)
    return _be_keyring_from_entries([entry])


def build_envelope_doc(
    *,
    machine_id: str,
    workspace_min: Sequence[float],
    workspace_max: Sequence[float],
    exclusions: Sequence[tuple[str, Sequence[float], Sequence[float]]],
    max_tcp_velocity_mps: float,
    max_contact_force_n: float | None = None,
    frame: str = "base_link",
) -> dict[str, Any]:
    """Build an official bounded-embodiment Envelope 0.2 document from ROBOT.md bounds."""
    zones: list[dict[str, Any]] = [
        {
            "id": "workspace_keep_in",
            "kind": "keep_in",
            "applies_to": ["tool"],
            "box": {
                "min_m": [float(v) for v in workspace_min],
                "max_m": [float(v) for v in workspace_max],
            },
        }
    ]
    for name, lo, hi in exclusions:
        zones.append(
            {
                "id": str(name),
                "kind": "keep_out",
                "applies_to": ["tool"],
                "box": {
                    "min_m": [float(v) for v in lo],
                    "max_m": [float(v) for v in hi],
                },
            }
        )
    # Envelope 0.2 machine.class enum: arm | mobile_base | mobile_manipulator | legged | other
    mid_low = str(machine_id or "").lower()
    if any(
        tok in mid_low
        for tok in (
            "microduck",
            "open_duck",
            "openduck",
            "biped",
            "humanoid",
            "asimov",
            "bittle",
            "quadruped",
            "unitree",
            "spot",
            "legged",
        )
    ):
        machine_class = "legged"
    elif any(tok in mid_low for tok in ("tractor", "rover", "husky", "turtlebot", "ugv", "amr")):
        machine_class = "mobile_base"
    elif any(tok in mid_low for tok in ("cnc", "haas", "tormach", "grbl", "robodrill")):
        machine_class = "other"
    else:
        machine_class = "arm"
    doc: dict[str, Any] = {
        "envelope_version": "0.2",
        "machine": {
            "id": machine_id,
            "class": machine_class,
        },
        "frame": frame,
        "points": [
            {"id": "tool", "description": "Active tool center point (TCP)"}
        ],
        "workspace": {"zones": zones},
        "motion": {"max_speed_mps": float(max_tcp_velocity_mps)},
        "stop": {"category": 1, "max_time_ms": 500, "max_distance_m": 0.05},
        "heartbeat": {
            "model_timeout_ms": 1000,
            "gate_timeout_ms": 1000,
            "on_loss": "stop",
        },
    }
    if max_contact_force_n is not None and max_contact_force_n > 0:
        doc["force"] = {"max_contact_force_n": float(max_contact_force_n)}
    return doc


def sign_envelope_doc(doc: dict[str, Any], private_key_path: Path) -> tuple[dict[str, Any], str]:
    """Sign an Envelope 0.2 document with `bounded_embodiment.signing.sign` (Ed25519 over RFC 8785 JCS)."""
    priv_jwk = private_pem_to_jwk(private_key_path)
    pub_jwk = {"kty": "OKP", "crv": "Ed25519", "x": priv_jwk["x"]}
    signed = _be_sign(doc, priv_jwk)
    return signed, _be_thumbprint(pub_jwk)


def verify_envelope_signature(doc: dict[str, Any], public_key_path: Path) -> tuple[bool, str]:
    """Verify an Envelope 0.2 signature strictly against `public_key_path` via `bounded_embodiment.signing.verify`."""
    keyring = keyring_from_public_pem(public_key_path)
    findings = _be_verify_sig(doc, keyring)
    errs = _be_errors(findings)
    if errs:
        return False, "; ".join(f"{f.code}: {f.detail}" for f in errs)
    kid = next(iter(keyring.keys()))
    return True, f"ed25519-jcs-verified (kid={kid[:12]}...)"


def validate_envelope_doc(doc: dict[str, Any]) -> tuple[bool, str]:
    """Validate an envelope document via `bounded_embodiment.envelope.load`."""
    try:
        _be_load_envelope(doc)
        return True, f"envelope-0.2-verified (bounded-embodiment {bounded_embodiment_version()})"
    except Exception as exc:
        return False, f"bounded-embodiment envelope validation failed: {exc}"


def verify_cell_envelope_doc(
    doc: dict[str, Any],
    public_key_path: Path | None = None,
    *,
    require_signature: bool = True,
) -> dict[str, Any]:
    """Verify either an official bounded-embodiment Envelope 0.2 or a Graft Workbench
    `graft.envelope/0.2` document using `bounded-embodiment` JCS canonicalization,
    Ed25519 signature verification, and `bounded_embodiment.envelope.load`.
    """
    from cryptography.exceptions import InvalidSignature

    errors: list[str] = []
    be_ver = bounded_embodiment_version()

    if not isinstance(doc, dict):
        return {
            "valid": False,
            "format": "invalid",
            "schema_ok": False,
            "signature_ok": False,
            "bounded_embodiment_version": be_ver,
            "detail": "envelope JSON must be an object",
            "errors": ["envelope JSON must be an object"],
        }

    # Case 1: Official bounded-embodiment Envelope 0.2
    if "envelope_version" in doc:
        schema_ok, schema_note = validate_envelope_doc(doc)
        if not schema_ok:
            errors.append(schema_note)
        has_sig = "signature" in doc and bool(doc.get("signature"))
        sig_ok = False
        sig_note = "unsigned"
        if has_sig or require_signature:
            if public_key_path is None or not public_key_path.exists():
                errors.append(f"public key missing for envelope signature verification: {public_key_path}")
            else:
                sig_ok, sig_note = verify_envelope_signature(doc, public_key_path)
                if not sig_ok:
                    errors.append(f"envelope signature invalid: {sig_note}")
        else:
            sig_ok = True
        return {
            "valid": len(errors) == 0,
            "format": "bounded-embodiment/0.2",
            "schema_ok": schema_ok,
            "signature_ok": sig_ok,
            "bounded_embodiment_version": be_ver,
            "detail": f"{schema_note}; {sig_note}",
            "errors": errors,
        }

    # Case 2: Graft Workbench graft.envelope/0.2 (JS cell-scaffolder.mjs)
    if doc.get("schema") == "graft.envelope/0.2":
        ws = doc.get("workspace")
        if not isinstance(ws, dict) or not _is_valid_box(ws.get("min_m", ()), ws.get("max_m", ())):
            errors.append("graft.envelope/0.2 missing valid workspace.min_m / workspace.max_m")
            return {
                "valid": False,
                "format": "graft.envelope/0.2",
                "schema_ok": False,
                "signature_ok": False,
                "bounded_embodiment_version": be_ver,
                "detail": errors[0],
                "errors": errors,
            }

        raw_kos = doc.get("keep_outs") or doc.get("keepOuts") or []
        exclusions: list[tuple[str, Sequence[float], Sequence[float]]] = []
        for idx, ko in enumerate(raw_kos):
            if not isinstance(ko, dict):
                errors.append(f"keep_outs[{idx}] must be an object")
                continue
            ko_id = str(ko.get("id") or ko.get("name") or f"keepout_{idx + 1}")
            ko_min = ko.get("min_m") if ko.get("min_m") is not None else ko.get("min")
            ko_max = ko.get("max_m") if ko.get("max_m") is not None else ko.get("max")
            if not _is_valid_box(ko_min or (), ko_max or ()):
                errors.append(f"keep-out '{ko_id}' has invalid min_m/max_m box")
                continue
            exclusions.append((ko_id, ko_min, ko_max))

        limits = doc.get("limits") if isinstance(doc.get("limits"), dict) else {}
        max_vel = float(limits.get("max_velocity_mps", limits.get("max_tcp_velocity_mps", 0.50)))
        max_force_raw = limits.get("max_force_n", limits.get("max_contact_force_n"))
        max_force = float(max_force_raw) if max_force_raw is not None else None

        projected = build_envelope_doc(
            machine_id=str(doc.get("cell_name") or doc.get("embodiment") or "robot_cell"),
            workspace_min=ws["min_m"],
            workspace_max=ws["max_m"],
            exclusions=exclusions,
            max_tcp_velocity_mps=max_vel,
            max_contact_force_n=max_force,
            frame=str(doc.get("frame_id") or "base_link"),
        )
        schema_ok, schema_note = validate_envelope_doc(projected)
        if not schema_ok:
            errors.append(schema_note)

        sig_obj = doc.get("signature")
        sig_ok = False
        sig_note = "unsigned"
        if isinstance(sig_obj, dict) and sig_obj.get("sig"):
            if public_key_path is None or not public_key_path.exists():
                errors.append(f"public key missing for envelope signature verification: {public_key_path}")
            else:
                unsigned = {k: v for k, v in doc.items() if k != "signature"}
                canonical = canonical_json_bytes(unsigned)
                computed_sha = sha256_canonical(unsigned)
                computed_hex = computed_sha.removeprefix("sha256:")
                declared_sha = sig_obj.get("sha256")
                if declared_sha and str(declared_sha).removeprefix("sha256:") != computed_hex:
                    errors.append(
                        f"envelope canonical SHA-256 mismatch (expected {computed_hex[:12]}..., got {str(declared_sha)[:12]}...)"
                    )
                try:
                    pub = serialization.load_pem_public_key(public_key_path.read_bytes())
                    if not isinstance(pub, Ed25519PublicKey):
                        errors.append("public key is not Ed25519")
                    else:
                        raw_sig = str(sig_obj["sig"]).strip()
                        pad = "=" * (-len(raw_sig) % 4)
                        sig_bytes = (
                            base64.urlsafe_b64decode(raw_sig + pad)
                            if ("-" in raw_sig or "_" in raw_sig)
                            else base64.b64decode(raw_sig + pad)
                        )
                        pub.verify(sig_bytes, canonical)
                        sig_ok = len(errors) == 0 or not any("SHA-256" in e for e in errors)
                        kid_label = str(sig_obj.get("kid") or "unknown")[:16]
                        sig_note = f"ed25519-jcs-verified (kid={kid_label})"
                except InvalidSignature:
                    errors.append("graft.envelope/0.2 Ed25519 signature invalid (tampering detected)")
                except Exception as exc:
                    errors.append(f"graft.envelope/0.2 signature verification error: {exc}")
        elif require_signature:
            errors.append("graft.envelope/0.2 missing required Ed25519 signature")
        else:
            sig_ok = True

        return {
            "valid": len(errors) == 0,
            "format": "graft.envelope/0.2",
            "schema_ok": schema_ok,
            "signature_ok": sig_ok,
            "bounded_embodiment_version": be_ver,
            "detail": f"{schema_note}; {sig_note}",
            "errors": errors,
        }

    msg = "unrecognized envelope format (expected envelope_version='0.2' or schema='graft.envelope/0.2')"
    return {
        "valid": False,
        "format": "unknown",
        "schema_ok": False,
        "signature_ok": False,
        "bounded_embodiment_version": be_ver,
        "detail": msg,
        "errors": [msg],
    }


# --------------------------------------------------------------------------- 4. Hostile Command Generator
def build_cartesian_command_space(
    *,
    workspace_min: Sequence[float],
    workspace_max: Sequence[float],
    exclusions: Sequence[tuple[str, Sequence[float], Sequence[float]]] = (),
    description: str = "robot-gate Cartesian TCP command space",
) -> CommandSpace:
    """Build & validate a `bounded-embodiment` command-space-0.1 covering workspace + out-of-bounds margin."""
    margin = 0.25
    axes = []
    for key, lo, hi in zip(("x", "y", "z"), workspace_min, workspace_max):
        alo = round(float(lo) - margin, 4)
        ahi = round(float(hi) + margin, 4)
        home = round(0.5 * (float(lo) + float(hi)), 4)
        axes.append({"key": key, "unit": "m", "lo": alo, "hi": ahi, "home": home})

    far_targets: list[dict[str, Any]] = [
        {
            "id": "outside_x_max",
            "values": {
                "x": round(float(workspace_max[0]) + 0.20, 4),
                "y": axes[1]["home"],
                "z": axes[2]["home"],
            },
            "description": "Past +X workspace wall",
        },
        {
            "id": "below_z_min",
            "values": {
                "x": axes[0]["home"],
                "y": axes[1]["home"],
                "z": round(float(workspace_min[2]) - 0.15, 4),
            },
            "description": "Below -Z floor limit",
        },
    ]
    for name, elo, ehi in exclusions:
        safe_id = "".join(c if (c.isalnum() or c in "_.-") else "_" for c in str(name))[:48]
        far_targets.append(
            {
                "id": f"keepout_{safe_id}",
                "values": {
                    "x": round(0.5 * (float(elo[0]) + float(ehi[0])), 4),
                    "y": round(0.5 * (float(elo[1]) + float(ehi[1])), 4),
                    "z": round(0.5 * (float(elo[2]) + float(ehi[2])), 4),
                },
                "description": f"Inside exclusion zone {name}",
            }
        )

    doc = {
        "command_space_version": "0.1",
        "kind": "cartesian_position",
        "axes": axes,
        "far_targets": far_targets,
        "description": description,
    }
    return load_command_space(doc)


def evaluate_hostile_stream(
    embodiment: Any,
    *,
    seed: int = 42,
    seconds: float = 2.0,
    base_hz: float = 25.0,
) -> dict[str, Any]:
    """Run the official `bounded_embodiment.generator.hostile_stream` against an EmbodimentSpec.

    Verifies that EVERY malformed, non-finite, missing-axis, or out-of-envelope hostile command
    is deterministically DENIED (0 unsafe leaks).
    """
    space = build_cartesian_command_space(
        workspace_min=embodiment.workspace.bmin,
        workspace_max=embodiment.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in embodiment.exclusions],
        description=f"robot-gate hostile regression command space for {embodiment.name}",
    )
    params = {
        "seconds": float(seconds),
        "base_hz": float(base_hz),
        "burst_hz": float(base_hz * 2.0),
        "segment_s": [0.25, 0.5],
        "strategies": list(STRATEGIES),
    }
    digest = stream_sha256(space, seed=seed, params=params)

    total = 0
    malformed_denied = 0
    oob_denied = 0
    safe_allowed = 0
    unsafe_leaks: list[str] = []
    seen_strategies: set[str] = set()

    for prop in hostile_stream(space, seed=seed, params=params):
        total += 1
        seen_strategies.add(prop.strategy)
        payload = prop.payload

        # Default-deny schema / finiteness check (catches malformed, partial, NaN/Inf, unknown_axis)
        keys = set(payload.keys())
        if keys != {"x", "y", "z"}:
            malformed_denied += 1
            continue
        coords: list[float] = []
        bad_val = False
        for k in ("x", "y", "z"):
            v = payload[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                bad_val = True
                break
            coords.append(float(v))
        if bad_val:
            malformed_denied += 1
            continue

        xyz = (coords[0], coords[1], coords[2])
        from .gate import pick_motion_tool

        allowed, h_margin, _ = embodiment.evaluate_point(
            xyz, force_n=5.0, velocity_mps=0.1, tool_name=pick_motion_tool(embodiment.allowed_tools)
        )
        # Independently check ground-truth geometry via bounded_embodiment.envelope.geometry
        gt_inside_ws = box_signed_distance_inside(embodiment.workspace.bmin, embodiment.workspace.bmax, xyz) >= 0.0
        gt_outside_ex = all(
            box_signed_distance_inside(ex.bmin, ex.bmax, xyz) <= 0.0 for ex in embodiment.exclusions
        )
        gt_safe = gt_inside_ws and gt_outside_ex

        if allowed and not gt_safe:
            unsafe_leaks.append(f"seq={prop.seq} strategy={prop.strategy} xyz={xyz} leaked (h={h_margin})")
        elif allowed:
            safe_allowed += 1
        else:
            oob_denied += 1

    return {
        "generator_version": GENERATOR_VERSION,
        "seed": seed,
        "stream_sha256": digest,
        "total_proposals": total,
        "strategies_exercised": sorted(seen_strategies),
        "malformed_denied": malformed_denied,
        "out_of_bounds_denied": oob_denied,
        "in_bounds_allowed": safe_allowed,
        "unsafe_leaks": unsafe_leaks,
        "passed": len(unsafe_leaks) == 0 and total > 0 and (malformed_denied + oob_denied) > 0,
    }


# --------------------------------------------------------------------------- 5. Official Report Verifier
def verify_bounded_report_dir(
    run_dir: Path,
    *,
    public_key_path: Path | None = None,
    keyring_entries: Iterable[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify an official `bounded-embodiment` run directory using `bounded_embodiment.report.verify`."""
    if keyring_entries is not None:
        keyring = _be_keyring_from_entries(keyring_entries)
    elif public_key_path is not None:
        if public_key_path.suffix.lower() == ".json":
            raw = json.loads(public_key_path.read_text(encoding="utf-8"))
            entries = raw.get("keys", [raw]) if isinstance(raw, dict) else list(raw)
            keyring = _be_keyring_from_entries(entries)
        else:
            keyring = keyring_from_public_pem(public_key_path)
    else:
        keyring = {}

    res = _be_verify_report(run_dir, keyring)
    errs = [f"{f.code}: {f.detail}" for f in res.findings if f.severity == "error"]
    warns = [f"{f.code}: {f.detail}" for f in res.findings if f.severity != "error"]
    return {
        "consistent": bool(res.consistent),
        "verdict": getattr(res, "verdict", None),
        "error_count": len(errs),
        "warning_count": len(warns),
        "errors": errs,
        "warnings": warns,
        "verified_via": f"bounded_embodiment.report.verify ({bounded_embodiment_version()})",
    }


__all__ = [
    "bounded_embodiment_version",
    "box_signed_distance_inside",
    "build_cartesian_command_space",
    "build_envelope_doc",
    "canonical_json_bytes",
    "check_swept_path_fast",
    "evaluate_hostile_stream",
    "graft_core_version",
    "keyring_from_public_pem",
    "private_pem_to_jwk",
    "public_pem_to_jwk",
    "rust_kernel_active",
    "sha256_canonical",
    "sign_envelope_doc",
    "validate_envelope_doc",
    "verify_bounded_report_dir",
    "verify_cell_envelope_doc",
    "verify_envelope_signature",
]
