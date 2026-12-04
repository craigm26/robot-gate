"""ROBOT.md manifest parsing, workspace/exclusion geometry, and Ed25519 provenance signing.

Signature footer format matches `robot_md_gateway.manifest_provenance`:

    <!-- ROBOT-MD-SIG kid=<kid> sig=<base64> -->

The signed bytes are everything before the newline immediately preceding the footer.
"""

from __future__ import annotations

import base64
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import SAFETY_BOUNDARY_STATEMENT
from .bounded_bridge import (
    box_signed_distance_inside,
    build_envelope_doc,
    validate_envelope_doc,
)
from .mechanics import EndEffectorConfig, parse_end_effectors_block

MANIFEST_SIG_V2_CONTEXT = b"robot-md/manifest-signature/v2\n"
SIG_RE = re.compile(
    r"\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?P<v>\d+)\s+)?kid=(?P<kid>\S+)\s+sig=(?P<sig>[A-Za-z0-9+/=_-]+)\s*-->\s*\Z"
)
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
    verified_via: str = "robot_gate.ed25519"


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
    )


def generate_ed25519_keypair(private_key_path: Path, public_key_path: Path) -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_key_path.parent.mkdir(parents=True, exist_ok=True)
    public_key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key_path.write_bytes(priv_pem)
    private_key_path.chmod(0o600)
    public_key_path.write_bytes(pub_pem)
    return priv_pem, pub_pem


def sign_manifest(manifest_path: Path, private_key_path: Path, kid: str) -> str:
    """Sign a ROBOT.md in-place using the canonical ROBOT-MD-SIG footer format."""
    raw = manifest_path.read_text(encoding="utf-8")
    body, _, _ = _strip_sig_footer(raw)
    # Canonicalize body so trailing newline sits immediately before footer comment
    body = body.rstrip("\n")
    priv = serialization.load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Private key must be Ed25519")
    sig_bytes = priv.sign(body.encode("utf-8"))
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    signed_text = f"{body}\n<!-- ROBOT-MD-SIG kid={kid} sig={sig_b64} -->\n"
    manifest_path.write_text(signed_text, encoding="utf-8")
    return sig_b64


def verify_manifest_signature(
    manifest_path: Path,
    public_key_path: Path | None = None,
    *,
    expected_kid: str | None = None,
) -> SignatureCheckResult:
    """Verify ROBOT.md signature; delegates to robot_md_gateway when installed."""
    if public_key_path is None or not public_key_path.exists():
        return SignatureCheckResult(
            valid=False,
            kid=None,
            reason=f"public key not found: {public_key_path}",
        )
    pub_pem = public_key_path.read_bytes()

    # Prefer robot-md-gateway's official verifier when installed
    gw_failure: SignatureCheckResult | None = None
    try:
        from robot_md_gateway.manifest_provenance import verify_manifest as gw_verify

        class _StaticResolver:
            def resolve_public_key_pem(self, kid: str) -> bytes | None:
                if expected_kid is not None and kid != expected_kid:
                    return None
                return pub_pem

        res = gw_verify(manifest_path, resolver=_StaticResolver())
        if res.accepted:
            return SignatureCheckResult(
                valid=True,
                kid=res.kid,
                reason=res.reason,
                verified_via="robot_md_gateway.manifest_provenance",
            )
        gw_failure = SignatureCheckResult(
            valid=False,
            kid=res.kid,
            reason=res.reason,
            verified_via="robot_md_gateway.manifest_provenance",
        )
    except ImportError:
        pass

    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        return SignatureCheckResult(valid=False, kid=None, reason=f"manifest unreadable: {exc}")

    match = SIG_RE.search(text)
    if match is None:
        if gw_failure is not None:
            return gw_failure
        return SignatureCheckResult(
            valid=False, kid=None, reason="no ROBOT-MD-SIG footer (signature absent)"
        )
    kid = match.group("kid")
    if expected_kid is not None and kid != expected_kid:
        return SignatureCheckResult(
            valid=False,
            kid=kid,
            reason=f"signing kid '{kid}' does not match expected '{expected_kid}'",
        )
    raw_sig = match.group("sig").strip()
    try:
        if "-" in raw_sig or "_" in raw_sig:
            pad = "=" * (-len(raw_sig) % 4)
            sig = base64.urlsafe_b64decode(raw_sig + pad)
        else:
            pad = "=" * (-len(raw_sig) % 4)
            sig = base64.b64decode(raw_sig + pad)
    except Exception:
        return SignatureCheckResult(valid=False, kid=kid, reason="signature base64 malformed")
    pub = serialization.load_pem_public_key(pub_pem)
    if not isinstance(pub, Ed25519PublicKey):
        return SignatureCheckResult(valid=False, kid=kid, reason="public key is not Ed25519")

    sig_version = match.group("v") or "1"
    body_without_nl = text[: match.start()].encode("utf-8")
    if sig_version == "2":
        # Domain-separated v=2 manifest signature (matches robot-md-gateway manifest_provenance.py)
        candidates: tuple[bytes, ...] = (MANIFEST_SIG_V2_CONTEXT + body_without_nl,)
    elif sig_version == "1":
        # Legacy v=1: verify against canonical body (without the single newline immediately before
        # the footer) as well as the body including that single newline (used by JS cell-scaffolder).
        body_with_nl = text[: match.start() + 1].encode("utf-8")
        candidates = (body_without_nl, body_with_nl)
    else:
        return SignatureCheckResult(
            valid=False, kid=kid, reason=f"unsupported ROBOT-MD-SIG version v={sig_version}"
        )

    for candidate in candidates:
        try:
            pub.verify(sig, candidate)
            return SignatureCheckResult(valid=True, kid=kid, reason="ok")
        except InvalidSignature:
            continue
    if gw_failure is not None:
        return gw_failure
    return SignatureCheckResult(
        valid=False, kid=kid, reason="signature did not verify against the body"
    )


PRESET_EMBODIMENTS: dict[str, dict[str, Any]] = {
    "so-arm101": {
        "hal_driver": "castor_hal.drivers.feetech_sts3215",
        "dof": 6,
        "workspace_box_m": {"x": [-0.20, 0.34], "y": [-0.34, 0.34], "z": [0.00, 0.25]},
        "exclusion_boxes_m": [
            {"name": "table_surface_keepout", "min": [-0.50, -0.50, -0.20], "max": [0.50, 0.50, 0.00]}
        ],
        "max_tcp_velocity_mps": 0.35,
        "max_contact_force_n": 25.0,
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
        "dof": 14,
        "workspace_box_m": {"x": [-0.60, 0.60], "y": [-0.60, 0.60], "z": [0.00, 0.35]},
        "exclusion_boxes_m": [
            {"name": "floor_plane", "min": [-0.65, -0.65, -0.05], "max": [0.65, 0.65, 0.00]},
            {"name": "bench_edge", "min": [0.55, -0.65, -0.05], "max": [0.75, 0.65, 0.35]},
        ],
        "max_tcp_velocity_mps": 0.20,
        "max_contact_force_n": 8.0,
        "min_bus_voltage_v": 6.6,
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
