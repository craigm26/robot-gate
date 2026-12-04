"""Offline-First, Air-Gap-Safe Physical-AI Hazard & Boundary Signature Registry.

Implements the Graft Robotics Hazard & Boundary Signature Registry (`graft.hazard_advisory/0.1`):
  1. Curated offline baseline of real physical-AI boundary advisories rooted in
     Graft Robotics bench & shop-floor engineering discoveries, extensible via a
     local/fleet overlay file (`.robot-gate/hazard_registry.json`) with ZERO
     silent network calls or telemetry uploads (ITAR / air-gap safe by default).
  2. Deterministic RFC 8785 JCS canonical hashing (`canonical_sha256`) and optional
     Ed25519 signature generation & fail-closed verification over canonical bytes.
  3. Zero-IP / Zero-PII anonymized incident export (`anonymize_incident_to_advisory`)
     that strips customer/org/operator/host/IP/path/SKU/coordinate data, runs a
     fail-closed leakage self-check, and emits an auditable `graft.hazard_advisory_draft/0.1`.
  4. Deterministic workspace coverage audit (`audit_cell_against_registry`) inspecting
     `ROBOT.md`, `gate.yaml`, `.robot-gate/gate_receipt.json`, `.robot-gate/trusted_peers.json`,
     sensor fabric specs, and custom overlays to report `COVERED` / `EXPOSED` / `ADVISORY_ONLY`
     per advisory with exact remediation actions and `registry_manifest_sha256`.

Mandatory Hardware Safety Boundary:
  0 PL/SIL credit; pair with hardwired ISO 13850 E-stop and ISO 13849-1 safety-rated PLC interlocks.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .bounded_bridge import canonical_json_bytes, sha256_canonical
from .gate import GateConfig, GateReceipt
from .interop import TRUSTED_PEERS_FILENAME, load_trusted_peers_file
from .manifest import EmbodimentSpec, RobotManifest, load_manifest

# --------------------------------------------------------------------------- Schemas & Constants
HAZARD_ADVISORY_SCHEMA = "graft.hazard_advisory/0.1"
HAZARD_ADVISORY_DRAFT_SCHEMA = "graft.hazard_advisory_draft/0.1"
HAZARD_REGISTRY_MANIFEST_SCHEMA = "graft.hazard_registry/0.1"
HAZARD_AUDIT_SCHEMA = "graft.hazard_registry_audit/0.1"

DEFAULT_OVERLAY_RELPATH = ".robot-gate/hazard_registry.json"

VALID_SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low")
SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3}

VALID_MODALITIES: tuple[str, ...] = (
    "thermal_power",
    "spatial_3d",
    "process_identity",
    "force_tactile",
    "interop",
    "runtime",
    "vision_audio",
)

VALID_AUDIT_STATUSES: tuple[str, ...] = ("COVERED", "EXPOSED", "ADVISORY_ONLY")

ISO_13850_HAZARD_BOUNDARY = (
    "0 PL/SIL credit; pair with hardwired ISO 13850 E-stop and ISO 13849-1 safety-rated PLC interlocks."
)

_CNC_EMBODIMENTS: frozenset[str] = frozenset(
    {
        "ur5e",
        "ur10e",
        "ur3e",
        "fairino_fr5",
        "fairino_fr10",
        "xarm6",
        "xarm7",
        "fanuc_crx",
        "kuka_iiwa",
        "abb_gofa",
    }
)

_KNOWN_EMBODIMENT_FAMILIES: tuple[str, ...] = (
    "so_arm101",
    "so_arm100",
    "lerobot_so101",
    "ur5e",
    "ur10e",
    "ur3e",
    "fairino_fr5",
    "fairino_fr10",
    "xarm6",
    "xarm7",
    "asimov_1",
    "microduck",
    "franka_panda",
    "fanuc_crx",
    "kuka_iiwa",
    "abb_gofa",
    "generic_arm",
)

_SPINDLE_ZONE_KEYWORDS: tuple[str, ...] = ("spindle", "cnc", "lathe", "mill", "chuck", "rotary")
_HANDOFF_ZONE_KEYWORDS: tuple[str, ...] = ("handoff", "shared", "transfer", "collab", "exchange")


# --------------------------------------------------------------------------- Helpers
def _utc_now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _jcs_sha256_hex(obj: Any) -> str:
    """Compute RFC 8785 JCS SHA-256 as a 64-character lowercase hex digest."""
    raw = str(sha256_canonical(obj)).strip().lower()
    if raw.startswith("sha256:"):
        return raw[len("sha256:") :]
    return raw


def normalize_embodiment_name(name: str | None) -> str:
    if not name:
        return "*"
    cleaned = str(name).strip().lower().replace("-", "_").replace(" ", "_")
    cleaned = re.sub(r"[^a-z0-9_*]", "_", cleaned)
    cleaned = re.sub(r"_+", "_", cleaned).strip("_")
    return cleaned or "*"


def _normalize_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float not permitted in canonical advisory: {value!r}")
        return value
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(v) for v in value]
    if isinstance(value, Mapping):
        return {
            str(k): _normalize_json_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))
        }
    return str(value)


def _pem_to_bytes(key_pem: str | bytes | Path) -> bytes:
    if isinstance(key_pem, Path):
        return key_pem.read_bytes()
    if isinstance(key_pem, bytes):
        return key_pem
    if isinstance(key_pem, str):
        return key_pem.encode("utf-8")
    raise TypeError(f"Unsupported PEM key input type: {type(key_pem).__name__}")


def _load_ed25519_private_key(private_key_pem: str | bytes | Path) -> Ed25519PrivateKey:
    priv = serialization.load_pem_private_key(_pem_to_bytes(private_key_pem), password=None)
    if not isinstance(priv, Ed25519PrivateKey):
        raise ValueError("Advisory signing key must be Ed25519")
    return priv


def _load_ed25519_public_key(public_key_pem: str | bytes | Path) -> Ed25519PublicKey:
    pub = serialization.load_pem_public_key(_pem_to_bytes(public_key_pem))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Advisory verification key must be Ed25519")
    return pub


# --------------------------------------------------------------------------- 1. HazardAdvisory Schema
@dataclass(frozen=True)
class HazardAdvisory:
    """Verifiable physical-AI hazard & boundary advisory (`graft.hazard_advisory/0.1`)."""

    advisory_id: str
    title: str
    severity: str
    embodiments: tuple[str, ...]
    modalities: tuple[str, ...]
    failure_class: str
    trigger_condition: str
    deny_code: str
    remediation_summary: str
    recommended_rule: dict[str, Any] = field(default_factory=dict)
    iso_13850_boundary: str = ISO_13850_HAZARD_BOUNDARY
    schema: str = HAZARD_ADVISORY_SCHEMA
    canonical_sha256: str = ""
    signature: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        adv_id = str(self.advisory_id).strip()
        if not adv_id:
            raise ValueError("advisory_id must be non-empty")
        object.__setattr__(self, "advisory_id", adv_id)

        title = str(self.title).strip()
        if not title:
            raise ValueError(f"{adv_id}: title must be non-empty")
        object.__setattr__(self, "title", title)

        sev = str(self.severity).strip().lower()
        if sev not in VALID_SEVERITIES:
            raise ValueError(
                f"{adv_id}: invalid severity {self.severity!r}; expected one of {', '.join(VALID_SEVERITIES)}"
            )
        object.__setattr__(self, "severity", sev)

        raw_embs = (self.embodiments,) if isinstance(self.embodiments, str) else tuple(self.embodiments)
        embs = tuple(normalize_embodiment_name(e) for e in raw_embs if str(e).strip())
        if not embs:
            raise ValueError(f"{adv_id}: embodiments must contain at least one entry (or '*')")
        object.__setattr__(self, "embodiments", embs)

        raw_mods = (self.modalities,) if isinstance(self.modalities, str) else tuple(self.modalities)
        mods = tuple(str(m).strip().lower() for m in raw_mods if str(m).strip())
        if not mods:
            raise ValueError(f"{adv_id}: modalities must contain at least one entry")
        invalid_mods = [m for m in mods if m not in VALID_MODALITIES]
        if invalid_mods:
            raise ValueError(
                f"{adv_id}: invalid modalities {invalid_mods!r}; expected subset of {', '.join(VALID_MODALITIES)}"
            )
        object.__setattr__(self, "modalities", mods)

        for fname in ("failure_class", "trigger_condition", "deny_code", "remediation_summary"):
            val = str(getattr(self, fname)).strip()
            if not val:
                raise ValueError(f"{adv_id}: {fname} must be non-empty")
            object.__setattr__(self, fname, val)

        boundary = str(self.iso_13850_boundary or "").strip()
        if "0 pl/sil" not in boundary.lower() or "iso 13850" not in boundary.lower():
            raise ValueError(
                f"{adv_id}: iso_13850_boundary must explicitly state '0 PL/SIL' and 'ISO 13850'"
            )
        object.__setattr__(self, "iso_13850_boundary", boundary)

        if not isinstance(self.recommended_rule, Mapping):
            raise ValueError(f"{adv_id}: recommended_rule must be a mapping")
        object.__setattr__(self, "recommended_rule", _normalize_json_value(dict(self.recommended_rule)))

        schema_str = str(self.schema or HAZARD_ADVISORY_SCHEMA).strip()
        if schema_str != HAZARD_ADVISORY_SCHEMA:
            raise ValueError(f"{adv_id}: unsupported schema {schema_str!r}; expected {HAZARD_ADVISORY_SCHEMA!r}")
        object.__setattr__(self, "schema", schema_str)

        if self.signature is not None:
            if not isinstance(self.signature, Mapping):
                raise ValueError(f"{adv_id}: signature must be a mapping or None")
            object.__setattr__(self, "signature", _normalize_json_value(dict(self.signature)))

        # Auto-compute RFC 8785 JCS SHA-256 when omitted; preserve provided value so tamper checks catch mismatches.
        digest = str(self.canonical_sha256 or "").strip().lower()
        if not digest:
            digest = self.compute_canonical_sha256()
        object.__setattr__(self, "canonical_sha256", digest)

    def canonical_body(self) -> dict[str, Any]:
        """Return the canonical signable body (excludes `canonical_sha256` and `signature`)."""
        return {
            "schema": self.schema,
            "advisory_id": self.advisory_id,
            "title": self.title,
            "severity": self.severity,
            "embodiments": list(self.embodiments),
            "modalities": list(self.modalities),
            "failure_class": self.failure_class,
            "trigger_condition": self.trigger_condition,
            "deny_code": self.deny_code,
            "remediation_summary": self.remediation_summary,
            "recommended_rule": self.recommended_rule,
            "iso_13850_boundary": self.iso_13850_boundary,
        }

    def compute_canonical_sha256(self) -> str:
        """Compute RFC 8785 JCS canonical SHA-256 hex digest over `canonical_body()`."""
        return _jcs_sha256_hex(self.canonical_body())

    def verify_digest(self) -> tuple[bool, str]:
        """Fail-closed check that `canonical_sha256` matches RFC 8785 JCS digest of body."""
        expected = self.compute_canonical_sha256()
        if self.canonical_sha256 != expected:
            return (
                False,
                f"{self.advisory_id}: canonical_sha256 mismatch "
                f"(claimed={self.canonical_sha256[:16]}, computed={expected[:16]})",
            )
        return True, "ok (jcs-sha256)"

    def applies_to(self, embodiment: str | None) -> bool:
        """Return True if this advisory applies to `embodiment` (or all embodiments when None/'*')."""
        if not embodiment or normalize_embodiment_name(embodiment) == "*":
            return True
        if "*" in self.embodiments:
            return True
        norm = normalize_embodiment_name(embodiment)
        for target in self.embodiments:
            if target == norm:
                return True
            if norm.startswith(f"{target}_"):
                return True
        return False

    def to_dict(self) -> dict[str, Any]:
        out = self.canonical_body()
        out["canonical_sha256"] = self.canonical_sha256
        out["signature"] = dict(self.signature) if self.signature is not None else None
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> HazardAdvisory:
        if not isinstance(raw, Mapping):
            raise ValueError("HazardAdvisory entry must be a JSON object")
        required = (
            "advisory_id",
            "title",
            "severity",
            "embodiments",
            "modalities",
            "failure_class",
            "trigger_condition",
            "deny_code",
            "remediation_summary",
        )
        missing = [k for k in required if k not in raw]
        if missing:
            raise ValueError(f"HazardAdvisory missing required field(s): {', '.join(missing)}")
        return cls(
            advisory_id=str(raw["advisory_id"]),
            title=str(raw["title"]),
            severity=str(raw["severity"]),
            embodiments=tuple(raw["embodiments"]) if not isinstance(raw["embodiments"], str) else (raw["embodiments"],),
            modalities=tuple(raw["modalities"]) if not isinstance(raw["modalities"], str) else (raw["modalities"],),
            failure_class=str(raw["failure_class"]),
            trigger_condition=str(raw["trigger_condition"]),
            deny_code=str(raw["deny_code"]),
            remediation_summary=str(raw["remediation_summary"]),
            recommended_rule=dict(raw.get("recommended_rule") or {}),
            iso_13850_boundary=str(raw.get("iso_13850_boundary", ISO_13850_HAZARD_BOUNDARY)),
            schema=str(raw.get("schema", HAZARD_ADVISORY_SCHEMA)),
            canonical_sha256=str(raw.get("canonical_sha256") or ""),
            signature=dict(raw["signature"]) if isinstance(raw.get("signature"), Mapping) else None,
        )


def sign_advisory(
    advisory: HazardAdvisory,
    private_key_pem: str | bytes | Path,
    *,
    key_id: str = "graft-registry-1",
    signed_at_utc: str | None = None,
) -> HazardAdvisory:
    """Sign a `HazardAdvisory` with Ed25519 over RFC 8785 JCS canonical body bytes."""
    kid = str(key_id).strip()
    if not kid:
        raise ValueError("key_id must be non-empty")
    priv = _load_ed25519_private_key(private_key_pem)
    body = advisory.canonical_body()
    raw_bytes = canonical_json_bytes(body)
    digest = _jcs_sha256_hex(body)
    sig_b64 = base64.b64encode(priv.sign(raw_bytes)).decode("ascii")
    sig_block = {
        "alg": "Ed25519",
        "key_id": kid,
        "sig_b64": sig_b64,
        "signed_sha256": digest,
        "signed_at_utc": signed_at_utc or _utc_now_iso(),
    }
    return replace(advisory, canonical_sha256=digest, signature=sig_block)


def verify_advisory_signature(
    advisory: HazardAdvisory | Mapping[str, Any],
    public_key_pem: str | bytes | Path,
    *,
    expected_key_id: str | None = None,
) -> tuple[bool, str]:
    """Fail-closed RFC 8785 JCS + Ed25519 verification of a `HazardAdvisory`."""
    try:
        adv = advisory if isinstance(advisory, HazardAdvisory) else HazardAdvisory.from_dict(advisory)
    except Exception as exc:
        return False, f"malformed advisory: {exc}"

    ok_digest, digest_msg = adv.verify_digest()
    if not ok_digest:
        return False, digest_msg

    sig = adv.signature
    if not isinstance(sig, Mapping):
        return False, f"{adv.advisory_id}: missing signature block"

    if str(sig.get("alg", "")).strip() != "Ed25519":
        return False, f"{adv.advisory_id}: unsupported signature alg {sig.get('alg')!r}"

    kid = str(sig.get("key_id", "")).strip()
    if not kid:
        return False, f"{adv.advisory_id}: missing signature key_id"
    if expected_key_id is not None and kid != expected_key_id:
        return False, f"{adv.advisory_id}: key_id {kid!r} does not match expected {expected_key_id!r}"

    signed_sha = str(sig.get("signed_sha256", "")).strip().lower()
    if signed_sha != adv.canonical_sha256:
        return False, f"{adv.advisory_id}: signature signed_sha256 does not match canonical_sha256"

    sig_b64 = sig.get("sig_b64")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        return False, f"{adv.advisory_id}: missing signature sig_b64"

    try:
        pub = _load_ed25519_public_key(public_key_pem)
    except Exception as exc:
        return False, f"{adv.advisory_id}: public key unreadable: {exc}"

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError):
        return False, f"{adv.advisory_id}: malformed base64 signature"
    if len(sig_bytes) != 64:
        return False, f"{adv.advisory_id}: invalid Ed25519 signature length ({len(sig_bytes)} bytes)"

    try:
        raw_bytes = canonical_json_bytes(adv.canonical_body())
        pub.verify(sig_bytes, raw_bytes)
    except InvalidSignature:
        return False, f"{adv.advisory_id}: Ed25519 signature invalid (tampering or wrong key)"
    except Exception as exc:
        return False, f"{adv.advisory_id}: Ed25519 verification error: {exc}"

    return True, f"ok (ed25519-jcs kid={kid})"


# --------------------------------------------------------------------------- 2. Bundled Curated Baseline (8 Advisories)
BUNDLED_ADVISORIES: tuple[HazardAdvisory, ...] = (
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0001",
        title="Feetech STS3215 serial checksum corruption, non-zero ERR byte, or <10.8V bus brownout",
        severity="critical",
        embodiments=("so_arm101", "so_arm100", "lerobot_so101"),
        modalities=("thermal_power", "runtime"),
        failure_class="serial_bus_checksum_and_brownout",
        trigger_condition=(
            "STS3215 status packet fails (~(ID+LEN+ERR+sum(PARAMS)))&0xFF == CHK, "
            "reports hardware ERR != 0x00 (voltage/overheating/overload/range), or bus voltage drops below 10.8V"
        ),
        deny_code="ERR_BUS_BROWNOUT",
        remediation_summary=(
            "Raise min_bus_voltage_v >= 10.8 in ROBOT.md, register a thermal_power hard_gate sensor in "
            "SensorFabric, and enforce fail-closed STS3215 checksum and ERR-byte inspection via sts3215.py."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "embodiment_patch": {"min_bus_voltage_v": 10.8, "max_temp_c": 60.0},
            "sensor_fabric": {
                "sensor_id": "sts3215_bus_power",
                "modality": "thermal_power",
                "criticality": "hard_gate",
                "freshness_ttl_ms": 500,
                "drift_bounds": {"min_voltage_v": 10.8, "max_temp_c": 60.0},
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0002",
        title="Serial port exclusive contention (EBUSY / competing daemon) before actuation",
        severity="high",
        embodiments=("so_arm101", "so_arm100", "lerobot_so101", "microduck"),
        modalities=("runtime",),
        failure_class="serial_port_exclusive_contention",
        trigger_condition=(
            "Competing process holds serial bus device (EBUSY), causing half-duplex frame interleaving "
            "or uncoordinated concurrent actuator torque writes"
        ),
        deny_code="ERR_SERIAL_PORT_CONTENTION",
        remediation_summary=(
            "Enable runtime_guards.serial_exclusive_lock=true in ROBOT.md, acquire non-blocking flock/TIOCEXCL "
            "before bus I/O, and enforce single-owner systemd harness deployment failing closed to HOLD on EBUSY."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "runtime_guards": {
                "serial_exclusive_lock": True,
                "fail_closed_on_ebusy": True,
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0003",
        title="Unmeasured Stage 2 hardware_drift (NOT_MEASURED under sim-only/static baseline)",
        severity="critical",
        embodiments=("*",),
        modalities=("runtime", "thermal_power"),
        failure_class="unmeasured_hardware_drift",
        trigger_condition=(
            "gate_receipt.json is missing or reports Stage 2 hardware_drift == NOT_MEASURED "
            "(sim-only or static baseline) prior to arming physical actuators"
        ),
        deny_code="ERR_HARDWARE_DRIFT_UNMEASURED",
        remediation_summary=(
            "Capture live actuator telemetry with `robot-gate snapshot --live` and obtain a passing measured "
            "Stage 2 hardware_drift receipt via `robot-gate check --live` before enabling physical torque."
        ),
        recommended_rule={
            "target": ".robot-gate/gate_receipt.json",
            "required_stage": {"name": "hardware_drift", "status": "PASS", "measured": True},
            "cli_action": "robot-gate check --dir . --live",
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0004",
        title="IEEE-754 NaN/Inf or partial-payload VLA policy output injection",
        severity="critical",
        embodiments=("*",),
        modalities=("runtime",),
        failure_class="non_finite_vla_command_injection",
        trigger_condition=(
            "VLA, LLM, or ROS 2 policy injects IEEE-754 NaN, +/-Inf, missing Cartesian axes, "
            "or truncated waypoint payloads into pre-flight motion dispatch"
        ),
        deny_code="NON_FINITE_COMMAND",
        remediation_summary=(
            "Sign ROBOT.md with Ed25519 (require_signed_manifest=true) and pass Stage 3 regression_suite "
            "(bounded-embodiment hostile-stream non-finite denial checks) before arming the cell."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "gate_patch": {"require_signed_manifest": True},
            "required_stage": {"name": "regression_suite", "status": "PASS"},
            "cli_action": "robot-gate check --dir . --sim-only",
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0005",
        title="CNC / rotary spindle active during robot entry without process_identity hard-gate",
        severity="critical",
        embodiments=("ur5e", "ur10e", "ur3e", "fairino_fr5", "fairino_fr10", "xarm6", "xarm7", "fanuc_crx", "kuka_iiwa", "abb_gofa"),
        modalities=("process_identity",),
        failure_class="spindle_interlock_missing",
        trigger_condition=(
            "Robot enters CNC work envelope while rotary spindle is active or chuck/door state is unverified "
            "because no process_identity hard_gate sensor is bound in ROBOT.md"
        ),
        deny_code="ERR_SPINDLE_INTERLOCK",
        remediation_summary=(
            "Register a process_identity hard_gate sensor (freshness_ttl_ms <= 500) in ROBOT.md sensors: "
            "and re-sign ROBOT.md; always pair with hardwired ISO 10218-2 / ISO 13850 spindle PLC interlocks."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "sensor_fabric": {
                "sensor_id": "cnc_spindle_interlock",
                "modality": "process_identity",
                "criticality": "hard_gate",
                "freshness_ttl_ms": 500,
                "transport": "modbus_tcp",
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0006",
        title="Stale LAN LiDAR / RGB-D world-model mesh beyond freshness TTL",
        severity="high",
        embodiments=("*",),
        modalities=("spatial_3d",),
        failure_class="stale_spatial_world_model",
        trigger_condition=(
            "LAN LiDAR or RGB-D spatial_3d sensor stream exceeds monotonic freshness_ttl_ms "
            "(or no spatial_3d hard_gate sensor is configured), permitting motion against stale obstacle geometry"
        ),
        deny_code="ERR_SENSOR_STALE",
        remediation_summary=(
            "Declare a spatial_3d hard_gate sensor in ROBOT.md sensors: with bounded monotonic "
            "freshness_ttl_ms <= 1000ms so stale depth/LiDAR feeds fail closed with ERR_SENSOR_STALE."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "sensor_fabric": {
                "sensor_id": "cell_lidar_0",
                "modality": "spatial_3d",
                "criticality": "hard_gate",
                "freshness_ttl_ms": 500,
                "frame_id": "base_link",
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0007",
        title="Multi-robot shared handoff zone collision without monotonic ZoneLease",
        severity="high",
        embodiments=("*",),
        modalities=("interop", "spatial_3d"),
        failure_class="unleased_shared_zone_collision",
        trigger_condition=(
            "Cooperating robots enter a shared handoff region without an active monotonic ZoneLease "
            "(500..5000ms TTL, fail-closed KEEP_OUT) and Ed25519 TrustedPeer verification"
        ),
        deny_code="ERR_ZONE_LEASE_CONFLICT",
        remediation_summary=(
            "Configure .robot-gate/trusted_peers.json with Ed25519 peer keys and enable interop.require_zone_lease=true "
            "with monotonic zone_lease_ttl_ms in 500..5000ms; pair with ISO 10218-2 safety-rated PLC zone interlocks."
        ),
        recommended_rule={
            "target": ".robot-gate/trusted_peers.json",
            "interop_patch": {
                "require_zone_lease": True,
                "zone_lease_ttl_ms": 2000,
                "fail_closed_default": "KEEP_OUT",
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
    HazardAdvisory(
        advisory_id="GRAFT-ADV-2026-0008",
        title="High-inertia or wet-part grasp without gripper slip safety factor",
        severity="high",
        embodiments=("*",),
        modalities=("force_tactile",),
        failure_class="gripper_slip_safety_factor_missing",
        trigger_condition=(
            "High-inertia payload or coolant-wet workpiece grasped without mechanics.py end_effector "
            "slip_safety_factor >= 1.8 and force_tactile hard_gate enforcement"
        ),
        deny_code="SLIP_RISK",
        remediation_summary=(
            "Declare an end_effector block in ROBOT.md with slip_safety_factor >= 1.8 and register a "
            "force_tactile hard_gate sensor in SensorFabric to prevent wet/high-inertia drop events."
        ),
        recommended_rule={
            "target": "ROBOT.md",
            "end_effector_patch": {"slip_safety_factor": 1.8, "slip_guard_drop_pct": 15.0},
            "sensor_fabric": {
                "sensor_id": "wrist_ft_sensor",
                "modality": "force_tactile",
                "criticality": "hard_gate",
                "freshness_ttl_ms": 250,
            },
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    ),
)


# --------------------------------------------------------------------------- 3. Offline Registry Loader
class HazardRegistry:
    """Offline-first registry combining bundled baseline advisories and optional local/fleet overlay."""

    def __init__(
        self,
        advisories: Iterable[HazardAdvisory] = BUNDLED_ADVISORIES,
        *,
        overlay_loaded: bool = False,
        overlay_path: Path | None = None,
    ) -> None:
        by_id: dict[str, HazardAdvisory] = {}
        for adv in advisories:
            if not isinstance(adv, HazardAdvisory):
                raise TypeError(f"Expected HazardAdvisory, got {type(adv).__name__}")
            by_id[adv.advisory_id] = adv
        self._by_id: dict[str, HazardAdvisory] = dict(sorted(by_id.items(), key=lambda kv: kv[0]))
        self.overlay_loaded = bool(overlay_loaded)
        self.overlay_path = str(overlay_path) if overlay_path is not None else None

    @classmethod
    def load(
        cls,
        workspace_dir: Path | str | None = None,
        *,
        overlay_path: Path | str | None = None,
        require_valid_digests: bool = True,
        public_key_pem: str | bytes | Path | None = None,
    ) -> HazardRegistry:
        """Load bundled baseline + optional local/fleet `.robot-gate/hazard_registry.json` overlay.

        Strictly offline (0 network calls). Fails closed on malformed overlay JSON or tampered digests.
        """
        merged: dict[str, HazardAdvisory] = {adv.advisory_id: adv for adv in BUNDLED_ADVISORIES}
        resolved_overlay: Path | None = None
        if overlay_path is not None:
            resolved_overlay = Path(overlay_path).resolve()
        elif workspace_dir is not None:
            candidate = Path(workspace_dir).resolve() / DEFAULT_OVERLAY_RELPATH
            if candidate.is_file():
                resolved_overlay = candidate

        overlay_loaded = False
        if resolved_overlay is not None and resolved_overlay.is_file():
            raw = json.loads(resolved_overlay.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                items = raw
            elif isinstance(raw, dict) and isinstance(raw.get("advisories"), list):
                items = raw["advisories"]
            else:
                raise ValueError(
                    f"Overlay {resolved_overlay} must be a JSON array or object with 'advisories' list"
                )
            for item in items:
                adv = HazardAdvisory.from_dict(item)
                if require_valid_digests:
                    ok, msg = adv.verify_digest()
                    if not ok:
                        raise ValueError(f"Overlay advisory failed integrity check: {msg}")
                if public_key_pem is not None:
                    ok_sig, sig_msg = verify_advisory_signature(adv, public_key_pem)
                    if not ok_sig:
                        raise ValueError(f"Overlay advisory failed Ed25519 signature check: {sig_msg}")
                merged[adv.advisory_id] = adv
            overlay_loaded = True
        elif overlay_path is not None:
            raise FileNotFoundError(f"Registry overlay file not found: {resolved_overlay}")

        return cls(
            merged.values(),
            overlay_loaded=overlay_loaded,
            overlay_path=resolved_overlay if overlay_loaded else None,
        )

    def get(self, advisory_id: str) -> HazardAdvisory | None:
        return self._by_id.get(str(advisory_id).strip())

    def list_advisories(
        self,
        *,
        embodiment: str | None = None,
        severity: str | None = None,
        modality: str | None = None,
    ) -> list[HazardAdvisory]:
        sev_filter = str(severity).strip().lower() if severity else None
        mod_filter = str(modality).strip().lower() if modality else None
        out: list[HazardAdvisory] = []
        for adv in self._by_id.values():
            if not adv.applies_to(embodiment):
                continue
            if sev_filter and adv.severity != sev_filter:
                continue
            if mod_filter and mod_filter not in adv.modalities:
                continue
            out.append(adv)
        out.sort(key=lambda a: (SEVERITY_RANK.get(a.severity, 99), a.advisory_id))
        return out

    def manifest_body(self) -> dict[str, Any]:
        return {
            "schema": HAZARD_REGISTRY_MANIFEST_SCHEMA,
            "count": len(self._by_id),
            "iso_13850_boundary": ISO_13850_HAZARD_BOUNDARY,
            "advisory_digests": {
                adv_id: adv.canonical_sha256 for adv_id, adv in sorted(self._by_id.items())
            },
        }

    def manifest_sha256(self) -> str:
        """Deterministic RFC 8785 JCS SHA-256 over the full active registry manifest."""
        return _jcs_sha256_hex(self.manifest_body())

    def to_manifest_dict(self, *, embodiment: str | None = None) -> dict[str, Any]:
        items = self.list_advisories(embodiment=embodiment)
        return {
            "schema": HAZARD_REGISTRY_MANIFEST_SCHEMA,
            "offline_only": True,
            "network_calls": 0,
            "overlay_loaded": self.overlay_loaded,
            "overlay_path": self.overlay_path,
            "embodiment_filter": normalize_embodiment_name(embodiment) if embodiment else None,
            "count": len(items),
            "total_registry_count": len(self._by_id),
            "registry_manifest_sha256": self.manifest_sha256(),
            "iso_13850_boundary": ISO_13850_HAZARD_BOUNDARY,
            "advisories": [a.to_dict() for a in items],
        }


# --------------------------------------------------------------------------- 4. Zero-IP / Zero-PII Anonymized Export
_STRIPPED_KEY_TOKENS: tuple[str, ...] = (
    "org",
    "organization",
    "company",
    "customer",
    "tenant",
    "facility",
    "factory",
    "plant",
    "shop",
    "site",
    "operator",
    "user",
    "email",
    "contact",
    "phone",
    "author",
    "owner",
    "host",
    "hostname",
    "fqdn",
    "ip",
    "mac",
    "url",
    "uri",
    "endpoint",
    "serial",
    "port",
    "tty",
    "device_path",
    "usb",
    "uuid",
    "hardware_id",
    "cell_id",
    "cell_name",
    "workspace",
    "cwd",
    "path",
    "file",
    "dir",
    "directory",
    "key",
    "token",
    "secret",
    "signature",
    "sku",
    "part",
    "product",
    "workpiece",
    "drawing",
    "cad",
    "gcode",
    "program",
    "job_id",
    "batch",
    "lot",
    "order",
    "coord",
    "xyz",
    "pose",
    "position",
    "waypoint",
    "trajectory",
    "joint",
    "tcp",
    "bmin",
    "bmax",
    "min_m",
    "max_m",
    "raw_frame",
    "raw_payload",
    "payload",
)

_SAFE_EXACT_KEYS: frozenset[str] = frozenset(
    {
        "deny_code",
        "reason_code",
        "code",
        "embodiment",
        "embodiment_family",
        "robot_type",
        "modality",
        "sensor_modality",
        "severity",
        "failure_class",
        "trigger",
        "trigger_condition",
        "reason",
        "message",
        "summary",
        "remediation",
        "remediation_summary",
        "notes",
        "event",
        "decision",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_IPV6_RE = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])")
_URL_RE = re.compile(r"\b(?:https?|wss?|ssh|ftp)://[^\s,;'\")>\]]+", re.IGNORECASE)
_HOST_DOMAIN_RE = re.compile(
    r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]{1,63})*"
    r"\.(?:local|internal|corp|lan|intranet|home|localdomain|com|net|org|io|ai|gov|mil)\b",
    re.IGNORECASE,
)
_DEV_PATH_RE = re.compile(r"/dev/[A-Za-z0-9_./-]+")
_ABS_POSIX_PATH_RE = re.compile(
    r"(?<!\w)/(?:home|Users|var|etc|opt|tmp|srv|mnt|root|usr|proc|sys|run|data|workspace|projects)/[^\s,;:'\"()\[\]{}]+"
)
_DEEP_POSIX_PATH_RE = re.compile(r"(?<!\w)/(?:[A-Za-z0-9._-]+/){2,}[A-Za-z0-9._-]+")
_WIN_PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\s,;:'\"()\[\]{}]+")
_COORD_TUPLE_RE = re.compile(
    r"[\[\(]\s*-?\d+(?:\.\d+)?\s*,\s*-?\d+(?:\.\d+)?(?:\s*,\s*-?\d+(?:\.\d+)?)+\s*[\]\)]"
)
_COORD_AXIS_RE = re.compile(
    r"\b[xyzXYZ]\s*[:=]\s*-?\d+(?:\.\d+)?(?:\s*[,;\s]+\s*[xyzXYZ]\s*[:=]\s*-?\d+(?:\.\d+)?)+"
)

_DENY_CODE_DEFAULTS: dict[str, dict[str, Any]] = {
    "ERR_BUS_BROWNOUT": {
        "modality": "thermal_power",
        "severity": "critical",
        "failure_class": "serial_bus_checksum_and_brownout",
        "remediation": "Enforce min_bus_voltage_v >= 10.8 in ROBOT.md and add a thermal_power hard_gate sensor.",
        "recommended_rule": {"target": "ROBOT.md", "embodiment_patch": {"min_bus_voltage_v": 10.8}},
    },
    "ERR_SERIAL_PORT_CONTENTION": {
        "modality": "runtime",
        "severity": "high",
        "failure_class": "serial_port_exclusive_contention",
        "remediation": "Enable runtime_guards.serial_exclusive_lock=true and enforce single-owner bus access.",
        "recommended_rule": {"target": "ROBOT.md", "runtime_guards": {"serial_exclusive_lock": True}},
    },
    "ERR_HARDWARE_DRIFT_UNMEASURED": {
        "modality": "runtime",
        "severity": "critical",
        "failure_class": "unmeasured_hardware_drift",
        "remediation": "Run `robot-gate check --live` to measure Stage 2 hardware_drift prior to arming torque.",
        "recommended_rule": {"target": ".robot-gate/gate_receipt.json", "cli_action": "robot-gate check --dir . --live"},
    },
    "NON_FINITE_COMMAND": {
        "modality": "runtime",
        "severity": "critical",
        "failure_class": "non_finite_vla_command_injection",
        "remediation": "Require Ed25519-signed ROBOT.md and Stage 3 hostile-stream regression before actuation.",
        "recommended_rule": {"target": "ROBOT.md", "gate_patch": {"require_signed_manifest": True}},
    },
    "ERR_SPINDLE_INTERLOCK": {
        "modality": "process_identity",
        "severity": "critical",
        "failure_class": "spindle_interlock_missing",
        "remediation": "Register a process_identity hard_gate sensor (TTL <= 500ms) and pair with hardwired PLC interlocks.",
        "recommended_rule": {
            "target": "ROBOT.md",
            "sensor_fabric": {"modality": "process_identity", "criticality": "hard_gate", "freshness_ttl_ms": 500},
        },
    },
    "ERR_SENSOR_STALE": {
        "modality": "spatial_3d",
        "severity": "high",
        "failure_class": "stale_spatial_world_model",
        "remediation": "Bind a spatial_3d hard_gate sensor with monotonic freshness_ttl_ms <= 1000ms.",
        "recommended_rule": {
            "target": "ROBOT.md",
            "sensor_fabric": {"modality": "spatial_3d", "criticality": "hard_gate", "freshness_ttl_ms": 500},
        },
    },
    "ERR_ZONE_LEASE_CONFLICT": {
        "modality": "interop",
        "severity": "high",
        "failure_class": "unleased_shared_zone_collision",
        "remediation": "Configure Ed25519 trusted_peers.json and enforce monotonic ZoneLease TTL (500..5000ms).",
        "recommended_rule": {"target": ".robot-gate/trusted_peers.json", "interop_patch": {"require_zone_lease": True}},
    },
    "SLIP_RISK": {
        "modality": "force_tactile",
        "severity": "high",
        "failure_class": "gripper_slip_safety_factor_missing",
        "remediation": "Configure end_effector.slip_safety_factor >= 1.8 and add a force_tactile hard_gate sensor.",
        "recommended_rule": {"target": "ROBOT.md", "end_effector_patch": {"slip_safety_factor": 1.8}},
    },
    "KEEPOUT_VIOLATION": {
        "modality": "spatial_3d",
        "severity": "critical",
        "failure_class": "keepout_zone_penetration",
        "remediation": "Verify ROBOT.md exclusion_boxes_m coverage and pass Stage 3 swept-path regression checks.",
        "recommended_rule": {"target": "ROBOT.md", "gate_patch": {"require_signed_manifest": True}},
    },
    "WORKSPACE_VIOLATION": {
        "modality": "spatial_3d",
        "severity": "high",
        "failure_class": "workspace_envelope_breach",
        "remediation": "Clamp policy outputs inside ROBOT.md workspace_box_m and enforce pre-flight gate checks.",
        "recommended_rule": {"target": "ROBOT.md", "gate_patch": {"require_signed_manifest": True}},
    },
    "FORCE_LIMIT_EXCEEDED": {
        "modality": "force_tactile",
        "severity": "high",
        "failure_class": "contact_force_limit_exceeded",
        "remediation": "Enforce ROBOT.md max_contact_force_n and bind a force_tactile hard_gate sensor.",
        "recommended_rule": {
            "target": "ROBOT.md",
            "sensor_fabric": {"modality": "force_tactile", "criticality": "hard_gate", "freshness_ttl_ms": 250},
        },
    },
}


def _is_sensitive_key(key: str) -> bool:
    low = key.strip().lower()
    if low in _SAFE_EXACT_KEYS:
        return False
    return any(tok in low for tok in _STRIPPED_KEY_TOKENS)


def _collect_sensitive_values(
    obj: Any,
    *,
    prefix: str = "",
    stripped_fields: set[str],
    sensitive_literals: set[str],
) -> None:
    if not isinstance(obj, Mapping):
        return
    for raw_k, val in obj.items():
        k = str(raw_k)
        full_key = f"{prefix}.{k}" if prefix else k
        if _is_sensitive_key(k):
            stripped_fields.add(full_key)
            _extract_literals(val, sensitive_literals)
        elif isinstance(val, Mapping):
            _collect_sensitive_values(
                val,
                prefix=full_key,
                stripped_fields=stripped_fields,
                sensitive_literals=sensitive_literals,
            )


def _extract_literals(val: Any, out: set[str]) -> None:
    if isinstance(val, str):
        cleaned = val.strip()
        if len(cleaned) >= 3:
            out.add(cleaned)
    elif isinstance(val, Mapping):
        for v in val.values():
            _extract_literals(v, out)
    elif isinstance(val, (list, tuple)):
        for v in val:
            _extract_literals(v, out)


def _scrub_text(
    text: str,
    *,
    sensitive_literals: Iterable[str],
    stripped_fields: set[str],
) -> str:
    s = str(text or "").strip()
    if not s:
        return ""

    # Replace longest sensitive literals first so substrings don't fragment matches
    for lit in sorted({x for x in sensitive_literals if len(x) >= 3}, key=len, reverse=True):
        pattern = re.compile(re.escape(lit), re.IGNORECASE)
        if pattern.search(s):
            s = pattern.sub("[REDACTED]", s)
            stripped_fields.add("text:sensitive_literal")

    replacements: tuple[tuple[re.Pattern[str], str, str], ...] = (
        (_EMAIL_RE, "[REDACTED_EMAIL]", "text:email"),
        (_URL_RE, "[REDACTED_URL]", "text:url"),
        (_DEV_PATH_RE, "[REDACTED_DEVICE_PATH]", "text:device_path"),
        (_ABS_POSIX_PATH_RE, "[REDACTED_PATH]", "text:file_path"),
        (_DEEP_POSIX_PATH_RE, "[REDACTED_PATH]", "text:file_path"),
        (_WIN_PATH_RE, "[REDACTED_PATH]", "text:file_path"),
        (_IPV4_RE, "[REDACTED_IP]", "text:ipv4"),
        (_IPV6_RE, "[REDACTED_IP]", "text:ipv6"),
        (_HOST_DOMAIN_RE, "[REDACTED_HOST]", "text:hostname"),
        (_COORD_TUPLE_RE, "[REDACTED_COORDS]", "text:coordinates"),
        (_COORD_AXIS_RE, "[REDACTED_COORDS]", "text:coordinates"),
    )
    for rx, repl, tag in replacements:
        if rx.search(s):
            s = rx.sub(repl, s)
            stripped_fields.add(tag)

    return re.sub(r"\s+", " ", s).strip()


def _generalize_embodiment_family(
    raw_embodiment: str | None,
    *,
    sensitive_literals: set[str],
    stripped_fields: set[str],
) -> str:
    if not raw_embodiment:
        return "generic_arm"
    raw_str = str(raw_embodiment).strip()
    norm = normalize_embodiment_name(raw_str)
    if norm == "*":
        return "*"
    for fam in _KNOWN_EMBODIMENT_FAMILIES:
        if norm == fam:
            return fam
        if norm.startswith(f"{fam}_"):
            stripped_fields.add("embodiment_instance_suffix")
            return fam
    # Never echo back customer-specific robot names, hostnames, emails, or arbitrary IDs
    low_raw = raw_str.lower()
    if (
        any(lit.lower() in low_raw for lit in sensitive_literals if len(lit) >= 3)
        or _EMAIL_RE.search(raw_str)
        or _IPV4_RE.search(raw_str)
        or "/" in raw_str
        or "\\" in raw_str
        or "." in raw_str
    ):
        stripped_fields.add("embodiment_identifier")
        return "generic_arm"
    stripped_fields.add("embodiment_custom_generalized")
    return "generic_arm"


def _assert_zero_pii_leakage(draft: Mapping[str, Any], sensitive_literals: Iterable[str]) -> None:
    """Fail-closed verification pass over serialized output JSON."""
    serialized = json.dumps(draft, sort_keys=True)
    for name, rx in (
        ("email", _EMAIL_RE),
        ("ipv4", _IPV4_RE),
        ("url", _URL_RE),
        ("device_path", _DEV_PATH_RE),
        ("posix_path", _ABS_POSIX_PATH_RE),
        ("win_path", _WIN_PATH_RE),
        ("coords", _COORD_TUPLE_RE),
    ):
        if rx.search(serialized):
            raise ValueError(f"Zero-PII self-check failed: residual {name} detected in anonymized draft")
    low_ser = serialized.lower()
    for lit in sensitive_literals:
        if len(lit) >= 4 and lit.lower() in low_ser:
            # Allow known generic words like "ur5e" if accidentally passed in an unrelated field?
            # No — sensitive_literals only come from explicitly stripped customer keys!
            raise ValueError("Zero-PII self-check failed: stripped customer value leaked into anonymized draft")


def anonymize_incident_to_advisory(
    incident: Mapping[str, Any] | None = None,
    *,
    deny_code: str | None = None,
    embodiment: str | None = None,
    modality: str | None = None,
    severity: str | None = None,
    failure_class: str | None = None,
) -> dict[str, Any]:
    """Strip ALL customer PII/IP/host/path/SKU/coordinate data and emit `graft.hazard_advisory_draft/0.1`.

    Strictly offline (0 network calls). Fails closed if residual PII/IP/path/coordinate
    patterns or stripped customer literals survive into the output payload.
    """
    raw = dict(incident) if isinstance(incident, Mapping) else {}
    stripped_fields: set[str] = set()
    sensitive_literals: set[str] = set()
    _collect_sensitive_values(raw, stripped_fields=stripped_fields, sensitive_literals=sensitive_literals)

    # Also detect unknown top-level keys not on the strict allowlist as stripped
    for k, v in raw.items():
        k_str = str(k)
        if k_str.lower() not in _SAFE_EXACT_KEYS and k_str not in stripped_fields:
            if not isinstance(v, Mapping):
                stripped_fields.add(k_str)
                _extract_literals(v, sensitive_literals)

    # Resolve deny_code
    raw_details = raw.get("details") if isinstance(raw.get("details"), Mapping) else {}
    resolved_deny = (
        deny_code
        or raw.get("deny_code")
        or raw.get("reason_code")
        or raw.get("code")
        or raw_details.get("deny_code")
        or raw_details.get("reason_code")
        or ""
    )
    resolved_deny_str = re.sub(r"[^A-Z0-9_]", "_", str(resolved_deny).strip().upper()).strip("_")
    if not resolved_deny_str:
        raise ValueError("deny_code is required (via --deny-code or incident payload)")

    defaults = _DENY_CODE_DEFAULTS.get(resolved_deny_str, {})

    raw_emb = embodiment or raw.get("embodiment") or raw.get("embodiment_family") or raw.get("robot_type")
    emb_family = _generalize_embodiment_family(
        str(raw_emb) if raw_emb is not None else None,
        sensitive_literals=sensitive_literals,
        stripped_fields=stripped_fields,
    )

    resolved_mod = str(
        modality or raw.get("modality") or raw.get("sensor_modality") or defaults.get("modality") or "runtime"
    ).strip().lower()
    if resolved_mod not in VALID_MODALITIES:
        resolved_mod = str(defaults.get("modality") or "runtime")

    resolved_sev = str(severity or raw.get("severity") or defaults.get("severity") or "high").strip().lower()
    if resolved_sev not in VALID_SEVERITIES:
        resolved_sev = str(defaults.get("severity") or "high")

    resolved_fc = str(
        failure_class
        or raw.get("failure_class")
        or defaults.get("failure_class")
        or resolved_deny_str.lower()
    ).strip().lower()
    resolved_fc = re.sub(r"[^a-z0-9_]", "_", resolved_fc).strip("_") or "boundary_violation"

    raw_trigger = (
        raw.get("trigger_condition")
        or raw.get("trigger")
        or raw.get("reason")
        or raw.get("message")
        or raw.get("summary")
        or raw_details.get("reason")
        or f"Pre-flight boundary gate denied action with {resolved_deny_str} on {emb_family}."
    )
    scrubbed_trigger = _scrub_text(
        str(raw_trigger),
        sensitive_literals=sensitive_literals,
        stripped_fields=stripped_fields,
    )
    if not scrubbed_trigger:
        scrubbed_trigger = f"Pre-flight boundary gate denied action with {resolved_deny_str}."

    raw_rem = (
        raw.get("remediation_summary")
        or raw.get("remediation")
        or defaults.get("remediation")
        or f"Configure deterministic ROBOT.md / SensorFabric boundary guard for {resolved_deny_str} and re-run robot-gate check."
    )
    scrubbed_rem = _scrub_text(
        str(raw_rem),
        sensitive_literals=sensitive_literals,
        stripped_fields=stripped_fields,
    )
    if not scrubbed_rem:
        scrubbed_rem = (
            f"Configure deterministic ROBOT.md / SensorFabric boundary guard for {resolved_deny_str}."
        )

    recommended_rule = _normalize_json_value(
        defaults.get("recommended_rule")
        or {
            "target": "ROBOT.md",
            "guard_modality": resolved_mod,
            "deny_code": resolved_deny_str,
        }
    )

    body: dict[str, Any] = {
        "schema": HAZARD_ADVISORY_DRAFT_SCHEMA,
        "embodiment_family": emb_family,
        "modality": resolved_mod,
        "deny_code": resolved_deny_str,
        "severity": resolved_sev,
        "failure_class": resolved_fc,
        "scrubbed_trigger_summary": scrubbed_trigger,
        "scrubbed_remediation": scrubbed_rem,
        "recommended_rule": recommended_rule,
        "iso_13850_boundary": ISO_13850_HAZARD_BOUNDARY,
        "pii_fields_stripped": sorted(stripped_fields),
        "opt_in_notice": (
            "Offline anonymized draft only (0 network calls). Review before opting in to share "
            "with the Graft Physical-AI Hazard Registry."
        ),
    }
    digest = _jcs_sha256_hex(body)
    draft: dict[str, Any] = {
        "draft_id": f"GRAFT-DRAFT-{digest[:12].upper()}",
        **body,
        "zero_pii_verified": True,
        "canonical_sha256": digest,
    }
    _assert_zero_pii_leakage(draft, sensitive_literals)
    return draft


# --------------------------------------------------------------------------- 5. Cell Coverage Audit
@dataclass(frozen=True)
class AdvisoryAuditFinding:
    advisory_id: str
    title: str
    severity: str
    deny_code: str
    modalities: tuple[str, ...]
    status: str  # "COVERED" | "EXPOSED" | "ADVISORY_ONLY"
    reason: str
    remediation_action: str
    recommended_rule: dict[str, Any]
    canonical_sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "advisory_id": self.advisory_id,
            "title": self.title,
            "severity": self.severity,
            "deny_code": self.deny_code,
            "modalities": list(self.modalities),
            "status": self.status,
            "reason": self.reason,
            "remediation_action": self.remediation_action,
            "recommended_rule": self.recommended_rule,
            "canonical_sha256": self.canonical_sha256,
        }


@dataclass(frozen=True)
class RegistryAuditResult:
    workspace_dir: str
    embodiment: str
    applicable_count: int
    covered_count: int
    exposed_count: int
    advisory_only_count: int
    critical_exposed_count: int
    coverage_pct: float
    findings: tuple[AdvisoryAuditFinding, ...]
    registry_manifest_sha256: str
    overlay_loaded: bool = False
    overlay_path: str | None = None
    iso_13850_boundary: str = ISO_13850_HAZARD_BOUNDARY
    schema: str = HAZARD_AUDIT_SCHEMA

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "offline_only": True,
            "network_calls": 0,
            "workspace_dir": self.workspace_dir,
            "embodiment": self.embodiment,
            "applicable_count": self.applicable_count,
            "covered_count": self.covered_count,
            "exposed_count": self.exposed_count,
            "advisory_only_count": self.advisory_only_count,
            "critical_exposed_count": self.critical_exposed_count,
            "coverage_pct": self.coverage_pct,
            "registry_manifest_sha256": self.registry_manifest_sha256,
            "overlay_loaded": self.overlay_loaded,
            "overlay_path": self.overlay_path,
            "iso_13850_boundary": self.iso_13850_boundary,
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class _WorkspaceAuditContext:
    root: Path
    manifest: RobotManifest | None
    embodiment_name: str
    embodiment: EmbodimentSpec | None
    raw_manifest_data: dict[str, Any]
    gate_config: GateConfig | None
    receipt: GateReceipt | None
    sensors: tuple[dict[str, Any], ...]
    trusted_peers: tuple[Any, ...]
    trusted_peers_file_exists: bool
    has_cnc_spindle_zone: bool
    has_multi_robot_indicators: bool
    runtime_guards: dict[str, Any]
    interop_cfg: dict[str, Any]
    mitigated_advisories: frozenset[str]


def _load_workspace_sensors(root: Path, raw_manifest: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    sensors: list[dict[str, Any]] = []
    if isinstance(raw_manifest.get("sensors"), list):
        for s in raw_manifest["sensors"]:
            if isinstance(s, Mapping):
                sensors.append(dict(s))
    sf_path = root / ".robot-gate" / "sensor_fabric.json"
    if sf_path.is_file():
        try:
            sf_doc = json.loads(sf_path.read_text(encoding="utf-8"))
            sf_items = sf_doc.get("sensors") if isinstance(sf_doc, Mapping) else sf_doc
            if isinstance(sf_items, list):
                for s in sf_items:
                    if isinstance(s, Mapping):
                        sensors.append(dict(s))
        except Exception:
            pass
    return tuple(sensors)


def _has_hard_gate_sensor(
    sensors: tuple[dict[str, Any], ...],
    modality: str,
    *,
    max_ttl_ms: int | None = None,
) -> tuple[bool, str]:
    matching = [s for s in sensors if str(s.get("modality", "")).strip().lower() == modality]
    if not matching:
        return False, f"no '{modality}' sensor registered in ROBOT.md sensors:"
    hard_gates = [s for s in matching if str(s.get("criticality", "")).strip().lower() == "hard_gate"]
    if not hard_gates:
        return False, f"'{modality}' sensor(s) registered as advisory-only (requires criticality: hard_gate)"
    if max_ttl_ms is not None:
        bounded = []
        for s in hard_gates:
            ttl = s.get("freshness_ttl_ms")
            if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and 0 < float(ttl) <= max_ttl_ms:
                bounded.append(s)
        if not bounded:
            return False, f"'{modality}' hard_gate sensor lacks bounded freshness_ttl_ms <= {max_ttl_ms}ms"
        return True, f"'{modality}' hard_gate sensor '{bounded[0].get('sensor_id', 'unknown')}' active (TTL={bounded[0].get('freshness_ttl_ms')}ms)"
    return True, f"'{modality}' hard_gate sensor '{hard_gates[0].get('sensor_id', 'unknown')}' active"


def _inspect_workspace(root: Path, embodiment_override: str | None = None) -> _WorkspaceAuditContext:
    gate_cfg: GateConfig | None = None
    gate_yaml = root / "gate.yaml"
    if gate_yaml.is_file():
        try:
            gate_cfg = GateConfig.load(gate_yaml)
        except Exception:
            gate_cfg = None

    manifest_path = root / (gate_cfg.manifest_path if gate_cfg else "ROBOT.md")
    manifest: RobotManifest | None = None
    raw_data: dict[str, Any] = {}
    if manifest_path.is_file():
        try:
            manifest = load_manifest(manifest_path)
            raw_data = dict(manifest.data)
        except Exception:
            try:
                parsed = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    raw_data = parsed
            except Exception:
                raw_data = {}

    emb_name = embodiment_override or (gate_cfg.embodiment if gate_cfg else None)
    emb_spec: EmbodimentSpec | None = None
    if manifest is not None and manifest.embodiments:
        if emb_name and emb_name in manifest.embodiments:
            emb_spec = manifest.embodiments[emb_name]
        elif emb_name:
            norm_target = normalize_embodiment_name(emb_name)
            for k, v in manifest.embodiments.items():
                if normalize_embodiment_name(k) == norm_target:
                    emb_spec = v
                    emb_name = k
                    break
        if emb_spec is None:
            emb_spec = manifest.get_embodiment()
            emb_name = emb_spec.name
    emb_name_final = normalize_embodiment_name(emb_name or "unknown")

    receipt: GateReceipt | None = None
    receipt_rel = gate_cfg.receipt_path if gate_cfg else ".robot-gate/gate_receipt.json"
    receipt_path = root / receipt_rel
    if receipt_path.is_file():
        try:
            receipt = GateReceipt.load(receipt_path)
        except Exception:
            receipt = None

    sensors = _load_workspace_sensors(root, raw_data)

    peers_path = root / ".robot-gate" / TRUSTED_PEERS_FILENAME
    peers_exists = peers_path.is_file()
    trusted_peers: tuple[Any, ...] = ()
    if peers_exists:
        try:
            loaded_peers, _peer_errs = load_trusted_peers_file(peers_path)
            trusted_peers = tuple(p for p in loaded_peers.values() if not p.revoked)
        except Exception:
            trusted_peers = ()

    exclusion_names = [ex.name.lower() for ex in emb_spec.exclusions] if emb_spec else []
    has_cnc_spindle_zone = any(
        any(kw in ex_name for kw in _SPINDLE_ZONE_KEYWORDS) for ex_name in exclusion_names
    )

    interop_cfg = dict(raw_data.get("interop") or {}) if isinstance(raw_data.get("interop"), Mapping) else {}
    has_handoff_zone = any(
        any(kw in ex_name for kw in _HANDOFF_ZONE_KEYWORDS) for ex_name in exclusion_names
    )
    multi_embodiments = manifest is not None and len(manifest.embodiments) > 1
    has_multi_robot = bool(
        peers_exists
        or interop_cfg
        or has_handoff_zone
        or multi_embodiments
        or isinstance(raw_data.get("trusted_peers"), list)
    )

    # Merge runtime_guards from top-level ROBOT.md and embodiment section
    runtime_guards: dict[str, Any] = {}
    if isinstance(raw_data.get("runtime_guards"), Mapping):
        runtime_guards.update(raw_data["runtime_guards"])
    raw_embs = raw_data.get("embodiments")
    if isinstance(raw_embs, Mapping) and emb_spec is not None:
        emb_raw = raw_embs.get(emb_spec.name)
        if isinstance(emb_raw, Mapping) and isinstance(emb_raw.get("runtime_guards"), Mapping):
            runtime_guards.update(emb_raw["runtime_guards"])
        if isinstance(emb_raw, Mapping) and "serial_exclusive_lock" in emb_raw:
            runtime_guards["serial_exclusive_lock"] = emb_raw["serial_exclusive_lock"]
    if "serial_exclusive_lock" in raw_data:
        runtime_guards["serial_exclusive_lock"] = raw_data["serial_exclusive_lock"]

    mit_raw = raw_data.get("mitigated_advisories")
    mitigated = (
        frozenset(str(x).strip() for x in mit_raw if str(x).strip())
        if isinstance(mit_raw, list)
        else frozenset()
    )

    return _WorkspaceAuditContext(
        root=root,
        manifest=manifest,
        embodiment_name=emb_name_final,
        embodiment=emb_spec,
        raw_manifest_data=raw_data,
        gate_config=gate_cfg,
        receipt=receipt,
        sensors=sensors,
        trusted_peers=trusted_peers,
        trusted_peers_file_exists=peers_exists,
        has_cnc_spindle_zone=has_cnc_spindle_zone,
        has_multi_robot_indicators=has_multi_robot,
        runtime_guards=runtime_guards,
        interop_cfg=interop_cfg,
        mitigated_advisories=mitigated,
    )


def _evaluate_advisory_against_context(
    adv: HazardAdvisory,
    ctx: _WorkspaceAuditContext,
) -> AdvisoryAuditFinding:
    aid = adv.advisory_id

    if aid == "GRAFT-ADV-2026-0001":
        min_v = ctx.embodiment.min_bus_voltage_v if ctx.embodiment else 0.0
        has_tp, tp_note = _has_hard_gate_sensor(ctx.sensors, "thermal_power", max_ttl_ms=1000)
        if min_v >= 10.8 and has_tp:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason=f"min_bus_voltage_v={min_v:.1f}V >= 10.8V and {tp_note}",
                remediation_action="None required (maintain live STS3215 checksum/ERR checks).",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        gaps = []
        if min_v < 10.8:
            gaps.append(f"min_bus_voltage_v={min_v:.1f}V < 10.8V")
        if not has_tp:
            gaps.append(tp_note)
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason="; ".join(gaps),
            remediation_action=(
                "Set min_bus_voltage_v >= 10.8 in ROBOT.md and add a thermal_power hard_gate sensor "
                "(freshness_ttl_ms <= 1000ms), then re-sign ROBOT.md."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0002":
        lock_enabled = bool(ctx.runtime_guards.get("serial_exclusive_lock", False))
        if lock_enabled:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason="runtime_guards.serial_exclusive_lock is enabled in ROBOT.md",
                remediation_action="None required (keep single-owner systemd harness active).",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason="runtime_guards.serial_exclusive_lock not enabled in ROBOT.md",
            remediation_action=(
                "Add `runtime_guards: {serial_exclusive_lock: true, fail_closed_on_ebusy: true}` to ROBOT.md "
                "and deploy via `robot-gate install-systemd`."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0003":
        if ctx.receipt is None:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="EXPOSED",
                reason="No gate_receipt.json found in workspace",
                remediation_action="Run `robot-gate snapshot --live` and `robot-gate check --dir . --live`.",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        hw_status = ctx.receipt.stage_status("hardware_drift")
        hw_measured = ctx.receipt.is_stage_measured("hardware_drift")
        if ctx.receipt.passed and hw_status == "PASS" and hw_measured:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason="Latest gate_receipt.json passed measured Stage 2 hardware_drift",
                remediation_action="None required (re-run `robot-gate check --live` after hardware/config changes).",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason=f"Stage 2 hardware_drift is {hw_status} (measured={hw_measured}, receipt.passed={ctx.receipt.passed})",
            remediation_action="Run `robot-gate snapshot --live` followed by `robot-gate check --dir . --live` before arming torque.",
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0004":
        signed_manifest = bool(ctx.manifest and ctx.manifest.signature_b64)
        reg_passed = bool(
            ctx.receipt
            and ctx.receipt.stage_status("regression_suite") == "PASS"
            and ctx.receipt.stage_status("manifest_provenance") == "PASS"
        )
        if signed_manifest and reg_passed:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason="ROBOT.md is Ed25519-signed and Stage 3 regression_suite (hostile non-finite checks) passed",
                remediation_action="None required.",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        gaps = []
        if not signed_manifest:
            gaps.append("ROBOT.md lacks Ed25519 signature")
        if not reg_passed:
            gaps.append("Stage 3 regression_suite / manifest_provenance receipt not passing")
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason="; ".join(gaps),
            remediation_action="Sign ROBOT.md with Ed25519 (`robot-gate init --sign`) and run `robot-gate check --dir .`.",
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0005":
        has_proc, proc_note = _has_hard_gate_sensor(ctx.sensors, "process_identity", max_ttl_ms=1000)
        if has_proc:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason=proc_note,
                remediation_action="None required (verify hardwired ISO 13850 spindle PLC interlock in parallel).",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason=proc_note,
            remediation_action=(
                "Run `robot-gate sensors propose --id cnc_spindle_interlock --modality process_identity --ttl-ms 500`, "
                "add stanza to ROBOT.md, and re-sign ROBOT.md."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0006":
        has_sp, sp_note = _has_hard_gate_sensor(ctx.sensors, "spatial_3d", max_ttl_ms=1000)
        if has_sp:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason=sp_note,
                remediation_action="None required.",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason=sp_note,
            remediation_action=(
                "Run `robot-gate sensors propose --id cell_lidar_0 --modality spatial_3d --ttl-ms 500`, "
                "add stanza to ROBOT.md, and re-sign ROBOT.md."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0007":
        if not ctx.has_multi_robot_indicators:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="ADVISORY_ONLY",
                reason="Single-robot workspace detected (no trusted_peers.json, interop config, or handoff zone)",
                remediation_action=(
                    "Before adding a cooperating peer robot, register keys via `robot-gate interop add-peer` "
                    "and set `interop: {require_zone_lease: true, zone_lease_ttl_ms: 2000}` in ROBOT.md."
                ),
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        ttl_raw = ctx.interop_cfg.get("zone_lease_ttl_ms")
        ttl_ok = isinstance(ttl_raw, (int, float)) and not isinstance(ttl_raw, bool) and 500 <= float(ttl_raw) <= 5000
        lease_req = bool(ctx.interop_cfg.get("require_zone_lease", False))
        if ctx.trusted_peers and (lease_req or ttl_ok):
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason=(
                    f"{len(ctx.trusted_peers)} active Ed25519 trusted peer(s) configured with monotonic ZoneLease guard"
                ),
                remediation_action="None required (pair with ISO 10218-2 safety-rated PLC zone interlock).",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        gaps = []
        if not ctx.trusted_peers:
            gaps.append("no active non-revoked Ed25519 peers in .robot-gate/trusted_peers.json")
        if not (lease_req or ttl_ok):
            gaps.append("interop.require_zone_lease=true / zone_lease_ttl_ms (500..5000ms) missing in ROBOT.md")
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason="; ".join(gaps),
            remediation_action=(
                "Register peer keys with `robot-gate interop add-peer` and enable `interop.require_zone_lease: true` "
                "(zone_lease_ttl_ms: 2000) in ROBOT.md."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    if aid == "GRAFT-ADV-2026-0008":
        ee = ctx.embodiment.get_end_effector() if ctx.embodiment else None
        emb_low = str(ctx.embodiment_name or "").lower()
        if ee is None and any(
            tok in emb_low for tok in ("microduck", "open_duck", "openduck", "bittle", "unitree_go2", "boston_spot")
        ):
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="ADVISORY_ONLY",
                reason=(
                    f"Legged embodiment '{ctx.embodiment_name}' has no manipulator gripper (end_effector); "
                    "SLIP_RISK applies if a gripper is attached."
                ),
                remediation_action=(
                    "No gripper slip guard required for gripper-less legged locomotion. "
                    "If attaching a manipulator, declare `end_effector` with `slip_safety_factor >= 1.8`."
                ),
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        slip_sf = float(ee.slip_safety_factor) if ee is not None else 0.0
        has_ft, ft_note = _has_hard_gate_sensor(ctx.sensors, "force_tactile", max_ttl_ms=1000)
        if ee is not None and slip_sf >= 1.8 and has_ft:
            return AdvisoryAuditFinding(
                advisory_id=aid,
                title=adv.title,
                severity=adv.severity,
                deny_code=adv.deny_code,
                modalities=adv.modalities,
                status="COVERED",
                reason=f"end_effector '{ee.name}' slip_safety_factor={slip_sf:.2f} >= 1.8 and {ft_note}",
                remediation_action="None required.",
                recommended_rule=adv.recommended_rule,
                canonical_sha256=adv.canonical_sha256,
            )
        gaps = []
        if ee is None:
            gaps.append("no end_effector mechanics block declared in ROBOT.md")
        elif slip_sf < 1.8:
            gaps.append(f"end_effector.slip_safety_factor={slip_sf:.2f} < 1.8")
        if not has_ft:
            gaps.append(ft_note)
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="EXPOSED",
            reason="; ".join(gaps),
            remediation_action=(
                "Declare `end_effector` with `slip_safety_factor >= 1.8` and a `force_tactile` hard_gate sensor "
                "in ROBOT.md, then re-sign ROBOT.md."
            ),
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    # Generic evaluator for custom / fleet overlay advisories
    if aid in ctx.mitigated_advisories:
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="COVERED",
            reason=f"{aid} explicitly recorded in ROBOT.md mitigated_advisories",
            remediation_action="None required.",
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    sf_rule = adv.recommended_rule.get("sensor_fabric") if isinstance(adv.recommended_rule, Mapping) else None
    if isinstance(sf_rule, Mapping) and sf_rule.get("modality"):
        req_mod = str(sf_rule["modality"]).strip().lower()
        req_ttl = sf_rule.get("freshness_ttl_ms")
        max_ttl = int(req_ttl) if isinstance(req_ttl, (int, float)) and req_ttl > 0 else None
        ok_sf, sf_note = _has_hard_gate_sensor(ctx.sensors, req_mod, max_ttl_ms=max_ttl)
        return AdvisoryAuditFinding(
            advisory_id=aid,
            title=adv.title,
            severity=adv.severity,
            deny_code=adv.deny_code,
            modalities=adv.modalities,
            status="COVERED" if ok_sf else "EXPOSED",
            reason=sf_note,
            remediation_action="None required." if ok_sf else adv.remediation_summary,
            recommended_rule=adv.recommended_rule,
            canonical_sha256=adv.canonical_sha256,
        )

    default_status = "EXPOSED" if adv.severity in ("critical", "high") else "ADVISORY_ONLY"
    return AdvisoryAuditFinding(
        advisory_id=aid,
        title=adv.title,
        severity=adv.severity,
        deny_code=adv.deny_code,
        modalities=adv.modalities,
        status=default_status,
        reason="Custom overlay advisory not yet satisfied in workspace ROBOT.md",
        remediation_action=adv.remediation_summary,
        recommended_rule=adv.recommended_rule,
        canonical_sha256=adv.canonical_sha256,
    )


def audit_cell_against_registry(
    workspace_dir: Path | str,
    *,
    embodiment: str | None = None,
    overlay_path: Path | str | None = None,
    registry: HazardRegistry | None = None,
) -> RegistryAuditResult:
    """Audit a robot-gate workspace against all applicable offline hazard advisories."""
    root = Path(workspace_dir).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Workspace directory not found: {root}")

    reg = registry if registry is not None else HazardRegistry.load(root, overlay_path=overlay_path)
    ctx = _inspect_workspace(root, embodiment_override=embodiment)

    applicable: list[HazardAdvisory] = []
    for adv in reg.list_advisories():
        if adv.applies_to(ctx.embodiment_name):
            applicable.append(adv)
        elif adv.advisory_id == "GRAFT-ADV-2026-0005" and ctx.has_cnc_spindle_zone:
            # Any cell declaring a CNC/spindle keep-out box is subject to spindle interlock audit
            applicable.append(adv)

    applicable.sort(key=lambda a: (SEVERITY_RANK.get(a.severity, 99), a.advisory_id))
    findings = tuple(_evaluate_advisory_against_context(adv, ctx) for adv in applicable)

    covered = sum(1 for f in findings if f.status == "COVERED")
    exposed = sum(1 for f in findings if f.status == "EXPOSED")
    advisory_only = sum(1 for f in findings if f.status == "ADVISORY_ONLY")
    crit_exposed = sum(1 for f in findings if f.status == "EXPOSED" and f.severity == "critical")

    enforced = covered + exposed
    coverage_pct = round((100.0 * covered / enforced), 1) if enforced > 0 else 100.0

    return RegistryAuditResult(
        workspace_dir=str(root),
        embodiment=ctx.embodiment_name,
        applicable_count=len(findings),
        covered_count=covered,
        exposed_count=exposed,
        advisory_only_count=advisory_only,
        critical_exposed_count=crit_exposed,
        coverage_pct=coverage_pct,
        findings=findings,
        registry_manifest_sha256=reg.manifest_sha256(),
        overlay_loaded=reg.overlay_loaded,
        overlay_path=reg.overlay_path,
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    )


# --------------------------------------------------------------------------- 6. Explicit Opt-In Sync & Submit
DEFAULT_HAZARD_FEED_URL = "https://graftrobotics.ai/api/hazards"
DEFAULT_HAZARD_DRAFT_URL = "https://graftrobotics.ai/api/hazards/drafts"
MAX_REMOTE_REGISTRY_BYTES = 2 * 1024 * 1024
MAX_SUBMIT_DRAFT_BYTES = 16 * 1024

_PRIVATE_KEY_RE = re.compile(r"BEGIN\s+[A-Z0-9 ]*PRIVATE KEY", re.IGNORECASE)
_CUSTOMER_ID_VALUE_RE = re.compile(
    r"\b(?:CUST|CUSTOMER|ACCT|TENANT|ORG|CLIENT)[-_][A-Za-z0-9]{3,}\b",
    re.IGNORECASE,
)
_ALLOWED_DRAFT_TOP_KEYS: frozenset[str] = frozenset(
    {
        "draft_id",
        "schema",
        "embodiment_family",
        "modality",
        "deny_code",
        "severity",
        "failure_class",
        "scrubbed_trigger_summary",
        "scrubbed_remediation",
        "recommended_rule",
        "iso_13850_boundary",
        "pii_fields_stripped",
        "opt_in_notice",
        "zero_pii_verified",
        "canonical_sha256",
    }
)


def _validate_http_url(url: str) -> str:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported registry URL (expected http/https): {url!r}")
    return str(url).strip()


def _verify_draft_zero_pii_fail_closed(draft: Mapping[str, Any]) -> bytes:
    """Strictly verify an anonymized draft contains zero PII/IP/paths/secrets before any network I/O."""
    if not isinstance(draft, Mapping):
        raise ValueError("draft must be a mapping")
    if draft.get("schema") != HAZARD_ADVISORY_DRAFT_SCHEMA:
        raise ValueError(f"draft schema must be {HAZARD_ADVISORY_DRAFT_SCHEMA!r}")
    if draft.get("zero_pii_verified") is False:
        raise ValueError("draft has zero_pii_verified=False; refusing to submit")

    unknown_keys = [str(k) for k in draft.keys() if str(k) not in _ALLOWED_DRAFT_TOP_KEYS]
    if unknown_keys:
        raise ValueError(f"draft contains disallowed top-level field(s): {', '.join(sorted(unknown_keys))}")

    for req in (
        "embodiment_family",
        "modality",
        "deny_code",
        "severity",
        "failure_class",
        "scrubbed_trigger_summary",
        "scrubbed_remediation",
        "iso_13850_boundary",
    ):
        val = draft.get(req)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"draft missing required string field {req!r}")

    boundary = str(draft["iso_13850_boundary"]).lower()
    if "0 pl/sil" not in boundary or "iso 13850" not in boundary:
        raise ValueError("draft iso_13850_boundary must explicitly state '0 PL/SIL' and 'ISO 13850'")

    def _scan(obj: Any, path: str = "") -> None:
        if isinstance(obj, str):
            for label, rx in (
                ("private_key", _PRIVATE_KEY_RE),
                ("email", _EMAIL_RE),
                ("ipv4", _IPV4_RE),
                ("ipv6", _IPV6_RE),
                ("url", _URL_RE),
                ("device_path", _DEV_PATH_RE),
                ("posix_path", _ABS_POSIX_PATH_RE),
                ("win_path", _WIN_PATH_RE),
                ("coords", _COORD_TUPLE_RE),
                ("coord_axes", _COORD_AXIS_RE),
                ("customer_id", _CUSTOMER_ID_VALUE_RE),
            ):
                if rx.search(obj):
                    raise ValueError(
                        f"Refusing to submit draft: zero-PII check failed ({label} detected at {path or 'payload'})"
                    )
            return
        if isinstance(obj, (list, tuple)):
            for idx, item in enumerate(obj):
                _scan(item, f"{path}[{idx}]")
            return
        if isinstance(obj, Mapping):
            if isinstance(obj.get("kty"), str) and isinstance(obj.get("d"), str):
                raise ValueError(f"Refusing to submit draft: JWK private key detected at {path or 'payload'}")
            for raw_k, val in obj.items():
                k = str(raw_k)
                child = f"{path}.{k}" if path else k
                if k not in _ALLOWED_DRAFT_TOP_KEYS and _is_sensitive_key(k):
                    raise ValueError(
                        f"Refusing to submit draft: sensitive/customer key {child!r} not permitted"
                    )
                _scan(val, child)

    _scan(draft)
    _assert_zero_pii_leakage(draft, ())

    payload_bytes = json.dumps(draft, sort_keys=True).encode("utf-8")
    if len(payload_bytes) > MAX_SUBMIT_DRAFT_BYTES:
        raise ValueError(
            f"Refusing to submit draft: payload size {len(payload_bytes)} exceeds {MAX_SUBMIT_DRAFT_BYTES} byte limit"
        )
    return payload_bytes


def sync_registry_from_url(
    url: str = DEFAULT_HAZARD_FEED_URL,
    out_path: Path | None = None,
    *,
    workspace_dir: Path | None = None,
    verify_key_path: Path | None = None,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Explicit opt-in fetch of `graft.hazard_registry/0.1` with fail-closed integrity checks.

    NEVER called automatically — robot-gate remains 100% air-gap safe by default.
    Validates every advisory's RFC 8785 JCS `canonical_sha256` (and Ed25519 signature if
    `verify_key_path` is provided) before atomically writing `.robot-gate/hazard_registry.json`.
    """
    clean_url = _validate_http_url(url)
    req = urllib.request.Request(
        clean_url,
        method="GET",
        headers={
            "Accept": "application/json",
            "User-Agent": "robot-gate-hazard-registry/0.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=float(timeout_s)) as resp:
            raw_bytes = resp.read(MAX_REMOTE_REGISTRY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Hazard registry sync failed with HTTP {exc.code} from {clean_url}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Hazard registry sync network error for {clean_url}: {exc.reason}") from exc

    if len(raw_bytes) > MAX_REMOTE_REGISTRY_BYTES:
        raise ValueError(f"Remote hazard registry exceeds {MAX_REMOTE_REGISTRY_BYTES} byte limit")

    try:
        doc = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Remote hazard registry is not valid UTF-8 JSON: {exc}") from exc

    if not isinstance(doc, Mapping):
        raise ValueError("Remote hazard registry payload must be a JSON object")
    if doc.get("schema") != HAZARD_REGISTRY_MANIFEST_SCHEMA:
        raise ValueError(
            f"Unsupported remote registry schema {doc.get('schema')!r}; expected {HAZARD_REGISTRY_MANIFEST_SCHEMA!r}"
        )

    raw_items = doc.get("advisories")
    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("Remote hazard registry must include a non-empty 'advisories' list")

    verify_key_pem: bytes | None = None
    if verify_key_path is not None:
        verify_key_pem = Path(verify_key_path).read_bytes()

    validated: list[HazardAdvisory] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            raise ValueError("Remote hazard advisory entry must be a JSON object")
        claimed_sha = str(item.get("canonical_sha256") or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", claimed_sha):
            raise ValueError(
                f"Remote advisory {item.get('advisory_id')!r} missing valid 64-hex canonical_sha256"
            )
        adv = HazardAdvisory.from_dict(item)
        ok_digest, digest_msg = adv.verify_digest()
        if not ok_digest:
            raise ValueError(f"Remote advisory failed canonical SHA-256 verification: {digest_msg}")
        if verify_key_pem is not None:
            ok_sig, sig_msg = verify_advisory_signature(adv, verify_key_pem)
            if not ok_sig:
                raise ValueError(f"Remote advisory failed Ed25519 signature verification: {sig_msg}")
        validated.append(adv)

    # Verify manifest digest when full unfiltered registry manifest hash is provided
    synced_registry = HazardRegistry(validated)
    computed_manifest_sha = synced_registry.manifest_sha256()
    claimed_manifest_sha = doc.get("registry_manifest_sha256")
    emb_filter = doc.get("embodiment_filter")
    total_count = doc.get("total_registry_count")
    if (
        isinstance(claimed_manifest_sha, str)
        and claimed_manifest_sha.strip()
        and emb_filter is None
        and (total_count is None or total_count == len(validated))
    ):
        if claimed_manifest_sha.strip().lower() != computed_manifest_sha:
            raise ValueError(
                "Remote registry_manifest_sha256 mismatch "
                f"(claimed={claimed_manifest_sha[:16]}, computed={computed_manifest_sha[:16]})"
            )

    if out_path is not None:
        target = Path(out_path).resolve()
    elif workspace_dir is not None:
        target = (Path(workspace_dir).resolve() / DEFAULT_OVERLAY_RELPATH).resolve()
    else:
        target = (Path.cwd() / DEFAULT_OVERLAY_RELPATH).resolve()

    overlay_doc: dict[str, Any] = {
        "schema": HAZARD_REGISTRY_MANIFEST_SCHEMA,
        "synced_from_url": clean_url,
        "synced_at_utc": _utc_now_iso(),
        "verified_ed25519": verify_key_pem is not None,
        "count": len(validated),
        "registry_manifest_sha256": computed_manifest_sha,
        "iso_13850_boundary": ISO_13850_HAZARD_BOUNDARY,
        "advisories": [adv.to_dict() for adv in validated],
    }

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        tmp_path.write_text(json.dumps(overlay_doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        os.replace(tmp_path, target)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    return {
        **overlay_doc,
        "written_path": str(target),
    }


def submit_anonymized_draft(
    draft: dict[str, Any],
    url: str = DEFAULT_HAZARD_DRAFT_URL,
    *,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Explicit opt-in HTTP POST of a locally zero-PII-verified `graft.hazard_advisory_draft/0.1`.

    NEVER called automatically — robot-gate remains 100% air-gap safe by default.
    Re-verifies zero-PII/IP/path/private-key constraints locally and fails closed BEFORE
    opening any network connection.
    """
    payload_bytes = _verify_draft_zero_pii_fail_closed(draft)
    clean_url = _validate_http_url(url)

    req = urllib.request.Request(
        clean_url,
        data=payload_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "robot-gate-hazard-registry/0.1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=float(timeout_s)) as resp:
            status_code = int(getattr(resp, "status", 200))
            body_text = resp.read(MAX_SUBMIT_DRAFT_BYTES * 4).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace") if exc.fp is not None else ""
        raise RuntimeError(
            f"Hazard draft submission rejected with HTTP {exc.code}: {err_body[:300]}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Hazard draft submission network error for {clean_url}: {exc.reason}") from exc

    try:
        parsed = json.loads(body_text) if body_text.strip() else {}
    except Exception as exc:
        raise RuntimeError(f"Invalid JSON response from {clean_url}: {exc}") from exc

    if not isinstance(parsed, dict):
        parsed = {"response": parsed}
    parsed["http_status"] = status_code
    return parsed


__all__ = [
    "BUNDLED_ADVISORIES",
    "DEFAULT_HAZARD_DRAFT_URL",
    "DEFAULT_HAZARD_FEED_URL",
    "DEFAULT_OVERLAY_RELPATH",
    "HAZARD_ADVISORY_DRAFT_SCHEMA",
    "HAZARD_ADVISORY_SCHEMA",
    "HAZARD_AUDIT_SCHEMA",
    "HAZARD_REGISTRY_MANIFEST_SCHEMA",
    "ISO_13850_HAZARD_BOUNDARY",
    "SEVERITY_RANK",
    "VALID_AUDIT_STATUSES",
    "VALID_MODALITIES",
    "VALID_SEVERITIES",
    "AdvisoryAuditFinding",
    "HazardAdvisory",
    "HazardRegistry",
    "RegistryAuditResult",
    "anonymize_incident_to_advisory",
    "audit_cell_against_registry",
    "normalize_embodiment_name",
    "sign_advisory",
    "submit_anonymized_draft",
    "sync_registry_from_url",
    "verify_advisory_signature",
]
