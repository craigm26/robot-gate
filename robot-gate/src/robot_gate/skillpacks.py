"""Vertical Job Skill Packs (`robot_gate.skillpacks`).

Pre-built, verifiable packages matching specific robot hardware to real shop jobs
(e.g. Haas VF-2 CNC tending, Asimov-1 shelf unpack/ship, SO-ARM101 kitting, CAN/J1939 ag).

Each Skill Pack bundles:
  - Verified Envelope 0.2 keep-in / keep-out template (validated via `bounded-embodiment`)
  - Known material & structural capacity specs (crush limits, payload, wet-coolant slip)
  - Minimal datum calibration list (typically 3 shop points -> <20 min onboarding)
  - Progressive L0 -> L3 Trust Ladder curriculum & frozen YAML skill templates
  - Deterministic RFC 8785 JCS fingerprint (`pack_sha256`)
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .bounded_bridge import build_envelope_doc, sha256_canonical, validate_envelope_doc
from .gate import GateConfig, refuse_if_served
from .manifest import (
    manifest_lock,
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from .telemetry import StaticBaselineProvider
from .trust import TrustLadder, TrustLevel


@dataclass(frozen=True)
class DatumPoint:
    name: str
    default_xyz_m: tuple[float, float, float]
    how_to_teach: str


@dataclass(frozen=True)
class SkillPack:
    pack_id: str
    title: str
    job_category: str
    supported_robots: tuple[str, ...]
    manifest_preset: str
    setup_time_min: int
    summary: str
    required_sensors: tuple[str, ...]
    optional_lan_sensors: tuple[str, ...]
    materials: tuple[str, ...]
    datums_to_teach: tuple[DatumPoint, ...]
    curriculum: dict[str, str]
    skills: dict[str, list[dict[str, Any]]]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["supported_robots"] = list(self.supported_robots)
        d["required_sensors"] = list(self.required_sensors)
        d["optional_lan_sensors"] = list(self.optional_lan_sensors)
        d["materials"] = list(self.materials)
        d["datums_to_teach"] = [
            {"name": dp.name, "default_xyz_m": list(dp.default_xyz_m), "how_to_teach": dp.how_to_teach}
            for dp in self.datums_to_teach
        ]
        d["pack_sha256"] = sha256_canonical(d)
        return d


SKILL_PACK_CATALOG: dict[str, SkillPack] = {
    "cnc-tending-haas-vf2": SkillPack(
        pack_id="cnc-tending-haas-vf2",
        title="CNC Machine Tending (Haas VF-2 / VMC)",
        job_category="cnc_machining",
        supported_robots=("ur5e", "fairino-fr5", "xarm6"),
        manifest_preset="ur5e",
        setup_time_min=20,
        summary=(
            "Load raw 6061/1018 stock through open VMC sliding doors into a Kurt vise, "
            "interlock cycle start, unload coolant-wet finished parts to QC nest, and block "
            "spindle/wall collisions via live MuJoCo 4.0 + LAN LiDAR meshes."
        ),
        required_sensors=("oakd_pro_rgb_d", "haas_plc_24v_door_reed", "kurt_vise_prox", "wrist_ft_6dof"),
        optional_lan_sensors=("lan_lidar_3d_bay_guard", "overhead_shop_cam"),
        materials=("aluminum_6061_t6", "aluminum_thin_bracket", "steel_1018"),
        datums_to_teach=(
            DatumPoint("handoff_nest", (-0.14, -0.02, 0.788), "Jog TCP to center of raw billet staging nest."),
            DatumPoint("door_window_entry", (0.92, 0.16, 1.06), "Jog TCP 15 cm outside center of open Haas doors."),
            DatumPoint("kurt_vise_seat", (1.00, 0.70, 0.93), "Jog TCP directly above vise jaw datum with billet seated."),
        ),
        curriculum={
            "L0_OBSERVE": "Scan Haas chamber + doorway, validate Envelope 0.2 keepouts (spindle head, walls), dry-run in MuJoCo 4.0.",
            "L1_ATOMIC_ASSIST": "Pick & place one dry 6061 billet on the handoff nest at 30% speed (3 verified HiTL runs).",
            "L2_SUPERVISED_CHAIN": "Open doors, enter straight +Y, seat billet in Kurt vise, cut, and unload wet part to QC at 60% speed (5 runs).",
            "L3_AUTONOMOUS_FROZEN": "Run frozen `skills/cnc_tending_shift.yaml` at 100% bounded speed with heartbeat & live LiDAR mesh guard.",
        },
        skills={
            "l1_dry_billet_pick": [
                {"action": "scan_zone", "zone": "workbench"},
                {"action": "check_part_mechanics", "part_id": "billet_6061", "grip_force_n": 65.0, "coolant_wet": False},
                {"action": "pick_and_seat", "datum": "handoff_nest", "speed_scale": 0.30},
            ],
            "l3_cnc_tending_shift": [
                {"action": "open_cnc_doors"},
                {"action": "pick_from_datum", "datum": "handoff_nest", "grip_force_n": 65.0},
                {"action": "move_via_datum", "datum": "door_window_entry"},
                {"action": "seat_in_vise", "datum": "kurt_vise_seat", "clamp_n": 2400.0},
                {"action": "retract_via_datum", "datum": "door_window_entry"},
                {"action": "close_cnc_doors_and_cut", "program": "O04012"},
                {"action": "open_cnc_doors"},
                {"action": "unload_wet_part_to_qc", "grip_force_n": 85.0, "coolant_wet": True},
            ],
        },
    ),
    "warehouse-unpack-and-ship-humanoid": SkillPack(
        pack_id="warehouse-unpack-and-ship-humanoid",
        title="Humanoid Shelf Unload, Unpack, Repack & Ship",
        job_category="logistics_kitting",
        supported_robots=("asimov-1",),
        manifest_preset="asimov-1",
        setup_time_min=15,
        summary=(
            "Day-1 progressive humanoid workflow: start with gentle single-hand small-box picks, "
            "graduate to bimanual shelf crate unloading (respecting 45 N cardboard crush limits & 5 kg "
            "bimanual payload cap), and finish with labeled outbound packaging."
        ),
        required_sensors=("oakd_ir_stereo", "wrist_ft_6dof", "torso_imu"),
        optional_lan_sensors=("lan_lidar_aisle_guard", "overhead_bench_cam"),
        materials=("corrugated_cardboard_ect32", "hdpe_shop_tote", "aluminum_thin_bracket"),
        datums_to_teach=(
            DatumPoint("inbound_shelf_mid", (-0.68, 0.37, 0.855), "Mark center of inbound supply crate on shelf (<=0.42 m reach)."),
            DatumPoint("bench_unpack_pad", (-0.26, -0.22, 0.746), "Mark maple workbench unpack pad center."),
            DatumPoint("outbound_ship_shelf", (-0.46, 0.37, 0.855), "Mark green outbound shipping shelf zone."),
        ),
        curriculum={
            "L0_OBSERVE": "Scan shelf & workbench with OAK-D Pro + LAN LiDAR; verify 0 reach/keepout violations in MuJoCo 4.0.",
            "L1_ATOMIC_ASSIST": "Day-1 starter: pick up one small bench box gently at 30% speed with human approval (3 verified runs).",
            "L2_SUPERVISED_CHAIN": "Bimanual shelf crate unload (<=45 N crush cap) & unpack 3 sub-items onto bench at 60% speed (5 runs).",
            "L3_AUTONOMOUS_FROZEN": "Autonomous inbound unpack -> QC verification -> sealed outbound shipping loop (`skills/repack_ship_shift.yaml`).",
        },
        skills={
            "l1_pick_small_object": [
                {"action": "scan_zone", "zone": "workbench"},
                {"action": "pick_small_object", "hitl_approved": True, "speed_scale": 0.30},
            ],
            "l3_repack_ship_shift": [
                {"action": "scan_zone", "zone": "inbound_shelf"},
                {"action": "check_part_mechanics", "part_id": "inbound_crate", "grip_force_n": 32.0, "bimanual": True},
                {"action": "unload_shelf_crate", "datum": "inbound_shelf_mid"},
                {"action": "unpack_crate_to_bench", "datum": "bench_unpack_pad"},
                {"action": "repackage_and_ship", "datum": "outbound_ship_shelf"},
            ],
        },
    ),
    "benchtop-kitting-and-qc-soarm101": SkillPack(
        pack_id="benchtop-kitting-and-qc-soarm101",
        title="Benchtop Kitting, Sorting & Optical QC (SO-ARM101)",
        job_category="benchtop_kitting",
        supported_robots=("so-arm101",),
        manifest_preset="so-arm101",
        setup_time_min=10,
        summary=(
            "Fast 10-minute Raspberry Pi 5 + Feetech STS3215 (/dev/ttyACM0) onboarding for "
            "lightweight electronics/hardware kitting, bin sorting, and visual inspection "
            "under a strict 0.35 kg payload & 18 N jaw ceiling."
        ),
        required_sensors=("feetech_bus_telemetry", "usb_overhead_cam"),
        optional_lan_sensors=("lan_bench_depth_cam",),
        materials=("delrin_acetal", "corrugated_cardboard_ect32", "hdpe_shop_tote"),
        datums_to_teach=(
            DatumPoint("pick_bin_a", (0.16, -0.12, 0.04), "Move gripper tip over source Bin A."),
            DatumPoint("kit_tray_center", (0.18, 0.02, 0.04), "Move gripper tip over target kitting tray."),
            DatumPoint("reject_chute", (0.12, 0.16, 0.06), "Move gripper tip over optical QC reject chute."),
        ),
        curriculum={
            "L0_OBSERVE": "Read 6/6 Feetech servo voltages (11.5-12.5 V) & temps (<65 C); verify table keep-out.",
            "L1_ATOMIC_ASSIST": "Pick one part from Bin A -> Kit Tray at 30% speed with human approval (3 clean runs).",
            "L2_SUPERVISED_CHAIN": "Assemble 3-part kit with gripper-width grasp verification & auto-retry (5 runs).",
            "L3_AUTONOMOUS_FROZEN": "Run frozen `skills/kitting_batch.yaml` offline on Pi 5 with zero Wi-Fi.",
        },
        skills={
            "l1_single_bin_pick": [
                {"action": "status.report"},
                {"action": "arm.move_bounded", "datum": "pick_bin_a", "speed_scale": 0.30},
                {"action": "tool.grip", "max_force_n": 10.0},
                {"action": "arm.move_bounded", "datum": "kit_tray_center", "speed_scale": 0.30},
                {"action": "tool.release"},
            ],
            "l3_kitting_batch": [
                {"action": "status.report"},
                {"action": "kit_cycle", "from": "pick_bin_a", "to": "kit_tray_center", "reject": "reject_chute"},
            ],
        },
    ),
    "mobile-farm-ag-can-j1939": SkillPack(
        pack_id="mobile-farm-ag-can-j1939",
        title="Field Implement & Section Control (CAN / J1939 / ROS 2)",
        job_category="agriculture_mobile",
        supported_robots=("can-j1939", "ros2-mobile", "fairino-fr5"),
        manifest_preset="fairino-fr5",
        setup_time_min=25,
        summary=(
            "Shadow-first `castor-hal` Skill Pack for CAN/J1939, ISOBUS, and ROS 2 field equipment: "
            "starts read-only (`L0`) logging bus telemetry and headland keep-outs before graduating "
            "to operator-approved section or implement actuation."
        ),
        required_sensors=("can_j1939_bus", "rtk_gnss_pose"),
        optional_lan_sensors=("cab_lidar_3d", "boom_rgb_cam"),
        materials=("hdpe_shop_tote", "steel_1018"),
        datums_to_teach=(
            DatumPoint("field_origin", (0.0, 0.0, 0.25), "Set RTK/local frame origin at field entry."),
            DatumPoint("headland_turn_zone", (0.45, 0.25, 0.40), "Declare headland keep-out / slow boundary."),
        ),
        curriculum={
            "L0_OBSERVE": "Read-only J1939/ISOBUS tap (can_estop=False safe observe) logging live bus frames & keepouts.",
            "L1_ATOMIC_ASSIST": "Operator-approved single boom/section state toggle at low speed (3 verified runs).",
            "L2_SUPERVISED_CHAIN": "Supervised headland section shutoff with 3 s cab heartbeat guard (5 runs).",
            "L3_AUTONOMOUS_FROZEN": "Frozen geofenced section-control schedule with automatic fail-closed stop on RTK/heartbeat loss.",
        },
        skills={
            "l1_section_check": [
                {"action": "status.report"},
                {"action": "verify_headland_bounds"},
            ],
        },
    ),
}


def list_skill_packs(*, robot: str | None = None, job: str | None = None) -> list[dict[str, Any]]:
    """Return catalog of Skill Packs optionally filtered by robot hardware or job keyword."""
    r_q = (robot or "").strip().lower()
    j_q = (job or "").strip().lower()
    out: list[dict[str, Any]] = []
    for sp in SKILL_PACK_CATALOG.values():
        if r_q and not any(r_q in r.lower() for r in sp.supported_robots):
            continue
        if j_q and (j_q not in sp.job_category.lower() and j_q not in sp.title.lower() and j_q not in sp.summary.lower()):
            continue
        out.append(sp.to_dict())
    return out


def install_skill_pack(
    pack_id: str,
    target_dir: Path,
    *,
    organization: str = "Graft Robotics Shop",
    sign: bool = True,
    datum_overrides: dict[str, list[float]] | None = None,
) -> dict[str, Any]:
    """Scaffold a ready-to-calibrate robot workspace from a vertical Skill Pack."""
    if pack_id not in SKILL_PACK_CATALOG:
        raise ValueError(f"Unknown skill pack '{pack_id}'. Available: {sorted(SKILL_PACK_CATALOG)}")
    sp = SKILL_PACK_CATALOG[pack_id]
    root = Path(target_dir).resolve()
    # Never into a folder a gate serves now: nothing is written (CellFolderServed).
    refuse_if_served(root)
    root.mkdir(parents=True, exist_ok=True)

    # 1. Write ROBOT.md + GateConfig + optional signing (ML-DSA-65 + Ed25519), under the
    # manifest lock every writer of ROBOT.md holds.
    manifest_path = root / "ROBOT.md"
    cfg = GateConfig(
        embodiment=sp.manifest_preset.replace("-", "_"),
        require_signed_manifest=sign,
        signing_kid=f"{pack_id}-key-1",
    )
    with manifest_lock(root):
        refuse_if_served(root)
        manifest_path.write_text(render_preset_manifest(sp.manifest_preset, organization=organization), encoding="utf-8")
        if sign:
            priv = root / cfg.private_key_path  # type: ignore[operator]
            pub = root / cfg.public_key_path  # type: ignore[operator]
            generate_ed25519_keypair(priv, pub)
            sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    # 2. Capture initial baseline snapshot & validate Envelope 0.2 via public bounded-embodiment
    emb = load_manifest(manifest_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    env_doc = build_envelope_doc(
        machine_id=f"{emb.name}_{pack_id}",
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
    )
    env_ok, env_note = validate_envelope_doc(env_doc)
    if not env_ok:
        raise RuntimeError(f"Skill pack envelope failed bounded-embodiment validation: {env_note}")
    (root / "envelope.json").write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")

    # 3. Write calibrated datums.yaml + skill_pack.yaml + starter/production YAML skills
    overrides = datum_overrides or {}
    datums_doc = {
        "pack_id": sp.pack_id,
        "datums": {
            dp.name: {
                "xyz_m": overrides.get(dp.name, list(dp.default_xyz_m)),
                "calibrated_on_site": dp.name in overrides,
                "how_to_teach": dp.how_to_teach,
            }
            for dp in sp.datums_to_teach
        },
    }
    (root / "datums.yaml").write_text(yaml.safe_dump(datums_doc, sort_keys=False), encoding="utf-8")

    pack_dict = sp.to_dict()
    (root / "skill_pack.yaml").write_text(yaml.safe_dump(pack_dict, sort_keys=False), encoding="utf-8")

    skills_dir = root / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    for sname, steps in sp.skills.items():
        (skills_dir / f"{sname}.yaml").write_text(
            yaml.safe_dump({"skill": sname, "pack_id": sp.pack_id, "steps": steps}, sort_keys=False),
            encoding="utf-8",
        )

    # 4. Initialize Trust Ladder safely at L0_OBSERVE for Day-1 onboarding
    trust_path = root / ".robot-gate" / "trust_ladder.json"
    legacy_trust_path = root / ".robot-gate" / "trust_state.json"
    if not trust_path.exists() and legacy_trust_path.exists():
        ladder = TrustLadder(legacy_trust_path)
        ladder.state_path = trust_path
    else:
        ladder = TrustLadder(trust_path)
    for rid in sp.supported_robots:
        ladder.get(rid)

    return {
        "installed": True,
        "pack_id": sp.pack_id,
        "title": sp.title,
        "workspace": str(root),
        "setup_time_min": sp.setup_time_min,
        "pack_sha256": pack_dict["pack_sha256"],
        "envelope_check": env_note,
        "datums_to_teach": [dp.name for dp in sp.datums_to_teach],
        "starting_trust_level": TrustLevel.L0_OBSERVE.name,
        "skills_written": sorted(sp.skills.keys()),
    }


__all__ = ["DatumPoint", "SKILL_PACK_CATALOG", "SkillPack", "install_skill_pack", "list_skill_packs"]
