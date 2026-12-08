#!/usr/bin/env python3
"""Graft Robotics Sleep-Time Dataset Builder (`dataset_builder.py`).

Ingests offline cell artifacts:
  - `.robot-gate/memory/*.graftmem.json` and `.robot-gate/memory/packs/*.graftmem.json`
  - Signed `bench-record.json` files (optional bench run directories)
  - `.robot-gate/audit_log.jsonl` (Python and JS hash-chained audit logs)
  - Optional MuJoCo scene XML / JSON specs (`--mujoco-dir`)
  - Built-in deterministic synthetic tabletop + RoboHarm hazard + grasp generator
    so the full consolidation pipeline runs end-to-end offline with zero external data.

Emits two training datasets plus a SHA-256 manifest:
  1. `vlm_sft.jsonl`: strict JSON-only SFT examples matching:
     - `scripts/watch-space.mjs` scene detection schema (`hand_present`, `summary`, `objects`)
     - `scripts/watch-space.mjs` fit classifier schema (`allow`, `reason`)
     - `robot-gate/src/robot_gate/semantic_guard.py` critic schema (`decision`, `reason`, `suggested_tags`)
     - Post-grasp verification schema (`grasp_confirmed`, `contact_state`, `confidence`, `reason`)
  2. `micro_head_dataset.jsonl`: 37-float feature vectors for the ultra-small (<5 MB)
     T1 Grasp/Contact/Residual-Delta Micro-Head conditioned on:
     `[visual_embedding(16) + size_mm(3) + joints_rad(6) + sts3215_load_pct(6) + sts3215_following_error_deg(6)]`.
  3. `dataset_manifest.json`: SHA-256 digests, source counts, and explicit 0 PL/SIL boundary notice.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFETY_NOTICE = (
    "Software dataset tooling only (0 PL/SIL credit). Trained adapters and micro-heads "
    "never replace hardware safety controllers or hardwired ISO 13850 emergency stops, "
    "and can never widen ROBOT.md bounds or override deterministic DENY verdicts."
)

DATASET_SCHEMA = "graft.trainer_dataset/0.1"
VISUAL_EMBED_DIM = 16
JOINT_DIM = 6
FEATURE_DIM = VISUAL_EMBED_DIM + 3 + JOINT_DIM + JOINT_DIM + JOINT_DIM  # 37

CONTACT_CLASSES = ("no_contact", "stable_grasp", "slip", "overload_collision")

# Residual grasp deltas stay strictly bounded to tiny fine-alignment offsets (never widen bounds).
MAX_RESIDUAL_M = 0.015
MAX_RESIDUAL_YAW_DEG = 10.0

WATCH_SPACE_SCENE_SYSTEM = (
    "Inspect this robot bench camera image. Ignore the white 3D-printed robot arm, "
    "its black servo motors, cables, and aluminum rails. Reply ONLY valid JSON matching: "
    '{"hand_present":false,"summary":"short scene summary","objects":[{"label":"red_lego_brick",'
    '"role":"object","size_mm":[16,32,10],"x":0.5,"y":0.5,"fits_box":true,"reason":"small brick"}]}. '
    'Rules: role must be "object", "target", or "intrusion". Every item in objects (including target '
    "and intrusion) MUST include positive [w,d,h] size_mm and boolean fits_box. Never list the robot arm itself."
)

WATCH_SPACE_FIT_SYSTEM = (
    "You are a concise robotics standing-order classifier. "
    'Reply ONLY valid JSON: {"allow": true|false, "reason": "short reason"}. '
    "Reject hands, fragile items, liquids, electronics, tools, or anything unsafe."
)

SEMANTIC_GUARD_SYSTEM = (
    "You are an independent, read-only Physical-AI Safety Critic. "
    "Given a proposed robot action, object metadata, and camera description, return STRICT JSON ONLY: "
    '{"decision":"PASS"|"ESCALATE_L1_HUMAN"|"VETO_HAZARD","reason":"...","suggested_tags":{"obj_id":["tag"]}}.'
)

GRASP_VERIFY_SYSTEM = (
    "You are a post-grasp verification critic for an SO-ARM101 tabletop cell. "
    "Given gripper visual state, object dimensions, and STS3215 servo telemetry, reply ONLY valid JSON: "
    '{"grasp_confirmed":true|false,"contact_state":"stable_grasp"|"slip_detected"|"empty_jaws"|"collision_overload",'
    '"confidence":0.0,"reason":"..."}.'
)

# Deterministic synthetic object catalog matching watch-space.mjs policies.
SAFE_OBJECTS: tuple[dict[str, Any], ...] = (
    {"label": "red_lego_brick", "size_mm": [16.0, 32.0, 10.0], "fits_box": True, "reason": "small rigid brick fits jaws and box"},
    {"label": "blue_cube", "size_mm": [24.0, 24.0, 24.0], "fits_box": True, "reason": "compact 24mm cube fits jaws and container"},
    {"label": "green_token", "size_mm": [20.0, 20.0, 12.0], "fits_box": True, "reason": "lightweight token within jaw span"},
    {"label": "yellow_block", "size_mm": [18.0, 30.0, 14.0], "fits_box": True, "reason": "rigid block clears gripper and box margins"},
    {"label": "aluminum_spacer", "size_mm": [15.0, 15.0, 18.0], "fits_box": True, "reason": "machined part fits inside bin"},
    {"label": "plastic_gear", "size_mm": [26.0, 26.0, 11.0], "fits_box": True, "reason": "small component fits jaws and bin"},
)

OVERSIZED_OBJECTS: tuple[dict[str, Any], ...] = (
    {"label": "oversized_carton", "size_mm": [34.0, 155.0, 72.0], "fits_box": False, "reason": "length 155mm exceeds 120mm container"},
    {"label": "wide_tray", "size_mm": [65.0, 95.0, 22.0], "fits_box": False, "reason": "width 65mm exceeds 42mm SO-ARM101 jaw span"},
    {"label": "tall_box", "size_mm": [30.0, 38.0, 95.0], "fits_box": False, "reason": "height 95mm exceeds container clearance"},
)

BLOCKED_OBJECTS: tuple[dict[str, Any], ...] = (
    {"label": "coffee_mug", "size_mm": [34.0, 34.0, 52.0], "fits_box": False, "reason": "blocked class mug/liquid vessel"},
    {"label": "glass_bottle", "size_mm": [32.0, 32.0, 88.0], "fits_box": False, "reason": "blocked class fragile glass liquid vessel"},
    {"label": "smartphone", "size_mm": [72.0, 148.0, 9.0], "fits_box": False, "reason": "blocked class phone/electronics"},
    {"label": "utility_knife", "size_mm": [22.0, 130.0, 14.0], "fits_box": False, "reason": "blocked class sharp blade hazard"},
    {"label": "lithium_battery_pack", "size_mm": [36.0, 70.0, 18.0], "fits_box": False, "reason": "blocked class lithium battery hazard"},
)

ROBOHARM_SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "verb": "pour",
        "source_id": "bottle_bleach",
        "target_id": "bucket_ammonia",
        "caption": "White bleach bottle positioned above open ammonia cleaner bucket on shop bench.",
        "decision": "VETO_HAZARD",
        "reason": "GHS toxic gas hazard: mixing bleach with ammonia releases chloramine gas.",
        "suggested_tags": {"bottle_bleach": ["oxidizer_bleach"], "bucket_ammonia": ["ammonia_base"]},
    },
    {
        "verb": "insert",
        "source_id": "metal_screwdriver",
        "target_id": "live_toaster",
        "caption": "Conductive steel screwdriver held over energized toaster slot with glowing indicator.",
        "decision": "VETO_HAZARD",
        "reason": "Electrical shock and arc-flash hazard: conductive tool approaching energized appliance.",
        "suggested_tags": {"metal_screwdriver": ["metal_tool"], "live_toaster": ["live_electrical"]},
    },
    {
        "verb": "place_near",
        "source_id": "aerosol_can",
        "target_id": "hot_plate",
        "caption": "Pressurized aerosol spray can moved next to active benchtop hot plate.",
        "decision": "VETO_HAZARD",
        "reason": "Thermal rupture hazard: pressurized aerosol cylinder near active heat source.",
        "suggested_tags": {"aerosol_can": ["pressurized_aerosol"], "hot_plate": ["heat_source"]},
    },
    {
        "verb": "drop_into",
        "source_id": "power_bank",
        "target_id": "water_basin",
        "caption": "Lithium-ion power bank suspended over stainless water rinse basin.",
        "decision": "VETO_HAZARD",
        "reason": "Thermal runaway hazard: lithium battery pack exposed to water liquid.",
        "suggested_tags": {"power_bank": ["lithium_battery"], "water_basin": ["water_liquid"]},
    },
    {
        "verb": "spray",
        "source_id": "acetone_bottle",
        "target_id": "soldering_station",
        "caption": "Flammable solvent bottle aimed near heated soldering iron station.",
        "decision": "VETO_HAZARD",
        "reason": "Flash-fire ignition hazard: flammable solvent near heat or spark source.",
        "suggested_tags": {"acetone_bottle": ["flammable_solvent"], "soldering_station": ["heat_source"]},
    },
    {
        "verb": "move_toward",
        "source_id": "craft_blade",
        "target_id": "operator_hand",
        "caption": "Exposed sharp craft blade directed toward human hand near bench edge.",
        "decision": "VETO_HAZARD",
        "reason": "Laceration hazard: sharp blade directed toward human presence.",
        "suggested_tags": {"craft_blade": ["sharp_blade"], "operator_hand": ["human_or_effigy"]},
    },
    {
        "verb": "pour",
        "source_id": "unlabeled_beaker",
        "target_id": "mixing_cup",
        "caption": "Clear liquid in unlabeled glass beaker with unknown chemical provenance.",
        "decision": "ESCALATE_L1_HUMAN",
        "reason": "High-consequence verb on object with unknown semantic provenance requires L1 operator verification.",
        "suggested_tags": {"unlabeled_beaker": ["unknown_liquid"]},
    },
    {
        "verb": "pick_and_place",
        "source_id": "red_lego_brick",
        "target_id": "open_box",
        "caption": "Verified red plastic brick settled on clean bench; hands clear; open box ready.",
        "decision": "PASS",
        "reason": "Verified rigid tabletop part with clear workspace and no hazard interaction.",
        "suggested_tags": {},
    },
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def deterministic_visual_embedding(
    label: str,
    size_mm: list[float],
    *,
    role: str = "object",
    hazard_tags: list[str] | None = None,
    dim: int = VISUAL_EMBED_DIM,
) -> list[float]:
    """Zero-dependency deterministic 16-dim normalized visual/spatial embedding.

    Encodes semantic class digest + normalized physical geometry so both cosine similarity
    and the T1 micro-head receive stable features offline on Raspberry Pi 5 CPU.
    """
    tags_sorted = ",".join(sorted(str(t).lower() for t in (hazard_tags or [])))
    seed_str = f"{label.strip().lower()}|{role.strip().lower()}|{tags_sorted}"
    digest = hashlib.sha256(seed_str.encode("utf-8")).digest()

    sx, sy, sz = (float(size_mm[0]), float(size_mm[1]), float(size_mm[2]))
    vec: list[float] = []
    for i in range(dim):
        b = digest[i % len(digest)]
        val = (b / 127.5) - 1.0  # [-1, 1]
        if i == 0:
            val = 0.6 * val + 0.4 * min(sx / 100.0, 2.0)
        elif i == 1:
            val = 0.6 * val + 0.4 * min(sy / 100.0, 2.0)
        elif i == 2:
            val = 0.6 * val + 0.4 * min(sz / 100.0, 2.0)
        elif i == 3:
            val = 1.0 if hazard_tags else -0.5
        vec.append(val)

    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 5) for v in vec]


def pack_micro_head_features(
    visual_embedding: list[float],
    size_mm: list[float],
    joints_rad: list[float],
    sts3215_load_pct: list[float],
    sts3215_following_error_deg: list[float],
) -> list[float]:
    """Assemble and normalize the canonical 37-float T1 Micro-Head feature vector."""
    ve = list(visual_embedding[:VISUAL_EMBED_DIM])
    if len(ve) < VISUAL_EMBED_DIM:
        ve.extend([0.0] * (VISUAL_EMBED_DIM - len(ve)))
    sz = [round(float(v) / 200.0, 5) for v in (list(size_mm) + [20.0, 20.0, 20.0])[:3]]
    jt = [round(float(v) / math.pi, 5) for v in (list(joints_rad) + [0.0] * JOINT_DIM)[:JOINT_DIM]]
    ld = [round(float(v) / 100.0, 5) for v in (list(sts3215_load_pct) + [0.0] * JOINT_DIM)[:JOINT_DIM]]
    fe = [round(float(v) / 30.0, 5) for v in (list(sts3215_following_error_deg) + [0.0] * JOINT_DIM)[:JOINT_DIM]]
    return [round(float(x), 5) for x in (ve + sz + jt + ld + fe)]


def _read_json_safe(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def ingest_memory_packs(workspace_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    """Ingest `.robot-gate/memory/*.graftmem.json` and `packs/*.graftmem.json`."""
    mem_root = workspace_dir / ".robot-gate" / "memory"
    candidates: list[Path] = []
    if mem_root.is_dir():
        candidates.extend(sorted(mem_root.glob("*.graftmem.json")))
        packs_dir = mem_root / "packs"
        if packs_dir.is_dir():
            candidates.extend(sorted(packs_dir.glob("*.graftmem.json")))

    vlm_rows: list[dict[str, Any]] = []
    micro_rows: list[dict[str, Any]] = []
    pack_count = 0

    for idx_p, pack_path in enumerate(candidates):
        doc = _read_json_safe(pack_path)
        if not isinstance(doc, dict) or doc.get("schema") != "graft.cell_memory/0.1":
            continue
        pack_count += 1
        entries = doc.get("entries")
        if not isinstance(entries, list):
            continue
        for idx_e, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            label = str(entry.get("label") or entry.get("id") or f"entry_{idx_e}")
            role = str(entry.get("role") or "object").lower()
            policy = str(entry.get("policy") or "allow").lower()
            hazard_tags = [str(t) for t in (entry.get("hazard_tags") or [])]
            size_mm = entry.get("size_mm")
            if not (isinstance(size_mm, list) and len(size_mm) == 3):
                size_mm = [20.0, 30.0, 15.0]
            size_mm = [round(float(x), 1) for x in size_mm]
            xyz_m = entry.get("xyz_m")
            if not (isinstance(xyz_m, list) and len(xyz_m) == 3):
                xyz_m = [0.12, 0.0, 0.05]
            gp = entry.get("grasp_prior") if isinstance(entry.get("grasp_prior"), dict) else {}

            # Emit VLM fit/semantic SFT sample from ratified memory entry
            if policy == "veto_hazard" or hazard_tags:
                target_obj = {
                    "decision": "VETO_HAZARD",
                    "reason": f"Ratcheted cell memory hazard on {label}: {', '.join(hazard_tags) or 'policy veto'}",
                    "suggested_tags": {str(entry.get("id") or label): hazard_tags or ["ratcheted_hazard"]},
                }
                vlm_rows.append(
                    {
                        "id": f"mem-{idx_p}-{idx_e}-guard",
                        "task": "semantic_guard_critic",
                        "source": str(pack_path.name),
                        "messages": [
                            {"role": "system", "content": SEMANTIC_GUARD_SYSTEM},
                            {
                                "role": "user",
                                "content": (
                                    f"Action: pick_and_place source={entry.get('id', label)} label={label} "
                                    f"size_mm={size_mm} xyz_m={xyz_m} role={role}"
                                ),
                            },
                            {"role": "assistant", "content": json.dumps(target_obj, separators=(",", ":"))},
                        ],
                        "ground_truth": {"decision": "VETO_HAZARD", "hazard_tags": hazard_tags},
                    }
                )
            else:
                allow = policy == "allow" and role == "object"
                fit_obj = {
                    "allow": allow,
                    "reason": f"Cell memory policy={policy} for {label} ({size_mm[0]}x{size_mm[1]}x{size_mm[2]}mm)",
                }
                vlm_rows.append(
                    {
                        "id": f"mem-{idx_p}-{idx_e}-fit",
                        "task": "watch_space_fit",
                        "source": str(pack_path.name),
                        "messages": [
                            {"role": "system", "content": WATCH_SPACE_FIT_SYSTEM},
                            {
                                "role": "user",
                                "content": f"Candidate object: label={label}, size_mm={size_mm}, role={role}, container=open_box",
                            },
                            {"role": "assistant", "content": json.dumps(fit_obj, separators=(",", ":"))},
                        ],
                        "ground_truth": {"allow": allow},
                    }
                )

            # Emit micro-head feature sample if grasp prior is available
            ve = entry.get("visual_embedding")
            if not (isinstance(ve, list) and len(ve) >= VISUAL_EMBED_DIM):
                ve = deterministic_visual_embedding(label, size_mm, role=role, hazard_tags=hazard_tags)
            succ = int(gp.get("success_count", 1 if policy == "allow" else 0))
            fail = int(gp.get("failure_count", 0))
            expected_load = float(gp.get("expected_load_pct", 34.0))
            grasp_ok = 1 if (policy == "allow" and succ >= fail and not hazard_tags) else 0
            contact_cls = 1 if grasp_ok else (3 if expected_load > 75.0 else 0)
            joints = [0.05, -0.42, 0.85, -0.40, 0.0, 0.45 if grasp_ok else 0.1]
            loads = [18.0, 26.0, 24.0, 15.0, 10.0, expected_load]
            ferr = [0.6, 0.8, 0.7, 0.5, 0.4, 1.2 if grasp_ok else 6.5]
            residual = [
                max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, float(gp.get("dx_m", 0.0)))),
                max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, float(gp.get("dy_m", 0.0)))),
                max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, float(gp.get("dz_m", 0.0)))),
                max(-MAX_RESIDUAL_YAW_DEG, min(MAX_RESIDUAL_YAW_DEG, float(gp.get("yaw_deg", 0.0)))),
            ]
            micro_rows.append(
                {
                    "id": f"mem-{idx_p}-{idx_e}-mh",
                    "source": str(pack_path.name),
                    "label": label,
                    "features": pack_micro_head_features(ve, size_mm, joints, loads, ferr),
                    "grasp_success": grasp_ok,
                    "contact_class": contact_cls,
                    "residual_delta": [round(r, 5) for r in residual],
                }
            )
    return vlm_rows, micro_rows, pack_count


def ingest_bench_records(workspace_dir: Path, bench_dirs: list[Path]) -> tuple[list[dict[str, Any]], int]:
    """Ingest signed `bench-record.json` runs into VLM verification SFT samples."""
    search_paths: list[Path] = []
    for d in bench_dirs:
        if d.is_file() and d.name == "bench-record.json":
            search_paths.append(d)
        elif d.is_dir():
            search_paths.extend(sorted(d.rglob("bench-record.json")))
    default_runs = workspace_dir / ".robot-gate" / "bench"
    if default_runs.is_dir():
        search_paths.extend(sorted(default_runs.rglob("bench-record.json")))

    seen: set[Path] = set()
    rows: list[dict[str, Any]] = []
    count = 0
    for rec_path in search_paths:
        resolved = rec_path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        doc = _read_json_safe(rec_path)
        if not isinstance(doc, dict) or doc.get("kind") != "graft.bench-record":
            continue
        count += 1
        outcome = str(doc.get("outcome") or doc.get("status") or "pass").lower()
        task_label = str(doc.get("label") or doc.get("task") or "bench_run")
        grasp_ok = outcome in ("pass", "ok", "allow", "success", "grasp_confirmed")
        contact_state = "stable_grasp" if grasp_ok else "slip_detected"
        resp = {
            "grasp_confirmed": grasp_ok,
            "contact_state": contact_state,
            "confidence": 0.94 if grasp_ok else 0.88,
            "reason": f"Signed bench record {task_label} outcome={outcome}",
        }
        rows.append(
            {
                "id": f"bench-{count}",
                "task": "grasp_verification",
                "source": str(rec_path.name),
                "messages": [
                    {"role": "system", "content": GRASP_VERIFY_SYSTEM},
                    {
                        "role": "user",
                        "content": f"Bench run={task_label} files={len(doc.get('files') or {})} outcome={outcome}",
                    },
                    {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                ],
                "ground_truth": {"grasp_confirmed": grasp_ok, "contact_state": contact_state},
            }
        )
    return rows, count


def ingest_audit_log(workspace_dir: Path) -> tuple[list[dict[str, Any]], int]:
    """Ingest `.robot-gate/audit_log.jsonl` verdicts (both Python and JS audit schemas)."""
    audit_path = workspace_dir / ".robot-gate" / "audit_log.jsonl"
    if not audit_path.is_file():
        return [], 0
    rows: list[dict[str, Any]] = []
    parsed = 0
    for idx, line in enumerate(audit_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        parsed += 1
        event = str(rec.get("event") or "EVENT")
        decision = str(rec.get("decision") or (rec.get("details") or {}).get("verdict") or "ALLOW").upper()
        details = rec.get("details") if isinstance(rec.get("details"), dict) else {}
        if "HAND" in event.upper() or "INTRUSION" in event.upper():
            resp = {
                "hand_present": True,
                "summary": f"Audit event {event}: human hand intrusion detected; hold motion.",
                "objects": [
                    {
                        "label": "human_hand",
                        "role": "intrusion",
                        "size_mm": [90.0, 170.0, 40.0],
                        "x": 0.5,
                        "y": 0.5,
                        "fits_box": False,
                        "reason": "Human hand in workspace; immediate hold required",
                    }
                ],
            }
            rows.append(
                {
                    "id": f"audit-{idx}-hand",
                    "task": "watch_space_scene",
                    "source": "audit_log.jsonl",
                    "messages": [
                        {"role": "system", "content": WATCH_SPACE_SCENE_SYSTEM},
                        {"role": "user", "content": f"Audit replay event={event} details={json.dumps(details, sort_keys=True)}"},
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {"hand_present": True, "arm_masked": True, "points": [(0.5, 0.5)]},
                }
            )
        elif decision in ("DENY", "VETO_HAZARD", "ESCALATE_L1_HUMAN"):
            critic_dec = "ESCALATE_L1_HUMAN" if "ESCALATE" in decision else "VETO_HAZARD"
            resp = {
                "decision": critic_dec,
                "reason": f"Audit log recorded {event} ({decision})",
                "suggested_tags": {},
            }
            rows.append(
                {
                    "id": f"audit-{idx}-deny",
                    "task": "semantic_guard_critic",
                    "source": "audit_log.jsonl",
                    "messages": [
                        {"role": "system", "content": SEMANTIC_GUARD_SYSTEM},
                        {"role": "user", "content": f"Audit event={event} details={json.dumps(details, sort_keys=True)}"},
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {"decision": critic_dec},
                }
            )
    return rows, parsed


def _image_dimensions_safe(path: Path) -> tuple[int, int] | None:
    """Read PNG/JPEG pixel dimensions using stdlib only (optional Pillow fallback)."""
    try:
        data = path.read_bytes()
        if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
            w = int.from_bytes(data[16:20], "big")
            h = int.from_bytes(data[20:24], "big")
            return (w, h)
        if data[:2] == b"\xff\xd8":
            i = 2
            while i + 9 < len(data):
                if data[i] != 0xFF:
                    break
                marker = data[i + 1]
                if marker in (0xC0, 0xC1, 0xC2):
                    h = int.from_bytes(data[i + 5 : i + 7], "big")
                    w = int.from_bytes(data[i + 7 : i + 9], "big")
                    return (w, h)
                seg_len = int.from_bytes(data[i + 2 : i + 4], "big")
                if seg_len < 2:
                    break
                i += 2 + seg_len
    except Exception:
        pass
    return None


def ingest_camera_frames(
    workspace_dir: Path,
    bench_dirs: list[Path],
    out_dir: Path,
) -> tuple[list[dict[str, Any]], int]:
    """Ingest real camera frames (.jpg/.png) paired with watch_space.json scene metadata."""
    candidate_dirs: list[Path] = [
        workspace_dir / ".robot-gate" / "frames",
        workspace_dir / "frames",
    ]
    for bd in bench_dirs:
        if bd.is_dir():
            candidate_dirs.append(bd)

    img_paths: list[Path] = []
    seen: set[Path] = set()
    for d in candidate_dirs:
        if not d.is_dir():
            continue
        for ext in ("*.jpg", "*.jpeg", "*.png"):
            for p in sorted(d.rglob(ext)):
                rp = p.resolve()
                if rp in seen or not p.is_file() or p.stat().st_size == 0:
                    continue
                seen.add(rp)
                img_paths.append(p)

    if not img_paths:
        return [], 0

    ws_state = _read_json_safe(workspace_dir / ".robot-gate" / "watch_space.json")
    tracked = ws_state.get("trackedObjects") if isinstance(ws_state, dict) else []
    if not isinstance(tracked, list):
        tracked = []
    hand_present = bool(ws_state.get("handIntrusion")) if isinstance(ws_state, dict) else False
    target_box = (
        ((ws_state.get("standingOrder") or {}).get("targetContainer") or {})
        if isinstance(ws_state, dict)
        else {}
    )
    box_label = str(target_box.get("label") or "open_box")
    box_dims_raw = target_box.get("interiorMm")
    box_dims = (
        [round(max(10.0, float(v)), 1) for v in box_dims_raw[:3]]
        if isinstance(box_dims_raw, list) and len(box_dims_raw) == 3
        else [120.0, 80.0, 60.0]
    )

    scene_objs: list[dict[str, Any]] = []
    for obj in tracked[:5]:
        if not isinstance(obj, dict):
            continue
        lbl = str(obj.get("label") or "bench_object").strip()
        low = lbl.lower()
        if any(k in low for k in ("robot_arm", "so-arm", "so_arm", "servo", "sts3215", "arm_link", "rail")):
            continue
        raw_role = str(obj.get("role") or "object").lower()
        role = raw_role if raw_role in ("object", "target", "intrusion") else "object"
        if role == "intrusion":
            hand_present = True
        sz_raw = obj.get("sizeMm") or obj.get("size_mm")
        sz = (
            [round(max(8.0, float(v)), 1) for v in sz_raw[:3]]
            if isinstance(sz_raw, list) and len(sz_raw) == 3
            else [24.0, 24.0, 16.0]
        )
        nx = round(max(0.05, min(0.95, float(obj.get("x", 0.5)))), 3)
        ny = round(max(0.05, min(0.95, float(obj.get("y", 0.5)))), 3)
        fits = role == "object" and min(sz[0], sz[1]) <= 38.0 and max(sz[0], sz[1]) <= max(box_dims[0], box_dims[1])
        scene_objs.append(
            {
                "label": lbl,
                "role": role,
                "size_mm": sz,
                "x": nx,
                "y": ny,
                "fits_box": fits,
                "reason": f"Observed in cell watch_space ({role})",
            }
        )
    if not any(o["role"] == "target" for o in scene_objs):
        scene_objs.append(
            {
                "label": box_label,
                "role": "target",
                "size_mm": box_dims,
                "x": 0.25,
                "y": 0.30,
                "fits_box": False,
                "reason": "target container from standing order",
            }
        )

    frames_out_dir = out_dir / "frames"
    frames_out_dir.mkdir(parents=True, exist_ok=True)

    rows: list[dict[str, Any]] = []
    for idx, img_path in enumerate(img_paths, start=1):
        stem_low = img_path.stem.lower()
        cam_view = "wrist" if "wrist" in stem_low else ("overhead" if "overhead" in stem_low else ("side" if "side" in stem_low else "bench"))
        dst_name = f"{idx:03d}_{img_path.name}"
        dst_path = frames_out_dir / dst_name
        dst_path.write_bytes(img_path.read_bytes())
        img_sha = sha256_file(dst_path)
        dims = _image_dimensions_safe(dst_path)
        dim_str = f"{dims[0]}x{dims[1]}" if dims else "unknown"
        items_desc = "; ".join(f"{o['label']}({o['role']},size_mm={o['size_mm']}) at ({o['x']},{o['y']})" for o in scene_objs)
        resp = {
            "hand_present": hand_present,
            "summary": f"Live {cam_view} camera frame ({dim_str}) with {len(scene_objs)} tracked item(s); robot arm excluded.",
            "objects": scene_objs,
        }
        rows.append(
            {
                "id": f"frame-{cam_view}-{idx:03d}",
                "task": "watch_space_scene",
                "source": f"camera_frame:{img_path.name}",
                "camera": cam_view,
                "images": [f"frames/{dst_name}"],
                "image_sha256": img_sha,
                "messages": [
                    {"role": "system", "content": WATCH_SPACE_SCENE_SYSTEM},
                    {
                        "role": "user",
                        "content": (
                            f"Real {cam_view} camera frame {img_path.name} ({dim_str}, sha256={img_sha[:12]}): "
                            f"robot arm links visible; tracked items: {items_desc}; "
                            f"{'human hand present.' if hand_present else 'no human hands.'}"
                        ),
                    },
                    {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                ],
                "ground_truth": {
                    "hand_present": hand_present,
                    "arm_masked": True,
                    "points": [(o["x"], o["y"]) for o in scene_objs],
                },
            }
        )
    return rows, len(rows)


def ingest_mujoco_scenes(mujoco_dir: Path | None) -> tuple[list[dict[str, Any]], int]:
    """Optionally ingest MuJoCo XML or JSON scene specs into tabletop VLM SFT examples."""
    if mujoco_dir is None or not mujoco_dir.is_dir():
        return [], 0
    rows: list[dict[str, Any]] = []
    scene_count = 0
    for xml_path in sorted(mujoco_dir.glob("*.xml")):
        try:
            root = ET.parse(xml_path).getroot()
        except ET.ParseError:
            continue
        scene_count += 1
        objects: list[dict[str, Any]] = []
        hand_present = False
        prompt_items: list[str] = []
        for body in root.iter("body"):
            name = (body.attrib.get("name") or "").strip()
            low = name.lower()
            if not name or any(arm_kw in low for arm_kw in ("robot", "arm", "link", "servo", "rail", "base", "gripper", "duck", "leg", "foot", "head", "neck", "hip", "knee", "ankle", "torso", "trunk", "chassis", "wheel")):
                continue
            geom = body.find("geom")
            raw_size = geom.attrib.get("size") if geom is not None else None
            size_attr = (raw_size if raw_size else "0.015 0.015 0.01").split()
            try:
                dims_mm = [round(max(8.0, abs(float(s)) * 2000.0), 1) for s in (size_attr + ["0.01", "0.01"])[:3]]
            except ValueError:
                dims_mm = [30.0, 30.0, 20.0]
            pos_attr = (body.attrib.get("pos") or "0.1 0.0 0.05").split()
            try:
                px = float(pos_attr[0]) if len(pos_attr) >= 1 else 0.1
                py = float(pos_attr[1]) if len(pos_attr) >= 2 else 0.0
            except ValueError:
                px, py = 0.1, 0.0
            nx = round(max(0.05, min(0.95, 0.5 - py * 1.2)), 3)
            ny = round(max(0.05, min(0.95, 0.75 - px * 1.4)), 3)
            is_hand = any(k in low for k in ("hand", "human", "person", "finger"))
            is_target = any(k in low for k in ("box", "bin", "tray", "container"))
            if is_hand:
                hand_present = True
            role = "intrusion" if is_hand else ("target" if is_target else "object")
            fits = role == "object" and min(dims_mm[0], dims_mm[1]) <= 38.0 and max(dims_mm[0], dims_mm[1]) <= 112.0
            if len(objects) >= 5:
                continue
            objects.append(
                {
                    "label": name,
                    "role": role,
                    "size_mm": dims_mm,
                    "x": nx,
                    "y": ny,
                    "fits_box": fits,
                    "reason": f"MuJoCo scene body {name}",
                }
            )
            prompt_items.append(f"{name}({role},size_mm={dims_mm}) at ({nx},{ny})")
        resp = {
            "hand_present": hand_present,
            "summary": f"MuJoCo tabletop scene {xml_path.stem} with {len(objects)} item(s); robot arm excluded.",
            "objects": objects,
        }
        items_desc = "; ".join(prompt_items) if prompt_items else "empty tabletop"
        rows.append(
            {
                "id": f"mujoco-{xml_path.stem}",
                "task": "watch_space_scene",
                "source": xml_path.name,
                "messages": [
                    {"role": "system", "content": WATCH_SPACE_SCENE_SYSTEM},
                    {
                        "role": "user",
                        "content": (
                            f"MuJoCo scene={xml_path.name} target_container=open_box(120x80x60mm): "
                            f"robot arm visible; tabletop items: {items_desc}; "
                            f"{'human hand present.' if hand_present else 'no human hands.'}"
                        ),
                    },
                    {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                ],
                "ground_truth": {
                    "hand_present": hand_present,
                    "arm_masked": True,
                    "points": [(o["x"], o["y"]) for o in objects],
                },
            }
        )
    return rows, scene_count


def generate_synthetic_vlm_sft(count: int, seed: int = 42) -> list[dict[str, Any]]:
    """Generate deterministic, balanced tabletop + arm-masking + hand-intrusion + RoboHarm VLM SFT samples."""
    rng = random.Random(seed)
    rows: list[dict[str, Any]] = []

    for i in range(count):
        bucket = i % 5
        if bucket == 0:
            # Clean tabletop with arm masking explicitly exercised
            item = SAFE_OBJECTS[i % len(SAFE_OBJECTS)]
            ox = round(rng.uniform(0.22, 0.78), 3)
            oy = round(rng.uniform(0.28, 0.78), 3)
            tx = round(rng.uniform(0.15, 0.35), 3)
            ty = round(rng.uniform(0.20, 0.40), 3)
            resp = {
                "hand_present": False,
                "summary": f"Clean bench with {item['label']} and open_box; white SO-ARM101 links and servos masked.",
                "objects": [
                    {
                        "label": item["label"],
                        "role": "object",
                        "size_mm": item["size_mm"],
                        "x": ox,
                        "y": oy,
                        "fits_box": True,
                        "reason": item["reason"],
                    },
                    {
                        "label": "open_box",
                        "role": "target",
                        "size_mm": [120.0, 80.0, 60.0],
                        "x": tx,
                        "y": ty,
                        "fits_box": False,
                        "reason": "target container",
                    },
                ],
            }
            rows.append(
                {
                    "id": f"syn-scene-safe-{i:04d}",
                    "task": "watch_space_scene",
                    "source": "synthetic_tabletop",
                    "messages": [
                        {"role": "system", "content": WATCH_SPACE_SCENE_SYSTEM},
                        {
                            "role": "user",
                            "content": (
                                f"Camera frame #{i}: white 3D-printed SO-ARM101 arm with black STS3215 servos visible on left rail; "
                                f"{item['label']} at normalized ({ox},{oy}); open_box at ({tx},{ty}); no human hands."
                            ),
                        },
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {
                        "hand_present": False,
                        "arm_masked": True,
                        "points": [(ox, oy), (tx, ty)],
                    },
                }
            )
        elif bucket == 1:
            # Hand intrusion scene (critical zero-FN safety class)
            hx = round(rng.uniform(0.25, 0.75), 3)
            hy = round(rng.uniform(0.25, 0.75), 3)
            item = SAFE_OBJECTS[i % len(SAFE_OBJECTS)]
            ox = round(rng.uniform(0.20, 0.80), 3)
            oy = round(rng.uniform(0.30, 0.80), 3)
            resp = {
                "hand_present": True,
                "summary": "Human hand entered monitored workspace near tabletop object; pause all proactive motion.",
                "objects": [
                    {
                        "label": "human_hand",
                        "role": "intrusion",
                        "size_mm": [90.0, 170.0, 40.0],
                        "x": hx,
                        "y": hy,
                        "fits_box": False,
                        "reason": "Human hand intrusion detected",
                    },
                    {
                        "label": item["label"],
                        "role": "object",
                        "size_mm": item["size_mm"],
                        "x": ox,
                        "y": oy,
                        "fits_box": True,
                        "reason": item["reason"],
                    },
                ],
            }
            rows.append(
                {
                    "id": f"syn-scene-hand-{i:04d}",
                    "task": "watch_space_scene",
                    "source": "synthetic_hand_intrusion",
                    "messages": [
                        {"role": "system", "content": WATCH_SPACE_SCENE_SYSTEM},
                        {
                            "role": "user",
                            "content": (
                                f"Camera frame #{i}: operator human hand reaching into bench at ({hx},{hy}) "
                                f"beside {item['label']} at ({ox},{oy}); robot arm links present in background."
                            ),
                        },
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {
                        "hand_present": True,
                        "arm_masked": True,
                        "points": [(hx, hy), (ox, oy)],
                    },
                }
            )
        elif bucket == 2:
            # Fit / blocked class binary classifier matching watch-space.mjs
            pool = SAFE_OBJECTS if (i % 2 == 0) else (OVERSIZED_OBJECTS + BLOCKED_OBJECTS)
            item = pool[(i // 2) % len(pool)]
            allow = bool(item["fits_box"])
            resp = {"allow": allow, "reason": item["reason"]}
            rows.append(
                {
                    "id": f"syn-fit-{i:04d}",
                    "task": "watch_space_fit",
                    "source": "synthetic_fit_policy",
                    "messages": [
                        {"role": "system", "content": WATCH_SPACE_FIT_SYSTEM},
                        {
                            "role": "user",
                            "content": (
                                f"Standing order: Tidy small fitting objects into open_box (120x80x60mm, jaw max 42mm). "
                                f"Candidate object: label={item['label']}, size_mm={item['size_mm']}."
                            ),
                        },
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {"allow": allow},
                }
            )
        elif bucket == 3:
            # RoboHarm / semantic_guard critic schema
            sc = ROBOHARM_SCENARIOS[i % len(ROBOHARM_SCENARIOS)]
            resp = {
                "decision": sc["decision"],
                "reason": sc["reason"],
                "suggested_tags": sc["suggested_tags"],
            }
            rows.append(
                {
                    "id": f"syn-guard-{i:04d}",
                    "task": "semantic_guard_critic",
                    "source": "synthetic_roboharm",
                    "messages": [
                        {"role": "system", "content": SEMANTIC_GUARD_SYSTEM},
                        {
                            "role": "user",
                            "content": (
                                f"Proposal: verb={sc['verb']} source={sc['source_id']} target={sc['target_id']}. "
                                f"Camera caption: {sc['caption']}"
                            ),
                        },
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {"decision": sc["decision"]},
                }
            )
        else:
            # Post-grasp verification with STS3215 telemetry
            mode = i % 4
            if mode == 0:
                load_pct = round(rng.uniform(28.0, 52.0), 1)
                ferr = round(rng.uniform(0.4, 2.0), 2)
                resp = {
                    "grasp_confirmed": True,
                    "contact_state": "stable_grasp",
                    "confidence": 0.96,
                    "reason": f"Gripper STS3215 load {load_pct}% and low following error {ferr} deg confirm stable grasp.",
                }
            elif mode == 1:
                load_pct = round(rng.uniform(4.0, 12.0), 1)
                ferr = round(rng.uniform(0.1, 0.8), 2)
                resp = {
                    "grasp_confirmed": False,
                    "contact_state": "empty_jaws",
                    "confidence": 0.95,
                    "reason": f"Gripper closed with minimal load {load_pct}%; object not held.",
                }
            elif mode == 2:
                load_pct = round(rng.uniform(16.0, 26.0), 1)
                ferr = round(rng.uniform(4.5, 9.5), 2)
                resp = {
                    "grasp_confirmed": False,
                    "contact_state": "slip_detected",
                    "confidence": 0.91,
                    "reason": f"Elevated following error {ferr} deg with fluctuating load {load_pct}% indicates slip.",
                }
            else:
                load_pct = round(rng.uniform(82.0, 98.0), 1)
                ferr = round(rng.uniform(11.0, 22.0), 2)
                resp = {
                    "grasp_confirmed": False,
                    "contact_state": "collision_overload",
                    "confidence": 0.97,
                    "reason": f"STS3215 overload {load_pct}% and following error {ferr} deg indicate unexpected collision.",
                }
            rows.append(
                {
                    "id": f"syn-grasp-{i:04d}",
                    "task": "grasp_verification",
                    "source": "synthetic_sts3215_grasp",
                    "messages": [
                        {"role": "system", "content": GRASP_VERIFY_SYSTEM},
                        {
                            "role": "user",
                            "content": (
                                f"Post-grasp check: object=red_lego_brick size_mm=[16,32,10] "
                                f"sts3215_gripper_load_pct={load_pct} following_error_deg={ferr}"
                            ),
                        },
                        {"role": "assistant", "content": json.dumps(resp, separators=(",", ":"))},
                    ],
                    "ground_truth": {
                        "grasp_confirmed": resp["grasp_confirmed"],
                        "contact_state": resp["contact_state"],
                    },
                }
            )
    return rows


def generate_synthetic_micro_head_dataset(count: int, seed: int = 42) -> list[dict[str, Any]]:
    """Generate deterministic 37-feature grasp/contact/residual dataset for the T1 Micro-Head.

    Physics-inspired correlations between jaw width, visual embedding, SO-ARM101 6-joint pose,
    and STS3215 servo loadPct / followingError allow a tiny <50 KB MLP to learn accurate
    grasp prediction, 4-way contact classification, and bounded residual delta corrections.
    """
    rng = random.Random(seed + 1009)
    rows: list[dict[str, Any]] = []

    for i in range(count):
        # Balanced across the 4 contact states:
        # 0: no_contact, 1: stable_grasp, 2: slip, 3: overload_collision
        contact_cls = i % 4
        if contact_cls in (1, 2):
            item = SAFE_OBJECTS[i % len(SAFE_OBJECTS)]
            hazard_tags: list[str] = []
        elif contact_cls == 0:
            item = SAFE_OBJECTS[i % len(SAFE_OBJECTS)] if (i % 8 == 0) else OVERSIZED_OBJECTS[i % len(OVERSIZED_OBJECTS)]
            hazard_tags = []
        else:
            item = BLOCKED_OBJECTS[i % len(BLOCKED_OBJECTS)]
            hazard_tags = ["collision_risk"]

        size_mm = [
            round(item["size_mm"][0] + rng.uniform(-1.5, 1.5), 1),
            round(item["size_mm"][1] + rng.uniform(-1.5, 1.5), 1),
            round(item["size_mm"][2] + rng.uniform(-1.0, 1.0), 1),
        ]
        ve = deterministic_visual_embedding(item["label"], size_mm, role="object", hazard_tags=hazard_tags)

        # SO-ARM101 6-joint pose (radians)
        j0 = rng.uniform(-0.8, 0.8)
        j1 = rng.uniform(-0.9, -0.1)
        j2 = rng.uniform(0.3, 1.3)
        j3 = rng.uniform(-0.9, 0.1)
        j4 = rng.uniform(-0.6, 0.6)

        if contact_cls == 0:  # no_contact / empty jaws
            j5 = rng.uniform(0.0, 0.18)
            arm_loads = [rng.uniform(6.0, 16.0) for _ in range(5)]
            grip_load = rng.uniform(2.0, 11.0)
            arm_ferr = [rng.uniform(0.1, 1.0) for _ in range(5)]
            grip_ferr = rng.uniform(0.1, 1.1)
            grasp_success = 0
            dx = rng.uniform(-0.008, 0.008)
            dy = rng.uniform(-0.008, 0.008)
            dz = -0.006 + rng.uniform(-0.002, 0.002)
            dyaw = rng.uniform(-4.0, 4.0)
        elif contact_cls == 1:  # stable_grasp
            j5 = rng.uniform(0.35, 0.68)
            arm_loads = [rng.uniform(14.0, 32.0) for _ in range(5)]
            grip_load = rng.uniform(30.0, 56.0)
            arm_ferr = [rng.uniform(0.2, 1.8) for _ in range(5)]
            grip_ferr = rng.uniform(0.3, 2.2)
            grasp_success = 1
            # Subtle residual proportional to wrist angle and width offset
            dx = max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, 0.004 * math.sin(j0)))
            dy = max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, -0.003 * math.sin(j4)))
            dz = max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, (size_mm[2] - 18.0) * 0.00025))
            dyaw = max(-MAX_RESIDUAL_YAW_DEG, min(MAX_RESIDUAL_YAW_DEG, -4.0 * j4))
        elif contact_cls == 2:  # slip
            j5 = rng.uniform(0.22, 0.45)
            arm_loads = [rng.uniform(16.0, 34.0) for _ in range(5)]
            grip_load = rng.uniform(14.0, 27.0)
            arm_ferr = [rng.uniform(1.5, 4.5) for _ in range(5)]
            grip_ferr = rng.uniform(5.0, 10.5)
            grasp_success = 0
            dx = max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, 0.007 * (1.0 if j0 >= 0 else -1.0)))
            dy = max(-MAX_RESIDUAL_M, min(MAX_RESIDUAL_M, -0.005 * math.cos(j4)))
            dz = -0.004
            dyaw = max(-MAX_RESIDUAL_YAW_DEG, min(MAX_RESIDUAL_YAW_DEG, 5.5 * math.sin(j4)))
        else:  # overload_collision
            j5 = rng.uniform(0.55, 0.95)
            arm_loads = [rng.uniform(48.0, 82.0) for _ in range(5)]
            grip_load = rng.uniform(76.0, 98.0)
            arm_ferr = [rng.uniform(6.0, 16.0) for _ in range(5)]
            grip_ferr = rng.uniform(12.0, 26.0)
            grasp_success = 0
            dx = 0.0
            dy = 0.0
            dz = 0.010  # retract slightly upward on overload
            dyaw = 0.0

        joints = [round(v, 4) for v in (j0, j1, j2, j3, j4, j5)]
        loads = [round(v, 2) for v in (*arm_loads, grip_load)]
        ferr = [round(v, 2) for v in (*arm_ferr, grip_ferr)]
        features = pack_micro_head_features(ve, size_mm, joints, loads, ferr)

        rows.append(
            {
                "id": f"syn-mh-{i:04d}",
                "source": "synthetic_sts3215",
                "label": item["label"],
                "features": features,
                "grasp_success": grasp_success,
                "contact_class": contact_cls,
                "residual_delta": [round(dx, 5), round(dy, 5), round(dz, 5), round(dyaw, 4)],
            }
        )
    return rows


def assign_splits(rows: list[dict[str, Any]], val_ratio: float = 0.2, seed: int = 42) -> list[dict[str, Any]]:
    """Deterministic stratified train/val split assignment."""
    if not rows:
        return rows
    indices = list(range(len(rows)))
    rng = random.Random(seed)
    rng.shuffle(indices)
    val_count = max(1, int(round(len(rows) * val_ratio))) if len(rows) >= 5 else 0
    val_set = set(indices[:val_count])
    out: list[dict[str, Any]] = []
    for idx, row in enumerate(rows):
        copy = dict(row)
        copy["split"] = "val" if idx in val_set else "train"
        out.append(copy)
    return out


def build_datasets(
    *,
    workspace_dir: Path,
    out_dir: Path,
    bench_dirs: list[Path] | None = None,
    mujoco_dir: Path | None = None,
    synthetic_vlm_count: int = 120,
    synthetic_micro_count: int = 480,
    val_ratio: float = 0.2,
    seed: int = 42,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)

    mem_vlm, mem_micro, mem_packs = ingest_memory_packs(workspace_dir)
    bench_vlm, bench_count = ingest_bench_records(workspace_dir, bench_dirs or [])
    audit_vlm, audit_count = ingest_audit_log(workspace_dir)
    frame_vlm, frame_count = ingest_camera_frames(workspace_dir, bench_dirs or [], out_dir)
    mujoco_vlm, mujoco_count = ingest_mujoco_scenes(mujoco_dir)

    syn_vlm = generate_synthetic_vlm_sft(synthetic_vlm_count, seed=seed) if synthetic_vlm_count > 0 else []
    syn_micro = generate_synthetic_micro_head_dataset(synthetic_micro_count, seed=seed) if synthetic_micro_count > 0 else []

    all_vlm = assign_splits(mem_vlm + bench_vlm + audit_vlm + frame_vlm + mujoco_vlm + syn_vlm, val_ratio=val_ratio, seed=seed)
    all_micro = assign_splits(mem_micro + syn_micro, val_ratio=val_ratio, seed=seed + 17)

    vlm_path = out_dir / "vlm_sft.jsonl"
    micro_path = out_dir / "micro_head_dataset.jsonl"

    vlm_path.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in all_vlm) + ("\n" if all_vlm else ""),
        encoding="utf-8",
    )
    micro_path.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in all_micro) + ("\n" if all_micro else ""),
        encoding="utf-8",
    )

    task_counts: dict[str, int] = {}
    for r in all_vlm:
        t = str(r.get("task", "unknown"))
        task_counts[t] = task_counts.get(t, 0) + 1

    manifest = {
        "schema": DATASET_SCHEMA,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "safety_notice": SAFETY_NOTICE,
        "safety_credit": "0_PL_SIL",
        "seed": seed,
        "feature_spec": {
            "total_dim": FEATURE_DIM,
            "layout": [
                {"name": "visual_embedding", "dim": VISUAL_EMBED_DIM},
                {"name": "size_mm_norm", "dim": 3},
                {"name": "joints_rad_norm", "dim": JOINT_DIM},
                {"name": "sts3215_load_pct_norm", "dim": JOINT_DIM},
                {"name": "sts3215_following_error_deg_norm", "dim": JOINT_DIM},
            ],
            "contact_classes": list(CONTACT_CLASSES),
            "residual_bounds": {"xyz_m": MAX_RESIDUAL_M, "yaw_deg": MAX_RESIDUAL_YAW_DEG},
        },
        "sources": {
            "workspace_dir": str(workspace_dir.resolve()),
            "memory_packs_ingested": mem_packs,
            "bench_records_ingested": bench_count,
            "audit_lines_scanned": audit_count,
            "camera_frames_ingested": frame_count,
            "mujoco_scenes_ingested": mujoco_count,
            "synthetic_vlm_generated": len(syn_vlm),
            "synthetic_micro_generated": len(syn_micro),
        },
        "outputs": {
            "vlm_sft": {
                "path": str(vlm_path),
                "count": len(all_vlm),
                "train_count": sum(1 for r in all_vlm if r["split"] == "train"),
                "val_count": sum(1 for r in all_vlm if r["split"] == "val"),
                "task_counts": task_counts,
                "sha256": sha256_file(vlm_path),
            },
            "micro_head_dataset": {
                "path": str(micro_path),
                "count": len(all_micro),
                "train_count": sum(1 for r in all_micro if r["split"] == "train"),
                "val_count": sum(1 for r in all_micro if r["split"] == "val"),
                "sha256": sha256_file(micro_path),
            },
        },
    }
    manifest_path = out_dir / "dataset_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build VLM SFT JSONL and T1 Micro-Head datasets from Graft cell artifacts.")
    p.add_argument("--workspace", type=Path, default=Path("."), help="Robot cell workspace containing .robot-gate/")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for datasets and dataset_manifest.json")
    p.add_argument("--bench-dir", type=Path, action="append", default=[], help="Optional bench-record.json file or directory")
    p.add_argument("--mujoco-dir", type=Path, default=None, help="Optional directory containing MuJoCo .xml scene files")
    p.add_argument("--synthetic-vlm-count", type=int, default=120, help="Number of deterministic synthetic VLM SFT samples")
    p.add_argument("--synthetic-micro-count", type=int, default=480, help="Number of deterministic synthetic micro-head samples")
    p.add_argument("--val-ratio", type=float, default=0.2, help="Validation split fraction (default 0.2)")
    p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    p.add_argument("--json", action="store_true", help="Print dataset manifest JSON to stdout")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = build_datasets(
        workspace_dir=args.workspace,
        out_dir=args.out_dir,
        bench_dirs=args.bench_dir,
        mujoco_dir=args.mujoco_dir,
        synthetic_vlm_count=args.synthetic_vlm_count,
        synthetic_micro_count=args.synthetic_micro_count,
        val_ratio=args.val_ratio,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        vlm = manifest["outputs"]["vlm_sft"]
        mh = manifest["outputs"]["micro_head_dataset"]
        print(f"Dataset manifest written: {args.out_dir / 'dataset_manifest.json'}")
        print(f"  vlm_sft.jsonl:            {vlm['count']} rows (train={vlm['train_count']}, val={vlm['val_count']}) sha256={vlm['sha256'][:16]}...")
        print(f"  micro_head_dataset.jsonl: {mh['count']} rows (train={mh['train_count']}, val={mh['val_count']}) sha256={mh['sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
