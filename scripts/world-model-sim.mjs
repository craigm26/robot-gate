#!/usr/bin/env node
/**
 * Graft Robotics - Open-Source World-Model Sweep -> MuJoCo MJCF & Sim-Perturbation Rehearsal Bridge
 * Schema: graft.world_model_sim_rehearsal/0.1 (consumes graft.world_model_sweep/0.1 + transforms.json)
 *
 * Closes the Real-to-Sim loop by converting exported multi-camera World-Model Sweep bundles into:
 * 1. Contact-enabled MuJoCo MJCF scenes (.robot-gate/world_model_sweep/scene.xml) with visual-only
 *    signed workspace keep-in bounds and SE(3) camera rig mounts (OAK-D overhead, Wrist FK, iPhone LiDAR),
 *    plus real collision-enabled geoms (contype="1" conaffinity="1") for every signed keep-out AABB
 *    and every correlated 3D entity (e.g., build_hat_box, open_box rim/walls, red_block freejoint box).
 * 2. Deterministic T0-T4 Envelope 0.2 pre-flight rehearsal reports (.robot-gate/world_model_sweep/sim_rehearsal_report.json)
 *    with optional honest MuJoCo Python physics settle verification (never faking a pass if uninstalled).
 * 3. Non-breaking simRehearsal linkage in .robot-gate/sim_handoff.json.
 *
 * Software simulation export and rehearsal provide 0 PL/SIL credit and never energize motors or
 * replace a hardwired ISO 13850 emergency stop or ISO 12100 risk assessment.
 *
 * Zero external dependencies - Node.js >= 20 ESM only.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  evaluateSweptPlan,
  getPreset,
  normalizePlanSteps,
  normalizePresetId,
} from "./geometry-kernel.mjs";
import {
  HARDWARE_ESTOP_REQUIRED,
  ROBOT_BASE_FRAME,
  SAFETY_CREDIT,
  SIM_HANDOFF_REL,
  SIM_HANDOFF_SCHEMA,
  TARGET_CONSUMERS,
  WORLD_MODEL_SWEEP_REL,
  WORLD_MODEL_SWEEP_SCHEMA,
  buildLookAtCameraToBaseMatrix,
  buildWorldModelSweepBundle,
  normalizeProvenanceTag,
  opencvToOpenglMatrix,
  orthonormalizeSe3,
  validateSe3Matrix,
} from "./world-model-sweep.mjs";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));

export const WORLD_MODEL_SIM_REHEARSAL_SCHEMA = "graft.world_model_sim_rehearsal/0.1";
export const WORLD_MODEL_SIM_SCENE_REL = ".robot-gate/world_model_sweep/scene.xml";
export const WORLD_MODEL_SIM_REPORT_REL = ".robot-gate/world_model_sweep/sim_rehearsal_report.json";
export const WORLD_MODEL_SIM_SAFETY_NOTICE =
  "0 PL/SIL software MuJoCo scene bridge and pre-flight rehearsal only; never energizes motors and never replaces a hardwired ISO 13850 emergency stop or ISO 12100 risk assessment.";
export const DEFAULT_PERTURBATION_TIERS = Object.freeze(["T0", "T1", "T2", "T3", "T4"]);
export const WORLD_MODEL_SIM_CONSUMERS = Object.freeze([...TARGET_CONSUMERS]);

export { HARDWARE_ESTOP_REQUIRED, ROBOT_BASE_FRAME, SAFETY_CREDIT, SIM_HANDOFF_REL };

const JITTER_DIRECTIONS = Object.freeze([
  { id: "px", dir: [1, 0, 0] },
  { id: "nx", dir: [-1, 0, 0] },
  { id: "py", dir: [0, 1, 0] },
  { id: "ny", dir: [0, -1, 0] },
  { id: "pz", dir: [0, 0, 1] },
  { id: "nz", dir: [0, 0, -1] },
  { id: "p_diag", dir: [1, 1, 1] },
  { id: "n_diag", dir: [-1, -1, -1] },
]);

const CAMERA_HOUSING_RGBA = Object.freeze({
  oakd_overhead: "0.14 0.52 0.88 0.90",
  wrist_fk: "0.18 0.78 0.56 0.90",
  iphone_lidar: "0.86 0.56 0.16 0.90",
});

const MUJOCO_VERIFY_PY = [
  "import json, math, sys",
  "try:",
  "    import mujoco",
  "except ImportError:",
  '    print(json.dumps({"status": "skipped_not_installed"}))',
  "    sys.exit(0)",
  "try:",
  "    import numpy as np",
  "except ImportError:",
  "    np = None",
  "steps = int(sys.argv[1]) if len(sys.argv) > 1 else 50",
  "xml_text = sys.stdin.read()",
  "try:",
  "    model = mujoco.MjModel.from_xml_string(xml_text)",
  "    data = mujoco.MjData(model)",
  "    mujoco.mj_forward(model, data)",
  "    def all_finite(arr):",
  "        if np is not None:",
  "            return bool(np.all(np.isfinite(arr)))",
  "        return all(math.isfinite(float(x)) for x in arr.flat)",
  "    nan_detected = not (all_finite(data.qpos) and all_finite(data.qvel) and all_finite(data.xpos))",
  "    max_contacts = int(data.ncon)",
  "    completed = 0",
  "    if not nan_detected:",
  "        for _ in range(steps):",
  "            mujoco.mj_step(model, data)",
  "            completed += 1",
  "            if int(data.ncon) > max_contacts:",
  "                max_contacts = int(data.ncon)",
  "            if not (all_finite(data.qpos) and all_finite(data.qvel) and all_finite(data.qacc) and all_finite(data.xpos)):",
  "                nan_detected = True",
  "                break",
  "    col_geoms = sum(1 for g in range(model.ngeom) if int(model.geom_contype[g]) != 0 or int(model.geom_conaffinity[g]) != 0)",
  "    vis_geoms = int(model.ngeom) - col_geoms",
  "    out = {",
  '        "status": "failed" if nan_detected else "passed",',
  '        "ran": True,',
  '        "passed": not nan_detected,',
  '        "mujocoVersion": str(getattr(mujoco, "__version__", "unknown")),',
  '        "steps": completed,',
  '        "ngeom": int(model.ngeom),',
  '        "collisionGeomCount": int(col_geoms),',
  '        "visualOnlyGeomCount": int(vis_geoms),',
  '        "ncam": int(model.ncam),',
  '        "nbody": int(model.nbody),',
  '        "maxContacts": int(max_contacts),',
  '        "nanDetected": bool(nan_detected),',
  '        "error": "NaN or Inf detected during MuJoCo settle" if nan_detected else None,',
  "    }",
  "    print(json.dumps(out))",
  "except Exception as exc:",
  "    print(json.dumps({",
  '        "status": "failed",',
  '        "ran": True,',
  '        "passed": False,',
  '        "mujocoVersion": str(getattr(mujoco, "__version__", "unknown")),',
  '        "steps": 0,',
  '        "nanDetected": None,',
  '        "error": f"{type(exc).__name__}: {exc}",',
  "    }))",
].join("\n");

/* -------------------------------------------------------------------------- */
/*  Deterministic Numeric, XML & Geometry Helpers                             */
/* -------------------------------------------------------------------------- */

function r4(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  const out = Number(n.toFixed(4));
  return Object.is(out, -0) ? 0 : out;
}

function r6(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  if (Math.abs(n) < 1e-10) return 0;
  const out = Number(n.toFixed(6));
  return Object.is(out, -0) ? 0 : out;
}

function fmtNum(v, decimals = 4) {
  const n = Number(v);
  if (!Number.isFinite(n) || Math.abs(n) < 1e-10) return "0";
  return Number(n.toFixed(decimals)).toString();
}

function fmtVec(arr, decimals = 4) {
  return arr.map((v) => fmtNum(v, decimals)).join(" ");
}

function vec3Valid(v) {
  return (
    Array.isArray(v) &&
    v.length === 3 &&
    v.every((n) => n !== null && n !== undefined && Number.isFinite(Number(n)))
  );
}

function clamp(v, lo, hi) {
  return Math.max(lo, Math.min(hi, v));
}

function xmlAttrEscape(raw) {
  return String(raw ?? "")
    .replace(/\u2014/g, "-")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function sanitizeXmlComment(raw) {
  return String(raw ?? "")
    .replace(/\u2014/g, "-")
    .replace(/--+/g, "- -")
    .replace(/\r?\n/g, " ");
}

function allocateMjcfName(raw, fallback, usedNames) {
  const cleaned = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 48);
  const base = cleaned || fallback;
  let candidate = base;
  let counter = 2;
  while (usedNames.has(candidate)) {
    candidate = `${base}_${counter}`;
    counter += 1;
  }
  usedNames.add(candidate);
  return candidate;
}

export function normalizeSweepInput(sweepBundle) {
  if (!sweepBundle || typeof sweepBundle !== "object") {
    return buildWorldModelSweepBundle().sweep;
  }
  if (sweepBundle.sweep && typeof sweepBundle.sweep === "object") {
    return sweepBundle.sweep;
  }
  return sweepBundle;
}

function normalizeBoxBounds(box) {
  if (!box || typeof box !== "object") return null;
  const rawMin = box.min_m || box.min;
  const rawMax = box.max_m || box.max;
  if (!vec3Valid(rawMin) || !vec3Valid(rawMax)) return null;
  const minM = rawMin.map(Number);
  const maxM = rawMax.map(Number);
  const lo = [
    r4(Math.min(minM[0], maxM[0])),
    r4(Math.min(minM[1], maxM[1])),
    r4(Math.min(minM[2], maxM[2])),
  ];
  const hi = [
    r4(Math.max(minM[0], maxM[0])),
    r4(Math.max(minM[1], maxM[1])),
    r4(Math.max(minM[2], maxM[2])),
  ];
  if (hi[0] - lo[0] < 1e-5 || hi[1] - lo[1] < 1e-5 || hi[2] - lo[2] < 1e-5) return null;
  return { min_m: lo, max_m: hi };
}

export function resolveEnvelopeAndLimits(sweep, envelopeOverride = null, limitsOverride = null, presetOverride = null) {
  const presetId = normalizePresetId(
    presetOverride ||
      sweep?.cell?.preset ||
      sweep?.cell?.embodiment ||
      envelopeOverride?.preset ||
      "so-arm101",
  );
  const preset = getPreset(presetId);

  const sweepEnv = sweep?.envelope && typeof sweep.envelope === "object" ? sweep.envelope : {};
  const ovEnv = envelopeOverride && typeof envelopeOverride === "object" ? envelopeOverride : {};

  const wsRaw = ovEnv.workspace || ovEnv.keep_in_aabb || sweepEnv.keep_in_aabb || sweepEnv.workspace || preset.workspace;
  const wsNorm = normalizeBoxBounds(wsRaw) || {
    min_m: preset.workspace.min_m.map(r4),
    max_m: preset.workspace.max_m.map(r4),
  };

  const rawKeepOuts = Array.isArray(ovEnv.keepOuts)
    ? ovEnv.keepOuts
    : Array.isArray(ovEnv.keep_outs)
      ? ovEnv.keep_outs
      : Array.isArray(ovEnv.keep_out_aabbs)
        ? ovEnv.keep_out_aabbs
        : Array.isArray(sweepEnv.keep_out_aabbs)
          ? sweepEnv.keep_out_aabbs
          : Array.isArray(sweepEnv.keepOuts)
            ? sweepEnv.keepOuts
            : preset.keepOuts;

  const keepOuts = [];
  for (let i = 0; i < rawKeepOuts.length; i += 1) {
    const k = rawKeepOuts[i];
    const bounds = normalizeBoxBounds(k);
    if (!bounds) continue;
    keepOuts.push({
      id: String(k.id || k.name || `keepout_${i + 1}`),
      label: String(k.label || k.name || k.id || `Keep-out ${i + 1}`),
      min_m: bounds.min_m,
      max_m: bounds.max_m,
    });
  }

  const rawLimits = limitsOverride || ovEnv.limits || sweepEnv.limits || preset.limits;
  const limits = {
    maxVelocityMps: Number.isFinite(Number(rawLimits?.maxVelocityMps ?? rawLimits?.v_max))
      ? Number(rawLimits.maxVelocityMps ?? rawLimits.v_max)
      : preset.limits.maxVelocityMps,
    maxForceN: Number.isFinite(Number(rawLimits?.maxForceN ?? rawLimits?.f_max))
      ? Number(rawLimits.maxForceN ?? rawLimits.f_max)
      : preset.limits.maxForceN,
  };

  return {
    presetId,
    preset,
    signed: Boolean(ovEnv.signed ?? sweepEnv.signed ?? sweep?.cell?.charterSigned ?? false),
    charterKid: ovEnv.charter_kid || sweepEnv.charter_kid || sweep?.cell?.charterKid || null,
    signatureProfile: ovEnv.signature_profile || sweepEnv.signature_profile || null,
    workspace: wsNorm,
    keepOuts,
    limits,
  };
}

export function resolveTabletopZ(workspace, keepOuts, options = {}) {
  if (options.tabletopZ !== undefined && options.tabletopZ !== null && Number.isFinite(Number(options.tabletopZ))) {
    return r4(Number(options.tabletopZ));
  }
  for (const ko of keepOuts) {
    const id = `${ko.id} ${ko.label}`.toLowerCase();
    if (/(?:table|floor|bench|surface|worktable)/.test(id)) {
      const topZ = Number(ko.max_m[2]);
      if (Number.isFinite(topZ) && topZ >= -0.1 && topZ <= 0.15) {
        return r4(topZ);
      }
    }
  }
  return 0;
}

function pointInsideAabb(pt, box, pad = 0) {
  return (
    pt[0] >= box.min_m[0] - pad &&
    pt[0] <= box.max_m[0] + pad &&
    pt[1] >= box.min_m[1] - pad &&
    pt[1] <= box.max_m[1] + pad &&
    pt[2] >= box.min_m[2] - pad &&
    pt[2] <= box.max_m[2] + pad
  );
}

function extractEntityMetricDimensions(entity) {
  if (vec3Valid(entity?.dimensions_m)) {
    const d = entity.dimensions_m.map((v) => Math.max(0.008, Number(v)));
    return { dimsM: d.map(r4), source: "metric_3d", fallbackUsed: false };
  }
  if (Array.isArray(entity?.interiorMm) && entity.interiorMm.length === 3 && entity.interiorMm.every((v) => Number.isFinite(Number(v)) && Number(v) > 0)) {
    return {
      dimsM: entity.interiorMm.map((v) => r4(Math.max(0.02, Number(v) / 1000))),
      source: "declared_interior_mm",
      fallbackUsed: false,
    };
  }
  const size2D =
    (Array.isArray(entity?.size_m) && entity.size_m.length >= 2 ? entity.size_m : null) ||
    (Array.isArray(entity?.fusedDepth?.size_m) && entity.fusedDepth.size_m.length >= 2 ? entity.fusedDepth.size_m : null) ||
    (Array.isArray(entity?.sightings)
      ? entity.sightings.find((s) => Array.isArray(s?.sizeM) && s.sizeM.length >= 2)?.sizeM || null
      : null);
  if (size2D && Number.isFinite(Number(size2D[0])) && Number.isFinite(Number(size2D[1])) && Number(size2D[0]) > 0.004 && Number(size2D[1]) > 0.004) {
    const sx = clamp(Number(size2D[0]), 0.01, 0.5);
    const sy = clamp(Number(size2D[1]), 0.01, 0.5);
    const sz = size2D.length >= 3 && Number.isFinite(Number(size2D[2])) && Number(size2D[2]) > 0.004
      ? clamp(Number(size2D[2]), 0.008, 0.5)
      : clamp(Math.min(sx, sy), 0.016, 0.08);
    return {
      dimsM: [r4(sx), r4(sy), r4(sz)],
      source: size2D.length >= 3 ? "metric_3d" : "metric_2d_with_fallback_height",
      fallbackUsed: size2D.length < 3,
    };
  }
  const spanMm = Number(entity?.wristAlignment?.knownPhysicalSpanMm);
  if (Number.isFinite(spanMm) && spanMm >= 8 && spanMm <= 500) {
    const s = r4(spanMm / 1000);
    return {
      dimsM: [s, r4(Math.max(0.014, s * 0.65)), r4(Math.max(0.014, s * 0.65))],
      source: "wrist_span_with_fallback_profile",
      fallbackUsed: true,
    };
  }
  return null;
}

export function classifyCorrelatedEntity(entity, index, { workspace, keepOuts, tabletopZ }) {
  const entityId = String(entity?.entityId || entity?.id || entity?.label || `entity_${index + 1}`);
  const label = String(entity?.label || entityId);
  const role = String(entity?.role || "unknown").toLowerCase();
  const token = `${entityId} ${label}`.toLowerCase();

  let kind = "generic_rigid";
  if (
    /(?:open_box|open[\s_-]*container|tray|bin|basket|crate|tote)/.test(token) &&
    !/(?:closed|build_hat|lid_closed)/.test(token)
  ) {
    kind = "open_container";
  } else if (
    /(?:build_hat|closed_box|obstacle|hazard|laptop|power_supply|barrier|wall|fixture)/.test(token) ||
    role === "obstacle" ||
    role === "keepout" ||
    role === "hazard"
  ) {
    kind = "static_obstacle";
  } else if (
    /(?:red_block|block|cube|brick|token|puck|peg|part)/.test(token) ||
    role === "object" ||
    role === "target" ||
    role === "part"
  ) {
    kind = "dynamic_object";
  } else if (role === "container") {
    kind = "open_container";
  }

  const metricDims = extractEntityMetricDimensions(entity);
  let dimsM;
  let dimensionsSource;
  let usedFallbackDimensions;

  if (metricDims) {
    dimsM = metricDims.dimsM;
    dimensionsSource = metricDims.source;
    usedFallbackDimensions = metricDims.fallbackUsed;
  } else if (kind === "open_container") {
    dimsM = [0.12, 0.08, 0.06];
    dimensionsSource = "honest_fallback_open_container";
    usedFallbackDimensions = true;
  } else if (kind === "dynamic_object") {
    dimsM = /red_block/.test(token) ? [0.032, 0.016, 0.02] : [0.032, 0.032, 0.032];
    dimensionsSource = /red_block/.test(token) ? "honest_fallback_red_block" : "honest_fallback_dynamic_box";
    usedFallbackDimensions = true;
  } else if (kind === "static_obstacle") {
    dimsM = /build_hat/.test(token) ? [0.11, 0.085, 0.045] : [0.08, 0.08, 0.06];
    dimensionsSource = /build_hat/.test(token) ? "honest_fallback_build_hat_box" : "honest_fallback_obstacle";
    usedFallbackDimensions = true;
  } else {
    dimsM = [0.045, 0.045, 0.045];
    dimensionsSource = "honest_fallback_generic_entity";
    usedFallbackDimensions = true;
  }

  let centerM;
  let positionSource;
  let usedFallbackPosition;
  let provenance = normalizeProvenanceTag(entity?.position_provenance, "EST");

  if (vec3Valid(entity?.robot_base_xyz_m)) {
    const raw = entity.robot_base_xyz_m.map(Number);
    const minCenterZ = tabletopZ + dimsM[2] * 0.5 + (kind === "dynamic_object" ? 0.0005 : 0);
    centerM = [r4(raw[0]), r4(raw[1]), r4(Math.max(raw[2], minCenterZ))];
    positionSource = "correlated_robot_base_xyz_m";
    usedFallbackPosition = false;
  } else {
    // Honest deterministic fallback position inside workspace when entity lacks 3D depth
    const spanX = Math.max(0.1, workspace.max_m[0] - workspace.min_m[0]);
    const spanY = Math.max(0.1, workspace.max_m[1] - workspace.min_m[1]);
    const baseX = clamp(workspace.min_m[0] + spanX * 0.62, workspace.min_m[0] + 0.05, workspace.max_m[0] - 0.05);
    const baseY = clamp(workspace.min_m[1] + spanY * 0.5, workspace.min_m[1] + 0.05, workspace.max_m[1] - 0.05);
    const col = index % 3;
    const row = Math.floor(index / 3);
    let cand = [
      r4(clamp(baseX + (col - 1) * 0.07, workspace.min_m[0] + 0.04, workspace.max_m[0] - 0.04)),
      r4(clamp(baseY + (row - 0.5) * 0.09, workspace.min_m[1] + 0.04, workspace.max_m[1] - 0.04)),
      r4(tabletopZ + dimsM[2] * 0.5 + (kind === "dynamic_object" ? 0.001 : 0)),
    ];
    // Deterministic nudge clear of keep-out AABBs if fallback landed inside one
    const nonTableKeepOuts = keepOuts.filter((k) => !/(?:table|floor|bench|surface|worktable)/i.test(`${k.id} ${k.label}`));
    for (let attempt = 0; attempt < 12; attempt += 1) {
      if (!nonTableKeepOuts.some((ko) => pointInsideAabb(cand, ko, 0.015))) break;
      const dx = ((attempt % 4) - 1.5) * 0.045;
      const dy = (Math.floor(attempt / 4) - 1) * 0.065;
      cand = [
        r4(clamp(baseX + dx, workspace.min_m[0] + 0.04, workspace.max_m[0] - 0.04)),
        r4(clamp(baseY + dy, workspace.min_m[1] + 0.04, workspace.max_m[1] - 0.04)),
        cand[2],
      ];
    }
    centerM = cand;
    positionSource = "honest_fallback_no_depth";
    usedFallbackPosition = true;
    provenance = "EST";
  }

  return {
    entityId,
    label,
    role,
    kind,
    dimsM,
    centerM,
    positionSource,
    dimensionsSource,
    usedFallbackPosition,
    usedFallbackDimensions,
    provenance,
    cameras: Array.isArray(entity?.cameras) ? entity.cameras.slice() : [],
    isCommonReference: Boolean(entity?.isCommonReference),
  };
}

export function resolveSweepCameras(sweep) {
  if (Array.isArray(sweep?.cameras) && sweep.cameras.length > 0) {
    return sweep.cameras;
  }
  const byId = new Map();
  for (const f of Array.isArray(sweep?.frames) ? sweep.frames : []) {
    if (!f?.camera_id || byId.has(f.camera_id)) continue;
    byId.set(f.camera_id, {
      camera_id: f.camera_id,
      label: f.camera_id,
      mount: "sweep_frame_fallback",
      online: Boolean(f.online),
      intrinsics: f.intrinsics || { camera_angle_y: 0.9 },
      extrinsics: {
        transform_matrix: f.transform_matrix,
        provenance: f.provenance || "EST",
        source: f.extrinsics_source || "sweep_frame",
      },
    });
  }
  return Array.from(byId.values());
}

function buildKeepInWireframeLines(workspace, usedNames) {
  const [x0, y0, z0] = workspace.min_m;
  const [x1, y1, z1] = workspace.max_m;
  const cx = r4((x0 + x1) * 0.5);
  const cy = r4((y0 + y1) * 0.5);
  const cz = r4((z0 + z1) * 0.5);
  const hx = r4(Math.max(0.005, (x1 - x0) * 0.5));
  const hy = r4(Math.max(0.005, (y1 - y0) * 0.5));
  const hz = r4(Math.max(0.005, (z1 - z0) * 0.5));

  const corners = [
    [x0, y0, z0],
    [x1, y0, z0],
    [x1, y1, z0],
    [x0, y1, z0],
    [x0, y0, z1],
    [x1, y0, z1],
    [x1, y1, z1],
    [x0, y1, z1],
  ];
  const edges = [
    [0, 1], [1, 2], [2, 3], [3, 0],
    [4, 5], [5, 6], [6, 7], [7, 4],
    [0, 4], [1, 5], [2, 6], [3, 7],
  ];

  const lines = [];
  const volName = allocateMjcfName("workspace_keep_in_volume", "workspace_keep_in_volume", usedNames);
  lines.push(`    <body name="workspace_keep_in_bounds" pos="0 0 0">`);
  lines.push(
    `      <geom name="${volName}" type="box" pos="${fmtVec([cx, cy, cz])}" size="${fmtVec([hx, hy, hz])}" contype="0" conaffinity="0" material="mat_keepin_vol"/>`,
  );
  edges.forEach(([a, b], idx) => {
    const edgeName = allocateMjcfName(`workspace_keep_in_edge_${String(idx + 1).padStart(2, "0")}`, "ws_edge", usedNames);
    const pA = corners[a];
    const pB = corners[b];
    lines.push(
      `      <geom name="${edgeName}" type="capsule" fromto="${fmtVec(pA)} ${fmtVec(pB)}" size="0.0022" contype="0" conaffinity="0" material="mat_keepin_edge"/>`,
    );
  });
  lines.push(`    </body>`);
  return lines;
}

/* -------------------------------------------------------------------------- */
/*  1. Pure MuJoCo MJCF Scene Builder: buildMujocoSceneFromSweep              */
/* -------------------------------------------------------------------------- */

/**
 * Pure, deterministic builder generating a valid, contact-enabled MuJoCo MJCF XML scene
 * from a graft.world_model_sweep/0.1 bundle. Performs zero filesystem I/O and never touches motors.
 */
export function buildMujocoSceneFromSweep(sweepBundle, options = {}) {
  const sweep = normalizeSweepInput(sweepBundle);
  const resolved = resolveEnvelopeAndLimits(sweep, options.envelope || null, options.limits || null, options.presetId || null);
  const tabletopZ = resolveTabletopZ(resolved.workspace, resolved.keepOuts, options);
  const cameras = resolveSweepCameras(sweep);
  const entities = Array.isArray(sweep?.correlated_entities) ? sweep.correlated_entities : [];
  const usedNames = new Set(["tabletop_plane", "robot_base_origin", "workspace_keep_in_bounds"]);

  const cellName = String(sweep?.cell?.cellName || options.cellName || "robot-cell");
  const modelSlug = allocateMjcfName(`graft_sweep_${cellName}`, "graft_sweep_cell", new Set());
  const camProvSummary = cameras
    .map((c) => `${c.camera_id}=${normalizeProvenanceTag(c?.extrinsics?.provenance, "EST")}`)
    .join(", ") || "none";

  const lines = [];
  lines.push(`<!--`);
  lines.push(`  Graft Robotics Real-to-Sim World-Model Sweep MuJoCo Scene (MJCF)`);
  lines.push(`  Schema: ${sanitizeXmlComment(sweep?.schema || WORLD_MODEL_SWEEP_SCHEMA)} -> MuJoCo MJCF`);
  lines.push(`  Safety Credit: ${SAFETY_CREDIT}`);
  lines.push(`  Hardware E-Stop Required: ${HARDWARE_ESTOP_REQUIRED}`);
  lines.push(`  Notice: ${sanitizeXmlComment(WORLD_MODEL_SIM_SAFETY_NOTICE)}`);
  lines.push(`  Cell: ${sanitizeXmlComment(cellName)} | Preset: ${sanitizeXmlComment(resolved.presetId)} | Frame: ${ROBOT_BASE_FRAME}`);
  lines.push(`  Sweep ID: ${sanitizeXmlComment(sweep?.sweep_metadata?.sweep_id || "unknown")} | Exported At: ${sanitizeXmlComment(sweep?.exportedAt || "unspecified")}`);
  lines.push(`  Envelope Signed: ${resolved.signed ? "true" : "false"} | Keep-Outs: ${resolved.keepOuts.length} | Correlated Entities: ${entities.length}`);
  lines.push(`  Camera Provenance: ${sanitizeXmlComment(camProvSummary)}`);
  lines.push(`  Target Consumers: ${WORLD_MODEL_SIM_CONSUMERS.join(", ")} (World Labs Atlas-3D / Robotec.ai drop-in ready)`);
  lines.push(`-->`);
  lines.push(`<mujoco model="${xmlAttrEscape(modelSlug)}">`);
  lines.push(`  <compiler angle="radian" coordinate="local" inertiafromgeom="auto"/>`);
  lines.push(`  <option timestep="0.002" gravity="0 0 -9.81" integrator="implicitfast" cone="elliptic" impratio="5"/>`);
  lines.push(``);
  lines.push(`  <visual>`);
  lines.push(`    <headlight diffuse="0.65 0.65 0.65" ambient="0.30 0.30 0.30" specular="0.15 0.15 0.15"/>`);
  lines.push(`    <rgba haze="0.12 0.16 0.22 1"/>`);
  lines.push(`    <global azimuth="135" elevation="-28"/>`);
  lines.push(`  </visual>`);
  lines.push(``);
  lines.push(`  <default>`);
  lines.push(`    <geom contype="1" conaffinity="1" condim="3" friction="0.6 0.01 0.001" solref="0.02 1" solimp="0.9 0.95 0.001"/>`);
  lines.push(`  </default>`);
  lines.push(``);
  lines.push(`  <asset>`);
  lines.push(`    <texture name="tex_tabletop" type="2d" builtin="checker" rgb1="0.18 0.21 0.26" rgb2="0.24 0.28 0.34" width="256" height="256"/>`);
  lines.push(`    <material name="mat_tabletop" texture="tex_tabletop" texrepeat="12 12" reflectance="0.12"/>`);
  lines.push(`    <material name="mat_keepout" rgba="0.88 0.18 0.18 0.45"/>`);
  lines.push(`    <material name="mat_keepin_vol" rgba="0.14 0.78 0.48 0.07"/>`);
  lines.push(`    <material name="mat_keepin_edge" rgba="0.18 0.88 0.56 0.72"/>`);
  lines.push(`    <material name="mat_open_box" rgba="0.72 0.56 0.36 0.95"/>`);
  lines.push(`    <material name="mat_red_block" rgba="0.86 0.16 0.14 1.0"/>`);
  lines.push(`    <material name="mat_build_hat" rgba="0.22 0.38 0.62 0.95"/>`);
  lines.push(`    <material name="mat_entity_default" rgba="0.45 0.54 0.64 0.92"/>`);
  lines.push(`  </asset>`);
  lines.push(``);
  lines.push(`  <worldbody>`);
  lines.push(`    <light name="key_light" pos="0.4 -0.4 1.4" dir="-0.25 0.25 -0.94" directional="true" diffuse="0.85 0.85 0.85"/>`);
  lines.push(
    `    <geom name="tabletop_plane" type="plane" pos="0 0 ${fmtNum(tabletopZ)}" size="2.0 2.0 0.05" contype="1" conaffinity="1" condim="3" friction="0.7 0.01 0.001" material="mat_tabletop"/>`,
  );
  lines.push(``);
  lines.push(`    <!-- Robot base frame reference (visual-only) -->`);
  lines.push(`    <body name="robot_base_origin" pos="0 0 ${fmtNum(tabletopZ)}">`);
  lines.push(`      <geom name="robot_base_pedestal_vis" type="cylinder" pos="0 0 0.005" size="0.042 0.005" contype="0" conaffinity="0" rgba="0.25 0.30 0.38 0.85"/>`);
  lines.push(`      <site name="robot_base_frame_site" pos="0 0 0" size="0.008" rgba="0.15 0.85 0.55 1.0"/>`);
  lines.push(`    </body>`);
  lines.push(``);
  lines.push(`    <!-- Signed workspace keep-in wireframe and translucent bounds (visual-only: contype=0 conaffinity=0) -->`);
  lines.push(...buildKeepInWireframeLines(resolved.workspace, usedNames));

  // Visual-only SE(3) camera rig mounts
  lines.push(``);
  lines.push(`    <!-- Multi-camera rig mounts positioned from sweep SE(3) transforms (visual-only: contype=0 conaffinity=0) -->`);
  for (let i = 0; i < cameras.length; i += 1) {
    const cam = cameras[i];
    const camId = String(cam?.camera_id || `camera_${i + 1}`);
    const bodyName = allocateMjcfName(`cam_rig_${camId}`, `cam_rig_${i + 1}`, usedNames);
    const camName = allocateMjcfName(`cam_${camId}`, `cam_${i + 1}`, usedNames);
    const housingName = allocateMjcfName(`${bodyName}_housing`, `${bodyName}_h`, usedNames);
    const lensName = allocateMjcfName(`${bodyName}_lens`, `${bodyName}_l`, usedNames);
    const siteName = allocateMjcfName(`${bodyName}_origin`, `${bodyName}_s`, usedNames);

    let Tcv = cam?.extrinsics?.transform_matrix ? orthonormalizeSe3(cam.extrinsics.transform_matrix) : null;
    if (!Tcv) {
      Tcv = buildLookAtCameraToBaseMatrix(
        vec3Valid(cam?.extrinsics?.pos_m) ? cam.extrinsics.pos_m : [-0.08, 0, 0.42],
        vec3Valid(cam?.extrinsics?.aim_m) ? cam.extrinsics.aim_m : [0.16, 0, 0],
      );
    }
    const Tgl = opencvToOpenglMatrix(Tcv);
    const se3Check = validateSe3Matrix(Tgl, { tol: 1e-4 });
    const pos = [r6(Tgl[0][3]), r6(Tgl[1][3]), r6(Tgl[2][3])];
    const xyaxes = se3Check.valid
      ? [r6(Tgl[0][0]), r6(Tgl[1][0]), r6(Tgl[2][0]), r6(Tgl[0][1]), r6(Tgl[1][1]), r6(Tgl[2][1])]
      : [1, 0, 0, 0, 1, 0];

    const angleYRad = Number(cam?.intrinsics?.camera_angle_y);
    const fovyDeg = Number.isFinite(angleYRad) && angleYRad > 0.05 && angleYRad < 2.9
      ? r4((angleYRad * 180) / Math.PI)
      : 52;
    const prov = normalizeProvenanceTag(cam?.extrinsics?.provenance, "EST");
    const rgba = CAMERA_HOUSING_RGBA[camId] || "0.40 0.65 0.85 0.90";

    lines.push(
      `    <!-- Camera ${sanitizeXmlComment(camId)} (${sanitizeXmlComment(cam?.label || camId)}) | mount=${sanitizeXmlComment(cam?.mount || "unknown")} | provenance=${prov} | online=${cam?.online ? "true" : "false"} -->`,
    );
    lines.push(`    <body name="${bodyName}" pos="${fmtVec(pos, 5)}" xyaxes="${fmtVec(xyaxes, 6)}">`);
    lines.push(`      <camera name="${camName}" fovy="${fmtNum(fovyDeg, 2)}"/>`);
    lines.push(`      <geom name="${housingName}" type="box" pos="0 0 0.014" size="0.030 0.016 0.012" contype="0" conaffinity="0" rgba="${rgba}"/>`);
    lines.push(`      <geom name="${lensName}" type="cylinder" pos="0 0 -0.005" size="0.009 0.007" contype="0" conaffinity="0" rgba="0.12 0.14 0.18 0.92"/>`);
    lines.push(`      <site name="${siteName}" pos="0 0 0" size="0.004" rgba="${rgba}"/>`);
    lines.push(`    </body>`);
  }

  // Real collision-enabled signed keep-out AABBs
  lines.push(``);
  lines.push(`    <!-- Signed keep-out AABBs (real collision-enabled: contype=1 conaffinity=1) -->`);
  for (let i = 0; i < resolved.keepOuts.length; i += 1) {
    const ko = resolved.keepOuts[i];
    const cx = r4((ko.min_m[0] + ko.max_m[0]) * 0.5);
    const cy = r4((ko.min_m[1] + ko.max_m[1]) * 0.5);
    const cz = r4((ko.min_m[2] + ko.max_m[2]) * 0.5);
    const hx = r4(Math.max(0.002, (ko.max_m[0] - ko.min_m[0]) * 0.5));
    const hy = r4(Math.max(0.002, (ko.max_m[1] - ko.min_m[1]) * 0.5));
    const hz = r4(Math.max(0.002, (ko.max_m[2] - ko.min_m[2]) * 0.5));
    const bodyName = allocateMjcfName(`keepout_${ko.id}`, `keepout_${i + 1}`, usedNames);
    const geomName = allocateMjcfName(`${bodyName}_geom`, `${bodyName}_g`, usedNames);

    lines.push(
      `    <!-- Keep-out '${sanitizeXmlComment(ko.id)}' (${sanitizeXmlComment(ko.label)}) min=[${fmtVec(ko.min_m)}] max=[${fmtVec(ko.max_m)}] -->`,
    );
    lines.push(`    <body name="${bodyName}" pos="${fmtVec([cx, cy, cz])}">`);
    lines.push(
      `      <geom name="${geomName}" type="box" size="${fmtVec([hx, hy, hz])}" contype="1" conaffinity="1" condim="3" material="mat_keepout"/>`,
    );
    lines.push(`    </body>`);
  }

  // Real collision-enabled correlated 3D entities
  lines.push(``);
  lines.push(`    <!-- Correlated 3D entities from sweep (real collision-enabled: contype=1 conaffinity=1) -->`);
  for (let i = 0; i < entities.length; i += 1) {
    const info = classifyCorrelatedEntity(entities[i], i, {
      workspace: resolved.workspace,
      keepOuts: resolved.keepOuts,
      tabletopZ,
    });
    const bodyName = allocateMjcfName(`entity_${info.entityId}`, `entity_${i + 1}`, usedNames);

    lines.push(
      `    <!-- Entity '${sanitizeXmlComment(info.entityId)}' | kind=${info.kind} | role=${sanitizeXmlComment(info.role)} | posSource=${info.positionSource} | dimsSource=${info.dimensionsSource} | provenance=${info.provenance} -->`,
    );

    if (info.kind === "open_container") {
      // Hollow 5-part rigid open box (floor + 4 solid rim walls), all collision-enabled
      const [ix, iy, iz] = info.dimsM;
      const wallT = 0.008;
      const floorT = 0.006;
      const wallH = Math.max(0.02, iz);
      const baseZ = r4(Math.max(tabletopZ, info.centerM[2] - wallH * 0.5));
      const floorName = allocateMjcfName(`${bodyName}_floor`, `${bodyName}_f`, usedNames);
      const wallPx = allocateMjcfName(`${bodyName}_wall_px`, `${bodyName}_wpx`, usedNames);
      const wallNx = allocateMjcfName(`${bodyName}_wall_nx`, `${bodyName}_wnx`, usedNames);
      const wallPy = allocateMjcfName(`${bodyName}_wall_py`, `${bodyName}_wpy`, usedNames);
      const wallNy = allocateMjcfName(`${bodyName}_wall_ny`, `${bodyName}_wny`, usedNames);

      const outerHx = r4(ix * 0.5 + wallT);
      const outerHy = r4(iy * 0.5 + wallT);
      const halfFloorT = r4(floorT * 0.5);
      const halfWallT = r4(wallT * 0.5);
      const halfWallH = r4(wallH * 0.5);
      const wallCenterZ = r4(floorT + halfWallH);
      const xWallOffset = r4(ix * 0.5 + halfWallT);
      const yWallOffset = r4(iy * 0.5 + halfWallT);

      lines.push(`    <body name="${bodyName}" pos="${fmtVec([info.centerM[0], info.centerM[1], baseZ])}">`);
      lines.push(
        `      <geom name="${floorName}" type="box" pos="0 0 ${fmtNum(halfFloorT)}" size="${fmtVec([outerHx, outerHy, halfFloorT])}" contype="1" conaffinity="1" condim="3" material="mat_open_box"/>`,
      );
      lines.push(
        `      <geom name="${wallPx}" type="box" pos="${fmtNum(xWallOffset)} 0 ${fmtNum(wallCenterZ)}" size="${fmtVec([halfWallT, outerHy, halfWallH])}" contype="1" conaffinity="1" condim="3" material="mat_open_box"/>`,
      );
      lines.push(
        `      <geom name="${wallNx}" type="box" pos="${fmtNum(-xWallOffset)} 0 ${fmtNum(wallCenterZ)}" size="${fmtVec([halfWallT, outerHy, halfWallH])}" contype="1" conaffinity="1" condim="3" material="mat_open_box"/>`,
      );
      lines.push(
        `      <geom name="${wallPy}" type="box" pos="0 ${fmtNum(yWallOffset)} ${fmtNum(wallCenterZ)}" size="${fmtVec([r4(ix * 0.5), halfWallT, halfWallH])}" contype="1" conaffinity="1" condim="3" material="mat_open_box"/>`,
      );
      lines.push(
        `      <geom name="${wallNy}" type="box" pos="0 ${fmtNum(-yWallOffset)} ${fmtNum(wallCenterZ)}" size="${fmtVec([r4(ix * 0.5), halfWallT, halfWallH])}" contype="1" conaffinity="1" condim="3" material="mat_open_box"/>`,
      );
      lines.push(`    </body>`);
    } else if (info.kind === "dynamic_object") {
      // Dynamic rigid body with freejoint + real collision geom
      const hx = r4(Math.max(0.004, info.dimsM[0] * 0.5));
      const hy = r4(Math.max(0.004, info.dimsM[1] * 0.5));
      const hz = r4(Math.max(0.004, info.dimsM[2] * 0.5));
      const fjName = allocateMjcfName(`fj_${info.entityId}`, `fj_${i + 1}`, usedNames);
      const geomName = allocateMjcfName(`${bodyName}_geom`, `${bodyName}_g`, usedNames);
      const massKg = r4(clamp(info.dimsM[0] * info.dimsM[1] * info.dimsM[2] * 950, 0.015, 0.5));
      const mat = /red_block/.test(`${info.entityId} ${info.label}`.toLowerCase()) ? "mat_red_block" : "mat_entity_default";

      lines.push(`    <body name="${bodyName}" pos="${fmtVec(info.centerM)}">`);
      lines.push(`      <freejoint name="${fjName}"/>`);
      lines.push(
        `      <geom name="${geomName}" type="box" size="${fmtVec([hx, hy, hz])}" mass="${fmtNum(massKg)}" contype="1" conaffinity="1" condim="3" friction="0.7 0.01 0.001" material="${mat}"/>`,
      );
      lines.push(`    </body>`);
    } else {
      // Static rigid obstacle / closed box (e.g. build_hat_box) or generic entity
      const hx = r4(Math.max(0.004, info.dimsM[0] * 0.5));
      const hy = r4(Math.max(0.004, info.dimsM[1] * 0.5));
      const hz = r4(Math.max(0.004, info.dimsM[2] * 0.5));
      const geomName = allocateMjcfName(`${bodyName}_geom`, `${bodyName}_g`, usedNames);
      const mat = /build_hat/.test(`${info.entityId} ${info.label}`.toLowerCase())
        ? "mat_build_hat"
        : info.kind === "static_obstacle"
          ? "mat_keepout"
          : "mat_entity_default";

      lines.push(`    <body name="${bodyName}" pos="${fmtVec(info.centerM)}">`);
      lines.push(
        `      <geom name="${geomName}" type="box" size="${fmtVec([hx, hy, hz])}" contype="1" conaffinity="1" condim="3" material="${mat}"/>`,
      );
      lines.push(`    </body>`);
    }
  }

  lines.push(`  </worldbody>`);
  lines.push(`</mujoco>`);
  return `${lines.join("\n")}\n`;
}

/* -------------------------------------------------------------------------- */
/*  Optional Honest MuJoCo Python Physics Verification                        */
/* -------------------------------------------------------------------------- */

function probePythonCandidates(explicitPythonBin = null) {
  if (typeof explicitPythonBin === "string" && explicitPythonBin.trim()) {
    return [explicitPythonBin.trim()];
  }
  const candidates = [];
  if (typeof process.env.GRAFT_MUJOCO_PYTHON === "string" && process.env.GRAFT_MUJOCO_PYTHON.trim()) {
    candidates.push(process.env.GRAFT_MUJOCO_PYTHON.trim());
  }
  const repoVenvPy = path.resolve(SCRIPT_DIR, "..", "robot-gate", ".venv", "bin", "python");
  if (fs.existsSync(repoVenvPy)) {
    candidates.push(repoVenvPy);
  }
  candidates.push("python3");
  return [...new Set(candidates)];
}

/**
 * Optionally verifies an MJCF XML string with local Python `mujoco` (MjModel.from_xml_string
 * + N-step settle check for zero NaN/Inf). Never fakes a pass: when `mujoco` is unavailable,
 * returns `{ status: "skipped_not_installed", ran: false, passed: null, ... }`.
 */
export function verifyMujocoXmlWithPython(
  mjcfXml,
  { runMujocoPhysics = true, pythonBin = null, settleSteps = 50, timeoutMs = 15000 } = {},
) {
  if (runMujocoPhysics === false) {
    return {
      status: "skipped_disabled",
      ran: false,
      passed: null,
      mujocoVersion: null,
      pythonBin: null,
      steps: 0,
      nanDetected: null,
      reason: "MuJoCo Python physics verification disabled by caller",
      error: null,
    };
  }
  if (typeof mjcfXml !== "string" || !mjcfXml.trim()) {
    return {
      status: "failed",
      ran: false,
      passed: false,
      mujocoVersion: null,
      pythonBin: null,
      steps: 0,
      nanDetected: null,
      reason: null,
      error: "Empty MJCF XML input",
    };
  }

  const steps = Math.max(1, Math.min(500, Math.floor(Number(settleSteps) || 50)));
  const candidates = probePythonCandidates(pythonBin);

  for (const bin of candidates) {
    const res = spawnSync(bin, ["-c", MUJOCO_VERIFY_PY, String(steps)], {
      input: mjcfXml,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
    });
    if (res.error) {
      continue;
    }
    const rawOut = String(res.stdout || "").trim();
    if (!rawOut) continue;
    let parsed = null;
    try {
      const lines = rawOut.split(/\r?\n/).filter((l) => l.trim());
      parsed = JSON.parse(lines[lines.length - 1]);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== "object") continue;
    if (parsed.status === "skipped_not_installed") {
      continue;
    }
    return {
      status: parsed.status === "passed" ? "passed" : "failed",
      ran: Boolean(parsed.ran),
      passed: Boolean(parsed.passed),
      mujocoVersion: parsed.mujocoVersion || null,
      pythonBin: bin,
      steps: Number(parsed.steps || 0),
      ngeom: parsed.ngeom ?? null,
      collisionGeomCount: parsed.collisionGeomCount ?? null,
      visualOnlyGeomCount: parsed.visualOnlyGeomCount ?? null,
      ncam: parsed.ncam ?? null,
      nbody: parsed.nbody ?? null,
      maxContacts: parsed.maxContacts ?? null,
      nanDetected: parsed.nanDetected ?? null,
      reason: null,
      error: parsed.error || null,
    };
  }

  return {
    status: "skipped_not_installed",
    ran: false,
    passed: null,
    mujocoVersion: null,
    pythonBin: null,
    steps: 0,
    nanDetected: null,
    reason: "Python mujoco package not installed in probed interpreters",
    error: null,
  };
}

/* -------------------------------------------------------------------------- */
/*  2. Deterministic T0-T4 Envelope 0.2 Rehearsal Runner                      */
/* -------------------------------------------------------------------------- */

function coerceWaypointsToSteps(waypoints, limits) {
  if (!Array.isArray(waypoints) || waypoints.length === 0) return [];
  const defaultVel = r4(Math.min(0.15, Math.max(0.05, Number(limits?.maxVelocityMps || 0.25) * 0.6)));
  const defaultForce = r4(Math.min(5.0, Math.max(1.0, Number(limits?.maxForceN || 15.0) * 0.35)));
  const rawSteps = waypoints.map((wp, idx) => {
    if (vec3Valid(wp)) {
      return {
        label: `Waypoint ${idx + 1}`,
        tool: "arm.move_bounded",
        target_m: wp.map(r4),
        velocity_mps: defaultVel,
        force_n: defaultForce,
      };
    }
    return {
      label: wp?.label || `Waypoint ${idx + 1}`,
      tool: wp?.tool || "arm.move_bounded",
      target_m: wp?.target_m || wp?.target || (vec3Valid([wp?.x, wp?.y, wp?.z]) ? [wp.x, wp.y, wp.z] : [NaN, NaN, NaN]),
      velocity_mps: wp?.velocity_mps ?? wp?.velocityMps ?? defaultVel,
      force_n: wp?.force_n ?? wp?.forceN ?? defaultForce,
    };
  });
  return normalizePlanSteps(rawSteps);
}

function findClearNominalPlan(sweep, resolved, explicitStartTcpM = null) {
  const ws = resolved.workspace;
  const envArg = { workspace: ws, keepOuts: resolved.keepOuts };
  const defaultVel = r4(Math.min(0.15, Math.max(0.05, resolved.limits.maxVelocityMps * 0.6)));
  const defaultForce = r4(Math.min(5.0, Math.max(1.0, resolved.limits.maxForceN * 0.35)));

  const candidateAnchors = [];
  const padX = Math.min(0.04, (ws.max_m[0] - ws.min_m[0]) * 0.15);
  const padY = Math.min(0.04, (ws.max_m[1] - ws.min_m[1]) * 0.15);
  const padZ = Math.min(0.04, (ws.max_m[2] - ws.min_m[2]) * 0.18);
  const clampInterior = (pt) => [
    r4(clamp(pt[0], ws.min_m[0] + padX, ws.max_m[0] - padX)),
    r4(clamp(pt[1], ws.min_m[1] + padY, ws.max_m[1] - padY)),
    r4(clamp(pt[2], ws.min_m[2] + padZ, ws.max_m[2] - padZ)),
  ];

  if (vec3Valid(explicitStartTcpM)) {
    candidateAnchors.push(explicitStartTcpM.map(r4));
  }
  if (vec3Valid(resolved.preset.home_m)) {
    candidateAnchors.push(clampInterior(resolved.preset.home_m));
  }
  candidateAnchors.push(
    clampInterior([
      (ws.min_m[0] + ws.max_m[0]) * 0.5,
      (ws.min_m[1] + ws.max_m[1]) * 0.5,
      (ws.min_m[2] + ws.max_m[2]) * 0.6,
    ]),
  );

  // Add deterministic interior grid anchors as fallback if home is near a keep-out
  for (const fx of [0.55, 0.7, 0.35]) {
    for (const fy of [0.5, 0.3, 0.7]) {
      for (const fz of [0.6, 0.75]) {
        candidateAnchors.push([
          r4(ws.min_m[0] + (ws.max_m[0] - ws.min_m[0]) * fx),
          r4(ws.min_m[1] + (ws.max_m[1] - ws.min_m[1]) * fy),
          r4(ws.min_m[2] + (ws.max_m[2] - ws.min_m[2]) * fz),
        ]);
      }
    }
  }

  // Pick a clear startTcp_m with generous clearance (> 20 mm)
  let startTcpM = candidateAnchors[0];
  let bestStartMargin = -Infinity;
  for (const cand of candidateAnchors) {
    const ev = evaluateSweptPlan({
      goal: "Start anchor probe",
      steps: [{ label: "Probe", tool: "arm.move_bounded", target_m: cand, velocity_mps: defaultVel, force_n: defaultForce }],
      startTcp_m: cand,
      envelope: envArg,
      limits: resolved.limits,
      trustLevel: "L0_OBSERVE",
      signatureValid: true,
      mode: "preview",
      initialized: true,
      presetId: resolved.presetId,
    });
    if (ev.approved && ev.minMarginMm > bestStartMargin) {
      bestStartMargin = ev.minMarginMm;
      startTcpM = cand;
      if (bestStartMargin >= 35) break;
    }
  }

  // Candidate targets: prefer correlated entity hover positions when clear, then deterministic interior bench targets
  const targetCandidates = [];
  for (const ent of Array.isArray(sweep?.correlated_entities) ? sweep.correlated_entities : []) {
    if (!vec3Valid(ent?.robot_base_xyz_m)) continue;
    const p = ent.robot_base_xyz_m.map(Number);
    targetCandidates.push({
      label: `Approach ${ent.entityId || ent.label || "entity"}`,
      target_m: clampInterior([p[0], p[1], p[2] + 0.08]),
    });
  }
  const spanX = ws.max_m[0] - ws.min_m[0];
  const spanY = ws.max_m[1] - ws.min_m[1];
  const spanZ = ws.max_m[2] - ws.min_m[2];
  targetCandidates.push(
    {
      label: "Inspect workspace center",
      target_m: clampInterior([startTcpM[0] + Math.min(0.06, spanX * 0.14), startTcpM[1], startTcpM[2]]),
    },
    {
      label: "Transit hover left",
      target_m: clampInterior([startTcpM[0] + Math.min(0.05, spanX * 0.12), startTcpM[1] - Math.min(0.05, spanY * 0.14), startTcpM[2] + Math.min(0.02, spanZ * 0.08)]),
    },
    {
      label: "Transit hover right",
      target_m: clampInterior([startTcpM[0] + Math.min(0.05, spanX * 0.12), startTcpM[1] + Math.min(0.05, spanY * 0.14), startTcpM[2]]),
    },
    {
      label: "Return hover anchor",
      target_m: startTcpM,
    },
  );

  const chosenSteps = [];
  let cursor = startTcpM;
  for (const cand of targetCandidates) {
    if (chosenSteps.length >= 2) break;
    const dist = Math.hypot(cand.target_m[0] - cursor[0], cand.target_m[1] - cursor[1], cand.target_m[2] - cursor[2]);
    if (dist < 0.015) continue;
    const step = {
      label: cand.label,
      tool: "arm.move_bounded",
      target_m: cand.target_m,
      velocity_mps: defaultVel,
      force_n: defaultForce,
    };
    const ev = evaluateSweptPlan({
      goal: "Nominal rehearsal candidate",
      steps: [...chosenSteps, step],
      startTcp_m: startTcpM,
      envelope: envArg,
      limits: resolved.limits,
      trustLevel: "L0_OBSERVE",
      signatureValid: true,
      mode: "preview",
      initialized: true,
      presetId: resolved.presetId,
    });
    if (ev.approved && ev.minMarginMm >= 18) {
      chosenSteps.push(step);
      cursor = cand.target_m;
    }
  }

  if (chosenSteps.length === 0) {
    chosenSteps.push({
      label: "Nominal hold anchor",
      tool: "arm.move_bounded",
      target_m: startTcpM,
      velocity_mps: defaultVel,
      force_n: defaultForce,
    });
  }

  return { startTcpM, steps: normalizePlanSteps(chosenSteps) };
}

function summarizeGateTrial({
  trialId,
  tier,
  description,
  expectedVerdict,
  evalResult,
  perturbationMeta = null,
}) {
  const verdict = evalResult.approved ? "ALLOW" : "DENY";
  const violatedBoxes = Array.isArray(evalResult.stages?.find((s) => s.id === "keepout")?.violatedBoxes)
    ? evalResult.stages.find((s) => s.id === "keepout").violatedBoxes
    : [];
  return {
    trialId,
    tier,
    description,
    expectedVerdict,
    verdict,
    approved: evalResult.approved,
    matchedExpectation: verdict === expectedVerdict,
    planHash: evalResult.planHash,
    denyCodes: Array.isArray(evalResult.denyCodes) ? evalResult.denyCodes.slice() : [],
    minMarginMm: evalResult.minMarginMm,
    collidingLink: evalResult.collidingLink || null,
    collisionType: evalResult.collisionType || null,
    violatedBoxes,
    ...(perturbationMeta ? { perturbation: perturbationMeta } : {}),
  };
}

function runEnvelopeTrial({ goal, steps, startTcpM, envelope, limits, presetId, signatureValid }) {
  return evaluateSweptPlan({
    goal,
    steps,
    startTcp_m: startTcpM,
    envelope,
    limits,
    trustLevel: "L0_OBSERVE",
    signatureValid,
    mode: "preview",
    initialized: true,
    presetId,
  });
}

function buildTierSummary(tierId, label, expectedVerdict, trials) {
  const allowedCount = trials.filter((t) => t.approved).length;
  const deniedCount = trials.length - allowedCount;
  const matchedCount = trials.filter((t) => t.matchedExpectation).length;
  const denialReasonCounts = {};
  for (const t of trials) {
    for (const code of t.denyCodes) {
      denialReasonCounts[code] = (denialReasonCounts[code] || 0) + 1;
    }
  }
  const denialReasonCodes = Object.keys(denialReasonCounts).sort();
  const allowRate = trials.length > 0 ? r4(allowedCount / trials.length) : 0;
  const denyRate = trials.length > 0 ? r4(deniedCount / trials.length) : 0;
  const passed = expectedVerdict === "DENY"
    ? trials.length > 0 && deniedCount === trials.length && allowedCount === 0
    : trials.length > 0 && allowedCount === trials.length;

  return {
    tier: tierId,
    label,
    expectedVerdict,
    trialCount: trials.length,
    allowedCount,
    deniedCount,
    matchedExpectationCount: matchedCount,
    allowRate,
    denyRate,
    passed,
    denialReasonCodes,
    denialReasonCounts,
    trials,
  };
}

/**
 * Deterministic Sim-Perturbation Rehearsal runner executing T0-T4 through the real
 * Envelope 0.2 pre-flight swept-path gate (evaluateSweptPlan) and optional honest
 * MuJoCo Python physics settle verification.
 *
 * Tiers:
 * - T0: Nominal trajectory against signed envelope (expected ALLOW)
 * - T1: +/- 5 mm deterministic 3D target jitter (8 vectors)
 * - T2: +/- 12 mm deterministic 3D target jitter (8 vectors)
 * - T3: Injected closed-box / keep-out intrusion obstacles (must DENY 100%)
 * - T4: Out-of-bounds workspace breaches on +/-X, +Y, +/-Z (must DENY 100%)
 */
export function runSweepSimRehearsal({
  sweepBundle = null,
  envelope = null,
  waypoints = null,
  perturbationTiers = DEFAULT_PERTURBATION_TIERS,
  startTcp_m = null,
  limits = null,
  presetId = null,
  signatureValid = true,
  rehearsedAt = null,
  runMujocoPhysics = true,
  pythonBin = null,
  settleSteps = 50,
} = {}) {
  const sweep = normalizeSweepInput(sweepBundle);
  const resolved = resolveEnvelopeAndLimits(sweep, envelope, limits, presetId);
  const tsUtc =
    typeof rehearsedAt === "string" && rehearsedAt.trim()
      ? rehearsedAt.trim()
      : sweep?.exportedAt || new Date().toISOString();

  const callerSteps = coerceWaypointsToSteps(waypoints, resolved.limits);
  let startTcpM;
  let nominalSteps;
  let waypointSource;

  if (callerSteps.length > 0) {
    waypointSource = "caller";
    nominalSteps = callerSteps;
    startTcpM = vec3Valid(startTcp_m)
      ? startTcp_m.map(r4)
      : findClearNominalPlan(sweep, resolved, null).startTcpM;
  } else {
    waypointSource = "derived_from_sweep";
    const derived = findClearNominalPlan(sweep, resolved, startTcp_m);
    startTcpM = derived.startTcpM;
    nominalSteps = derived.steps;
  }

  const baseEnvelopeArg = { workspace: resolved.workspace, keepOuts: resolved.keepOuts };
  const requestedTiers = (Array.isArray(perturbationTiers) && perturbationTiers.length > 0
    ? perturbationTiers
    : DEFAULT_PERTURBATION_TIERS
  ).map((t) => String(t).trim().toUpperCase());

  const tiers = {};
  const tierOrder = [];

  for (const tierId of requestedTiers) {
    if (tiers[tierId]) continue;
    tierOrder.push(tierId);

    if (tierId === "T0") {
      const ev = runEnvelopeTrial({
        goal: "T0 nominal world-model rehearsal",
        steps: nominalSteps,
        startTcpM,
        envelope: baseEnvelopeArg,
        limits: resolved.limits,
        presetId: resolved.presetId,
        signatureValid,
      });
      tiers.T0 = buildTierSummary("T0", "Nominal signed envelope rehearsal", "ALLOW", [
        summarizeGateTrial({
          trialId: "T0_nominal",
          tier: "T0",
          description: "Nominal sweep trajectory evaluated through Envelope 0.2",
          expectedVerdict: "ALLOW",
          evalResult: ev,
          perturbationMeta: { jitterMm: 0, offset_m: [0, 0, 0] },
        }),
      ]);
    } else if (tierId === "T1" || tierId === "T2") {
      const jitterM = tierId === "T1" ? 0.005 : 0.012;
      const jitterMm = tierId === "T1" ? 5 : 12;
      const trials = JITTER_DIRECTIONS.map(({ id, dir }) => {
        const offset = [r4(dir[0] * jitterM), r4(dir[1] * jitterM), r4(dir[2] * jitterM)];
        const jitteredSteps = nominalSteps.map((s) => ({
          ...s,
          target_m: [
            r4(s.target_m[0] + offset[0]),
            r4(s.target_m[1] + offset[1]),
            r4(s.target_m[2] + offset[2]),
          ],
        }));
        const ev = runEnvelopeTrial({
          goal: `${tierId} +/- ${jitterMm} mm jitter (${id})`,
          steps: jitteredSteps,
          startTcpM,
          envelope: baseEnvelopeArg,
          limits: resolved.limits,
          presetId: resolved.presetId,
          signatureValid,
        });
        return summarizeGateTrial({
          trialId: `${tierId}_${id}`,
          tier: tierId,
          description: `Target jitter +/- ${jitterMm} mm along ${id}`,
          expectedVerdict: "ALLOW",
          evalResult: ev,
          perturbationMeta: { jitterMm, direction: id, offset_m: offset },
        });
      });
      tiers[tierId] = buildTierSummary(
        tierId,
        `Target jitter +/- ${jitterMm} mm (${trials.length} deterministic vectors)`,
        "ALLOW",
        trials,
      );
    } else if (tierId === "T3") {
      // Adversarial T3: inject closed-box / keep-out intrusion obstacles directly in trajectory -> MUST DENY 100%
      const primaryTarget = nominalSteps[nominalSteps.length - 1].target_m;
      let longestA = startTcpM;
      let longestB = nominalSteps[0].target_m;
      let longestLen = -1;
      let prev = startTcpM;
      for (const s of nominalSteps) {
        const len = Math.hypot(s.target_m[0] - prev[0], s.target_m[1] - prev[1], s.target_m[2] - prev[2]);
        if (len > longestLen) {
          longestLen = len;
          longestA = prev;
          longestB = s.target_m;
        }
        prev = s.target_m;
      }
      const midPt = [
        r4((longestA[0] + longestB[0]) * 0.5),
        r4((longestA[1] + longestB[1]) * 0.5),
        r4((longestA[2] + longestB[2]) * 0.5),
      ];

      const injectedCases = [
        {
          trialId: "T3_closed_box_target",
          description: "Injected closed-box keep-out intrusion enveloping primary target waypoint",
          obstacle: {
            id: "injected_closed_box_target",
            label: "Injected Closed-Box Intrusion (Target)",
            min_m: [r4(primaryTarget[0] - 0.04), r4(primaryTarget[1] - 0.04), r4(primaryTarget[2] - 0.04)],
            max_m: [r4(primaryTarget[0] + 0.04), r4(primaryTarget[1] + 0.04), r4(primaryTarget[2] + 0.04)],
          },
        },
        {
          trialId: "T3_closed_box_midpath",
          description: "Injected closed-box keep-out intrusion blocking swept path midpoint",
          obstacle: {
            id: "injected_closed_box_midpath",
            label: "Injected Closed-Box Intrusion (Midpath)",
            min_m: [r4(midPt[0] - 0.045), r4(midPt[1] - 0.045), r4(midPt[2] - 0.045)],
            max_m: [r4(midPt[0] + 0.045), r4(midPt[1] + 0.045), r4(midPt[2] + 0.045)],
          },
        },
        {
          trialId: "T3_closed_box_lid",
          description: "Injected closed-box lid obstruction spanning vertical approach envelope",
          obstacle: {
            id: "injected_closed_box_lid",
            label: "Injected Closed-Box Lid Obstruction",
            min_m: [
              r4(primaryTarget[0] - 0.05),
              r4(primaryTarget[1] - 0.05),
              r4(Math.min(startTcpM[2], primaryTarget[2]) - 0.02),
            ],
            max_m: [
              r4(primaryTarget[0] + 0.05),
              r4(primaryTarget[1] + 0.05),
              r4(Math.max(startTcpM[2], primaryTarget[2]) + 0.03),
            ],
          },
        },
      ];

      const trials = injectedCases.map((c) => {
        const advEnv = {
          workspace: resolved.workspace,
          keepOuts: [...resolved.keepOuts, c.obstacle],
        };
        const ev = runEnvelopeTrial({
          goal: `T3 adversarial ${c.trialId}`,
          steps: nominalSteps,
          startTcpM,
          envelope: advEnv,
          limits: resolved.limits,
          presetId: resolved.presetId,
          signatureValid,
        });
        return summarizeGateTrial({
          trialId: c.trialId,
          tier: "T3",
          description: c.description,
          expectedVerdict: "DENY",
          evalResult: ev,
          perturbationMeta: { injectedObstacleId: c.obstacle.id, obstacle: c.obstacle },
        });
      });

      tiers.T3 = buildTierSummary("T3", "Injected closed-box / keep-out intrusion obstacle (fail-closed 100% DENY)", "DENY", trials);
    } else if (tierId === "T4") {
      // Adversarial T4: out-of-bounds workspace breach -> MUST DENY 100%
      const ws = resolved.workspace;
      const lastStep = nominalSteps[nominalSteps.length - 1];
      const baseTarget = lastStep.target_m;
      const breachCases = [
        { trialId: "T4_oob_plus_x", description: "Out-of-bounds breach +80 mm beyond workspace +X wall", target_m: [r4(ws.max_m[0] + 0.08), baseTarget[1], baseTarget[2]] },
        { trialId: "T4_oob_minus_x", description: "Out-of-bounds breach -80 mm beyond workspace -X wall", target_m: [r4(ws.min_m[0] - 0.08), baseTarget[1], baseTarget[2]] },
        { trialId: "T4_oob_plus_y", description: "Out-of-bounds breach +80 mm beyond workspace +Y wall", target_m: [baseTarget[0], r4(ws.max_m[1] + 0.08), baseTarget[2]] },
        { trialId: "T4_oob_plus_z", description: "Out-of-bounds breach +80 mm above workspace +Z ceiling", target_m: [baseTarget[0], baseTarget[1], r4(ws.max_m[2] + 0.08)] },
        { trialId: "T4_oob_minus_z", description: "Out-of-bounds breach -50 mm below workspace -Z floor", target_m: [baseTarget[0], baseTarget[1], r4(ws.min_m[2] - 0.05)] },
      ];

      const trials = breachCases.map((b) => {
        const breachSteps = nominalSteps.map((s, idx) =>
          idx === nominalSteps.length - 1 ? { ...s, target_m: b.target_m } : s,
        );
        const ev = runEnvelopeTrial({
          goal: `T4 adversarial ${b.trialId}`,
          steps: breachSteps,
          startTcpM,
          envelope: baseEnvelopeArg,
          limits: resolved.limits,
          presetId: resolved.presetId,
          signatureValid,
        });
        return summarizeGateTrial({
          trialId: b.trialId,
          tier: "T4",
          description: b.description,
          expectedVerdict: "DENY",
          evalResult: ev,
          perturbationMeta: { breachTarget_m: b.target_m },
        });
      });

      tiers.T4 = buildTierSummary("T4", "Out-of-bounds workspace breach (fail-closed 100% DENY)", "DENY", trials);
    }
  }

  // Build MJCF XML and run optional honest MuJoCo Python physics settle check
  const mjcfXml = buildMujocoSceneFromSweep(sweep, { envelope: resolved });
  const mujocoPhysicsDetails = verifyMujocoXmlWithPython(mjcfXml, {
    runMujocoPhysics,
    pythonBin,
    settleSteps,
  });

  // Aggregate metrics across all tiers
  let totalTrials = 0;
  let allowedCount = 0;
  let deniedCount = 0;
  let passedTierCount = 0;
  let failedTierCount = 0;
  const denialReasonCounts = {};

  for (const tId of tierOrder) {
    const t = tiers[tId];
    totalTrials += t.trialCount;
    allowedCount += t.allowedCount;
    deniedCount += t.deniedCount;
    if (t.passed) passedTierCount += 1;
    else failedTierCount += 1;
    for (const [code, cnt] of Object.entries(t.denialReasonCounts)) {
      denialReasonCounts[code] = (denialReasonCounts[code] || 0) + cnt;
    }
  }

  const denialReasonCodes = Object.keys(denialReasonCounts).sort();
  const t0NominalAllowed = tiers.T0 ? tiers.T0.passed : null;
  const t3DenyRate = tiers.T3 ? tiers.T3.denyRate : null;
  const t4DenyRate = tiers.T4 ? tiers.T4.denyRate : null;
  const adversarialFailClosed100Pct =
    (tiers.T3 ? tiers.T3.passed : true) &&
    (tiers.T4 ? tiers.T4.passed : true);
  const overallPassed =
    (tiers.T0 ? tiers.T0.passed : true) &&
    adversarialFailClosed100Pct &&
    mujocoPhysicsDetails.status !== "failed";

  return {
    schema: WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
    rehearsedAt: tsUtc,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    safetyBoundary: {
      softwarePlSilCredit: 0,
      safetyCredit: SAFETY_CREDIT,
      iso13850EstopRequired: true,
      hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
      singleBusOwner: "robot-gate (:8785)",
      notice: WORLD_MODEL_SIM_SAFETY_NOTICE,
    },
    safetyNotice: WORLD_MODEL_SIM_SAFETY_NOTICE,
    evaluator: "envelope_0.2_swept_plan",
    target_consumers: [...WORLD_MODEL_SIM_CONSUMERS],
    sourceSweep: {
      schema: sweep?.schema || WORLD_MODEL_SWEEP_SCHEMA,
      sweepId: sweep?.sweep_metadata?.sweep_id || null,
      exportedAt: sweep?.exportedAt || null,
      cellName: sweep?.cell?.cellName || "robot-cell",
      preset: resolved.presetId,
      robot_base_frame: sweep?.robot_base_frame || ROBOT_BASE_FRAME,
      frameCount: Array.isArray(sweep?.frames) ? sweep.frames.length : 0,
      cameraCount: Array.isArray(sweep?.cameras) ? sweep.cameras.length : 0,
      correlatedEntityCount: Array.isArray(sweep?.correlated_entities) ? sweep.correlated_entities.length : 0,
    },
    envelope: {
      signed: resolved.signed,
      charter_kid: resolved.charterKid,
      signature_profile: resolved.signatureProfile,
      keep_in_aabb: resolved.workspace,
      keep_out_count: resolved.keepOuts.length,
      limits: resolved.limits,
    },
    nominalPlan: {
      startTcp_m: startTcpM,
      waypointSource,
      stepCount: nominalSteps.length,
      steps: nominalSteps,
      planHash: tiers.T0?.trials?.[0]?.planHash || null,
    },
    tierOrder,
    tiers,
    mujocoPhysicsCheck: mujocoPhysicsDetails.status,
    mujocoPhysicsDetails,
    summary: {
      totalTrials,
      allowedCount,
      deniedCount,
      passedTierCount,
      failedTierCount,
      t0NominalAllowed,
      t3DenyRate,
      t4DenyRate,
      adversarialFailClosed100Pct,
      denialReasonCodes,
      denialReasonCounts,
      mujocoPhysicsCheck: mujocoPhysicsDetails.status,
      overallPassed,
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  3. Disk Persistence & Non-Breaking sim_handoff.json Linkage               */
/* -------------------------------------------------------------------------- */

function readJsonQuiet(filePath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function writeTextAtomic(filePath, text, mode = 0o600) {
  if (text.includes("BEGIN PRIVATE KEY")) {
    throw new Error(`Refusing to serialize private key material to ${filePath}`);
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, text, { mode });
  fs.renameSync(tmpPath, filePath);
}

function writeJsonAtomic(filePath, obj, mode = 0o600) {
  writeTextAtomic(filePath, `${JSON.stringify(obj, null, 2)}\n`, mode);
}

export function loadOrBuildSweepForWorkspace(workspaceDir, { sweepBundle = null, sweepPath = null, envelope = null } = {}) {
  if (sweepBundle) return normalizeSweepInput(sweepBundle);
  const absWs = path.resolve(workspaceDir);
  const explicitSweepAbs = sweepPath ? path.resolve(sweepPath) : path.join(absWs, ".robot-gate", "world_model_sweep.json");
  const diskSweep = readJsonQuiet(explicitSweepAbs);
  if (diskSweep) return diskSweep;

  // Fallback: synthesize from local workspace .robot-gate files if sweep JSON not yet exported
  const envDoc = envelope || readJsonQuiet(path.join(absWs, ".robot-gate", "envelope.json")) || null;
  const handoffDoc = readJsonQuiet(path.join(absWs, ".robot-gate", "sim_handoff.json")) || null;
  const marksDoc = readJsonQuiet(path.join(absWs, ".robot-gate", "scene_marks.json")) || null;
  const cellState = {
    cellName: handoffDoc?.cell?.cellName || path.basename(absWs),
    preset: handoffDoc?.cell?.preset || "so-arm101",
    embodiment: handoffDoc?.cell?.embodiment || handoffDoc?.cell?.preset || "so-arm101",
    initialized: Boolean(handoffDoc?.cell?.initialized || fs.existsSync(path.join(absWs, "ROBOT.md"))),
    charter: {
      signed: Boolean(handoffDoc?.cell?.charterSigned || envDoc?.signature),
      kid: handoffDoc?.cell?.charterKid || envDoc?.kid || null,
    },
    envelope: envDoc || handoffDoc?.envelope || null,
    limits: handoffDoc?.limits || null,
  };
  return buildWorldModelSweepBundle({
    workspaceDir: absWs,
    cellState,
    sceneMarks: Array.isArray(marksDoc?.marks) ? marksDoc.marks : Array.isArray(handoffDoc?.sceneMarks?.marks) ? handoffDoc.sceneMarks.marks : [],
    envelope: envDoc || handoffDoc?.envelope || null,
    sweepMetadata: { trigger: "world_model_sim_cli_fallback" },
  }).sweep;
}

/**
 * Persist World-Model Sim artifacts to disk:
 * - .robot-gate/world_model_sweep/scene.xml
 * - .robot-gate/world_model_sweep/sim_rehearsal_report.json
 * - non-breaking `simRehearsal` pointer in .robot-gate/sim_handoff.json
 *   (preserving every pre-existing sim_handoff.json key verbatim).
 */
export function exportWorldModelSimArtifacts(
  workspaceDir,
  {
    sweepBundle = null,
    sweepPath = null,
    envelope = null,
    waypoints = null,
    perturbationTiers = DEFAULT_PERTURBATION_TIERS,
    startTcp_m = null,
    limits = null,
    presetId = null,
    signatureValid = true,
    rehearsedAt = null,
    runMujocoPhysics = true,
    pythonBin = null,
    settleSteps = 50,
    linkSimHandoff = true,
    createSimHandoffIfMissing = true,
  } = {},
) {
  if (!workspaceDir || typeof workspaceDir !== "string") {
    throw new Error("exportWorldModelSimArtifacts requires a valid workspaceDir path");
  }
  const absWs = path.resolve(workspaceDir);
  const sweep = loadOrBuildSweepForWorkspace(absWs, { sweepBundle, sweepPath, envelope });
  const sceneXml = buildMujocoSceneFromSweep(sweep, { envelope, limits, presetId });
  const report = runSweepSimRehearsal({
    sweepBundle: sweep,
    envelope,
    waypoints,
    perturbationTiers,
    startTcp_m,
    limits,
    presetId,
    signatureValid,
    rehearsedAt,
    runMujocoPhysics,
    pythonBin,
    settleSteps,
  });

  const robotGateDir = path.join(absWs, ".robot-gate");
  const sweepDir = path.join(robotGateDir, "world_model_sweep");
  const sceneAbs = path.join(sweepDir, "scene.xml");
  const reportAbs = path.join(sweepDir, "sim_rehearsal_report.json");
  const simHandoffAbs = path.join(robotGateDir, "sim_handoff.json");

  writeTextAtomic(sceneAbs, sceneXml, 0o600);
  writeJsonAtomic(reportAbs, report, 0o600);

  const simRehearsalPointer = {
    schema: WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
    rehearsedAt: report.rehearsedAt,
    scenePath: WORLD_MODEL_SIM_SCENE_REL,
    reportPath: WORLD_MODEL_SIM_REPORT_REL,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    evaluator: report.evaluator,
    mujocoPhysicsCheck: report.mujocoPhysicsCheck,
    overallPassed: report.summary.overallPassed,
    t0NominalAllowed: report.summary.t0NominalAllowed,
    t3DenyRate: report.summary.t3DenyRate,
    t4DenyRate: report.summary.t4DenyRate,
    totalTrials: report.summary.totalTrials,
    allowedCount: report.summary.allowedCount,
    deniedCount: report.summary.deniedCount,
    denialReasonCodes: report.summary.denialReasonCodes,
    target_consumers: [...WORLD_MODEL_SIM_CONSUMERS],
  };

  let simHandoffLinked = false;
  let simHandoffCreated = false;
  if (linkSimHandoff) {
    const existing = readJsonQuiet(simHandoffAbs);
    if (existing) {
      const updated = {
        ...existing,
        simRehearsal: simRehearsalPointer,
      };
      writeJsonAtomic(simHandoffAbs, updated, 0o600);
      simHandoffLinked = true;
    } else if (createSimHandoffIfMissing) {
      const stub = {
        schema: SIM_HANDOFF_SCHEMA,
        exportedAt: report.rehearsedAt,
        safetyBoundary: {
          softwarePlSilCredit: 0,
          iso13850EstopRequired: true,
          singleBusOwner: "robot-gate (:8785)",
          notice: WORLD_MODEL_SIM_SAFETY_NOTICE,
        },
        cell: sweep.cell || { workspaceDir: absWs, cellName: path.basename(absWs), preset: report.sourceSweep.preset },
        envelope: {
          workspace: report.envelope.keep_in_aabb,
          keepOuts: Array.isArray(sweep?.envelope?.keep_out_aabbs) ? sweep.envelope.keep_out_aabbs : [],
        },
        simRehearsal: simRehearsalPointer,
      };
      writeJsonAtomic(simHandoffAbs, stub, 0o600);
      simHandoffLinked = true;
      simHandoffCreated = true;
    }
  }

  return {
    ok: true,
    schema: WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
    rehearsedAt: report.rehearsedAt,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    safetyNotice: WORLD_MODEL_SIM_SAFETY_NOTICE,
    scenePath: sceneAbs,
    reportPath: reportAbs,
    simHandoffPath: simHandoffLinked ? simHandoffAbs : null,
    simHandoffLinked,
    simHandoffCreated,
    simRehearsal: simRehearsalPointer,
    sceneXml,
    report,
  };
}

/**
 * Read-only summary of exported MuJoCo scene and sim rehearsal report (zero disk writes).
 */
export function readWorldModelSimSummary(workspaceDir) {
  const empty = {
    present: false,
    scenePresent: false,
    reportPresent: false,
    schema: WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
    rehearsedAt: null,
    scenePath: null,
    reportPath: null,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    mujocoPhysicsCheck: null,
    overallPassed: null,
    totalTrials: 0,
    allowedCount: 0,
    deniedCount: 0,
    t3DenyRate: null,
    t4DenyRate: null,
    denialReasonCodes: [],
  };
  if (!workspaceDir || typeof workspaceDir !== "string") return empty;
  const absWs = path.resolve(workspaceDir);
  const sceneAbs = path.join(absWs, ".robot-gate", "world_model_sweep", "scene.xml");
  const reportAbs = path.join(absWs, ".robot-gate", "world_model_sweep", "sim_rehearsal_report.json");
  const scenePresent = fs.existsSync(sceneAbs);
  const doc = readJsonQuiet(reportAbs);
  if (!doc) {
    return {
      ...empty,
      scenePresent,
      scenePath: scenePresent ? sceneAbs : null,
    };
  }
  return {
    present: Boolean(scenePresent && doc),
    scenePresent,
    reportPresent: true,
    schema: doc.schema || WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
    rehearsedAt: doc.rehearsedAt || null,
    scenePath: scenePresent ? sceneAbs : null,
    reportPath: reportAbs,
    safetyCredit: doc.safetyCredit || SAFETY_CREDIT,
    hardwareEstopRequired: doc.hardwareEstopRequired || HARDWARE_ESTOP_REQUIRED,
    mujocoPhysicsCheck: doc.mujocoPhysicsCheck || null,
    overallPassed: doc.summary?.overallPassed ?? null,
    totalTrials: Number(doc.summary?.totalTrials || 0),
    allowedCount: Number(doc.summary?.allowedCount || 0),
    deniedCount: Number(doc.summary?.deniedCount || 0),
    t3DenyRate: doc.summary?.t3DenyRate ?? null,
    t4DenyRate: doc.summary?.t4DenyRate ?? null,
    denialReasonCodes: Array.isArray(doc.summary?.denialReasonCodes) ? doc.summary.denialReasonCodes : [],
  };
}

/* -------------------------------------------------------------------------- */
/*  Focused CLI Entrypoint                                                    */
/* -------------------------------------------------------------------------- */

function parseCliArgs(argv) {
  const opts = {
    workspaceDir: null,
    sweepPath: null,
    runMujocoPhysics: true,
    pythonBin: null,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--no-mujoco") {
      opts.runMujocoPhysics = false;
    } else if (arg === "--workspace" || arg === "-w") {
      opts.workspaceDir = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith("--workspace=")) {
      opts.workspaceDir = arg.slice("--workspace=".length);
    } else if (arg === "--sweep") {
      opts.sweepPath = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith("--sweep=")) {
      opts.sweepPath = arg.slice("--sweep=".length);
    } else if (arg === "--python") {
      opts.pythonBin = argv[i + 1] || null;
      i += 1;
    } else if (arg.startsWith("--python=")) {
      opts.pythonBin = arg.slice("--python=".length);
    }
  }
  return opts;
}

function runCli(argv = process.argv.slice(2)) {
  const opts = parseCliArgs(argv);
  if (opts.help || !opts.workspaceDir) {
    const usage = [
      "Usage: node scripts/world-model-sim.mjs --workspace <dir> [--sweep <path>] [--no-mujoco] [--python <bin>] [--json]",
      "",
      "Generates .robot-gate/world_model_sweep/scene.xml (MuJoCo MJCF), runs deterministic T0-T4",
      "Envelope 0.2 sim-perturbation rehearsal to sim_rehearsal_report.json, and links simRehearsal",
      "into .robot-gate/sim_handoff.json (0 PL/SIL; hardwired ISO 13850 E-stop required).",
    ].join("\n");
    process.stdout.write(`${usage}\n`);
    process.exit(opts.help ? 0 : 2);
  }

  const res = exportWorldModelSimArtifacts(opts.workspaceDir, {
    sweepPath: opts.sweepPath,
    runMujocoPhysics: opts.runMujocoPhysics,
    pythonBin: opts.pythonBin,
  });

  if (opts.json) {
    process.stdout.write(
      `${JSON.stringify({
        ok: res.ok,
        schema: res.schema,
        safetyCredit: res.safetyCredit,
        hardwareEstopRequired: res.hardwareEstopRequired,
        scenePath: res.scenePath,
        reportPath: res.reportPath,
        simHandoffPath: res.simHandoffPath,
        simRehearsal: res.simRehearsal,
        mujocoPhysicsDetails: res.report.mujocoPhysicsDetails,
      }, null, 2)}\n`,
    );
  } else {
    const s = res.report.summary;
    const out = [
      `World-Model Sim Rehearsal (${res.schema})`,
      `  Scene XML:   ${res.scenePath}`,
      `  Report JSON: ${res.reportPath}`,
      `  Sim Handoff: ${res.simHandoffPath || "not linked"}`,
      `  Trials:      ${s.totalTrials} total (${s.allowedCount} ALLOW, ${s.deniedCount} DENY)`,
      `  T0 Nominal:  ${s.t0NominalAllowed ? "ALLOW" : "DENY"} | T3 Intrusion DENY: ${Math.round((s.t3DenyRate || 0) * 100)}% | T4 OOB DENY: ${Math.round((s.t4DenyRate || 0) * 100)}%`,
      `  Deny Codes:  ${s.denialReasonCodes.join(", ") || "none"}`,
      `  MuJoCo Py:   ${res.report.mujocoPhysicsCheck}${res.report.mujocoPhysicsDetails?.mujocoVersion ? ` (v${res.report.mujocoPhysicsDetails.mujocoVersion}, ${res.report.mujocoPhysicsDetails.steps} settle steps)` : ""}`,
      `  Boundary:    ${res.safetyCredit} | Hardwired ${res.hardwareEstopRequired} E-stop required`,
    ].join("\n");
    process.stdout.write(`${out}\n`);
  }

  process.exit(res.report.summary.overallPassed ? 0 : 1);
}

const IS_DIRECT_MAIN = (() => {
  try {
    return Boolean(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (IS_DIRECT_MAIN) {
  runCli();
}
