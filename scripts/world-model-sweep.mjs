/**
 * Graft Robotics - Open-Source Posed Multi-Camera World-Model Sweep Exporter
 * Schema: graft.world_model_sweep/0.1 + NeRF / 3DGS / COLMAP transforms.json
 *
 * Exports posed multi-camera bundles from existing OAK-D Lite stereo mast,
 * eye-in-hand Wrist FK, and iPhone Pro LiDAR (:8788) captures and Learning Sweeps
 * with valid right-handed SE(3) transforms, RICE-ready pairwise relative SE(3)
 * transforms, honest CAL / OAK-D LOC / EST extrinsics provenance, correlated 3D
 * entities, and signed keep-in / keep-out AABBs.
 *
 * Software export provides 0 PL/SIL credit and never energizes motors or replaces
 * a hardwired ISO 13850 emergency stop or ISO 12100 risk assessment.
 *
 * Zero external dependencies - Node.js >= 20 ESM only.
 */

import fs from "node:fs";
import path from "node:path";

import {
  computeArmLinks3D,
  getPreset,
  getPresetKinematics,
} from "./geometry-kernel.mjs";
import {
  correlateMultiCameraEntities,
  resolveSensorRig3D,
  transformCameraPointToRobotBase,
} from "./watch-space.mjs";

export const WORLD_MODEL_SWEEP_SCHEMA = "graft.world_model_sweep/0.1";
export const WORLD_MODEL_TRANSFORMS_SCHEMA = "graft.world_model_sweep.transforms/0.1";
export const SIM_HANDOFF_SCHEMA = "graft.sim_handoff/0.1";
export const SAFETY_CREDIT = "0 PL/SIL";
export const HARDWARE_ESTOP_REQUIRED = "ISO 13850";
export const ROBOT_BASE_FRAME = "robot_base_xyz_m";
export const TARGET_CONSUMERS = Object.freeze([
  "3dgs",
  "mujoco",
  "robotec_ai",
  "world_labs_atlas_3d",
]);
export const PROVENANCE_TAGS = Object.freeze(["CAL", "OAK-D LOC", "EST"]);
export const WORLD_MODEL_SWEEP_SAFETY_NOTICE =
  "0 PL/SIL software world-model export only; never energizes motors and never replaces a hardwired ISO 13850 emergency stop or ISO 12100 risk assessment.";

export const WORLD_MODEL_SWEEP_REL = ".robot-gate/world_model_sweep.json";
export const WORLD_MODEL_TRANSFORMS_REL = ".robot-gate/world_model_sweep/transforms.json";
export const SIM_HANDOFF_REL = ".robot-gate/sim_handoff.json";

const PROVENANCE_RANK = Object.freeze({
  EST: 0,
  "OAK-D LOC": 1,
  CAL: 2,
});

const DEFAULT_CAMERA_SPECS = Object.freeze({
  oakd_overhead: {
    w: 640,
    h: 480,
    hfovDeg: 69,
    defaultFilePath: "../frames/overhead_latest.jpg",
    mount: "overhead_mast",
  },
  wrist_fk: {
    w: 640,
    h: 480,
    hfovDeg: 62,
    defaultFilePath: "../frames/wrist_latest.jpg",
    mount: "eye_in_hand_fk",
  },
  iphone_lidar: {
    w: 640,
    h: 480,
    hfovDeg: null,
    defaultFilePath: "../frames/side_latest.jpg",
    mount: "side_helper_stand",
  },
});

/* -------------------------------------------------------------------------- */
/*  Deterministic Numeric & Vector Helpers                                    */
/* -------------------------------------------------------------------------- */

function r1(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  const out = Number(n.toFixed(1));
  return Object.is(out, -0) ? 0 : out;
}

function r4(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  const out = Number(n.toFixed(4));
  return Object.is(out, -0) ? 0 : out;
}

function r8(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  if (Math.abs(n) < 1e-12) return 0;
  const out = Number(n.toFixed(8));
  return Object.is(out, -0) ? 0 : out;
}

function vec3Valid(v) {
  return Array.isArray(v) && v.length === 3 && v.every((n) => n !== null && n !== undefined && Number.isFinite(Number(n)));
}

function vec3Dot(a, b) {
  return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
}

function vec3Cross(a, b) {
  return [
    a[1] * b[2] - a[2] * b[1],
    a[2] * b[0] - a[0] * b[2],
    a[0] * b[1] - a[1] * b[0],
  ];
}

function vec3Norm(v) {
  return Math.hypot(v[0], v[1], v[2]);
}

function vec3Normalize(v, fallback = [1, 0, 0]) {
  const len = vec3Norm(v);
  if (len < 1e-12) return fallback.slice();
  return [v[0] / len, v[1] / len, v[2] / len];
}

function roundMatrix4x4(m) {
  return [
    [r8(m[0][0]), r8(m[0][1]), r8(m[0][2]), r8(m[0][3])],
    [r8(m[1][0]), r8(m[1][1]), r8(m[1][2]), r8(m[1][3])],
    [r8(m[2][0]), r8(m[2][1]), r8(m[2][2]), r8(m[2][3])],
    [0, 0, 0, 1],
  ];
}

/* -------------------------------------------------------------------------- */
/*  SE(3) Rigid Transform Math (Right-Handed, Det = +1)                       */
/* -------------------------------------------------------------------------- */

/**
 * Build a 4x4 camera-to-robot-base SE(3) matrix in OpenCV optical convention
 * (+X right, +Y down, +Z forward) from camera position and look-at aim point
 * in robot_base coordinates (X forward, Y left, Z up).
 *
 * Matches watch-space.mjs transformCameraPointToRobotBase(camPosM, aimPosM, p)
 * exactly: T_base_cam * [x_c, y_c, z_c, 1]^T = [o + x_c*r + y_c*d + z_c*f, 1]^T.
 */
export function buildLookAtCameraToBaseMatrix(camPosM, aimPosM) {
  const o = vec3Valid(camPosM) ? camPosM.map(Number) : [0, 0, 0.4];
  let a = vec3Valid(aimPosM) ? aimPosM.map(Number) : [o[0] + 0.2, o[1], 0];
  let fwdRaw = [a[0] - o[0], a[1] - o[1], a[2] - o[2]];
  if (vec3Norm(fwdRaw) < 1e-6) {
    a = [o[0] + 0.2, o[1], o[2]];
    fwdRaw = [0.2, 0, 0];
  }
  const f = vec3Normalize(fwdRaw, [1, 0, 0]);
  const upRef = Math.abs(f[2]) > 0.96 ? [1, 0, 0] : [0, 0, 1];
  const r = vec3Normalize(vec3Cross(f, upRef), [0, -1, 0]);
  const d = vec3Normalize(vec3Cross(f, r), [0, 0, -1]);
  // Re-orthogonalize r = d x f to guarantee machine-precision right-handedness
  const rExact = vec3Normalize(vec3Cross(d, f), r);
  return roundMatrix4x4([
    [rExact[0], d[0], f[0], o[0]],
    [rExact[1], d[1], f[1], o[1]],
    [rExact[2], d[2], f[2], o[2]],
    [0, 0, 0, 1],
  ]);
}

/**
 * Build a 4x4 camera-to-robot-base SE(3) matrix in OpenCV optical convention
 * (+X right, +Y down, +Z forward) from an eye-in-hand camera frustum basis
 * (origin_m, right_unit, up_unit, forward_unit) such as computeArmLinks3D().cameraFrustum.
 */
export function buildCameraToBaseFromBasis(originM, rightVec, upVec, forwardVec) {
  const o = vec3Valid(originM) ? originM.map(Number) : [0.08, 0, 0.16];
  const f = vec3Normalize(vec3Valid(forwardVec) ? forwardVec.map(Number) : [1, 0, 0], [1, 0, 0]);
  let r;
  if (vec3Valid(rightVec)) {
    const rawR = rightVec.map(Number);
    const dotRF = vec3Dot(rawR, f);
    const projR = [rawR[0] - dotRF * f[0], rawR[1] - dotRF * f[1], rawR[2] - dotRF * f[2]];
    if (vec3Norm(projR) >= 1e-6) {
      r = vec3Normalize(projR);
    }
  }
  if (!r && vec3Valid(upVec)) {
    const rawU = upVec.map(Number);
    const candR = vec3Cross(f, rawU);
    if (vec3Norm(candR) >= 1e-6) {
      r = vec3Normalize(candR);
    }
  }
  if (!r) {
    const upRef = Math.abs(f[2]) > 0.96 ? [1, 0, 0] : [0, 0, 1];
    r = vec3Normalize(vec3Cross(f, upRef), [0, -1, 0]);
  }
  // OpenCV +Y down = f x r -> det([r, d, f]) = r . (d x f) = +1
  const d = vec3Normalize(vec3Cross(f, r), [0, 0, -1]);
  const rExact = vec3Normalize(vec3Cross(d, f), r);
  return roundMatrix4x4([
    [rExact[0], d[0], f[0], o[0]],
    [rExact[1], d[1], f[1], o[1]],
    [rExact[2], d[2], f[2], o[2]],
    [0, 0, 0, 1],
  ]);
}

/**
 * Orthonormalize an input 4x4 matrix (nested 4x4 or flat 16 row-major) into a
 * strict right-handed SE(3) matrix (R^T R = I, det(R) = +1, bottom row [0,0,0,1]).
 */
export function orthonormalizeSe3(input) {
  let rows;
  if (Array.isArray(input) && input.length === 4 && input.every((row) => Array.isArray(row) && row.length === 4)) {
    rows = input.map((row) => row.map(Number));
  } else if (Array.isArray(input) && input.length === 16 && input.every((v) => Number.isFinite(Number(v)))) {
    const flat = input.map(Number);
    rows = [
      flat.slice(0, 4),
      flat.slice(4, 8),
      flat.slice(8, 12),
      flat.slice(12, 16),
    ];
  } else {
    return null;
  }
  if (!rows.every((row) => row.every((v) => Number.isFinite(v)))) return null;

  const c0 = [rows[0][0], rows[1][0], rows[2][0]];
  const c1 = [rows[0][1], rows[1][1], rows[2][1]];
  const t = [rows[0][3], rows[1][3], rows[2][3]];

  const x = vec3Normalize(c0, [1, 0, 0]);
  const dotYX = vec3Dot(c1, x);
  const yProj = [c1[0] - dotYX * x[0], c1[1] - dotYX * x[1], c1[2] - dotYX * x[2]];
  const y = vec3Norm(yProj) >= 1e-6
    ? vec3Normalize(yProj)
    : vec3Normalize(vec3Cross(Math.abs(x[2]) > 0.96 ? [1, 0, 0] : [0, 0, 1], x), [0, 1, 0]);
  const z = vec3Normalize(vec3Cross(x, y), [0, 0, 1]);
  const yExact = vec3Normalize(vec3Cross(z, x), y);
  return roundMatrix4x4([
    [x[0], yExact[0], z[0], t[0]],
    [x[1], yExact[1], z[1], t[1]],
    [x[2], yExact[2], z[2], t[2]],
    [0, 0, 0, 1],
  ]);
}

/**
 * Compute exact rigid SE(3) inverse: T^-1 = [R^T, -R^T t; 0, 1].
 */
export function invertSe3(T) {
  const rt00 = T[0][0], rt01 = T[1][0], rt02 = T[2][0];
  const rt10 = T[0][1], rt11 = T[1][1], rt12 = T[2][1];
  const rt20 = T[0][2], rt21 = T[1][2], rt22 = T[2][2];
  const tx = T[0][3], ty = T[1][3], tz = T[2][3];
  return roundMatrix4x4([
    [rt00, rt01, rt02, -(rt00 * tx + rt01 * ty + rt02 * tz)],
    [rt10, rt11, rt12, -(rt10 * tx + rt11 * ty + rt12 * tz)],
    [rt20, rt21, rt22, -(rt20 * tx + rt21 * ty + rt22 * tz)],
    [0, 0, 0, 1],
  ]);
}

/**
 * Multiply two 4x4 SE(3) matrices (A * B).
 */
export function multiplySe3(A, B) {
  const out = [
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 0],
    [0, 0, 0, 1],
  ];
  for (let i = 0; i < 3; i += 1) {
    for (let j = 0; j < 4; j += 1) {
      out[i][j] = A[i][0] * B[0][j] + A[i][1] * B[1][j] + A[i][2] * B[2][j] + (j === 3 ? A[i][3] : 0);
    }
  }
  return roundMatrix4x4(out);
}

/**
 * Transform a 3D point [x, y, z] by a 4x4 SE(3) matrix T.
 */
export function transformPointSe3(T, pt3) {
  const [x, y, z] = pt3.map(Number);
  return [
    r4(T[0][0] * x + T[0][1] * y + T[0][2] * z + T[0][3]),
    r4(T[1][0] * x + T[1][1] * y + T[1][2] * z + T[1][3]),
    r4(T[2][0] * x + T[2][1] * y + T[2][2] * z + T[2][3]),
  ];
}

/**
 * Convert a camera-to-world 4x4 SE(3) matrix from OpenCV optical convention
 * (+X right, +Y down, +Z forward) to OpenGL / NeRF / 3DGS convention
 * (+X right, +Y up, -Z forward) via right-multiplication by diag(1, -1, -1, 1).
 * Preserves det(R) = +1, R^T R = I, and exact world camera position.
 */
export function opencvToOpenglMatrix(T) {
  return roundMatrix4x4([
    [T[0][0], -T[0][1], -T[0][2], T[0][3]],
    [T[1][0], -T[1][1], -T[1][2], T[1][3]],
    [T[2][0], -T[2][1], -T[2][2], T[2][3]],
    [0, 0, 0, 1],
  ]);
}

/**
 * Compute the RICE-ready relative SE(3) transform T_{from <- to} = T_{base <- from}^-1 * T_{base <- to},
 * plus baseline distance (m / mm) and SO(3) geodesic rotation angle (deg).
 */
export function computeRelativeSe3(TBaseFrom, TBaseTo) {
  const invFrom = invertSe3(TBaseFrom);
  const rel = multiplySe3(invFrom, TBaseTo);
  const t = [rel[0][3], rel[1][3], rel[2][3]];
  const baselineM = vec3Norm(t);
  const trace = rel[0][0] + rel[1][1] + rel[2][2];
  const cosAngle = Math.max(-1, Math.min(1, (trace - 1) * 0.5));
  const rotationDeg = (Math.acos(cosAngle) * 180) / Math.PI;
  return {
    transform_matrix: rel,
    translation_m: [r4(t[0]), r4(t[1]), r4(t[2])],
    baseline_m: r4(baselineM),
    baseline_mm: r1(baselineM * 1000),
    rotation_deg: r4(rotationDeg),
  };
}

/**
 * Validate that a 4x4 matrix is a proper right-handed SE(3) rigid transform:
 * - Finite 4x4 entries
 * - Rotation block R satisfies ||R^T R - I||_inf <= tol
 * - Determinant det(R) = +1 within tol (proper right-handed rotation, no reflection)
 * - Bottom row is [0, 0, 0, 1] within tol
 */
export function validateSe3Matrix(T, { tol = 1e-5 } = {}) {
  if (!Array.isArray(T) || T.length !== 4 || !T.every((row) => Array.isArray(row) && row.length === 4 && row.every((v) => Number.isFinite(Number(v))))) {
    return { valid: false, det: NaN, maxOrthoErr: Infinity, bottomRowErr: Infinity, reason: "Matrix is not a finite 4x4 array" };
  }
  const m = T.map((row) => row.map(Number));
  let maxOrthoErr = 0;
  for (let i = 0; i < 3; i += 1) {
    for (let j = 0; j < 3; j += 1) {
      const dot = m[0][i] * m[0][j] + m[1][i] * m[1][j] + m[2][i] * m[2][j];
      const expected = i === j ? 1 : 0;
      const err = Math.abs(dot - expected);
      if (err > maxOrthoErr) maxOrthoErr = err;
    }
  }
  const det =
    m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1]) -
    m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0]) +
    m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
  const bottomRowErr = Math.max(
    Math.abs(m[3][0]),
    Math.abs(m[3][1]),
    Math.abs(m[3][2]),
    Math.abs(m[3][3] - 1),
  );
  const valid = maxOrthoErr <= tol && Math.abs(det - 1) <= tol && bottomRowErr <= tol;
  let reason = null;
  if (!valid) {
    if (bottomRowErr > tol) reason = `Invalid homogeneous bottom row (err=${bottomRowErr})`;
    else if (maxOrthoErr > tol) reason = `Rotation block not orthonormal (maxOrthoErr=${maxOrthoErr})`;
    else reason = `Rotation determinant is not +1 (det=${det})`;
  }
  return { valid, det, maxOrthoErr, bottomRowErr, reason };
}

/* -------------------------------------------------------------------------- */
/*  Provenance, Camera Normalization & Intrinsics                             */
/* -------------------------------------------------------------------------- */

export function mapRigSourceToProvenance(source, calibrated = null) {
  const s = String(source || "").trim().toLowerCase();
  if (s === "cal" || s === "calibrated_rig" || s === "robot_fk") {
    return calibrated === false ? "EST" : "CAL";
  }
  if (s === "oak-d loc" || s === "oakd_loc" || s === "oakd_observed") {
    return "OAK-D LOC";
  }
  if (s === "est" || s === "default_mast_estimate" || s === "uncalibrated_estimate") {
    return "EST";
  }
  if (calibrated === true) return "CAL";
  return "EST";
}

export function normalizeProvenanceTag(raw, fallback = "EST") {
  if (!raw) return fallback;
  const s = String(raw).trim().toUpperCase();
  if (s === "CAL") return "CAL";
  if (s === "OAK-D LOC" || s === "OAKD LOC" || s === "OAKD_OBSERVED") return "OAK-D LOC";
  if (s === "EST") return "EST";
  return mapRigSourceToProvenance(raw, null);
}

export function combineProvenance(a, b) {
  const pa = normalizeProvenanceTag(a, "EST");
  const pb = normalizeProvenanceTag(b, "EST");
  return (PROVENANCE_RANK[pa] ?? 0) <= (PROVENANCE_RANK[pb] ?? 0) ? pa : pb;
}

export function normalizeSweepCameraId(raw) {
  const s = String(raw || "").trim().toLowerCase();
  if (s === "oakd_overhead" || s === "overhead" || s === "oakd" || s === "oakd-lite" || s === "oakd_lite" || s === "oak-d" || s === "oakd-depth") {
    return "oakd_overhead";
  }
  if (s === "wrist_fk" || s === "wrist" || s === "usb-webcam" || s === "wrist_usb_cam" || s === "wrist-cam" || s === "robot-gate") {
    return "wrist_fk";
  }
  if (s === "iphone_lidar" || s === "side" || s === "iphone" || s === "iphone-lidar" || s === "iphone-rgb" || s === "helper" || s === "helper_sensor_device" || s === "lidar") {
    return "iphone_lidar";
  }
  return "oakd_overhead";
}

function focalFromHfov(widthPx, hfovDeg) {
  const rad = (hfovDeg * Math.PI) / 180;
  return widthPx / (2 * Math.tan(rad * 0.5));
}

function resolveCameraIntrinsics({
  cameraId,
  cameraCalibration = null,
  iphoneParticipant = null,
  presetId = "so-arm101",
  override = null,
} = {}) {
  const spec = DEFAULT_CAMERA_SPECS[cameraId] || DEFAULT_CAMERA_SPECS.oakd_overhead;
  const calBlock =
    (override && typeof override === "object" ? override : null) ||
    (cameraCalibration?.[cameraId] && typeof cameraCalibration[cameraId] === "object" ? cameraCalibration[cameraId] : null) ||
    (cameraId === "oakd_overhead" && cameraCalibration?.oakd && typeof cameraCalibration.oakd === "object" ? cameraCalibration.oakd : null) ||
    (cameraId === "wrist_fk" && cameraCalibration?.wrist && typeof cameraCalibration.wrist === "object" ? cameraCalibration.wrist : null) ||
    (cameraId === "iphone_lidar" && cameraCalibration?.side && typeof cameraCalibration.side === "object" ? cameraCalibration.side : null);

  let w = spec.w;
  let h = spec.h;
  let flX = null;
  let flY = null;
  let cx = null;
  let cy = null;
  let provenance = "EST";

  if (cameraId === "iphone_lidar" && iphoneParticipant) {
    if (Array.isArray(iphoneParticipant.rgbSize) && iphoneParticipant.rgbSize.length >= 2) {
      const rw = Number(iphoneParticipant.rgbSize[0]);
      const rh = Number(iphoneParticipant.rgbSize[1]);
      if (Number.isFinite(rw) && rw > 0 && Number.isFinite(rh) && rh > 0) {
        w = Math.round(rw);
        h = Math.round(rh);
      }
    }
    if (Array.isArray(iphoneParticipant.intrinsics) && iphoneParticipant.intrinsics.length === 4 && iphoneParticipant.intrinsics.every((n) => Number.isFinite(Number(n)) && Number(n) > 0)) {
      [flX, flY, cx, cy] = iphoneParticipant.intrinsics.map(Number);
      provenance = "CAL";
    }
  }

  if (calBlock) {
    const cw = Number(calBlock.w ?? calBlock.width);
    const ch = Number(calBlock.h ?? calBlock.height);
    if (Number.isFinite(cw) && cw > 0 && Number.isFinite(ch) && ch > 0) {
      w = Math.round(cw);
      h = Math.round(ch);
    }
    if (Array.isArray(calBlock.intrinsics) && calBlock.intrinsics.length === 4 && calBlock.intrinsics.every((n) => Number.isFinite(Number(n)) && Number(n) > 0)) {
      [flX, flY, cx, cy] = calBlock.intrinsics.map(Number);
      provenance = "CAL";
    } else if (Number.isFinite(Number(calBlock.fl_x)) && Number(calBlock.fl_x) > 0 && Number.isFinite(Number(calBlock.fl_y)) && Number(calBlock.fl_y) > 0) {
      flX = Number(calBlock.fl_x);
      flY = Number(calBlock.fl_y);
      cx = Number.isFinite(Number(calBlock.cx)) ? Number(calBlock.cx) : w * 0.5;
      cy = Number.isFinite(Number(calBlock.cy)) ? Number(calBlock.cy) : h * 0.5;
      provenance = normalizeProvenanceTag(calBlock.provenance, "CAL");
    }
  }

  if (flX === null || flY === null) {
    if (cameraId === "wrist_fk") {
      const kin = getPresetKinematics(presetId);
      const fov = Number.isFinite(Number(kin?.cameraFovDeg)) && Number(kin.cameraFovDeg) > 10 ? Number(kin.cameraFovDeg) : 62;
      flX = focalFromHfov(w, fov);
      flY = flX;
    } else if (cameraId === "iphone_lidar") {
      // Exact fallback used in lidar-sensor-bridge.mjs measureDepthRegion
      flX = w * 0.85;
      flY = w * 0.85;
    } else {
      flX = focalFromHfov(w, spec.hfovDeg || 69);
      flY = flX;
    }
    cx = w * 0.5;
    cy = h * 0.5;
  }

  const cameraAngleX = 2 * Math.atan(w / (2 * flX));
  const cameraAngleY = 2 * Math.atan(h / (2 * flY));

  return {
    fl_x: r4(flX),
    fl_y: r4(flY),
    cx: r4(cx),
    cy: r4(cy),
    w,
    h,
    camera_angle_x: r8(cameraAngleX),
    camera_angle_y: r8(cameraAngleY),
    camera_model: "OPENCV",
    k1: 0,
    k2: 0,
    p1: 0,
    p2: 0,
    provenance,
  };
}

function normalizeRelativeImagePath(rawPath, workspaceDir, fallbackRel) {
  if (!rawPath || typeof rawPath !== "string" || !rawPath.trim()) return fallbackRel;
  const trimmed = rawPath.trim();
  if (!path.isAbsolute(trimmed)) return trimmed.replace(/\\/g, "/");
  if (workspaceDir) {
    const sweepDir = path.join(path.resolve(workspaceDir), ".robot-gate", "world_model_sweep");
    const rel = path.relative(sweepDir, trimmed).replace(/\\/g, "/");
    if (rel && !rel.startsWith("../../../")) return rel;
  }
  return `../frames/${path.basename(trimmed)}`;
}

function resolveEnvelopeSection(envelope, cellState) {
  const preset = getPreset(cellState?.preset || "so-arm101");
  const rawEnv = envelope && typeof envelope === "object" ? envelope : cellState?.envelope || {};
  const ws = rawEnv.workspace || cellState?.workspace || preset.workspace;
  const rawKeepOuts = Array.isArray(rawEnv.keepOuts)
    ? rawEnv.keepOuts
    : Array.isArray(rawEnv.keep_out_aabbs)
      ? rawEnv.keep_out_aabbs
      : Array.isArray(cellState?.keepOuts)
        ? cellState.keepOuts
        : [];
  const keepInAabb = {
    id: "workspace",
    kind: "keep_in",
    min_m: vec3Valid(ws?.min_m) ? ws.min_m.map(r4) : preset.workspace.min_m.map(r4),
    max_m: vec3Valid(ws?.max_m) ? ws.max_m.map(r4) : preset.workspace.max_m.map(r4),
  };
  const keepOutAabbs = rawKeepOuts
    .filter((k) => k && vec3Valid(k.min_m) && vec3Valid(k.max_m))
    .map((k, idx) => ({
      id: String(k.id || k.name || `keepout_${idx + 1}`),
      label: String(k.label || k.name || k.id || `Keep-out ${idx + 1}`),
      kind: "keep_out",
      min_m: k.min_m.map(r4),
      max_m: k.max_m.map(r4),
    }));

  return {
    signed: Boolean(cellState?.charter?.signed ?? rawEnv.signed ?? false),
    charter_kid: cellState?.charter?.kid || rawEnv.charter_kid || null,
    signature_profile: cellState?.charter?.signatureProfile || rawEnv.signature_profile || null,
    keep_in_aabb: keepInAabb,
    keep_out_aabbs: keepOutAabbs,
    limits: cellState?.limits || rawEnv.limits || preset.limits,
  };
}

function computeAabbScale(keepInAabb) {
  const minM = keepInAabb?.min_m || [-0.5, -0.5, -0.5];
  const maxM = keepInAabb?.max_m || [0.5, 0.5, 0.5];
  const span = Math.max(
    Math.abs(maxM[0] - minM[0]),
    Math.abs(maxM[1] - minM[1]),
    Math.abs(maxM[2] - minM[2]),
  );
  // NeRF / Instant-NGP power-of-2 aabb_scale in [1, 16]
  if (span <= 1) return 1;
  if (span <= 2) return 2;
  if (span <= 4) return 4;
  if (span <= 8) return 8;
  return 16;
}

function buildWristPoseFromJoints(presetId, jointInput, gripperPct = 50) {
  const kin = getPresetKinematics(presetId);
  const armLinks = computeArmLinks3D(kin.presetId, jointInput, { gripperPct });
  const fr = armLinks.cameraFrustum;
  const matrix = buildCameraToBaseFromBasis(fr.origin_m, fr.right_unit, fr.up_unit, fr.forward_unit);
  return {
    jointsDeg: armLinks.jointsDeg,
    gripperPct: armLinks.gripperPct,
    tcp_m: armLinks.tcp_m,
    cameraOrigin_m: fr.origin_m,
    transform_matrix: matrix,
  };
}

function inferMedianDepthFromMarks(marks, cameraSourceFilter) {
  const vals = [];
  for (const m of Array.isArray(marks) ? marks : []) {
    const src = String(m?.depth?.source || m?.cameraSource || "").toLowerCase();
    if (cameraSourceFilter && src && !cameraSourceFilter.test(src)) continue;
    const med = Number(m?.depth?.median_m);
    if (Number.isFinite(med) && med > 0.02 && med < 10) vals.push(med);
  }
  if (!vals.length) return null;
  vals.sort((a, b) => a - b);
  return r4(vals[Math.floor(vals.length / 2)]);
}

function computePairwiseRelativeTransforms(frames, { maxPairs = 276 } = {}) {
  const pairs = [];
  const n = frames.length;
  if (n < 2) return { pairing_strategy: "all_pairs", relative_transforms: pairs };

  const addPair = (i, j) => {
    const fi = frames[i];
    const fj = frames[j];
    const rel = computeRelativeSe3(fi.transform_matrix, fj.transform_matrix);
    pairs.push({
      pair_index: pairs.length,
      from_frame_id: fi.frame_id,
      to_frame_id: fj.frame_id,
      from_camera_id: fi.camera_id,
      to_camera_id: fj.camera_id,
      cross_camera: fi.camera_id !== fj.camera_id,
      transform_matrix: rel.transform_matrix,
      translation_m: rel.translation_m,
      baseline_m: rel.baseline_m,
      baseline_mm: rel.baseline_mm,
      rotation_deg: rel.rotation_deg,
      provenance: combineProvenance(fi.provenance, fj.provenance),
      endpoint_provenances: [fi.provenance, fj.provenance],
    });
  };

  if (n * (n - 1) <= 2 * maxPairs) {
    for (let i = 0; i < n; i += 1) {
      for (let j = i + 1; j < n; j += 1) {
        addPair(i, j);
      }
    }
    return { pairing_strategy: "all_pairs", relative_transforms: pairs };
  }

  const seen = new Set();
  const tryAdd = (i, j) => {
    if (i === j || pairs.length >= maxPairs) return;
    const a = Math.min(i, j);
    const b = Math.max(i, j);
    const key = `${a}:${b}`;
    if (seen.has(key)) return;
    seen.add(key);
    addPair(a, b);
  };
  for (let i = 0; i < n - 1; i += 1) tryAdd(i, i + 1);
  for (let j = 1; j < n; j += 1) tryAdd(0, j);
  // First index of each distinct camera cross-linked
  const firstByCam = new Map();
  for (let i = 0; i < n; i += 1) {
    if (!firstByCam.has(frames[i].camera_id)) firstByCam.set(frames[i].camera_id, i);
  }
  const camIndices = [...firstByCam.values()];
  for (let a = 0; a < camIndices.length; a += 1) {
    for (let b = a + 1; b < camIndices.length; b += 1) {
      tryAdd(camIndices[a], camIndices[b]);
    }
  }
  return { pairing_strategy: "windowed_and_cross_camera", relative_transforms: pairs };
}

/* -------------------------------------------------------------------------- */
/*  Core Pure Builder: buildWorldModelSweepBundle                             */
/* -------------------------------------------------------------------------- */

/**
 * Pure, deterministic builder for graft.world_model_sweep/0.1 + NeRF / 3DGS /
 * COLMAP transforms.json. Performs zero filesystem I/O and never touches motors.
 */
export function buildWorldModelSweepBundle({
  workspaceDir = null,
  cellState = null,
  sensorRig3D = null,
  frames = null,
  sceneMarks = null,
  correlatedEntities = null,
  envelope = null,
  sweepMetadata = null,
} = {}) {
  const meta = sweepMetadata && typeof sweepMetadata === "object" ? sweepMetadata : {};
  const exportedAt =
    typeof meta.exportedAt === "string" && meta.exportedAt.trim()
      ? meta.exportedAt.trim()
      : typeof meta.timestamp === "string" && meta.timestamp.trim()
        ? meta.timestamp.trim()
        : new Date().toISOString();

  const marks = Array.isArray(sceneMarks) ? sceneMarks : [];
  const iphoneParticipant = meta.iphoneParticipant || cellState?.iphoneParticipant || null;
  const camerasStatus = meta.cameras || cellState?.cameras || null;
  const presetId = cellState?.preset || meta.preset || "so-arm101";
  const cameraCalibration = meta.cameraCalibration || cellState?.cameraCalibration || null;
  const gripperPct = Number.isFinite(Number(cellState?.gripperPct)) ? Number(cellState.gripperPct) : 50;

  const rig3D =
    sensorRig3D && typeof sensorRig3D === "object" && sensorRig3D.oakd && sensorRig3D.wrist && sensorRig3D.helper
      ? sensorRig3D
      : resolveSensorRig3D({
          sensorRig: cellState?.workbenchContext?.sensorRig || null,
          sceneMarks: marks,
          iphoneParticipant,
          cameras: camerasStatus,
          cellState,
        });

  const baseJointInput =
    meta.joint_deg ||
    meta.jointsDeg ||
    cellState?.kinematics?.armLinks3D?.jointsDeg ||
    cellState?.joints ||
    null;
  const baseWristFk = buildWristPoseFromJoints(presetId, baseJointInput, gripperPct);

  // Build canonical camera definitions for all 3 rig optical sensors
  const oakdProvenance = mapRigSourceToProvenance(rig3D.oakd.source, rig3D.oakd.calibrated);
  const oakdMatrix = buildLookAtCameraToBaseMatrix(rig3D.oakd.pos_m, rig3D.oakd.aim_m);
  const oakdIntrinsics = resolveCameraIntrinsics({
    cameraId: "oakd_overhead",
    cameraCalibration,
    presetId,
  });

  const wristProvenance = mapRigSourceToProvenance(rig3D.wrist.source || "robot_fk", rig3D.wrist.calibrated !== false);
  const wristIntrinsics = resolveCameraIntrinsics({
    cameraId: "wrist_fk",
    cameraCalibration,
    presetId,
  });

  const helperProvenance = mapRigSourceToProvenance(rig3D.helper.source, rig3D.helper.calibrated);
  const helperMatrix = buildLookAtCameraToBaseMatrix(rig3D.helper.pos_m, rig3D.helper.aim_m);
  const helperIntrinsics = resolveCameraIntrinsics({
    cameraId: "iphone_lidar",
    cameraCalibration,
    iphoneParticipant,
    presetId,
  });

  const cameras = [
    {
      camera_id: "oakd_overhead",
      rig_id: rig3D.oakd.id || "oakd_overhead",
      label: rig3D.oakd.label || "OAK-D Lite Mast",
      mount: "overhead_mast",
      online: Boolean(rig3D.oakd.online),
      capabilities: Array.isArray(rig3D.oakd.capabilities) ? rig3D.oakd.capabilities.slice() : ["rgb", "stereo_depth"],
      intrinsics: oakdIntrinsics,
      extrinsics: {
        pos_m: rig3D.oakd.pos_m.map(r4),
        aim_m: rig3D.oakd.aim_m.map(r4),
        transform_matrix: oakdMatrix,
        provenance: oakdProvenance,
        source: rig3D.oakd.source || (rig3D.oakd.calibrated ? "calibrated_rig" : "default_mast_estimate"),
        calibrated: Boolean(rig3D.oakd.calibrated),
        observed_mark_id: null,
      },
    },
    {
      camera_id: "wrist_fk",
      rig_id: rig3D.wrist.id || "wrist_usb_cam",
      label: rig3D.wrist.label || "Wrist USB Cam (Eye-in-Hand FK)",
      mount: "eye_in_hand_fk",
      online: Boolean(rig3D.wrist.online),
      capabilities: Array.isArray(rig3D.wrist.capabilities) ? rig3D.wrist.capabilities.slice() : ["rgb"],
      intrinsics: wristIntrinsics,
      extrinsics: {
        pos_m: baseWristFk.cameraOrigin_m.map(r4),
        aim_m: transformPointSe3(baseWristFk.transform_matrix, [0, 0, 0.25]),
        transform_matrix: baseWristFk.transform_matrix,
        provenance: wristProvenance,
        source: rig3D.wrist.source || "robot_fk",
        calibrated: wristProvenance === "CAL",
        observed_mark_id: null,
      },
    },
    {
      camera_id: "iphone_lidar",
      rig_id: rig3D.helper.id || "helper_sensor_device",
      label: rig3D.helper.label || "iPhone Pro LiDAR (:8788)",
      mount: "side_helper_stand",
      online: Boolean(rig3D.helper.online),
      has_lidar: Boolean(rig3D.helper.hasLidar),
      mode: rig3D.helper.mode || (rig3D.helper.online ? (rig3D.helper.hasLidar ? "lidar" : "rgb") : "offline"),
      capabilities: rig3D.helper.hasLidar ? ["rgb", "lidar_depth", "arkit_pose"] : ["rgb"],
      intrinsics: helperIntrinsics,
      extrinsics: {
        pos_m: rig3D.helper.pos_m.map(r4),
        aim_m: rig3D.helper.aim_m.map(r4),
        transform_matrix: helperMatrix,
        provenance: helperProvenance,
        source: rig3D.helper.source || "uncalibrated_estimate",
        calibrated: Boolean(rig3D.helper.calibrated),
        observed_mark_id: rig3D.helper.observedMarkId || null,
        stand_stable: rig3D.helper.standStable ?? null,
        stand_moved_mm: Number.isFinite(Number(rig3D.helper.standMovedMm)) ? r1(rig3D.helper.standMovedMm) : 0,
        arkit_pose_4x4: Array.isArray(iphoneParticipant?.cameraPose4x4) && iphoneParticipant.cameraPose4x4.length === 16
          ? iphoneParticipant.cameraPose4x4.map(r8)
          : null,
      },
    },
  ];
  const cameraById = new Map(cameras.map((c) => [c.camera_id, c]));

  // Resolve ordered posed frames
  const inputFrames = Array.isArray(frames) && frames.length > 0 ? frames : null;
  const rawFrameSpecs = [];

  if (inputFrames) {
    for (const f of inputFrames) {
      if (!f || typeof f !== "object") continue;
      rawFrameSpecs.push(f);
    }
  } else {
    const savedFrames = meta.savedFrames && typeof meta.savedFrames === "object" ? meta.savedFrames : {};
    const oakdMedianDepth = inferMedianDepthFromMarks(marks, /oakd|oak-d/);
    rawFrameSpecs.push({
      camera_id: "oakd_overhead",
      file_path: savedFrames.overhead || DEFAULT_CAMERA_SPECS.oakd_overhead.defaultFilePath,
      image_captured: Boolean(savedFrames.overhead),
      depth_file_path: savedFrames.overheadDepth || null,
      depth_m: oakdMedianDepth,
      joint_deg: baseWristFk.jointsDeg,
      timestamp: exportedAt,
      pose_label: "Overhead OAK-D stereo mast anchor",
    });

    const sweepSteps = Array.isArray(meta.learningSweepSteps) && meta.learningSweepSteps.length > 0
      ? meta.learningSweepSteps
      : Array.isArray(meta.steps) && meta.steps.length > 0
        ? meta.steps
        : null;

    if (sweepSteps) {
      sweepSteps.forEach((step, idx) => {
        rawFrameSpecs.push({
          camera_id: "wrist_fk",
          file_path: savedFrames[`wrist_${idx}`] || savedFrames.wrist || `../frames/wrist_sweep_${String(idx).padStart(3, "0")}.jpg`,
          image_captured: Boolean(savedFrames[`wrist_${idx}`] || (idx === 0 && savedFrames.wrist)),
          depth_file_path: null,
          depth_m: null,
          joint_deg: step.joints_deg || step.joint_deg || baseWristFk.jointsDeg,
          timestamp: step.timestamp || exportedAt,
          pose_label: step.label || `Learning sweep pose ${idx + 1}/${sweepSteps.length}`,
          sweep_step_index: idx,
        });
      });
    } else {
      rawFrameSpecs.push({
        camera_id: "wrist_fk",
        file_path: savedFrames.wrist || DEFAULT_CAMERA_SPECS.wrist_fk.defaultFilePath,
        image_captured: Boolean(savedFrames.wrist),
        depth_file_path: null,
        depth_m: null,
        joint_deg: baseWristFk.jointsDeg,
        timestamp: exportedAt,
        pose_label: "Current eye-in-hand wrist FK pose",
      });
    }

    const helperDepthM =
      rig3D.helper.centerDepthMm !== null && rig3D.helper.centerDepthMm !== undefined && Number.isFinite(Number(rig3D.helper.centerDepthMm))
        ? r4(Number(rig3D.helper.centerDepthMm) / 1000)
        : inferMedianDepthFromMarks(marks, /iphone|lidar/);
    rawFrameSpecs.push({
      camera_id: "iphone_lidar",
      file_path: savedFrames.side || DEFAULT_CAMERA_SPECS.iphone_lidar.defaultFilePath,
      image_captured: Boolean(savedFrames.side),
      depth_file_path: savedFrames.sideDepth || null,
      depth_m: helperDepthM,
      joint_deg: baseWristFk.jointsDeg,
      timestamp: iphoneParticipant?.lastTsUtc || exportedAt,
      pose_label: rig3D.helper.online ? "Side iPhone Pro LiDAR (:8788) pose" : "Side helper sensor rig reference",
    });
  }

  const posedFrames = rawFrameSpecs.map((spec, idx) => {
    const cameraId = normalizeSweepCameraId(spec.camera_id || spec.cameraId || spec.role || spec.cameraSource);
    const camDef = cameraById.get(cameraId) || cameras[0];
    const hasExplicitJoints = Boolean(spec.joint_deg || spec.joints_deg || spec.jointsDeg);
    const frameWristFk = hasExplicitJoints
      ? buildWristPoseFromJoints(presetId, spec.joint_deg || spec.joints_deg || spec.jointsDeg, spec.gripper_pct ?? gripperPct)
      : baseWristFk;

    let matrix = null;
    if (spec.transform_matrix) {
      matrix = orthonormalizeSe3(spec.transform_matrix);
    }
    if (!matrix) {
      if (cameraId === "wrist_fk") {
        matrix = frameWristFk.transform_matrix;
      } else if (vec3Valid(spec.pos_m) && vec3Valid(spec.aim_m)) {
        matrix = buildLookAtCameraToBaseMatrix(spec.pos_m, spec.aim_m);
      } else {
        matrix = camDef.extrinsics.transform_matrix;
      }
    }

    const provenance = spec.provenance
      ? normalizeProvenanceTag(spec.provenance, camDef.extrinsics.provenance)
      : camDef.extrinsics.provenance;
    const frameIntr = spec.intrinsics
      ? resolveCameraIntrinsics({ cameraId, cameraCalibration, iphoneParticipant, presetId, override: spec.intrinsics })
      : camDef.intrinsics;

    const rawDepth = spec.depth_m ?? spec.depthM ?? (Number.isFinite(Number(spec.centerDepthMm)) ? Number(spec.centerDepthMm) / 1000 : null);
    const depthM = rawDepth !== null && rawDepth !== undefined && Number.isFinite(Number(rawDepth)) ? r4(Number(rawDepth)) : null;

    const defaultRel = (DEFAULT_CAMERA_SPECS[cameraId] || DEFAULT_CAMERA_SPECS.oakd_overhead).defaultFilePath;
    const filePath = normalizeRelativeImagePath(spec.file_path || spec.savedPath || spec.path, workspaceDir, defaultRel);
    const depthFilePath = spec.depth_file_path || spec.depthFilePath
      ? normalizeRelativeImagePath(spec.depth_file_path || spec.depthFilePath, workspaceDir, null)
      : null;

    const frameId = typeof spec.frame_id === "string" && spec.frame_id.trim()
      ? spec.frame_id.trim()
      : `frame_${String(idx).padStart(3, "0")}_${cameraId}`;

    return {
      frame_index: idx,
      frame_id: frameId,
      camera_id: cameraId,
      file_path: filePath,
      image_captured: Boolean(spec.image_captured ?? (spec.savedPath || spec.file_path)),
      depth_file_path: depthFilePath,
      depth_m: depthM,
      transform_matrix: matrix,
      camera_position_m: [r4(matrix[0][3]), r4(matrix[1][3]), r4(matrix[2][3])],
      joint_deg: { ...frameWristFk.jointsDeg },
      tcp_m: frameWristFk.tcp_m.map(r4),
      provenance,
      extrinsics_source: spec.extrinsics_source || camDef.extrinsics.source,
      online: spec.online !== undefined ? Boolean(spec.online) : camDef.online,
      timestamp: typeof spec.timestamp === "string" && spec.timestamp.trim() ? spec.timestamp.trim() : exportedAt,
      pose_label: typeof spec.pose_label === "string" ? spec.pose_label : typeof spec.label === "string" ? spec.label : null,
      ...(Number.isInteger(spec.sweep_step_index) ? { sweep_step_index: spec.sweep_step_index } : {}),
      intrinsics: {
        fl_x: frameIntr.fl_x,
        fl_y: frameIntr.fl_y,
        cx: frameIntr.cx,
        cy: frameIntr.cy,
        w: frameIntr.w,
        h: frameIntr.h,
        camera_angle_x: frameIntr.camera_angle_x,
        camera_angle_y: frameIntr.camera_angle_y,
      },
    };
  });

  // Compute pairwise RICE-ready relative SE(3) transforms across frames
  const { pairing_strategy, relative_transforms } = computePairwiseRelativeTransforms(posedFrames);

  // Correlated 3D entities in robot_base coordinates
  const rawCorrelated = Array.isArray(correlatedEntities)
    ? correlatedEntities
    : Array.isArray(correlatedEntities?.entities)
      ? correlatedEntities.entities
      : correlateMultiCameraEntities({ sceneMarks: marks, cellState, iphoneParticipant }).entities;

  const correlated3DEntities = rawCorrelated.map((ent) => {
    let robotBaseXyzM = vec3Valid(ent.robot_base_xyz_m) ? ent.robot_base_xyz_m.map(r4) : null;
    let positionProvenance = ent.position_provenance ? normalizeProvenanceTag(ent.position_provenance) : null;

    if (!robotBaseXyzM) {
      const oakdReading = (ent.fusedDepth?.readings || []).find((r) => r.cameraSource === "oakd-lite" && vec3Valid(r.camXyzM));
      const sideReading = (ent.fusedDepth?.readings || []).find((r) => (r.cameraSource === "iphone-lidar" || r.cameraSource === "iphone-rgb") && vec3Valid(r.camXyzM));
      if (oakdReading) {
        robotBaseXyzM = transformCameraPointToRobotBase(rig3D.oakd.pos_m, rig3D.oakd.aim_m, oakdReading.camXyzM);
        positionProvenance = oakdProvenance;
      } else if (sideReading) {
        robotBaseXyzM = transformCameraPointToRobotBase(rig3D.helper.pos_m, rig3D.helper.aim_m, sideReading.camXyzM);
        positionProvenance = helperProvenance;
      } else if (vec3Valid(ent.fusedDepth?.camXyzM)) {
        const primarySrc = String(ent.fusedDepth?.primarySource || "").toLowerCase();
        if (primarySrc.includes("iphone") || primarySrc.includes("lidar")) {
          robotBaseXyzM = transformCameraPointToRobotBase(rig3D.helper.pos_m, rig3D.helper.aim_m, ent.fusedDepth.camXyzM);
          positionProvenance = helperProvenance;
        } else {
          robotBaseXyzM = transformCameraPointToRobotBase(rig3D.oakd.pos_m, rig3D.oakd.aim_m, ent.fusedDepth.camXyzM);
          positionProvenance = oakdProvenance;
        }
      }
    }

    return {
      entityId: ent.entityId,
      label: ent.label || ent.entityId,
      role: ent.role || "unknown",
      isCommonReference: Boolean(ent.isCommonReference),
      cameraCount: Number(ent.cameraCount || (Array.isArray(ent.cameras) ? ent.cameras.length : 0)),
      cameras: Array.isArray(ent.cameras) ? ent.cameras.slice() : [],
      agreementStatus: ent.agreementStatus || null,
      robot_base_xyz_m: robotBaseXyzM,
      position_provenance: positionProvenance,
      fusedDepth: ent.fusedDepth || null,
      wristAlignment: ent.wristAlignment || null,
      // Declared or measured sizes travel with the entity, so the MuJoCo and Blender scenes
      // use them instead of a fallback box (they were dropped here before 0.1 consumers read them).
      ...(Array.isArray(ent.dimensions_m) ? { dimensions_m: ent.dimensions_m.slice(0, 3) } : {}),
      ...(Array.isArray(ent.interiorMm) ? { interiorMm: ent.interiorMm.slice(0, 3) } : {}),
      ...(Array.isArray(ent.size_m) ? { size_m: ent.size_m.slice(0, 3) } : {}),
      summary: ent.summary || null,
    };
  });

  const envelopeSection = resolveEnvelopeSection(envelope, cellState);

  const sweep = {
    schema: WORLD_MODEL_SWEEP_SCHEMA,
    exportedAt,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    safetyBoundary: {
      softwarePlSilCredit: 0,
      safetyCredit: SAFETY_CREDIT,
      iso13850EstopRequired: true,
      hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
      singleBusOwner: "robot-gate (:8785)",
      notice: WORLD_MODEL_SWEEP_SAFETY_NOTICE,
    },
    safetyNotice: WORLD_MODEL_SWEEP_SAFETY_NOTICE,
    target_consumers: [...TARGET_CONSUMERS],
    robot_base_frame: ROBOT_BASE_FRAME,
    coordinate_conventions: {
      robot_base: {
        frame: ROBOT_BASE_FRAME,
        units: "meters",
        axes: { x: "forward", y: "left", z: "up" },
        handedness: "right_handed",
      },
      sweep_camera_optical: "opencv_rdf (x=right, y=down, z=forward; right-handed c2w)",
      transforms_json_camera: "opengl_rub (x=right, y=up, -z=forward; NeRF/3DGS c2w)",
      relative_transform_formula: "T_from_to = inv(T_base_from) * T_base_to",
    },
    cell: {
      workspaceDir: workspaceDir || null,
      cellName: cellState?.cellName || meta.cellName || "robot-cell",
      preset: presetId,
      embodiment: cellState?.embodiment || presetId,
      initialized: Boolean(cellState?.initialized),
      trustLevel: cellState?.trust?.level || "L0_OBSERVE",
      charterSigned: Boolean(cellState?.charter?.signed),
      charterKid: cellState?.charter?.kid || null,
    },
    sweep_metadata: {
      sweep_id: meta.sweepId || `sweep-${exportedAt.replace(/[^0-9]/g, "").slice(0, 14) || "00000000000000"}`,
      kind: meta.kind || (Array.isArray(meta.learningSweepSteps) && meta.learningSweepSteps.length > 0 ? "learning_sweep" : "multi_camera_snapshot"),
      trigger: meta.trigger || "manual",
      plan_hash: meta.planHash || null,
      learning_sweep_poses: Array.isArray(meta.learningSweepSteps) ? meta.learningSweepSteps.length : 0,
      pairing_strategy,
      notes: typeof meta.notes === "string" ? meta.notes : null,
    },
    cameras,
    baselines_mm: {
      arm_to_oakd_mm: rig3D.baselines?.armToOakdMm ?? null,
      arm_to_helper_mm: rig3D.baselines?.armToHelperMm ?? null,
      oakd_to_helper_mm: rig3D.baselines?.oakdToHelperMm ?? null,
      helper_to_tcp_mm: rig3D.baselines?.helperToTcpMm ?? null,
    },
    frames: posedFrames,
    relative_transforms,
    correlated_entities: correlated3DEntities,
    envelope: envelopeSection,
    transforms_ref: WORLD_MODEL_TRANSFORMS_REL,
  };

  // Build NeRF / 3DGS / COLMAP-compatible transforms.json (OpenGL RUB camera-to-world)
  const primaryIntr = posedFrames[0]?.intrinsics || oakdIntrinsics;
  const transforms = {
    schema: WORLD_MODEL_TRANSFORMS_SCHEMA,
    source_sweep: "../world_model_sweep.json",
    exportedAt,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    safetyNotice: WORLD_MODEL_SWEEP_SAFETY_NOTICE,
    target_consumers: [...TARGET_CONSUMERS],
    camera_model: "OPENCV",
    camera_convention: "opengl_rub (x=right, y=up, -z=forward)",
    world_frame: ROBOT_BASE_FRAME,
    camera_angle_x: primaryIntr.camera_angle_x,
    camera_angle_y: primaryIntr.camera_angle_y,
    fl_x: primaryIntr.fl_x,
    fl_y: primaryIntr.fl_y,
    cx: primaryIntr.cx,
    cy: primaryIntr.cy,
    w: primaryIntr.w,
    h: primaryIntr.h,
    k1: 0,
    k2: 0,
    p1: 0,
    p2: 0,
    aabb_scale: computeAabbScale(envelopeSection.keep_in_aabb),
    frames: posedFrames.map((f) => ({
      frame_id: f.frame_id,
      camera_id: f.camera_id,
      file_path: f.file_path,
      image_captured: f.image_captured,
      transform_matrix: opencvToOpenglMatrix(f.transform_matrix),
      depth_file_path: f.depth_file_path,
      depth_m: f.depth_m,
      provenance: f.provenance,
      fl_x: f.intrinsics.fl_x,
      fl_y: f.intrinsics.fl_y,
      cx: f.intrinsics.cx,
      cy: f.intrinsics.cy,
      w: f.intrinsics.w,
      h: f.intrinsics.h,
      camera_angle_x: f.intrinsics.camera_angle_x,
      timestamp: f.timestamp,
      joint_deg: f.joint_deg,
    })),
  };

  const summary = buildSweepSummary(sweep);

  return {
    schema: WORLD_MODEL_SWEEP_SCHEMA,
    sweep,
    transforms,
    summary,
  };
}

export function buildSweepSummary(sweep, { sweepPath = WORLD_MODEL_SWEEP_REL, transformsPath = WORLD_MODEL_TRANSFORMS_REL } = {}) {
  const cams = Array.isArray(sweep?.cameras) ? sweep.cameras : [];
  const frames = Array.isArray(sweep?.frames) ? sweep.frames : [];
  const rels = Array.isArray(sweep?.relative_transforms) ? sweep.relative_transforms : [];
  const ents = Array.isArray(sweep?.correlated_entities) ? sweep.correlated_entities : [];
  return {
    present: true,
    schema: sweep?.schema || WORLD_MODEL_SWEEP_SCHEMA,
    exportedAt: sweep?.exportedAt || null,
    sweepPath,
    transformsPath,
    safetyCredit: sweep?.safetyCredit || SAFETY_CREDIT,
    hardwareEstopRequired: sweep?.hardwareEstopRequired || HARDWARE_ESTOP_REQUIRED,
    robot_base_frame: sweep?.robot_base_frame || ROBOT_BASE_FRAME,
    frameCount: frames.length,
    capturedFrameCount: frames.filter((f) => Boolean(f.image_captured)).length,
    cameraCount: cams.length,
    relativeTransformCount: rels.length,
    correlatedEntityCount: ents.length,
    commonReferenceCount: ents.filter((e) => Boolean(e.isCommonReference)).length,
    cameras: cams.map((c) => ({
      camera_id: c.camera_id,
      online: Boolean(c.online),
      provenance: c.extrinsics?.provenance || "EST",
      intrinsics_provenance: c.intrinsics?.provenance || "EST",
    })),
    target_consumers: Array.isArray(sweep?.target_consumers) ? sweep.target_consumers.slice() : [...TARGET_CONSUMERS],
    kind: sweep?.sweep_metadata?.kind || "multi_camera_snapshot",
    trigger: sweep?.sweep_metadata?.trigger || "manual",
  };
}

/* -------------------------------------------------------------------------- */
/*  Disk Persistence & Non-Breaking sim_handoff.json Linkage                  */
/* -------------------------------------------------------------------------- */

function readJsonQuiet(filePath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function writeJsonAtomic(filePath, obj, mode = 0o600) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const serialized = `${JSON.stringify(obj, null, 2)}\n`;
  if (serialized.includes("BEGIN PRIVATE KEY")) {
    throw new Error(`Refusing to serialize private key material to ${filePath}`);
  }
  const tmpPath = `${filePath}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
  fs.writeFileSync(tmpPath, serialized, { mode });
  fs.renameSync(tmpPath, filePath);
}

/**
 * Persist a World-Model Sweep bundle to disk:
 * - .robot-gate/world_model_sweep.json
 * - .robot-gate/world_model_sweep/transforms.json
 * - non-breaking worldModelSweep summary pointer in .robot-gate/sim_handoff.json
 *   (preserving every existing sim_handoff.json field verbatim).
 */
export function writeWorldModelSweep(
  workspaceDir,
  bundle,
  { linkSimHandoff = true, createSimHandoffIfMissing = true } = {},
) {
  if (!workspaceDir || typeof workspaceDir !== "string") {
    throw new Error("writeWorldModelSweep requires a valid workspaceDir path");
  }
  const resolved = bundle?.sweep && bundle?.transforms ? bundle : buildWorldModelSweepBundle({ workspaceDir });
  const absWs = path.resolve(workspaceDir);
  const robotGateDir = path.join(absWs, ".robot-gate");
  const sweepPath = path.join(robotGateDir, "world_model_sweep.json");
  const transformsPath = path.join(robotGateDir, "world_model_sweep", "transforms.json");
  const simHandoffPath = path.join(robotGateDir, "sim_handoff.json");

  writeJsonAtomic(sweepPath, resolved.sweep, 0o600);
  writeJsonAtomic(transformsPath, resolved.transforms, 0o600);

  const summary = buildSweepSummary(resolved.sweep);
  const handoffPointer = {
    schema: summary.schema,
    exportedAt: summary.exportedAt,
    sweepPath: WORLD_MODEL_SWEEP_REL,
    transformsPath: WORLD_MODEL_TRANSFORMS_REL,
    safetyCredit: summary.safetyCredit,
    hardwareEstopRequired: summary.hardwareEstopRequired,
    robot_base_frame: summary.robot_base_frame,
    frameCount: summary.frameCount,
    cameraCount: summary.cameraCount,
    relativeTransformCount: summary.relativeTransformCount,
    correlatedEntityCount: summary.correlatedEntityCount,
    cameras: summary.cameras,
    target_consumers: summary.target_consumers,
  };

  let simHandoffLinked = false;
  let simHandoffCreated = false;
  if (linkSimHandoff) {
    const existing = readJsonQuiet(simHandoffPath);
    if (existing) {
      const updated = {
        ...existing,
        worldModelSweep: handoffPointer,
      };
      writeJsonAtomic(simHandoffPath, updated, 0o600);
      simHandoffLinked = true;
    } else if (createSimHandoffIfMissing) {
      const stub = {
        schema: SIM_HANDOFF_SCHEMA,
        exportedAt: resolved.sweep.exportedAt,
        safetyBoundary: {
          softwarePlSilCredit: 0,
          iso13850EstopRequired: true,
          singleBusOwner: "robot-gate (:8785)",
          notice: WORLD_MODEL_SWEEP_SAFETY_NOTICE,
        },
        cell: resolved.sweep.cell,
        envelope: {
          workspace: resolved.sweep.envelope.keep_in_aabb,
          keepOuts: resolved.sweep.envelope.keep_out_aabbs,
        },
        worldModelSweep: handoffPointer,
      };
      writeJsonAtomic(simHandoffPath, stub, 0o600);
      simHandoffLinked = true;
      simHandoffCreated = true;
    }
  }

  return {
    ok: true,
    schema: resolved.sweep.schema,
    exportedAt: resolved.sweep.exportedAt,
    safetyCredit: SAFETY_CREDIT,
    hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
    safetyNotice: WORLD_MODEL_SWEEP_SAFETY_NOTICE,
    sweepPath,
    transformsPath,
    simHandoffPath: simHandoffLinked ? simHandoffPath : null,
    simHandoffLinked,
    simHandoffCreated,
    summary,
  };
}

/**
 * Read-only summary of any exported .robot-gate/world_model_sweep.json bundle
 * for CellState / workbench payloads (zero disk writes).
 */
export function readWorldModelSweepSummary(workspaceDir) {
  if (!workspaceDir || typeof workspaceDir !== "string") {
    return {
      present: false,
      schema: WORLD_MODEL_SWEEP_SCHEMA,
      exportedAt: null,
      sweepPath: null,
      transformsPath: null,
      transformsPresent: false,
      safetyCredit: SAFETY_CREDIT,
      hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
      frameCount: 0,
      cameraCount: 0,
      relativeTransformCount: 0,
      correlatedEntityCount: 0,
      cameras: [],
      target_consumers: [...TARGET_CONSUMERS],
    };
  }
  const absWs = path.resolve(workspaceDir);
  const sweepAbs = path.join(absWs, ".robot-gate", "world_model_sweep.json");
  const transformsAbs = path.join(absWs, ".robot-gate", "world_model_sweep", "transforms.json");
  const doc = readJsonQuiet(sweepAbs);
  if (!doc) {
    return {
      present: false,
      schema: WORLD_MODEL_SWEEP_SCHEMA,
      exportedAt: null,
      sweepPath: null,
      transformsPath: null,
      transformsPresent: fs.existsSync(transformsAbs),
      safetyCredit: SAFETY_CREDIT,
      hardwareEstopRequired: HARDWARE_ESTOP_REQUIRED,
      frameCount: 0,
      cameraCount: 0,
      relativeTransformCount: 0,
      correlatedEntityCount: 0,
      cameras: [],
      target_consumers: [...TARGET_CONSUMERS],
    };
  }
  const summary = buildSweepSummary(doc, {
    sweepPath: sweepAbs,
    transformsPath: fs.existsSync(transformsAbs) ? transformsAbs : null,
  });
  return {
    ...summary,
    transformsPresent: fs.existsSync(transformsAbs),
  };
}
