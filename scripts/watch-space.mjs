/**
 * Graft Robotics Watch Space & Bounded Intuition Engine - Zero-Dependency Node.js ESM (>=20)
 *
 * Reactive spatial world-model monitoring & standing-order evaluation:
 * 1. Tracks scene objects, container interior dimensions, settling time, hand intrusion,
 *    and active multi-sensor participants (OAK-D Lite :8787, iPhone Pro LiDAR :8788, scene marks).
 * 2. Deterministic 3D geometric fit checks (gripper jaw span + container fit with 90-deg yaw).
 * 3. Deterministic semantic policy blocklist + strictly opt-in loopback Ollama VLM (127.0.0.1:11434).
 * 4. 5-stage Envelope 0.2 swept-path gate + Trust Ladder posture (L0 Shadow default, L1 Assist, L3 Standing Order).
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight and perception logic only.
 * Never actuates motors directly and NEVER replaces hardwired ISO 13850 emergency stops
 * or dedicated ISO 13849-1 / ISO 13855 hardware area scanners and light curtains.
 */

import fs from "node:fs";
import path from "node:path";

import {
  SAFETY_NOTICE,
  buildActiveWiggleScanSteps,
  buildHighArchBenchSteps,
  buildLearningSweepSteps,
  computeArmLinks3D,
  evaluateSweptPlan,
  normalizeTrustLevel,
  sha256Hex,
} from "./geometry-kernel.mjs";
import { revokeAutonomyLease, verifyAutonomyLease } from "./autonomy-lease.mjs";
import {
  DEFAULT_T2_ENDPOINTS,
  DEFAULT_T2_MODEL,
  VALID_VLM_BACKENDS,
  getCellMemorySummary,
  loadCellMemory,
  readCascadeStats,
  recallEntry,
  recordCascadeLatency,
  rememberEntry,
  validateLoopbackEndpoint,
} from "./cell-memory.mjs";

export const WATCH_SPACE_SCHEMA = "graft.watch_space/0.1";

export const AUTONOMY_STAGES = Object.freeze([
  "IDLE",
  "WATCHING_IDLE",
  "CONTAINER_OPEN_CHECK",
  "SCAN_WIGGLE",
  "ALIGN_HOVER",
  "COMPLIANT_DESCEND",
  "CLAMP_VERIFY",
  "TEST_LIFT",
  "TRANSIT_PLACE",
  "RELEASE_VERIFY",
  "RATCHET_MEMORY",
  "BOX_CLOSED_STOP",
  "HOLD_WATCHDOG",
]);

export const MAX_GRASP_RETRIES = 3;
export const DEFAULT_GRIPPER_EMPTY_STOP_PCT = 51.0;
export const DEFAULT_ARM_LOAD_GUARD_PCT = 35.0;
export const DEFAULT_STAND_DRIFT_LIMIT_MM = 15.0;

/**
 * Software tactile grasp confirmation heuristic from live STS3215 telemetry (0 PL/SIL).
 * Empirically verified on Bob: empty closed jaws stop ~51% @ 3-8% load; a grasped 16mm
 * red 2x4 LEGO brick stops ~66.8% (+15.8%) @ ~20% load.
 */
export function verifyTactileGrasp(
  servoTelemetry,
  { emptyStopPct = DEFAULT_GRIPPER_EMPTY_STOP_PCT, minStopMarginPct = 10.0, minGripperLoadPct = 16.0 } = {},
) {
  if (!servoTelemetry || typeof servoTelemetry !== "object") {
    return { grasped: false, telemetryAvailable: false, reason: "No live STS3215 telemetry available", safetyNotice: SAFETY_NOTICE };
  }
  const gripRow = Array.isArray(servoTelemetry.servos)
    ? servoTelemetry.servos.find((s) => String(s?.name || "").toLowerCase().includes("gripper"))
    : null;
  const gripperPct = Number.isFinite(Number(servoTelemetry.gripperPct))
    ? Number(servoTelemetry.gripperPct)
    : null;
  const gripperLoadPct = Number.isFinite(Number(gripRow?.loadPct))
    ? Math.abs(Number(gripRow.loadPct))
    : (Number.isFinite(Number(servoTelemetry.gripperLoadPct)) ? Math.abs(Number(servoTelemetry.gripperLoadPct)) : null);
  const stopDeltaPct = gripperPct !== null ? round1(gripperPct - emptyStopPct) : null;
  const hwFlag = Boolean(servoTelemetry.gripperObjectDetected);
  const stopOk = stopDeltaPct !== null && stopDeltaPct >= minStopMarginPct;
  const loadOk = gripperLoadPct !== null && gripperLoadPct >= minGripperLoadPct;
  const grasped = Boolean((stopOk && loadOk) || (hwFlag && (gripperLoadPct === null || loadOk)));
  const reason = grasped
    ? `Tactile grasp confirmed: gripper ${gripperPct ?? "?"}% (+${stopDeltaPct ?? "?"}% above ${emptyStopPct}% empty stop) at ${gripperLoadPct ?? "?"}% load (0 PL/SIL).`
    : `No solid tactile grasp: gripper ${gripperPct ?? "?"}% (delta ${stopDeltaPct ?? "?"}%, need >= +${minStopMarginPct}%) at ${gripperLoadPct ?? "?"}% load (need >= ${minGripperLoadPct}%).`;
  return {
    grasped,
    telemetryAvailable: true,
    gripperPct,
    gripperLoadPct,
    emptyStopPct,
    stopDeltaPct,
    reason,
    safetyNotice: SAFETY_NOTICE,
  };
}

/**
 * Arm-only compliant contact-resistance watchdog (0 PL/SIL software sensing).
 * Separates unexpected arm surface/box push (shoulder/elbow/wrist) from intentional gripper clamp.
 */
export function checkCompliantLoadGuard(
  servoTelemetry,
  { maxArmLoadPct = DEFAULT_ARM_LOAD_GUARD_PCT, maxFollowingErrorDeg = 8.0 } = {},
) {
  if (!servoTelemetry || typeof servoTelemetry !== "object" || !Array.isArray(servoTelemetry.servos)) {
    return { tripped: false, maxArmLoadPct: 0, trippedJoints: [], reason: "Arm load telemetry unavailable", safetyNotice: SAFETY_NOTICE };
  }
  let peakLoad = 0;
  let peakJoint = null;
  const trippedJoints = [];
  for (const s of servoTelemetry.servos) {
    const name = String(s?.name || "");
    if (!name || name.toLowerCase().includes("gripper")) continue;
    const lp = Number.isFinite(Number(s.loadPct)) ? Math.abs(Number(s.loadPct)) : 0;
    const fe = Number.isFinite(Number(s.followingErrorDeg)) ? Math.abs(Number(s.followingErrorDeg)) : 0;
    if (lp > peakLoad) {
      peakLoad = lp;
      peakJoint = name;
    }
    if (lp >= maxArmLoadPct || fe >= maxFollowingErrorDeg) {
      trippedJoints.push({ name, loadPct: round1(lp), followingErrorDeg: round1(fe) });
    }
  }
  const tripped = trippedJoints.length > 0;
  return {
    tripped,
    maxArmLoadPct: round1(peakLoad),
    peakJoint,
    thresholdLoadPct: maxArmLoadPct,
    thresholdFollowingErrorDeg: maxFollowingErrorDeg,
    trippedJoints,
    reason: tripped
      ? `Unexpected arm surface/contact resistance on ${trippedJoints.map((j) => `${j.name} (${j.loadPct}% load, ${j.followingErrorDeg}deg err)`).join(", ")} (0 PL/SIL).`
      : `Arm joints clear (peak ${round1(peakLoad)}% on ${peakJoint || "none"} < ${maxArmLoadPct}%).`,
    safetyNotice: SAFETY_NOTICE,
  };
}

/**
 * Evaluate a gated 3-pose active-perception "wiggle" scan plan through T0 Envelope 0.2 (0 torque).
 */
export function buildWiggleScanPlan({ cellState, panSweepDeg = [-14, 0, 14], liftDeg = 12, elbowDeg = 48, wristDeg = 20 } = {}) {
  const presetId = cellState?.preset || "so-arm101";
  const workspace = cellState?.envelope?.workspace || cellState?.workspace || { min_m: [-0.25, -0.25, -0.3], max_m: [0.34, 0.34, 0.25] };
  const keepOuts = cellState?.envelope?.keepOuts || cellState?.keepOuts || [];
  const steps = buildActiveWiggleScanSteps({ presetId, panSweepDeg, liftDeg, elbowDeg, wristDeg, gripperPct: 90, velocityMps: 0.07 });
  const evalRes = evaluateSweptPlan({
    goal: "Active-perception wiggle scan: clear arm shadow and sweep parallax poses for OAK-D/LiDAR 3D mesh",
    steps,
    startTcp_m: cellState?.tcp_m || [0.15, 0.0, -0.2],
    envelope: { workspace, keepOuts },
    limits: cellState?.limits,
    trustLevel: cellState?.trust?.level || "L0_OBSERVE",
    signatureValid: cellState?.charter?.signed !== false,
    softwareHold: Boolean(cellState?.estop?.softwareHold),
    mode: "preview",
    initialized: cellState?.initialized !== false,
    presetId,
  });
  return {
    ok: evalRes.approved,
    planHash: evalRes.planHash,
    minMarginMm: round1(evalRes.minMarginMm),
    denyCodes: evalRes.denyCodes || [],
    goal: evalRes.goal,
    steps,
    safetyNotice: SAFETY_NOTICE,
  };
}

const VALID_CAMERA_SOURCES = new Set(["oakd-lite", "usb-webcam", "iphone-lidar", "iphone-rgb"]);

export function normalizeEntityId(raw) {
  const s = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 48);
  return s || null;
}

export function normalizeCameraSource(raw, fallback = null) {
  const v = String(raw || "").trim().toLowerCase();
  if (VALID_CAMERA_SOURCES.has(v)) return v;
  if (v === "overhead" || v === "oakd" || v === "oak-d" || v === "oakd_lite") return "oakd-lite";
  if (v === "wrist" || v === "usb" || v === "usb_webcam" || v === "webcam") return "usb-webcam";
  if (v === "side-lidar" || v === "lidar" || v === "iphone_lidar") return "iphone-lidar";
  if (v === "side" || v === "side-rgb" || v === "helper" || v === "iphone" || v === "iphone_rgb") return "iphone-rgb";
  return fallback && VALID_CAMERA_SOURCES.has(fallback) ? fallback : null;
}

export function cameraSourceToRole(camSrc) {
  if (camSrc === "oakd-lite") return "overhead";
  if (camSrc === "usb-webcam") return "wrist";
  if (camSrc === "iphone-lidar" || camSrc === "iphone-rgb") return "side";
  return "overhead";
}

export function cameraSourceLabel(camSrc) {
  if (camSrc === "oakd-lite") return "OAK-D overhead";
  if (camSrc === "usb-webcam") return "Wrist cam";
  if (camSrc === "iphone-lidar") return "Side LiDAR";
  if (camSrc === "iphone-rgb") return "Side helper RGB";
  return String(camSrc || "camera");
}

export function inferMarkCameraSource(mark, fallbackSource = null) {
  const explicit = normalizeCameraSource(mark?.cameraSource || mark?.camera_source);
  if (explicit) return explicit;
  const depthSrc = normalizeCameraSource(mark?.depth?.source);
  if (depthSrc) return depthSrc;
  const note = String(mark?.note || "").toLowerCase();
  const label = String(mark?.label || "").toLowerCase();
  if (note.includes("wrist") && !note.includes("oak-d") && !note.includes("fused")) return "usb-webcam";
  if (note.includes("iphone lidar") || note.includes("side lidar")) return "iphone-lidar";
  if (label.includes("same ") && label.includes("oak-d")) return "usb-webcam";
  const fb = normalizeCameraSource(fallbackSource);
  return fb || "oakd-lite";
}

export function inferMarkEntityId(mark, existingMarks = []) {
  const explicit = normalizeEntityId(mark?.entityId || mark?.entity_id);
  if (explicit) return explicit;
  const rawLabel = String(mark?.label || "").trim();
  const fullSlug = normalizeEntityId(rawLabel);
  const headPart = rawLabel.split(/\s+[-:]\s+|\s*\(/)[0] || rawLabel;
  const headSlug = normalizeEntityId(headPart);

  // Check if this mark explicitly links to an existing canonical entity across cameras
  const knownIds = [];
  for (const em of Array.isArray(existingMarks) ? existingMarks : []) {
    if (!em || em.id === mark?.id) continue;
    const eid = normalizeEntityId(em.entityId || em.entity_id) || normalizeEntityId(String(em.label || "").split(/\s+[-:]\s+|\s*\(/)[0]);
    if (eid && !knownIds.includes(eid)) knownIds.push(eid);
  }
  const lowerLabel = rawLabel.toLowerCase();
  const lowerSlug = fullSlug || "";
  for (const eid of knownIds) {
    if (eid === fullSlug || eid === headSlug) return eid;
    const spaced = eid.replace(/_/g, " ");
    if (eid.length >= 4 && (lowerLabel.includes(eid) || lowerLabel.includes(spaced) || lowerSlug.includes(eid))) {
      return eid;
    }
  }
  return headSlug || fullSlug || null;
}

function parseNoteWidthMm(note) {
  const m = String(note || "").match(/(\d+(?:\.\d+)?)\s*x\s*(\d+(?:\.\d+)?)(?:\s*x\s*(\d+(?:\.\d+)?))?\s*mm/i);
  if (!m) return null;
  const vals = [Number(m[1]), Number(m[2])].filter((n) => Number.isFinite(n) && n > 1 && n < 500);
  if (!vals.length) return null;
  return Math.max(...vals);
}

/**
 * Correlate sightings of the same physical object (entityId) across multiple cameras
 * (OAK-D overhead stereo, eye-in-hand Wrist USB cam, and Side Helper / iPhone LiDAR).
 * Returns fused 0 PL/SIL multi-view measurements, eye-in-hand alignment offsets, and
 * common reference-point calibration anchors.
 */
export function correlateMultiCameraEntities({
  sceneMarks = [],
  cellState = null,
  iphoneParticipant = null,
  frameSource = null,
} = {}) {
  const marks = Array.isArray(sceneMarks) ? sceneMarks : [];
  // Pass 1: resolve canonical entityId & cameraSource deterministically
  const resolved = [];
  for (const m of marks) {
    if (!m || typeof m !== "object") continue;
    const cameraSource = inferMarkCameraSource(m, frameSource);
    const entityId = inferMarkEntityId(m, marks) || normalizeEntityId(m.label) || `mark_${m.id || resolved.length}`;
    resolved.push({ mark: m, cameraSource, entityId });
  }

  const byEntity = new Map();
  for (const item of resolved) {
    if (!byEntity.has(item.entityId)) byEntity.set(item.entityId, []);
    byEntity.get(item.entityId).push(item);
  }

  const entities = [];
  for (const [entityId, items] of byEntity.entries()) {
    const sightings = items.map(({ mark, cameraSource }) => {
      const cx = mark.kind === "box" ? Number(mark.x) + Number(mark.w || 0) / 2 : Number(mark.x);
      const cy = mark.kind === "box" ? Number(mark.y) + Number(mark.h || 0) / 2 : Number(mark.y);
      const rawMed = mark.depth?.median_m;
      const depthM = rawMed !== null && rawMed !== undefined && Number.isFinite(Number(rawMed)) ? round4(Number(rawMed)) : null;
      const depthReason = mark.depth?.reason ? String(mark.depth.reason) : null;
      const depthExpired = Boolean(depthM === null && depthReason && /expired|re-freeze/i.test(depthReason));
      const camXyzM = Array.isArray(mark.depth?.cam_xyz_m) && mark.depth.cam_xyz_m.length === 3
        ? mark.depth.cam_xyz_m.map((v) => round4(Number(v)))
        : null;
      const sizeM = Array.isArray(mark.depth?.size_m) && mark.depth.size_m.length === 2
        ? mark.depth.size_m.map((v) => round4(Number(v)))
        : null;
      return {
        markId: mark.id || null,
        label: mark.label || entityId,
        role: mark.role || "unknown",
        source: mark.source || "unknown",
        cameraSource,
        cameraRole: cameraSourceToRole(cameraSource),
        cameraLabel: cameraSourceLabel(cameraSource),
        kind: mark.kind || "box",
        centerNorm: [round4(cx), round4(cy)],
        boxNorm: mark.kind === "box"
          ? { x: round4(mark.x), y: round4(mark.y), w: round4(mark.w || 0), h: round4(mark.h || 0) }
          : null,
        depthM,
        depthValidPct: mark.depth?.valid_pct !== null && mark.depth?.valid_pct !== undefined && Number.isFinite(Number(mark.depth.valid_pct)) ? round1(Number(mark.depth.valid_pct)) : null,
        depthExpired,
        depthReason,
        camXyzM,
        sizeM,
        note: mark.note || "",
        cameraPoseAtMark: mark.cameraPoseAtMark || null,
      };
    });

    const cameras = [...new Set(sightings.map((s) => s.cameraSource))];
    const cameraRoles = [...new Set(sightings.map((s) => s.cameraRole))];
    const isCommonReference = cameras.length >= 2;

    const oakdSighting = sightings.find((s) => s.cameraSource === "oakd-lite") || null;
    const wristSighting = sightings.find((s) => s.cameraSource === "usb-webcam") || null;
    const sideSighting = sightings.find((s) => s.cameraSource === "iphone-lidar" || s.cameraSource === "iphone-rgb") || null;

    // Known physical span (mm) from OAK-D metric size_m or mark note (e.g. 32x16x10mm)
    let knownPhysicalSpanMm = null;
    for (const s of sightings) {
      if (s.sizeM && Math.max(s.sizeM[0], s.sizeM[1]) > 0.005) {
        knownPhysicalSpanMm = round1(Math.max(s.sizeM[0], s.sizeM[1]) * 1000);
        break;
      }
      const fromNote = parseNoteWidthMm(s.note);
      if (fromNote) {
        knownPhysicalSpanMm = round1(fromNote);
        break;
      }
    }

    // Eye-in-hand wrist alignment error & pinhole range estimate (0 PL/SIL)
    let wristAlignment = null;
    if (wristSighting) {
      const dx = round4(wristSighting.centerNorm[0] - 0.5);
      const dy = round4(wristSighting.centerNorm[1] - 0.5);
      const radial = round4(Math.hypot(dx, dy));
      const horiz = Math.abs(dx) < 0.05 ? "centered horizontally" : dx < 0 ? `left ${round1(Math.abs(dx) * 100)}%` : `right ${round1(Math.abs(dx) * 100)}%`;
      const vert = Math.abs(dy) < 0.05 ? "centered vertically" : dy < 0 ? `upper ${round1(Math.abs(dy) * 100)}%` : `lower ${round1(Math.abs(dy) * 100)}%`;
      const steeringHint = radial < 0.06 ? "centered in wrist view" : `${horiz}, ${vert} of wrist optical center`;
      const boxW = wristSighting.boxNorm?.w || 0;
      const boxH = wristSighting.boxNorm?.h || 0;
      const boxAreaPct = round1(boxW * boxH * 100);
      // Approximate pinhole distance along wrist optical axis (~62 deg HFOV) when physical span is known
      const spanFrac = Math.max(boxW, boxH);
      const estimatedWristRangeMm = knownPhysicalSpanMm && spanFrac >= 0.02 && spanFrac <= 0.95
        ? round1(knownPhysicalSpanMm / (2 * spanFrac * Math.tan((31 * Math.PI) / 180)))
        : null;
      wristAlignment = {
        centerNorm: wristSighting.centerNorm,
        offsetFromCenterNorm: [dx, dy],
        radialOffsetNorm: radial,
        boxAreaPct,
        knownPhysicalSpanMm,
        estimatedWristRangeMm,
        steeringHint,
        robotTcpAtMarkM: wristSighting.cameraPoseAtMark?.tcp_m || cellState?.tcp_m || null,
        robotJointsAtMarkDeg: wristSighting.cameraPoseAtMark?.joints_deg || null,
      };
    }

    // Fused metric depth across OAK-D & Side LiDAR (0 PL/SIL)
    const depthReadings = sightings
      .filter((s) => s.depthM !== null)
      .map((s) => ({ cameraSource: s.cameraSource, cameraLabel: s.cameraLabel, depthM: s.depthM, camXyzM: s.camXyzM, validPct: s.depthValidPct }));
    const needsFreshDepth = sightings.some((s) => s.depthExpired) || (isCommonReference && depthReadings.length === 0);
    const primaryDepth = depthReadings[0] || null;
    const depthSpreadMm = depthReadings.length >= 2
      ? round1(Math.abs(depthReadings[0].depthM - depthReadings[1].depthM) * 1000)
      : null;

    const handEyeCalibrationReady = Boolean(wristSighting && (oakdSighting || sideSighting));
    const agreementStatus = isCommonReference
      ? (depthReadings.length > 0 ? "multi_camera_metric_correlated" : "multi_camera_linked_needs_fresh_depth")
      : (depthReadings.length > 0 ? "single_camera_metric" : "single_camera_rgb_only");

    const camNames = cameras.map(cameraSourceLabel).join(" + ");
    let summary = `${entityId} seen on ${camNames}`;
    if (isCommonReference) {
      summary = `Common reference '${entityId}' linked across ${cameras.length} cameras (${camNames})`;
      if (wristAlignment) {
        summary += ` · wrist: ${wristAlignment.steeringHint}`;
        if (wristAlignment.estimatedWristRangeMm) summary += ` (~${wristAlignment.estimatedWristRangeMm}mm scale est)`;
      }
      if (primaryDepth) {
        summary += ` · depth ${primaryDepth.depthM.toFixed(3)}m (${primaryDepth.cameraLabel})`;
      } else if (needsFreshDepth) {
        summary += " · re-freeze OAK-D or pair Graft Eye LiDAR to refresh metric depth lock";
      }
    }

    const primaryRole = sightings.find((s) => s.role && s.role !== "unknown")?.role || sightings[0]?.role || "unknown";
    const displayLabel = sightings.find((s) => normalizeEntityId(s.label) === entityId)?.label || sightings[0]?.label || entityId;

    entities.push({
      entityId,
      label: displayLabel,
      role: primaryRole,
      isCommonReference,
      cameraCount: cameras.length,
      cameras,
      cameraRoles,
      agreementStatus,
      handEyeCalibrationReady,
      needsFreshDepth,
      fusedDepth: {
        primaryDepthM: primaryDepth ? primaryDepth.depthM : null,
        primarySource: primaryDepth ? primaryDepth.cameraSource : null,
        camXyzM: primaryDepth ? primaryDepth.camXyzM : null,
        depthSpreadMm,
        readings: depthReadings,
      },
      wristAlignment,
      sightings,
      summary,
    });
  }

  entities.sort((a, b) => Number(b.isCommonReference) - Number(a.isCommonReference) || b.cameraCount - a.cameraCount || a.entityId.localeCompare(b.entityId));
  const commonReferences = entities.filter((e) => e.isCommonReference);

  return {
    entities,
    commonReferences,
    correlatedCount: commonReferences.length,
    totalEntities: entities.length,
    multiCameraReady: commonReferences.length > 0,
    helperOnline: Boolean(iphoneParticipant && (iphoneParticipant.connected || iphoneParticipant.active)),
    safetyNotice: SAFETY_NOTICE,
  };
}

function vec3Valid(v) {
  return Array.isArray(v) && v.length === 3 && v.every((n) => n !== null && n !== undefined && Number.isFinite(Number(n)));
}

function vec3DistMm(a, b) {
  if (!vec3Valid(a) || !vec3Valid(b)) return null;
  return round1(Math.hypot(Number(a[0]) - Number(b[0]), Number(a[1]) - Number(b[1]), Number(a[2]) - Number(b[2])) * 1000);
}

/**
 * Transform an OpenCV/OAK-D optical-frame point [x_right, y_down, z_forward] (m)
 * into robot-base 3D coordinates [X_fwd, Y_left, Z_up] (m) given camera pos + look-at aim.
 */
export function transformCameraPointToRobotBase(camPosM, aimPosM, camXyzM) {
  if (!vec3Valid(camPosM) || !vec3Valid(aimPosM) || !vec3Valid(camXyzM)) return null;
  const o = camPosM.map(Number);
  const a = aimPosM.map(Number);
  const fx = a[0] - o[0];
  const fy = a[1] - o[1];
  const fz = a[2] - o[2];
  const fLen = Math.hypot(fx, fy, fz);
  if (fLen < 1e-6) return null;
  const f = [fx / fLen, fy / fLen, fz / fLen];
  const upRef = Math.abs(f[2]) > 0.96 ? [1, 0, 0] : [0, 0, 1];
  let rx = f[1] * upRef[2] - f[2] * upRef[1];
  let ry = f[2] * upRef[0] - f[0] * upRef[2];
  let rz = f[0] * upRef[1] - f[1] * upRef[0];
  const rLen = Math.hypot(rx, ry, rz) || 1;
  const r = [rx / rLen, ry / rLen, rz / rLen];
  // Down axis in OpenCV camera frame = cross(f, r)
  let dx = f[1] * r[2] - f[2] * r[1];
  let dy = f[2] * r[0] - f[0] * r[2];
  let dz = f[0] * r[1] - f[1] * r[0];
  const dLen = Math.hypot(dx, dy, dz) || 1;
  const d = [dx / dLen, dy / dLen, dz / dLen];
  const xc = Number(camXyzM[0]);
  const yc = Number(camXyzM[1]);
  const zc = Number(camXyzM[2]);
  return [
    round4(o[0] + xc * r[0] + yc * d[0] + zc * f[0]),
    round4(o[1] + xc * r[1] + yc * d[1] + zc * f[1]),
    round4(o[2] + xc * r[2] + yc * d[2] + zc * f[2]),
  ];
}

/**
 * Resolve exact 0 PL/SIL 3D sensor extrinsics in robot-base coordinates (X fwd, Y left, Z up)
 * for all 3 optical units: OAK-D Lite mast stereo camera, eye-in-hand Wrist camera (FK),
 * and Helper iPhone / iPad Side LiDAR. Never mistakes raw ARKit origin [0,0,0] for robot base.
 */
export function resolveSensorRig3D({
  sensorRig = null,
  sceneMarks = [],
  iphoneParticipant = null,
  cameras = null,
  cellState = null,
} = {}) {
  const saved = sensorRig && typeof sensorRig === "object"
    ? sensorRig
    : (cellState?.workbenchContext?.sensorRig && typeof cellState.workbenchContext.sensorRig === "object"
        ? cellState.workbenchContext.sensorRig
        : {});
  const marks = Array.isArray(sceneMarks) ? sceneMarks : [];
  const ip = iphoneParticipant || cellState?.iphoneParticipant || null;
  const helperConnected = Boolean(ip && (ip.connected || ip.active));
  const helperHasLidar = Boolean(helperConnected && (ip.hasLidar || ip.mode === "lidar"));

  // 1. OAK-D Lite overhead mast depth camera
  const oakdSaved = saved.oakd && typeof saved.oakd === "object" ? saved.oakd : {};
  const oakdPosM = vec3Valid(oakdSaved.pos_m) ? oakdSaved.pos_m.map((v) => round4(Number(v))) : [-0.08, 0.0, 0.42];
  const oakdAimM = vec3Valid(oakdSaved.aim_m) ? oakdSaved.aim_m.map((v) => round4(Number(v))) : [0.16, 0.0, 0.0];
  const oakdCalibrated = Boolean(oakdSaved.calibrated && vec3Valid(oakdSaved.pos_m));
  const oakd = {
    id: "oakd_overhead",
    label: oakdSaved.label || "OAK-D Lite Mast",
    online: Boolean(cameras?.overhead?.available ?? cameras?.overhead?.live ?? true),
    pos_m: oakdPosM,
    aim_m: oakdAimM,
    calibrated: oakdCalibrated,
    source: oakdCalibrated ? "calibrated_rig" : "default_mast_estimate",
    capabilities: ["rgb", "stereo_depth"],
  };

  // 2. Eye-in-hand Wrist USB camera (follows robot arm FK exactly)
  const tcp = vec3Valid(cellState?.tcp_m) ? cellState.tcp_m.map((v) => round4(Number(v))) : [0.08, 0.0, 0.16];
  const wrist = {
    id: "wrist_usb_cam",
    label: "Wrist USB Cam (/dev/video0)",
    online: Boolean(cameras?.wrist?.available ?? cameras?.wrist?.live ?? true),
    pos_m: tcp,
    calibrated: true,
    source: "robot_fk",
    capabilities: ["rgb"],
  };

  // 3. Helper iPhone / iPad Side LiDAR or RGB camera (strict 3-tier extrinsic priority)
  const helperSaved = saved.helper && typeof saved.helper === "object" ? saved.helper : {};
  let helperPosM = null;
  let helperAimM = vec3Valid(helperSaved.aim_m) ? helperSaved.aim_m.map((v) => round4(Number(v))) : [0.14, 0.0, 0.04];
  let helperCalibrated = false;
  let helperSource = "uncalibrated_estimate";
  let observedMarkId = null;

  if (helperSaved.calibrated && vec3Valid(helperSaved.pos_m)) {
    helperPosM = helperSaved.pos_m.map((v) => round4(Number(v)));
    helperCalibrated = true;
    helperSource = "calibrated_rig";
  } else {
    // Tier 2: Check if OAK-D observed a marked iPhone / helper device with 3D cam_xyz_m
    const helperMark = marks.find((m) => {
      if (!m || !vec3Valid(m.depth?.cam_xyz_m)) return false;
      const txt = `${m.label || ""} ${m.note || ""}`.toLowerCase();
      return (m.role === "tool" || m.role === "landmark") &&
        /\b(iphone|ipad|phone|helper|side\s*lidar)\b/i.test(txt) &&
        !/oak-?d\s*mast/i.test(String(m.label || ""));
    });
    if (helperMark) {
      const worldPt = transformCameraPointToRobotBase(oakdPosM, oakdAimM, helperMark.depth.cam_xyz_m);
      if (worldPt) {
        helperPosM = worldPt;
        helperCalibrated = true;
        helperSource = "oakd_observed";
        observedMarkId = helperMark.id || null;
      }
    }
  }

  if (!helperPosM) {
    helperPosM = vec3Valid(helperSaved.pos_m) ? helperSaved.pos_m.map((v) => round4(Number(v))) : [0.14, -0.34, 0.16];
  }

  const helper = {
    id: "helper_sensor_device",
    label: ip?.deviceName || helperSaved.label || "iPhone / Helper Sensor",
    deviceType: ip?.deviceType || "iphone",
    online: helperConnected,
    hasLidar: helperHasLidar,
    mode: helperConnected ? (helperHasLidar ? "lidar" : "rgb") : "offline",
    pos_m: helperPosM,
    aim_m: helperAimM,
    calibrated: helperCalibrated,
    source: helperSource,
    observedMarkId,
    standStable: ip?.standStable ?? null,
    standMovedMm: Number.isFinite(Number(ip?.standMovedMm)) ? round1(Number(ip.standMovedMm)) : 0,
    centerDepthMm: ip?.centerDepthMm !== null && ip?.centerDepthMm !== undefined && Number.isFinite(Number(ip.centerDepthMm))
      ? round1(Number(ip.centerDepthMm))
      : null,
  };

  const armBaseM = [0, 0, 0];
  const baselines = {
    armToOakdMm: vec3DistMm(armBaseM, oakd.pos_m),
    armToHelperMm: vec3DistMm(armBaseM, helper.pos_m),
    oakdToHelperMm: vec3DistMm(oakd.pos_m, helper.pos_m),
    helperToTcpMm: vec3DistMm(helper.pos_m, wrist.pos_m),
  };

  return {
    schema: "graft.sensor_rig/0.1",
    frame: "robot_base_xyz_m (X forward, Y left, Z up)",
    armBase_m: armBaseM,
    oakd,
    wrist,
    helper,
    baselines,
    allExternalSensorsCalibrated: Boolean(oakd.calibrated && helper.calibrated),
    updatedAt: saved.updatedAt || null,
    safetyNotice: SAFETY_NOTICE,
  };
}

/**
 * Build a unified 0 PL/SIL World Model inventory of all labeled scene objects, targets,
 * landmarks, and mounted/helper sensor accessories (OAK-D, wrist cam, helper iPhone/iPad),
 * plus cross-camera entity correlation, 3D sensor rig extrinsics, and sensor suggestions.
 */
export function buildWorldModelSummary({
  sceneMarks = [],
  iphoneParticipant = null,
  cameras = null,
  cellState = null,
  frameSource = null,
  sensorRig = null,
} = {}) {
  const marks = Array.isArray(sceneMarks) ? sceneMarks : [];
  const correlations = correlateMultiCameraEntities({ sceneMarks: marks, cellState, iphoneParticipant, frameSource });
  const rig3D = resolveSensorRig3D({ sensorRig, sceneMarks: marks, iphoneParticipant, cameras, cellState });
  const summarizeMark = (m) => ({
    id: m.id || null,
    entityId: inferMarkEntityId(m, marks),
    cameraSource: inferMarkCameraSource(m, frameSource),
    label: m.label || "unlabeled",
    role: m.role || "unknown",
    source: m.source || "unknown",
    box: Number.isFinite(Number(m.x)) && Number.isFinite(Number(m.y))
      ? { x: round4(m.x), y: round4(m.y), w: round4(m.w || 0), h: round4(m.h || 0) }
      : null,
    depthM: m.depth?.median_m !== null && m.depth?.median_m !== undefined && Number.isFinite(Number(m.depth.median_m)) ? round4(m.depth.median_m) : null,
    depthSource: m.depth?.source || null,
    note: m.note || "",
  });

  const objects = marks.filter((m) => m?.role === "object").map(summarizeMark);
  const targets = marks.filter((m) => m?.role === "target").map(summarizeMark);
  const landmarks = marks.filter((m) => m?.role === "landmark").map(summarizeMark);
  const labeledTools = marks.filter((m) => m?.role === "tool").map(summarizeMark);

  const ip = iphoneParticipant || cellState?.iphoneParticipant || null;
  const helperConnected = Boolean(ip && (ip.connected || ip.active));
  const helperHasLidar = Boolean(helperConnected && (ip.hasLidar || ip.mode === "lidar"));
  const accessories = [
    {
      id: "oakd_overhead",
      kind: "overhead_stereo_depth",
      label: "Luxonis OAK-D Lite Mast Camera",
      online: Boolean(cameras?.overhead?.available ?? cameras?.overhead?.live ?? true),
      capabilities: ["rgb", "stereo_depth"],
      authority: "none",
    },
    {
      id: "wrist_usb_cam",
      kind: "eye_in_hand_rgb",
      label: "Wrist USB Camera (/dev/video0)",
      online: Boolean(cameras?.wrist?.available ?? cameras?.wrist?.live ?? true),
      capabilities: ["rgb"],
      authority: "none",
    },
    {
      id: "helper_sensor_device",
      kind: "ephemeral_helper_device",
      label: ip?.deviceName || "Helper Sensor Device (:8788/:8789)",
      deviceType: ip?.deviceType || "helper",
      online: helperConnected,
      mode: helperConnected ? (helperHasLidar ? "lidar" : "rgb") : "offline",
      hasLidar: helperHasLidar,
      capabilities: Array.isArray(ip?.capabilities) && ip.capabilities.length
        ? ip.capabilities
        : (helperConnected ? (helperHasLidar ? ["arkit_pose", "lidar_depth", "rgb"] : ["rgb"]) : []),
      authority: "none",
    },
    ...labeledTools.map((t) => ({
      id: t.id || `tool_${t.label}`,
      kind: "operator_labeled_accessory",
      label: t.label,
      online: true,
      depthM: t.depthM,
      note: t.note,
      authority: "none",
    })),
  ];

  const sensorSuggestions = [];
  if (!helperConnected) {
    sensorSuggestions.push(
      "Pair a temporary helper device (iPhone, iPad, or tablet) using the Helper Sensor QR (:8789 Browser RGB or :8788 Graft Eye LiDAR) to eliminate arm occlusion and check side clearance.",
    );
  } else if (!helperHasLidar) {
    sensorSuggestions.push(
      "Helper device is streaming Browser RGB-only (Safari does not expose ARKit LiDAR). Switch to the native Graft Eye App QR (:8788) on an iPhone Pro or iPad Pro for metric ToF LiDAR depth and 6-DoF ARKit pose.",
    );
  }
  if (correlations.commonReferences.some((e) => e.needsFreshDepth)) {
    const names = correlations.commonReferences.filter((e) => e.needsFreshDepth).map((e) => e.entityId).join(", ");
    sensorSuggestions.push(
      `Common reference(s) [${names}] are linked across cameras, but OAK-D depth snapshot expired: re-freeze OAK-D once to lock fresh 3D metric correlation.`,
    );
  }
  if (objects.length === 0) {
    sensorSuggestions.push("Run a Learning Sweep (auto-home + wide parallax) and mark target objects so the world model tracks all bench items.");
  }
  if (!rig3D.helper.calibrated) {
    sensorSuggestions.push(
      "iPhone/Helper 3D stand pose is currently an uncalibrated estimate: open 'Sensors' in the 3D World Mesh (or mark the iPhone on OAK-D depth) to lock its exact position relative to Bob and OAK-D.",
    );
  }

  return {
    objects,
    targets,
    landmarks,
    accessories,
    sensorRig: rig3D,
    correlatedEntities: correlations.entities,
    commonReferences: correlations.commonReferences,
    correlatedCount: correlations.correlatedCount,
    sensorSuggestions,
    totalMarks: marks.length,
    safetyNotice: SAFETY_NOTICE,
  };
}

/**
 * Evaluate a bold multi-pose Learning Sweep + Auto-Home plan through T0 Envelope 0.2 (0 torque).
 */
export function buildLearningSweepPlan({
  cellState,
  sceneMarks = [],
  iphoneParticipant = null,
  cameras = null,
  panSweepDeg = [-24, 0, 24],
  midLiftDeg = -42,
  elbowDeg = 48,
  wristDeg = 18,
  homeLiftDeg = -48,
  homeElbowDeg = 38,
  homeWristDeg = 5,
} = {}) {
  const presetId = cellState?.preset || "so-arm101";
  const workspace = cellState?.envelope?.workspace || cellState?.workspace || { min_m: [-0.25, -0.25, -0.3], max_m: [0.34, 0.34, 0.25] };
  const keepOuts = cellState?.envelope?.keepOuts || cellState?.keepOuts || [];
  const steps = buildLearningSweepSteps({
    presetId,
    panSweepDeg,
    midLiftDeg,
    elbowDeg,
    wristDeg,
    homeLiftDeg,
    homeElbowDeg,
    homeWristDeg,
    gripperPct: 90,
    velocityMps: 0.08,
  });
  const evalRes = evaluateSweptPlan({
    goal: "Learning sweep: wide left/center/right parallax scan + auto-home to unobstructed WATCHING_IDLE",
    steps,
    startTcp_m: cellState?.tcp_m || [0.04, 0.0, 0.18],
    envelope: { workspace, keepOuts },
    limits: cellState?.limits,
    trustLevel: cellState?.trust?.level || "L0_OBSERVE",
    signatureValid: cellState?.charter?.signed !== false,
    softwareHold: Boolean(cellState?.estop?.softwareHold),
    mode: "preview",
    initialized: cellState?.initialized !== false,
    presetId,
  });
  const worldModel = buildWorldModelSummary({ sceneMarks, iphoneParticipant, cameras, cellState });
  return {
    ok: evalRes.approved,
    planHash: evalRes.planHash,
    minMarginMm: round1(evalRes.minMarginMm),
    denyCodes: evalRes.denyCodes || [],
    goal: evalRes.goal,
    steps,
    worldModel,
    safetyNotice: SAFETY_NOTICE,
  };
}

export const DEFAULT_BLOCKED_CLASSES = Object.freeze([
  "hand", "human", "person", "finger", "arm", "phone", "laptop",
  "cup", "mug", "liquid", "bottle", "glass", "fragile",
  "knife", "blade", "scissors", "battery", "cable", "wire",
  "wrench", "screwdriver", "tool",
]);

export const DEFAULT_ALLOWED_CLASSES = Object.freeze([
  "block", "brick", "lego", "cube", "part", "token", "toy", "object", "box_item", "component",
]);

export const HAND_INTRUSION_KEYWORDS = Object.freeze([
  "hand", "human", "person", "finger", "wrist_human", "intruder",
]);

export const PRESET_GRIPPER_WIDTH_MM = Object.freeze({
  "so-arm101": 42,
  "demo-arm": 55,
  ur5e: 85,
  ur10e: 85,
  "franka-fr3": 80,
  xarm6: 85,
  "kinova-gen3": 85,
  "aloha-bimanual": 55,
});

const round1 = (v) => Math.round(Number(v) * 10) / 10;
const round3 = (v) => Math.round(Number(v) * 1000) / 1000;
const round4 = (v) => Math.round(Number(v) * 10000) / 10000;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const distance3 = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]);

function safeReadJson(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function writeAtomicJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", { mode: 0o644 });
  fs.renameSync(tmp, filePath);
}

export function getWatchSpacePath(workspaceDir) {
  return path.join(path.resolve(workspaceDir || process.cwd()), ".robot-gate", "watch_space.json");
}

export function defaultWatchSpaceState(presetId = "so-arm101") {
  return {
    schema: WATCH_SPACE_SCHEMA,
    enabled: false,
    mode: "shadow_l0", // shadow_l0 | assist_l1 | autonomous_l3
    sceneRevision: 0,
    lastTickAt: null,
    status: "IDLE",
    handIntrusion: false,
    handIntrusionDetail: null,
    iphoneParticipant: null,
    activeParticipants: [],
    standingOrder: {
      goal: "Monitor workspace; if a settled graspable object fits inside the target container and hands are clear, move it into the box.",
      targetContainer: { label: "open_box", interiorMm: [120, 80, 60], clearanceMarginMm: 8, xyz_m: null },
      gripperMaxWidthMm: PRESET_GRIPPER_WIDTH_MM[presetId] || 50,
      allowedClasses: [...DEFAULT_ALLOWED_CLASSES],
      blockedClasses: [...DEFAULT_BLOCKED_CLASSES],
      settleTimeS: 1.5,
      maxVelocityMps: 0.12,
      maxForceN: 6.0,
      useLocalVlm: false,
      localVlmBackend: "ollama", // ollama | vllm | llama_cpp
      localVlmEndpoint: DEFAULT_T2_ENDPOINTS.ollama,
      localVlmModel: DEFAULT_T2_MODEL,
      localVlmAdapter: null,
      useCellMemory: true,
      autoRatchetMemory: true,
      t1ConfidenceThreshold: 0.82,
      t3EscalationEnabled: true,
      leaseExpiresAt: null,
    },
    simulatedObjects: [],
    trackedObjects: [],
    decisions: [],
    decisionLog: [],
    lastPlan: null,
    localVlmStatus: {
      enabled: false,
      reachable: false,
      backend: "ollama",
      endpoint: DEFAULT_T2_ENDPOINTS.ollama,
      model: DEFAULT_T2_MODEL,
      adapter: null,
      lastLatencyMs: null,
      note: "Opt-in loopback local VLM (ollama | vllm | llama_cpp)",
    },
    tierCounts: { T0_GATE: 0, T1_MEMORY: 0, T2_LOCAL_VLM: 0, T3_FRONTIER: 0 },
    lastTierUsed: null,
    lastLatencyMs: null,
    t1HitRatePct: 0,
    activePackId: null,
    activePackSha256: null,
    activeAdapterId: null,
    activeAdapterSha256: null,
    cascade: {
      tierCounts: { T0_GATE: 0, T1_MEMORY: 0, T2_LOCAL_VLM: 0, T3_FRONTIER: 0 },
      lastTierUsed: null,
      lastLatencyMs: null,
      t1HitRatePct: 0,
      activePackId: null,
      activePackSha256: null,
      activeAdapterId: null,
      activeAdapterSha256: null,
      t2Backend: "ollama",
      t2Endpoint: DEFAULT_T2_ENDPOINTS.ollama,
      t2Model: DEFAULT_T2_MODEL,
      t2Adapter: null,
      autoRatchetMemory: true,
      ratchetedCount: 0,
    },
    wiggleScanRecommended: false,
    wiggleScanReason: null,
    autonomy: {
      stage: "IDLE",
      retries: 0,
      maxRetries: MAX_GRASP_RETRIES,
      targetLabel: null,
      containerLabel: "open_box",
      lastTransitionAt: null,
      lastReason: "Idle in L0 Shadow default; zero direct motor actuation.",
      watchdogReason: null,
      tactileGrasp: null,
      armLoadGuard: null,
      ratchetedEntryId: null,
      history: [],
    },
    safetyNotice: SAFETY_NOTICE,
  };
}

export function readWatchSpaceState(workspaceDir, presetId = "so-arm101") {
  const base = defaultWatchSpaceState(presetId);
  const saved = safeReadJson(getWatchSpacePath(workspaceDir));
  if (!saved || typeof saved !== "object") return base;
  return {
    ...base,
    ...saved,
    autonomy: {
      ...base.autonomy,
      ...(saved.autonomy && typeof saved.autonomy === "object" ? saved.autonomy : {}),
    },
    standingOrder: {
      ...base.standingOrder,
      ...(saved.standingOrder && typeof saved.standingOrder === "object" ? saved.standingOrder : {}),
      targetContainer: {
        ...base.standingOrder.targetContainer,
        ...(saved.standingOrder?.targetContainer && typeof saved.standingOrder.targetContainer === "object"
          ? saved.standingOrder.targetContainer
          : {}),
      },
    },
    localVlmStatus: {
      ...base.localVlmStatus,
      ...(saved.localVlmStatus && typeof saved.localVlmStatus === "object" ? saved.localVlmStatus : {}),
    },
    cascade: {
      ...base.cascade,
      ...(saved.cascade && typeof saved.cascade === "object" ? saved.cascade : {}),
      tierCounts: {
        ...base.cascade.tierCounts,
        ...(saved.cascade?.tierCounts && typeof saved.cascade.tierCounts === "object" ? saved.cascade.tierCounts : {}),
      },
    },
    tierCounts: {
      ...base.tierCounts,
      ...(saved.tierCounts && typeof saved.tierCounts === "object" ? saved.tierCounts : {}),
    },
    activeParticipants: Array.isArray(saved.activeParticipants) ? saved.activeParticipants : [],
    simulatedObjects: Array.isArray(saved.simulatedObjects) ? saved.simulatedObjects : [],
    trackedObjects: Array.isArray(saved.trackedObjects) ? saved.trackedObjects : [],
    decisions: Array.isArray(saved.decisions) ? saved.decisions : [],
    decisionLog: Array.isArray(saved.decisionLog) ? saved.decisionLog : [],
    safetyNotice: SAFETY_NOTICE,
  };
}

export function saveWatchSpaceState(workspaceDir, nextState) {
  const toWrite = { ...nextState, schema: WATCH_SPACE_SCHEMA, safetyNotice: SAFETY_NOTICE };
  writeAtomicJson(getWatchSpacePath(workspaceDir), toWrite);
  return toWrite;
}

export function configureWatchSpace(workspaceDir, patch = {}, presetId = "so-arm101") {
  const cur = readWatchSpaceState(workspaceDir, presetId);
  const so = { ...cur.standingOrder };

  if (typeof patch.enabled === "boolean") cur.enabled = patch.enabled;
  if (typeof patch.mode === "string") {
    const m = patch.mode.trim().toLowerCase();
    if (m === "shadow_l0" || m === "assist_l1" || m === "autonomous_l3") cur.mode = m;
  }
  if (typeof patch.goal === "string" && patch.goal.trim()) so.goal = patch.goal.trim().slice(0, 320);

  if (patch.targetContainer && typeof patch.targetContainer === "object") {
    const tc = { ...so.targetContainer };
    if (typeof patch.targetContainer.label === "string" && patch.targetContainer.label.trim()) {
      tc.label = patch.targetContainer.label.trim().slice(0, 64);
    }
    if (Array.isArray(patch.targetContainer.interiorMm) && patch.targetContainer.interiorMm.length === 3) {
      const dims = patch.targetContainer.interiorMm.map(Number);
      if (dims.every((n) => Number.isFinite(n) && n >= 10 && n <= 2000)) tc.interiorMm = dims.map(round1);
    }
    if (Number.isFinite(Number(patch.targetContainer.clearanceMarginMm))) {
      tc.clearanceMarginMm = clamp(Number(patch.targetContainer.clearanceMarginMm), 0, 100);
    }
    if (Array.isArray(patch.targetContainer.xyz_m) && patch.targetContainer.xyz_m.length === 3) {
      const xyz = patch.targetContainer.xyz_m.map(Number);
      if (xyz.every(Number.isFinite)) tc.xyz_m = xyz.map(round4);
    }
    so.targetContainer = tc;
  }

  if (Number.isFinite(Number(patch.gripperMaxWidthMm))) so.gripperMaxWidthMm = clamp(Number(patch.gripperMaxWidthMm), 10, 300);
  if (Array.isArray(patch.allowedClasses)) {
    so.allowedClasses = patch.allowedClasses.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean).slice(0, 40);
  }
  if (Array.isArray(patch.blockedClasses)) {
    so.blockedClasses = patch.blockedClasses.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean).slice(0, 60);
  }
  if (Number.isFinite(Number(patch.settleTimeS))) so.settleTimeS = clamp(Number(patch.settleTimeS), 0, 30);
  if (Number.isFinite(Number(patch.maxVelocityMps))) so.maxVelocityMps = clamp(Number(patch.maxVelocityMps), 0.02, 0.5);
  if (Number.isFinite(Number(patch.maxForceN))) so.maxForceN = clamp(Number(patch.maxForceN), 1, 50);
  if (typeof patch.useLocalVlm === "boolean") {
    so.useLocalVlm = patch.useLocalVlm;
    cur.localVlmStatus = { ...cur.localVlmStatus, enabled: patch.useLocalVlm };
  }
  if (typeof patch.localVlmBackend === "string" && patch.localVlmBackend.trim()) {
    const b = patch.localVlmBackend.trim().toLowerCase();
    if (VALID_VLM_BACKENDS.includes(b)) {
      const prevBackend = so.localVlmBackend || "ollama";
      so.localVlmBackend = b;
      if (!patch.localVlmEndpoint && (!so.localVlmEndpoint || so.localVlmEndpoint === DEFAULT_T2_ENDPOINTS[prevBackend])) {
        so.localVlmEndpoint = DEFAULT_T2_ENDPOINTS[b];
      }
      cur.localVlmStatus = { ...cur.localVlmStatus, backend: b, endpoint: so.localVlmEndpoint };
    }
  }
  if (typeof patch.localVlmEndpoint === "string" && patch.localVlmEndpoint.trim()) {
    so.localVlmEndpoint = validateLoopbackEndpoint(patch.localVlmEndpoint, so.localVlmBackend || "ollama");
    cur.localVlmStatus = { ...cur.localVlmStatus, endpoint: so.localVlmEndpoint };
  }
  if (typeof patch.localVlmModel === "string" && patch.localVlmModel.trim()) {
    so.localVlmModel = patch.localVlmModel.trim().slice(0, 120);
    cur.localVlmStatus = { ...cur.localVlmStatus, model: so.localVlmModel };
  }
  if (patch.localVlmAdapter !== undefined) {
    so.localVlmAdapter = patch.localVlmAdapter && String(patch.localVlmAdapter).trim()
      ? String(patch.localVlmAdapter).trim().slice(0, 160)
      : null;
    cur.localVlmStatus = { ...cur.localVlmStatus, adapter: so.localVlmAdapter };
  }
  if (typeof patch.useCellMemory === "boolean") so.useCellMemory = patch.useCellMemory;
  if (typeof patch.autoRatchetMemory === "boolean") so.autoRatchetMemory = patch.autoRatchetMemory;
  if (Number.isFinite(Number(patch.t1ConfidenceThreshold))) {
    so.t1ConfidenceThreshold = round3(clamp(Number(patch.t1ConfidenceThreshold), 0.3, 0.99));
  }
  if (typeof patch.t3EscalationEnabled === "boolean") so.t3EscalationEnabled = patch.t3EscalationEnabled;
  if (patch.leaseExpiresAt !== undefined) so.leaseExpiresAt = patch.leaseExpiresAt ? String(patch.leaseExpiresAt) : null;

  cur.standingOrder = so;
  cur.status = cur.enabled ? (cur.handIntrusion ? "HOLD_HAND_INTRUSION" : "WATCHING") : "IDLE";
  return saveWatchSpaceState(workspaceDir, cur);
}

export function evaluateGeometricFit(objSizeMm, containerInteriorMm, gripperMaxWidthMm, clearanceMarginMm = 8) {
  if (!Array.isArray(objSizeMm) || objSizeMm.length !== 3 || !objSizeMm.every((n) => Number.isFinite(Number(n)) && Number(n) > 0)) {
    return {
      fits: false,
      code: "UNKNOWN_DIMENSIONS",
      reason: "Object 3D dimensions unknown; inspect with depth camera or mark size before acting.",
      jawMarginMm: null,
      boxShortMarginMm: null,
      boxLongMarginMm: null,
      boxHeightMarginMm: null,
    };
  }
  const [ox, oy, oz] = objSizeMm.map(Number);
  const objShort = Math.min(ox, oy);
  const objLong = Math.max(ox, oy);
  const [bx, by, bz] = (Array.isArray(containerInteriorMm) && containerInteriorMm.length === 3 ? containerInteriorMm : [120, 80, 60]).map(Number);
  const boxShort = Math.min(bx, by);
  const boxLong = Math.max(bx, by);
  const margin = Math.max(0, Number(clearanceMarginMm) || 0);
  const maxJaw = Math.max(10, Number(gripperMaxWidthMm) || 42);

  const jawMarginMm = round1(maxJaw - 4 - objShort);
  const boxShortMarginMm = round1(boxShort - margin - objShort);
  const boxLongMarginMm = round1(boxLong - margin - objLong);
  const boxHeightMarginMm = round1(bz + 15 - oz);
  const margins = { jawMarginMm, boxShortMarginMm, boxLongMarginMm, boxHeightMarginMm };

  if (jawMarginMm < 0) {
    return {
      fits: false,
      code: "SKIP_TOO_WIDE_FOR_JAWS",
      reason: `Narrow width ${round1(objShort)} mm exceeds usable gripper jaw span ${round1(maxJaw - 4)} mm (short by ${round1(Math.abs(jawMarginMm))} mm).`,
      ...margins,
    };
  }
  if (boxShortMarginMm < 0 || boxLongMarginMm < 0 || boxHeightMarginMm < 0) {
    const worst = Math.min(boxShortMarginMm, boxLongMarginMm, boxHeightMarginMm);
    return {
      fits: false,
      code: "SKIP_TOO_BIG_FOR_BOX",
      reason: `Object ${round1(objShort)}x${round1(objLong)}x${round1(oz)} mm exceeds container interior ${round1(boxShort)}x${round1(boxLong)}x${round1(bz)} mm (margin ${round1(worst)} mm).`,
      ...margins,
    };
  }
  return {
    fits: true,
    code: "FITS",
    reason: `Fits jaws (+${jawMarginMm} mm) and container (+${boxShortMarginMm} mm W / +${boxLongMarginMm} mm L).`,
    ...margins,
  };
}

export function evaluateSemanticPolicy(obj, standingOrder) {
  const label = String(obj?.label || obj?.name || "object").toLowerCase();
  const role = String(obj?.role || "object").toLowerCase();
  const hay = `${label} ${role} ${String(obj?.note || "").toLowerCase()}`;

  for (const kw of HAND_INTRUSION_KEYWORDS) {
    if (hay.includes(kw)) {
      return {
        allowed: false,
        intrusion: true,
        code: "HOLD_HAND_INTRUSION",
        reason: `Detected human/hand presence ('${obj.label}') in monitored workspace; pausing all proactive actions.`,
      };
    }
  }
  if (role === "keep-out" || role === "keepout" || role === "target" || role === "landmark") {
    return { allowed: false, intrusion: false, code: "SKIP_NON_PICKABLE_ROLE", reason: `Role '${role}' is not a pickable item.` };
  }
  const blocked = Array.isArray(standingOrder?.blockedClasses) ? standingOrder.blockedClasses : DEFAULT_BLOCKED_CLASSES;
  for (const b of blocked) {
    const term = String(b || "").trim().toLowerCase();
    if (term && hay.includes(term)) {
      return { allowed: false, intrusion: false, code: "SKIP_BLOCKED_CLASS", reason: `Matches standing-order blocklist ('${term}') so it is safely ignored.` };
    }
  }
  return { allowed: true, intrusion: false, code: "POLICY_ALLOW", reason: "Matches standing-order safe object policy." };
}

function parseJsonLoose(rawText) {
  const txt = String(rawText || "").trim();
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {
    const start = txt.indexOf("{");
    const end = txt.lastIndexOf("}");
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(txt.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

export function resolveLocalVlmConfig(standingOrder = {}) {
  const rawBackend = String(standingOrder?.localVlmBackend || "ollama").trim().toLowerCase();
  const backend = VALID_VLM_BACKENDS.includes(rawBackend) ? rawBackend : "ollama";
  let endpoint = DEFAULT_T2_ENDPOINTS[backend];
  try {
    endpoint = validateLoopbackEndpoint(standingOrder?.localVlmEndpoint || endpoint, backend);
  } catch {
    endpoint = DEFAULT_T2_ENDPOINTS[backend];
  }
  const model = String(standingOrder?.localVlmModel || DEFAULT_T2_MODEL).trim() || DEFAULT_T2_MODEL;
  const adapter =
    standingOrder?.localVlmAdapter && String(standingOrder.localVlmAdapter).trim()
      ? String(standingOrder.localVlmAdapter).trim()
      : null;
  return { backend, endpoint, model, adapter };
}

/* Strictly opt-in loopback-only local VLM client supporting ollama | vllm | llama_cpp */
export async function callLocalVlmJson({
  backend = "ollama",
  endpoint = null,
  model = DEFAULT_T2_MODEL,
  adapter = null,
  prompt,
  images = null,
  temperature = 0,
  numPredict = 64,
  timeoutMs = 1200,
  think = undefined,
}) {
  const t0 = Date.now();
  const normBackend = VALID_VLM_BACKENDS.includes(String(backend || "").toLowerCase())
    ? String(backend).toLowerCase()
    : "ollama";
  let baseUrl;
  try {
    baseUrl = validateLoopbackEndpoint(endpoint || DEFAULT_T2_ENDPOINTS[normBackend], normBackend);
  } catch (err) {
    return {
      reachable: false,
      backend: normBackend,
      endpoint: null,
      model,
      adapter,
      latencyMs: Date.now() - t0,
      parsed: null,
      error: err.message,
    };
  }

  try {
    if (normBackend === "ollama") {
      const effectiveModel = adapter || model;
      const body = {
        model: effectiveModel,
        prompt,
        stream: false,
        format: "json",
        options: { temperature, num_predict: numPredict },
        ...(images ? { images } : {}),
        ...(think !== undefined ? { think } : {}),
      };
      const res = await fetch(`${baseUrl}/api/generate`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const latencyMs = Date.now() - t0;
      if (!res.ok) {
        return { reachable: false, backend: normBackend, endpoint: baseUrl, model: effectiveModel, adapter, latencyMs, parsed: null, error: `Ollama HTTP ${res.status}` };
      }
      const data = await res.json();
      const parsed = parseJsonLoose(data?.response || "");
      return {
        reachable: true,
        backend: normBackend,
        endpoint: baseUrl,
        model: effectiveModel,
        adapter,
        latencyMs,
        parsed,
        error: parsed ? null : "Unparseable local VLM JSON",
      };
    }

    // OpenAI-compatible loopback API for vLLM (multi-LoRA via model name) and llama.cpp (optional lora metadata)
    const effectiveModel = normBackend === "vllm" && adapter ? adapter : model;
    const userContent =
      Array.isArray(images) && images.length > 0
        ? [
            { type: "text", text: prompt },
            ...images.map((b64) => ({
              type: "image_url",
              image_url: { url: b64.startsWith("data:") ? b64 : `data:image/jpeg;base64,${b64}` },
            })),
          ]
        : prompt;
    const body = {
      model: effectiveModel,
      messages: [{ role: "user", content: userContent }],
      temperature,
      max_tokens: numPredict,
      response_format: { type: "json_object" },
      ...(normBackend === "llama_cpp" && adapter ? { lora: [{ id: 0, scale: 1.0, path: adapter }] } : {}),
    };
    const res = await fetch(`${baseUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - t0;
    if (!res.ok) {
      return {
        reachable: false,
        backend: normBackend,
        endpoint: baseUrl,
        model: effectiveModel,
        adapter,
        latencyMs,
        parsed: null,
        error: `${normBackend} HTTP ${res.status}`,
      };
    }
    const data = await res.json();
    const rawContent = data?.choices?.[0]?.message?.content ?? data?.content ?? "";
    const parsed = parseJsonLoose(rawContent);
    return {
      reachable: true,
      backend: normBackend,
      endpoint: baseUrl,
      model: effectiveModel,
      adapter,
      latencyMs,
      parsed,
      error: parsed ? null : "Unparseable local VLM JSON",
    };
  } catch (err) {
    return {
      reachable: false,
      backend: normBackend,
      endpoint: baseUrl,
      model,
      adapter,
      latencyMs: Date.now() - t0,
      parsed: null,
      error:
        err?.name === "TimeoutError"
          ? `Local ${normBackend} timed out`
          : `Local ${normBackend} offline (deterministic policy active)`,
    };
  }
}

export async function queryLocalVlmFit(obj, standingOrder, { timeoutMs = 4000 } = {}) {
  const cfg = resolveLocalVlmConfig(standingOrder);
  const prompt = [
    'You are a concise robotics standing-order classifier. Reply ONLY valid JSON: {"allow": true|false, "hazard_tags": [], "reason": "short reason"}.',
    `Standing order: ${standingOrder?.goal || "Tidy small fitting objects into box."}`,
    `Candidate object: label=${obj.label}, size_mm=${JSON.stringify(obj.sizeMm)}, container=${standingOrder?.targetContainer?.label || "open_box"}.`,
    "Reject hands, fragile items, liquids, electronics, tools, or anything unsafe.",
  ].join("\n");
  const res = await callLocalVlmJson({
    backend: cfg.backend,
    endpoint: cfg.endpoint,
    model: cfg.model,
    adapter: cfg.adapter,
    prompt,
    temperature: 0,
    numPredict: 96,
    timeoutMs,
  });
  if (res.parsed && typeof res.parsed.allow === "boolean") {
    const hazardTags = Array.isArray(res.parsed.hazard_tags)
      ? res.parsed.hazard_tags.map((t) => String(t || "").trim().toLowerCase()).filter(Boolean)
      : [];
    return {
      reachable: true,
      used: true,
      backend: res.backend,
      endpoint: res.endpoint,
      model: res.model,
      adapter: cfg.adapter,
      latencyMs: res.latencyMs,
      allow: res.parsed.allow,
      hazardTags,
      reason: String(res.parsed.reason || "Local VLM decision").slice(0, 140),
    };
  }
  return {
    reachable: res.reachable,
    used: false,
    backend: res.backend,
    endpoint: res.endpoint,
    model: res.model,
    adapter: cfg.adapter,
    latencyMs: res.latencyMs,
    allow: null,
    hazardTags: [],
    reason: res.error === "Unparseable local VLM JSON" ? "Unparseable local VLM JSON; fell back to deterministic policy" : res.error,
  };
}

export const queryLocalOllamaVlmFit = queryLocalVlmFit;

export async function queryLocalVlmScene({ imageBase64, standingOrder, timeoutMs = 15000, source = "local_vlm" } = {}) {
  const cfg = resolveLocalVlmConfig(standingOrder);
  if (!imageBase64 || typeof imageBase64 !== "string") {
    return {
      reachable: false,
      used: false,
      backend: cfg.backend,
      endpoint: cfg.endpoint,
      model: cfg.model,
      adapter: cfg.adapter,
      latencyMs: 0,
      handPresent: false,
      objects: [],
      summary: "",
      reason: "No live camera frame available",
    };
  }
  const cleanB64 = imageBase64.replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, "").trim();
  const boxDims = standingOrder?.targetContainer?.interiorMm || [120, 80, 60];
  const prompt = [
    "Inspect this robot bench camera image. Ignore the white 3D-printed robot arm, its black servo motors, cables, and aluminum rails.",
    `Target container: "${standingOrder?.targetContainer?.label || "open_box"}" (interior ${boxDims.join("x")} mm).`,
    "Reply ONLY valid JSON matching:",
    '{"hand_present":false,"summary":"short scene summary","objects":[{"label":"red_lego_brick","role":"object","size_mm":[16,32,10],"x":0.5,"y":0.5,"fits_box":true,"reason":"small brick"}]}',
    'Rules: role must be "object", "target" (for boxes/bins), or "intrusion" (human hand/person). x and y are normalized 0..1 image coordinates (x right, y down). Only list real tabletop items, not the robot arm itself.',
  ].join("\n");
  const res = await callLocalVlmJson({
    backend: cfg.backend,
    endpoint: cfg.endpoint,
    model: cfg.model,
    adapter: cfg.adapter,
    prompt,
    images: [cleanB64],
    temperature: 0.1,
    numPredict: 360,
    timeoutMs,
    think: false,
  });
  if (!res.parsed || typeof res.parsed !== "object") {
    return {
      reachable: res.reachable,
      used: false,
      backend: res.backend,
      endpoint: res.endpoint,
      model: res.model,
      adapter: cfg.adapter,
      latencyMs: res.latencyMs,
      handPresent: false,
      objects: [],
      summary: "",
      reason: res.error || `Local ${cfg.backend} vision unavailable`,
    };
  }
  const objs = (Array.isArray(res.parsed.objects) ? res.parsed.objects : [])
    .filter((o) => o && typeof o === "object" && o.label)
    .slice(0, 8)
    .map((o, idx) => ({
      id: `vlm-${String(o.label).toLowerCase().replace(/[^a-z0-9]+/g, "_").slice(0, 20)}-${idx + 1}`,
      label: String(o.label).slice(0, 48),
      role: ["object", "target", "intrusion"].includes(String(o.role || "").toLowerCase()) ? String(o.role).toLowerCase() : "object",
      source,
      x: Number.isFinite(Number(o.x)) ? clamp(Number(o.x), 0.02, 0.98) : 0.5,
      y: Number.isFinite(Number(o.y)) ? clamp(Number(o.y), 0.02, 0.98) : 0.5,
      sizeMm:
        Array.isArray(o.size_mm) && o.size_mm.length === 3 && o.size_mm.every((n) => Number.isFinite(Number(n)) && Number(n) > 0)
          ? o.size_mm.map((n) => round1(Number(n)))
          : undefined,
      note: o.reason ? String(o.reason).slice(0, 120) : "",
    }));
  return {
    reachable: true,
    used: true,
    backend: res.backend,
    endpoint: res.endpoint,
    model: res.model,
    adapter: cfg.adapter,
    latencyMs: res.latencyMs,
    handPresent: Boolean(res.parsed.hand_present),
    objects: objs,
    summary: String(res.parsed.summary || "").slice(0, 180),
    reason: `Local VLM [${res.backend}] ${res.model} (${res.latencyMs}ms): ${objs.length} object(s)`,
  };
}

export const queryLocalOllamaVlmScene = queryLocalVlmScene;

export function distancePointToSegment3D(p, a, b) {
  const vx = b[0] - a[0], vy = b[1] - a[1], vz = b[2] - a[2];
  const wx = p[0] - a[0], wy = p[1] - a[1], wz = p[2] - a[2];
  const c1 = vx * wx + vy * wy + vz * wz;
  if (c1 <= 0) return distance3(p, a);
  const c2 = vx * vx + vy * vy + vz * vz;
  if (c2 <= c1) return distance3(p, b);
  const t = c1 / c2;
  return Math.hypot(p[0] - (a[0] + t * vx), p[1] - (a[1] + t * vy), p[2] - (a[2] + t * vz));
}

export function checkSelfArmOcclusion(xyz_m, armLinks3D, radiusM = 0.055) {
  if (!Array.isArray(xyz_m) || xyz_m.length !== 3 || !armLinks3D) {
    return { occluded: false, minDistMm: null, nearestLink: null };
  }
  const j = armLinks3D.joints || armLinks3D;
  const pts = [
    ["base", j.base],
    ["shoulder", j.shoulder],
    ["elbow", j.elbow],
    ["wrist", j.wrist],
    ["tcp", j.tcp],
  ].filter(([, pt]) => Array.isArray(pt) && pt.length === 3);
  if (pts.length < 2) return { occluded: false, minDistMm: null, nearestLink: null };

  let bestDist = Infinity;
  let bestLink = null;
  for (let i = 0; i < pts.length - 1; i += 1) {
    const d = distancePointToSegment3D(xyz_m, pts[i][1], pts[i + 1][1]);
    if (d < bestDist) {
      bestDist = d;
      bestLink = `${pts[i][0]}-${pts[i + 1][0]}`;
    }
  }
  return { occluded: bestDist <= radiusM, minDistMm: round1(bestDist * 1000), nearestLink: bestLink };
}

function defaultSafeZ(workspace) {
  const wsMinZ = Number((workspace?.min_m || workspace?.min || [0, 0, 0])[2]);
  const wsMaxZ = Number((workspace?.max_m || workspace?.max || [0, 0, 0.35])[2]);
  return round4(clamp(wsMinZ < -0.02 ? Math.max(wsMinZ + 0.08, -0.1) : Math.max(wsMinZ + 0.06, 0.06), wsMinZ + 0.04, wsMaxZ - 0.08));
}

function isPointClearOfKeepOuts(pt, keepOuts = [], marginM = 0.02) {
  for (const ko of keepOuts || []) {
    const min = ko?.min_m || ko?.min;
    const max = ko?.max_m || ko?.max;
    if (!Array.isArray(min) || !Array.isArray(max) || min.length !== 3 || max.length !== 3) continue;
    if (
      pt[0] >= Number(min[0]) - marginM && pt[0] <= Number(max[0]) + marginM &&
      pt[1] >= Number(min[1]) - marginM && pt[1] <= Number(max[1]) + marginM &&
      pt[2] >= Number(min[2]) - marginM && pt[2] <= Number(max[2]) + marginM
    ) return false;
  }
  return true;
}

function pickSafeSpot(workspace, keepOuts = [], preferredCandidates = []) {
  const wsMin = workspace?.min_m || workspace?.min || [-0.25, -0.25, 0];
  const wsMax = workspace?.max_m || workspace?.max || [0.25, 0.25, 0.35];
  const minX = Number(wsMin[0]) + 0.05, maxX = Number(wsMax[0]) - 0.05;
  const minY = Number(wsMin[1]) + 0.05, maxY = Number(wsMax[1]) - 0.05;
  const safeZ = defaultSafeZ(workspace);
  const candidates = [
    ...preferredCandidates,
    [0.10, -0.12, safeZ],
    [-0.08, -0.12, safeZ],
    [0.14, 0.02, safeZ],
    [(minX + maxX) * 0.5, (minY + maxY) * 0.5, safeZ],
  ].map((p) => [
    round4(clamp(Number(p[0]), minX, maxX)),
    round4(clamp(Number(p[1]), minY, maxY)),
    round4(clamp(Number(p[2]), Number(wsMin[2]) + 0.04, Number(wsMax[2]) - 0.08)),
  ]);
  return candidates.find((pt) => isPointClearOfKeepOuts(pt, keepOuts, 0.025)) || candidates[candidates.length - 1];
}

export function buildSimulatedScenarioObjects(scenario, workspace, keepOuts = []) {
  const safeZ = defaultSafeZ(workspace);
  const [pickX, pickY, tableZ] = pickSafeSpot(workspace, keepOuts, [
    [0.08, -0.12, safeZ],
    [0.14, -0.08, safeZ],
    [0.02, -0.10, safeZ],
  ]);
  const updatedAt = new Date().toISOString();
  const base = { role: "object", source: "sim_drop", settledS: 2.4, updatedAt };

  switch (String(scenario || "").toLowerCase()) {
    case "fitting_brick":
      return [{ ...base, id: "sim-red-brick", label: "red_lego_brick", xyz_m: [pickX, pickY, tableZ], sizeMm: [16, 32, 10] }];
    case "oversized_box":
      return [{ ...base, id: "sim-big-carton", label: "oversized_carton", xyz_m: [pickX, round4(pickY + 0.04), round4(tableZ + 0.02)], sizeMm: [34, 155, 72] }];
    case "blocked_mug":
      return [{ ...base, id: "sim-coffee-mug", label: "coffee_mug", xyz_m: [pickX, round4(pickY - 0.04), round4(tableZ + 0.02)], sizeMm: [34, 34, 52] }];
    case "hand_intrusion":
      return [{ ...base, id: "sim-human-hand", label: "human_hand", role: "intrusion", xyz_m: [pickX, 0.0, round4(tableZ + 0.06)], sizeMm: [90, 170, 40], settledS: 0.2 }];
    default:
      return [];
  }
}

function normalizeObservedObject(raw, idx, workspace) {
  const wsMin = workspace?.min_m || [-0.2, -0.34, 0];
  const wsMax = workspace?.max_m || [0.34, 0.34, 0.25];
  const defaultZ = round4(Math.max(Number(wsMin[2]) + 0.025, Math.min(0, Number(wsMin[2] ?? 0)) + 0.025));

  let xyz;
  if (Array.isArray(raw.xyz_m) && raw.xyz_m.length === 3 && raw.xyz_m.every((n) => Number.isFinite(Number(n)))) {
    xyz = raw.xyz_m.map((n) => round4(Number(n)));
  } else if (Number.isFinite(Number(raw.x)) && Number.isFinite(Number(raw.y))) {
    const nx = clamp(Number(raw.x) + Number(raw.w || 0) * 0.5, 0.08, 0.92);
    const ny = clamp(Number(raw.y) + Number(raw.h || 0) * 0.5, 0.08, 0.92);
    const spanX = Math.max(0.08, Number(wsMax[0]) - Number(wsMin[0]));
    const spanY = Math.max(0.08, Number(wsMax[1]) - Number(wsMin[1]));
    xyz = [
      round4(clamp(Number(wsMin[0]) + spanX * (0.28 + 0.54 * (1 - ny)), Number(wsMin[0]) + 0.03, Number(wsMax[0]) - 0.03)),
      round4(clamp(Number(wsMin[1]) + spanY * (0.18 + 0.64 * (1 - nx)), Number(wsMin[1]) + 0.03, Number(wsMax[1]) - 0.03)),
      defaultZ,
    ];
  } else {
    xyz = [round4(clamp(0.18, Number(wsMin[0]) + 0.05, Number(wsMax[0]) - 0.05)), 0, defaultZ];
  }

  let sizeMm;
  if (Array.isArray(raw.sizeMm) && raw.sizeMm.length === 3 && raw.sizeMm.every((n) => Number.isFinite(Number(n)) && Number(n) > 0)) {
    sizeMm = raw.sizeMm.map((n) => round1(Number(n)));
  } else {
    const sizeM = Array.isArray(raw.size_m) && raw.size_m.length >= 2 ? raw.size_m : Array.isArray(raw.depth?.size_m) && raw.depth.size_m.length >= 2 ? raw.depth.size_m : null;
    if (sizeM && sizeM.slice(0, 2).every((n) => Number.isFinite(Number(n)) && Number(n) > 0)) {
      const sx = Math.max(8, Number(sizeM[0]) * 1000);
      const sy = Math.max(8, Number(sizeM[1]) * 1000);
      const sz = sizeM[2] && Number.isFinite(Number(sizeM[2])) && Number(sizeM[2]) > 0 ? Math.max(8, Number(sizeM[2]) * 1000) : Math.min(sx, sy, 35);
      sizeMm = [round1(sx), round1(sy), round1(sz)];
    } else {
      sizeMm = /lego|brick|block|cube/i.test(String(raw.label || "")) ? [16, 32, 10] : [28, 36, 20];
    }
  }

  const rawValidPct = raw.validPct ?? raw.valid_pct ?? raw.depth?.valid_pct;
  const rawValidRatio = raw.validRatio ?? raw.valid_ratio ?? raw.depth?.valid_ratio;
  const validPct =
    rawValidPct !== null && rawValidPct !== undefined && Number.isFinite(Number(rawValidPct))
      ? round1(Number(rawValidPct))
      : rawValidRatio !== null && rawValidRatio !== undefined && Number.isFinite(Number(rawValidRatio))
        ? round1(Number(rawValidRatio) <= 1 ? Number(rawValidRatio) * 100 : Number(rawValidRatio))
        : null;

  return {
    id: String(raw.id || `obj-${idx + 1}-${sha256Hex(String(raw.label || "obj") + idx).slice(0, 6)}`),
    label: String(raw.label || raw.name || `object_${idx + 1}`),
    role: String(raw.role || "object"),
    note: raw.note ? String(raw.note) : "",
    source: String(raw.source || "observation"),
    sourceTag: raw.sourceTag || null,
    zone: raw.zone ? String(raw.zone).toLowerCase() : "bench",
    medianM: Number.isFinite(Number(raw.median_m)) ? round4(Number(raw.median_m)) : null,
    validPct,
    confidence: Number.isFinite(Number(raw.confidence)) ? round4(Number(raw.confidence)) : null,
    xyz_m: xyz,
    sizeMm,
    settledS: Number.isFinite(Number(raw.settledS)) ? Number(raw.settledS) : null,
    updatedAt: raw.updatedAt || new Date().toISOString(),
  };
}

function makeDecision(obj, tsUtc, overrides) {
  return {
    objectId: obj.id,
    label: obj.label,
    source: obj.source,
    sourceTag: obj.sourceTag || null,
    sizeMm: obj.sizeMm,
    xyz_m: obj.xyz_m,
    verdict: "SKIP",
    actionTier: "NONE",
    reason: "",
    fit: null,
    gateApproved: false,
    planHash: null,
    tsUtc,
    ...overrides,
  };
}

export async function runWatchSpaceTick({
  workspaceDir,
  cellState,
  sceneMarks = [],
  liveDetections = [],
  observedObjects = null,
  liveFrameBase64 = null,
  liveFrameSource = null,
  liveMode = false,
  iphoneParticipant = null,
  activeParticipants = null,
} = {}) {
  const presetId = cellState?.preset || "so-arm101";
  const workspace = cellState?.envelope?.workspace || cellState?.workspace || { min_m: [-0.25, -0.25, 0], max_m: [0.25, 0.25, 0.35] };
  const keepOuts = cellState?.envelope?.keepOuts || cellState?.keepOuts || [];
  const wsState = readWatchSpaceState(workspaceDir, presetId);
  const so = wsState.standingOrder;
  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();

  let armLinks3D = cellState?.kinematics?.armLinks3D || null;
  if (!armLinks3D && Array.isArray(cellState?.joints) && cellState.joints.length > 0) {
    try {
      armLinks3D = computeArmLinks3D(presetId, cellState.joints, cellState.gripperPct ?? 50);
    } catch {
      armLinks3D = null;
    }
  }

  const resolvedIphone = iphoneParticipant || cellState?.iphoneParticipant || wsState.iphoneParticipant || null;
  const iphoneLive = Boolean(resolvedIphone?.connected);
  const iphoneTag = iphoneLive ? (resolvedIphone.sourceTag || (resolvedIphone.hasLidar ? "[LiDAR]" : "[iPHONE]")) : null;

  const memPack = loadCellMemory(workspaceDir, { autoCreate: false });
  const memVlmCfg = memPack?.cascade_policy?.t2_local_vlm || null;
  const effectiveSo = {
    ...so,
    localVlmBackend: so.localVlmBackend || memVlmCfg?.backend || "ollama",
    localVlmEndpoint: so.localVlmEndpoint || memVlmCfg?.endpoint || DEFAULT_T2_ENDPOINTS[so.localVlmBackend || "ollama"],
    localVlmModel: so.localVlmModel || memVlmCfg?.model || DEFAULT_T2_MODEL,
    localVlmAdapter: so.localVlmAdapter ?? memVlmCfg?.adapter ?? null,
    t1ConfidenceThreshold: so.t1ConfidenceThreshold ?? memPack?.cascade_policy?.t1_confidence_threshold ?? 0.82,
  };
  const vlmCfg = resolveLocalVlmConfig(effectiveSo);
  let lastVlmStatus = {
    ...wsState.localVlmStatus,
    enabled: Boolean(effectiveSo.useLocalVlm),
    backend: vlmCfg.backend,
    endpoint: vlmCfg.endpoint,
    model: vlmCfg.model,
    adapter: vlmCfg.adapter,
  };
  let vlmSceneResult = null;
  if (effectiveSo.useLocalVlm && liveFrameBase64) {
    const vlmSource = liveFrameSource === "side" && iphoneLive ? (resolvedIphone.hasLidar ? "iphone_lidar" : "iphone_rgb") : "local_vlm";
    vlmSceneResult = await queryLocalVlmScene({ imageBase64: liveFrameBase64, standingOrder: effectiveSo, source: vlmSource });
    if (vlmSceneResult.used) {
      recordCascadeLatency(workspaceDir, { tier: "T2", latencyMs: vlmSceneResult.latencyMs });
    }
    lastVlmStatus = {
      enabled: true,
      reachable: vlmSceneResult.reachable,
      backend: vlmSceneResult.backend,
      endpoint: vlmSceneResult.endpoint,
      model: vlmSceneResult.model,
      adapter: vlmSceneResult.adapter,
      lastLatencyMs: vlmSceneResult.latencyMs,
      summary: vlmSceneResult.summary || "",
      objectCount: vlmSceneResult.objects.length,
      note: vlmSceneResult.reason,
    };
  }

  const vlmTarget = vlmSceneResult?.used ? vlmSceneResult.objects.find((o) => o.role === "target") : null;
  const targetMark = (sceneMarks || []).find((m) => m && String(m.role || "").toLowerCase() === "target") || vlmTarget;
  if (targetMark) {
    so.targetContainer = {
      ...so.targetContainer,
      label: targetMark.label || so.targetContainer.label,
      xyz_m: normalizeObservedObject(targetMark, 0, workspace).xyz_m,
    };
  }
  const containerXyz =
    Array.isArray(so.targetContainer.xyz_m) && so.targetContainer.xyz_m.length === 3
      ? so.targetContainer.xyz_m
      : pickSafeSpot(workspace, keepOuts, [
          [-0.08, -0.10, defaultSafeZ(workspace)],
          [0.14, 0.04, defaultSafeZ(workspace)],
          [-0.10, 0.10, defaultSafeZ(workspace)],
        ]);
  so.targetContainer = { ...so.targetContainer, xyz_m: containerXyz };

  // Strict SIM vs LIVE isolation
  const rawPool = [];
  let lastSource = "empty";
  if (Array.isArray(observedObjects) && observedObjects.length > 0) {
    rawPool.push(...observedObjects);
    lastSource = String(observedObjects[0]?.source || "observation");
  } else if (!liveMode) {
    if (Array.isArray(wsState.simulatedObjects) && wsState.simulatedObjects.length > 0) {
      rawPool.push(...wsState.simulatedObjects);
      lastSource = "sim_drop";
    }
  } else {
    if (vlmSceneResult?.used) {
      const fromSide = liveFrameSource === "side" && iphoneLive;
      const srcTag = fromSide ? iphoneTag : null;
      lastSource = fromSide ? (resolvedIphone.hasLidar ? "iphone_lidar" : "iphone_rgb") : "local_vlm";
      if (vlmSceneResult.handPresent) {
        rawPool.push({
          id: "vlm-human-hand",
          label: "human_hand",
          role: "intrusion",
          source: lastSource,
          sourceTag: srcTag,
          x: 0.5,
          y: 0.5,
          settledS: 0.2,
          note: vlmSceneResult.summary || "Human hand detected by local VLM",
        });
      }
      for (const vo of vlmSceneResult.objects) {
        if (vo.role !== "target") rawPool.push({ ...vo, sourceTag: srcTag, settledS: so.settleTimeS });
      }
    } else if (Array.isArray(liveDetections) && liveDetections.length > 0) {
      lastSource = "oakd_detect";
      for (const d of liveDetections) {
        if (!d || typeof d !== "object") continue;
        rawPool.push({
          id: d.id || `oakd-${d.label || "obj"}-${Math.round((d.x || 0) * 100)}`,
          label: d.label || d.class || "detected_object",
          role: "object",
          source: "oakd_detect",
          sourceTag: "[OAK-D]",
          zone: d.zone || "bench",
          median_m: d.median_m,
          confidence: d.confidence,
          x: d.x ?? (Array.isArray(d.bbox) ? d.bbox[0] : undefined),
          y: d.y ?? (Array.isArray(d.bbox) ? d.bbox[1] : undefined),
          w: d.w ?? (Array.isArray(d.bbox) ? d.bbox[2] : undefined),
          h: d.h ?? (Array.isArray(d.bbox) ? d.bbox[3] : undefined),
          size_m: d.size_m,
          xyz_m: d.robot_xyz_m,
        });
      }
    }
    for (const mk of sceneMarks || []) {
      if (!mk || String(mk.role || "").toLowerCase() === "target") continue;
      const mkSrcTag = mk.depth?.source === "iphone-lidar" ? "[LiDAR]" : mk.sourceTag || null;
      rawPool.push({ ...mk, source: mk.source || "scene_mark", sourceTag: mkSrcTag });
      if (lastSource === "empty") lastSource = "scene_mark";
    }
    if (lastSource === "empty" && iphoneLive) {
      lastSource = resolvedIphone.hasLidar ? "iphone_lidar" : "iphone_rgb";
    }
  }

  const participants = Array.isArray(activeParticipants) ? [...activeParticipants] : [];
  if (liveDetections.length > 0 && !participants.includes("[OAK-D]")) participants.push("[OAK-D]");
  if (iphoneTag && !participants.includes(iphoneTag)) participants.push(iphoneTag);

  // Nearest-neighbor 3D object track reconciliation
  const prevTracks = Array.isArray(wsState.trackedObjects) ? wsState.trackedObjects : [];
  const prevById = new Map(prevTracks.map((o) => [o.id, o]));
  const matchedPrevIds = new Set();
  let sceneChanged = rawPool.length !== prevTracks.length;
  const nextTracked = [];

  for (let i = 0; i < rawPool.length; i += 1) {
    const norm = normalizeObservedObject(rawPool[i], i, workspace);
    let prev = null;
    if (norm.source === "sim_drop" || norm.source === "scene_mark") {
      prev = prevById.get(norm.id) || null;
    } else {
      let bestDist = 0.045;
      for (const candidate of prevTracks) {
        if (matchedPrevIds.has(candidate.id) || candidate.source !== norm.source) continue;
        const d = distance3(norm.xyz_m, candidate.xyz_m);
        if (d <= bestDist) {
          bestDist = d;
          prev = candidate;
        }
      }
      norm.id = prev
        ? prev.id
        : `trk-${sha256Hex(`${norm.source}:${norm.label}:${Math.round(norm.xyz_m[0] * 100)}:${Math.round(norm.xyz_m[1] * 100)}:${i}`).slice(0, 8)}`;
    }
    if (prev) matchedPrevIds.add(prev.id);

    const movedM = prev ? distance3(norm.xyz_m, prev.xyz_m) : 0;
    if (!prev || movedM > 0.015) sceneChanged = true;
    let settledS = norm.settledS;
    if (settledS === null) {
      if (prev) {
        const dtS = Math.max(0.05, (nowMs - Date.parse(prev.updatedAt || nowIso)) / 1000);
        settledS = movedM > 0.015 ? 0 : round1((Number(prev.settledS) || 0) + dtS);
      } else {
        settledS = ["scene_mark", "operator", "model", "local_vlm", "iphone_lidar", "iphone_rgb"].includes(norm.source) ? so.settleTimeS : 0.4;
      }
    }
    nextTracked.push({
      ...norm,
      settledS: round1(settledS),
      movedMm: round1(movedM * 1000),
      alreadyInBox: norm.role === "object" && Math.hypot(norm.xyz_m[0] - containerXyz[0], norm.xyz_m[1] - containerXyz[1]) < 0.04,
      updatedAt: nowIso,
    });
  }

  if (sceneChanged) wsState.sceneRevision = (Number(wsState.sceneRevision) || 0) + 1;

  const swHold = Boolean(cellState?.estop?.softwareHold);
  const trustLevel = cellState?.trust?.level || "L0_OBSERVE";
  const charterSigned = cellState?.charter?.signed !== false;
  const servoLoadPct = Number.isFinite(Number(cellState?.servoTelemetry?.maxLoadPct))
    ? Number(cellState.servoTelemetry.maxLoadPct)
    : null;
  const armLoadGuard = checkCompliantLoadGuard(cellState?.servoTelemetry);
  const standDriftTripped = Boolean(
    iphoneLive &&
      (resolvedIphone.standStable === false ||
        (Number.isFinite(Number(resolvedIphone.standMovedMm)) && Number(resolvedIphone.standMovedMm) > DEFAULT_STAND_DRIFT_LIMIT_MM)),
  );
  const memSummaryBefore = getCellMemorySummary(workspaceDir);
  let handIntrusion = false;
  let handIntrusionDetail = null;
  let selfArmOccludedCount = 0;
  let lowDepthCoverageCount = 0;
  const decisions = [];
  let bestPlan = null;
  let lastTickTier = null;
  let lastTickLatencyMs = null;
  let ratchetedThisTick = 0;

  for (const obj of nextTracked) {
    const objStartNs = process.hrtime.bigint();
    const objElapsedMs = () => round3(Number(process.hrtime.bigint() - objStartNs) / 1e6);

    if (obj.source === "oakd_detect" && (obj.zone === "far" || (obj.medianM !== null && obj.medianM > 0.78))) {
      const ms = objElapsedMs();
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "SKIP_OUT_OF_BENCH_ZONE",
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: `Outside bench zone (zone=${obj.zone}${obj.medianM ? `, depth=${obj.medianM}m` : ""}); ignored.`,
      }));
      continue;
    }

    if (obj.source === "oakd_detect" && armLinks3D) {
      const occ = checkSelfArmOcclusion(obj.xyz_m, armLinks3D, 0.055);
      if (occ.occluded) {
        selfArmOccludedCount += 1;
        const ms = objElapsedMs();
        decisions.push(makeDecision(obj, nowIso, {
          verdict: "SKIP_SELF_ARM_OCCLUSION",
          tierUsed: "T0_GATE",
          latencyMs: ms,
          reason: `Overlaps robot's own ${occ.nearestLink} link (${occ.minDistMm} mm); filtered as self-occlusion.`,
        }));
        continue;
      }
    }
    if (obj.source === "oakd_detect" && obj.validPct !== null && Number.isFinite(Number(obj.validPct)) && Number(obj.validPct) < 30) {
      lowDepthCoverageCount += 1;
    }

    // Tier 0: Deterministic semantic policy & human hand intrusion check (monotonic: NEVER overridden)
    const sem = evaluateSemanticPolicy(obj, so);
    if (sem.intrusion) {
      handIntrusion = true;
      handIntrusionDetail = sem.reason;
      const ms = objElapsedMs();
      recordCascadeLatency(workspaceDir, { tier: "T0", latencyMs: ms });
      lastTickTier = "T0_GATE";
      lastTickLatencyMs = ms;
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "HOLD_HAND_INTRUSION",
        actionTier: "BLOCKED",
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: sem.reason,
      }));
      continue;
    }
    if (obj.alreadyInBox) {
      const ms = objElapsedMs();
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "SKIP_ALREADY_IN_BOX",
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: `Already inside '${so.targetContainer.label}'.`,
      }));
      continue;
    }
    if (!sem.allowed) {
      const ms = objElapsedMs();
      recordCascadeLatency(workspaceDir, { tier: "T0", latencyMs: ms });
      lastTickTier = "T0_GATE";
      lastTickLatencyMs = ms;
      decisions.push(makeDecision(obj, nowIso, {
        verdict: sem.code,
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: sem.reason,
      }));
      continue;
    }

    const fit = evaluateGeometricFit(obj.sizeMm, so.targetContainer.interiorMm, so.gripperMaxWidthMm, so.targetContainer.clearanceMarginMm);
    if (!fit.fits) {
      const ms = objElapsedMs();
      recordCascadeLatency(workspaceDir, { tier: "T0", latencyMs: ms });
      lastTickTier = "T0_GATE";
      lastTickLatencyMs = ms;
      decisions.push(makeDecision(obj, nowIso, {
        verdict: fit.code,
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: fit.reason,
        fit,
      }));
      continue;
    }
    if (obj.settledS < so.settleTimeS) {
      const ms = objElapsedMs();
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "WAIT_SETTLING",
        actionTier: "WAIT",
        tierUsed: "T0_GATE",
        latencyMs: ms,
        reason: `Fits container (${fit.reason}); waiting for object to settle (${obj.settledS}s / ${so.settleTimeS}s).`,
        fit,
      }));
      continue;
    }

    // Tier 1: Signed Cell Swap Memory recall (<10ms hit skips T2 local VLM!)
    let tierUsed = "T0_GATE";
    let cascadeLatencyMs = objElapsedMs();
    let cascadeConfidence = null;
    let graspPrior = null;
    let matchedMemoryEntry = null;
    let memoryEscalateL1 = false;
    let t3EscalationHint = null;
    let shouldAutoRatchetAllow = false;
    let ratchetSourceTier = null;
    let ratchetNote = "";
    let vlmNote = null;

    const memoryEnabled = effectiveSo.useCellMemory !== false && Boolean(memPack);
    if (memoryEnabled) {
      const t1 = recallEntry(
        workspaceDir,
        {
          label: obj.label,
          role: obj.role,
          sizeMm: obj.sizeMm,
          xyz_m: obj.xyz_m,
          note: obj.note,
          servoLoadPct,
        },
        { threshold: effectiveSo.t1ConfidenceThreshold, recordStats: true },
      );
      if (t1.hit && t1.matchedEntry) {
        tierUsed = "T1_MEMORY";
        cascadeLatencyMs = t1.latencyMs;
        cascadeConfidence = t1.confidence;
        graspPrior = t1.graspPrior || null;
        matchedMemoryEntry = t1.matchedEntry;
        lastTickTier = "T1_MEMORY";
        lastTickLatencyMs = t1.latencyMs;

        if (t1.policy === "veto_hazard") {
          decisions.push(makeDecision(obj, nowIso, {
            verdict: "SKIP_MEMORY_HAZARD_VETO",
            actionTier: "BLOCKED",
            tierUsed: "T1_MEMORY",
            latencyMs: t1.latencyMs,
            cascadeConfidence: t1.confidence,
            memoryEntryId: t1.matchedEntry.id,
            hazardTags: t1.hazardTags,
            reason: `T1 Swap Memory hazard veto (${t1.latencyMs}ms, conf ${Math.round(t1.confidence * 100)}%): '${t1.matchedEntry.label}' [${(t1.hazardTags || []).join(", ") || "hazard"}].`,
            fit,
          }));
          continue;
        }
        if (t1.policy === "escalate_l1") memoryEscalateL1 = true;
        vlmNote = `T1 Swap Memory hit (${t1.latencyMs}ms, conf ${Math.round(t1.confidence * 100)}%, pack ${t1.packId}; T2 VLM skipped)`;
      }
    }

    // Tier 2: Opt-in loopback local VLM (ollama | vllm | llama_cpp) - ONLY called on T1 miss
    if (tierUsed !== "T1_MEMORY") {
      if (effectiveSo.useLocalVlm && !vlmSceneResult?.used) {
        const vlm = await queryLocalVlmFit(obj, effectiveSo);
        lastVlmStatus = {
          enabled: true,
          reachable: vlm.reachable,
          backend: vlm.backend,
          endpoint: vlm.endpoint,
          model: vlm.model,
          adapter: vlm.adapter,
          lastLatencyMs: vlm.latencyMs,
          note: vlm.reason,
        };
        if (vlm.used) {
          tierUsed = "T2_LOCAL_VLM";
          cascadeLatencyMs = vlm.latencyMs;
          cascadeConfidence = 0.9;
          recordCascadeLatency(workspaceDir, { tier: "T2", latencyMs: vlm.latencyMs });
          lastTickTier = "T2_LOCAL_VLM";
          lastTickLatencyMs = vlm.latencyMs;

          if (vlm.allow === false) {
            let ratcheted = false;
            if (effectiveSo.autoRatchetMemory !== false) {
              try {
                rememberEntry(workspaceDir, {
                  label: obj.label,
                  role: "hazard",
                  policy: "veto_hazard",
                  hazardTags: vlm.hazardTags.length > 0 ? vlm.hazardTags : ["vlm_veto"],
                  sizeMm: obj.sizeMm,
                  xyz_m: obj.xyz_m,
                  note: vlm.reason,
                  sourceTier: "T2_LOCAL_VLM",
                  confidence: 0.92,
                });
                ratcheted = true;
                ratchetedThisTick += 1;
              } catch {
                // non-fatal
              }
            }
            decisions.push(makeDecision(obj, nowIso, {
              verdict: "SKIP_LOCAL_VLM_REJECTED",
              actionTier: "BLOCKED",
              tierUsed: "T2_LOCAL_VLM",
              latencyMs: vlm.latencyMs,
              ratcheted,
              reason: `T2 Local VLM [${vlm.backend}] (${vlm.model}, ${vlm.latencyMs}ms): ${vlm.reason}${ratcheted ? " (ratcheted into T1 memory)" : ""}`,
              fit,
            }));
            continue;
          }
          vlmNote = `T2 Local VLM [${vlm.backend}] (${vlm.model}${vlm.adapter ? ` + ${vlm.adapter}` : ""}, ${vlm.latencyMs}ms): ${vlm.reason}`;
          shouldAutoRatchetAllow = effectiveSo.autoRatchetMemory !== false;
          ratchetSourceTier = "T2_LOCAL_VLM";
          ratchetNote = vlm.reason;
        }
      } else if (vlmSceneResult?.used) {
        tierUsed = "T2_LOCAL_VLM";
        cascadeLatencyMs = vlmSceneResult.latencyMs;
        cascadeConfidence = 0.88;
        lastTickTier = "T2_LOCAL_VLM";
        lastTickLatencyMs = vlmSceneResult.latencyMs;
        vlmNote = `T2 Local VLM [${vlmSceneResult.backend}] (${vlmSceneResult.model}, ${vlmSceneResult.latencyMs}ms): ${obj.note || "scene detection"}`;
        shouldAutoRatchetAllow = effectiveSo.autoRatchetMemory !== false;
        ratchetSourceTier = "T2_LOCAL_VLM";
        ratchetNote = obj.note || "Verified T2 scene detection";
      }

      // Tier 3: Frontier escalation hint when neither T1 nor T2 resolved the novel object
      if (tierUsed === "T0_GATE") {
        if (obj.source === "frontier" || obj.source === "t3_frontier") {
          tierUsed = "T3_FRONTIER";
          cascadeLatencyMs = objElapsedMs();
          cascadeConfidence = obj.confidence ?? 0.95;
          recordCascadeLatency(workspaceDir, { tier: "T3", latencyMs: cascadeLatencyMs });
          lastTickTier = "T3_FRONTIER";
          lastTickLatencyMs = cascadeLatencyMs;
          shouldAutoRatchetAllow = effectiveSo.autoRatchetMemory !== false;
          ratchetSourceTier = "T3_FRONTIER";
          ratchetNote = obj.note || "Verified T3 frontier detection";
        } else {
          cascadeLatencyMs = objElapsedMs();
          recordCascadeLatency(workspaceDir, { tier: "T0", latencyMs: cascadeLatencyMs });
          lastTickTier = "T0_GATE";
          lastTickLatencyMs = cascadeLatencyMs;
          if (effectiveSo.t3EscalationEnabled !== false && !matchedMemoryEntry) {
            t3EscalationHint = `Novel object '${obj.label}' not in T1 Swap Memory; inspect once with T2/T3 and ratchet via cell_memory(action="remember") for <10ms future hits.`;
          }
        }
      }
    }

    // Tier 0 deterministic swept-path gate ALWAYS validates every step (memory/adapters NEVER widen bounds)
    // High-arch transit: lift clear of current spot and box rims before any horizontal sweep.
    const wsMinZ = Number(workspace.min_m?.[2] ?? 0);
    const wsMaxZ = Number(workspace.max_m?.[2] ?? 0.25);
    const startTcp = Array.isArray(cellState.tcp_m) && cellState.tcp_m.length === 3 ? cellState.tcp_m : [0.0, -0.12, 0.2];
    const hoverZ = round4(clamp(Math.max(obj.xyz_m[2], containerXyz[2], startTcp[2]) + 0.06, wsMinZ + 0.06, wsMaxZ - 0.025));
    const placeZ = round4(clamp(containerXyz[2] + 0.02, wsMinZ + 0.05, hoverZ));
    const graspGripperPct = Number.isFinite(Number(graspPrior?.gripper_pct)) ? clamp(Number(graspPrior.gripper_pct), 0, 100) : undefined;
    const steps = [];
    if (startTcp[2] < hoverZ - 0.025) {
      steps.push({
        label: "High-arch clear lift before transit",
        target_m: [round4(startTcp[0]), round4(startTcp[1]), hoverZ],
        velocity_mps: so.maxVelocityMps,
        force_n: so.maxForceN,
        gripper_open: true,
      });
    }
    steps.push(
      { label: `High-arch hover over ${obj.label}`, target_m: [obj.xyz_m[0], obj.xyz_m[1], hoverZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN, gripper_open: true },
      {
        label: `Compliant descend and grasp ${obj.label}`,
        target_m: [obj.xyz_m[0], obj.xyz_m[1], obj.xyz_m[2]],
        velocity_mps: round4(so.maxVelocityMps * 0.55),
        force_n: so.maxForceN,
        gripper_close: true,
        ...(graspGripperPct !== undefined ? { gripper_pct: graspGripperPct } : {}),
      },
      { label: `High-arch lift ${obj.label} clear of rim`, target_m: [obj.xyz_m[0], obj.xyz_m[1], hoverZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN },
      { label: `Glide high over ${so.targetContainer.label}`, target_m: [containerXyz[0], containerXyz[1], hoverZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN },
      { label: `Lower and release into ${so.targetContainer.label}`, target_m: [containerXyz[0], containerXyz[1], placeZ], velocity_mps: round4(so.maxVelocityMps * 0.65), force_n: so.maxForceN, gripper_open: true },
    );
    const evalRes = evaluateSweptPlan({
      goal: `Watch Space: pick ${obj.label} into ${so.targetContainer.label}`,
      steps,
      startTcp_m: cellState.tcp_m || [0.0, -0.12, 0.2],
      envelope: { workspace, keepOuts },
      limits: cellState.limits,
      trustLevel,
      signatureValid: charterSigned,
      softwareHold: swHold,
      mode: "preview",
      initialized: cellState?.initialized !== false,
      presetId,
    });

    // Auto-ratchet verified T2/T3 gate-approved detection into T1 Cell Swap Memory
    let ratcheted = false;
    if (evalRes.approved && shouldAutoRatchetAllow) {
      try {
        rememberEntry(workspaceDir, {
          label: obj.label,
          role: obj.role || "object",
          policy: "allow",
          sizeMm: obj.sizeMm,
          xyz_m: obj.xyz_m,
          note: ratchetNote || `Auto-ratcheted from ${ratchetSourceTier}`,
          sourceTier: ratchetSourceTier || tierUsed,
          confidence: cascadeConfidence ?? 0.9,
          receiptSha256: evalRes.planHash,
          graspPrior: {
            dx_m: 0,
            dy_m: 0,
            dz_m: 0,
            yaw_deg: 0,
            gripper_pct: graspGripperPct ?? 35,
            expected_load_pct: servoLoadPct,
            success_count: 1,
            failure_count: 0,
          },
        });
        ratcheted = true;
        ratchetedThisTick += 1;
      } catch {
        // non-fatal
      }
    }

    const leaseExpired = Boolean(so.leaseExpiresAt && Date.parse(so.leaseExpiresAt) < nowMs);
    const normTrust = normalizeTrustLevel(trustLevel) || trustLevel;
    const isTier3Trust = normTrust === "L3_FROZEN";
    const signedLeaseCheck =
      wsState.mode === "autonomous_l3" && isTier3Trust
        ? verifyAutonomyLease(workspaceDir, { requireTrustTier3: false, checkWatchdogs: false, nowMs })
        : null;
    const signedLeaseBlocked = Boolean(signedLeaseCheck && signedLeaseCheck.exists && !signedLeaseCheck.valid);

    let verdict = "SHADOW_WOULD_ACT";
    let actionTier = "L0_SHADOW";
    if (swHold) {
      verdict = "HOLD_SW_HOLD";
      actionTier = "BLOCKED";
    } else if (!evalRes.approved) {
      verdict = "GATE_DENY";
      actionTier = "BLOCKED";
    } else if (wsState.mode === "autonomous_l3" && standDriftTripped) {
      verdict = "HOLD_STAND_DRIFT";
      actionTier = "BLOCKED";
    } else if (wsState.mode === "autonomous_l3" && armLoadGuard.tripped) {
      verdict = "HOLD_SERVO_RESISTANCE";
      actionTier = "BLOCKED";
    } else if (wsState.mode === "autonomous_l3" && isTier3Trust && !leaseExpired && !signedLeaseBlocked && !memoryEscalateL1) {
      verdict = "AUTONOMOUS_ELIGIBLE";
      actionTier = "L3_STANDING_ORDER";
    } else if ((wsState.mode === "assist_l1" || memoryEscalateL1) && trustLevel !== "L0_OBSERVE") {
      verdict = "PROPOSE_READY";
      actionTier = "L1_ASSIST";
    }

    const detail = verdict === "HOLD_STAND_DRIFT"
      ? `Watchdog hold: iPhone LiDAR stand moved ${resolvedIphone.standMovedMm} mm (> ${DEFAULT_STAND_DRIFT_LIMIT_MM} mm); re-anchor before autonomous execution.`
      : verdict === "HOLD_SERVO_RESISTANCE"
        ? `Watchdog hold: ${armLoadGuard.reason}`
        : evalRes.approved
          ? `${fit.reason} Swept gate PASS (+${round1(evalRes.minMarginMm)} mm, ${steps.length} high-arch steps)${vlmNote ? `. ${vlmNote}` : ""}${ratcheted ? " [ratcheted->T1]" : ""}.`
          : `${fit.reason} Gate DENY (${(evalRes.denyCodes || []).join(", ") || evalRes.reason}).`;

    const curMemAfter = ratcheted ? getCellMemorySummary(workspaceDir) : memSummaryBefore;
    const cascadeProvenance = {
      tierUsed,
      latencyMs: cascadeLatencyMs,
      confidence: cascadeConfidence,
      packId: curMemAfter.activePackId,
      packSha256: curMemAfter.activePackSha256,
      adapterId: curMemAfter.activeAdapterId || vlmCfg.adapter || null,
      adapterSha256: curMemAfter.activeAdapterSha256 || null,
      backend: tierUsed === "T2_LOCAL_VLM" ? vlmCfg.backend : null,
      model: tierUsed === "T2_LOCAL_VLM" ? vlmCfg.model : null,
      matchedLabel: matchedMemoryEntry?.label || obj.label,
      gatedBy: "graft-core Envelope 0.2 (0 PL/SIL)",
    };

    decisions.push(
      makeDecision(obj, nowIso, {
        containerLabel: so.targetContainer.label,
        containerXyz_m: containerXyz,
        verdict,
        actionTier,
        tierUsed,
        latencyMs: cascadeLatencyMs,
        cascadeConfidence,
        memoryEntryId: matchedMemoryEntry?.id || null,
        graspPrior,
        ratcheted,
        t3EscalationHint,
        cascadeProvenance,
        reason: detail,
        fit,
        gateApproved: evalRes.approved,
        minMarginMm: round1(evalRes.minMarginMm),
        planHash: evalRes.planHash,
        steps,
      }),
    );

    if (evalRes.approved && actionTier !== "BLOCKED" && !bestPlan) {
      bestPlan = {
        planHash: evalRes.planHash,
        objectId: obj.id,
        label: obj.label,
        containerLabel: so.targetContainer.label,
        verdict,
        minMarginMm: round1(evalRes.minMarginMm),
        steps,
        goal: evalRes.goal,
        cascadeProvenance,
      };
    }
  }

  if (handIntrusion) {
    for (const d of decisions) {
      if (d.verdict === "SHADOW_WOULD_ACT" || d.verdict === "PROPOSE_READY" || d.verdict === "AUTONOMOUS_ELIGIBLE") {
        d.verdict = "HOLD_HAND_INTRUSION";
        d.actionTier = "BLOCKED";
        d.reason = `Paused: ${handIntrusionDetail}`;
      }
    }
    bestPlan = null;
  }

  const status = swHold
    ? "HOLD_SW_HOLD"
    : handIntrusion
      ? "HOLD_HAND_INTRUSION"
      : decisions.some((d) => d.verdict === "HOLD_STAND_DRIFT")
        ? "HOLD_STAND_DRIFT"
        : decisions.some((d) => d.verdict === "HOLD_SERVO_RESISTANCE")
          ? "HOLD_SERVO_RESISTANCE"
          : decisions.some((d) => d.verdict === "AUTONOMOUS_ELIGIBLE")
            ? "AUTONOMOUS_ELIGIBLE"
            : decisions.some((d) => d.verdict === "PROPOSE_READY")
              ? "PROPOSE_READY"
              : decisions.some((d) => d.verdict === "SHADOW_WOULD_ACT")
                ? "WOULD_ACT"
                : wsState.enabled
                  ? "WATCHING"
                  : "IDLE";

  if (handIntrusion || status === "HOLD_STAND_DRIFT" || status === "HOLD_SERVO_RESISTANCE" || status === "HOLD_SW_HOLD") {
    try {
      revokeAutonomyLease(workspaceDir, `watch_space:${status}`);
    } catch {
      // non-fatal
    }
  }

  const nextLog = [...(wsState.decisionLog || [])];
  for (const d of decisions) {
    const sig = `${d.objectId}:${d.verdict}:${wsState.sceneRevision}`;
    if (!nextLog.some((e) => e.sig === sig)) {
      nextLog.unshift({
        sig,
        tsUtc: nowIso,
        sceneRevision: wsState.sceneRevision,
        label: d.label,
        sourceTag: d.sourceTag || iphoneTag || null,
        verdict: d.verdict,
        tierUsed: d.tierUsed || null,
        latencyMs: d.latencyMs ?? null,
        reason: d.reason,
        planHash: d.planHash ? d.planHash.slice(0, 12) : null,
      });
    }
  }

  const finalMemSummary = getCellMemorySummary(workspaceDir);
  const finalStats = readCascadeStats(workspaceDir);
  const tierCounts = {
    T0_GATE: finalStats.counts.T0,
    T1_MEMORY: finalStats.counts.T1,
    T2_LOCAL_VLM: finalStats.counts.T2,
    T3_FRONTIER: finalStats.counts.T3,
  };
  const resolvedLastTier = lastTickTier || finalStats.last_tier || wsState.lastTierUsed || null;
  const resolvedLastLatencyMs = lastTickLatencyMs ?? finalMemSummary.lastLatencyMs ?? wsState.lastLatencyMs ?? null;
  const totalRatcheted = (Number(wsState.cascade?.ratchetedCount) || 0) + ratchetedThisTick;
  const cascadeTelemetry = {
    tierCounts,
    lastTierUsed: resolvedLastTier,
    lastLatencyMs: resolvedLastLatencyMs,
    t1HitRatePct: finalStats.t1_hit_rate_pct,
    activePackId: finalMemSummary.activePackId,
    activePackSha256: finalMemSummary.activePackSha256,
    activeAdapterId: finalMemSummary.activeAdapterId || vlmCfg.adapter || null,
    activeAdapterSha256: finalMemSummary.activeAdapterSha256 || null,
    t2Backend: vlmCfg.backend,
    t2Endpoint: vlmCfg.endpoint,
    t2Model: vlmCfg.model,
    t2Adapter: vlmCfg.adapter,
    autoRatchetMemory: effectiveSo.autoRatchetMemory !== false,
    ratchetedCount: totalRatcheted,
  };

  const wiggleScanRecommended = selfArmOccludedCount > 0 || lowDepthCoverageCount > 0;
  const wiggleScanReason = selfArmOccludedCount > 0
    ? `${selfArmOccludedCount} OAK-D detection(s) overlapped robot arm; run active-perception wiggle scan to clear occlusion.`
    : lowDepthCoverageCount > 0
      ? `${lowDepthCoverageCount} detection(s) had <30% stereo depth coverage; wiggle scan recommended.`
      : null;

  return saveWatchSpaceState(workspaceDir, {
    ...wsState,
    lastTickAt: nowIso,
    lastSource,
    sourceTag: iphoneTag,
    iphoneParticipant: resolvedIphone,
    activeParticipants: participants,
    status,
    handIntrusion,
    handIntrusionDetail,
    wiggleScanRecommended,
    wiggleScanReason,
    trackedObjects: nextTracked,
    decisions,
    decisionLog: nextLog.slice(0, 24),
    lastPlan: bestPlan,
    localVlmStatus: lastVlmStatus,
    tierCounts,
    lastTierUsed: resolvedLastTier,
    lastLatencyMs: resolvedLastLatencyMs,
    t1HitRatePct: finalStats.t1_hit_rate_pct,
    activePackId: finalMemSummary.activePackId,
    activePackSha256: finalMemSummary.activePackSha256,
    activeAdapterId: cascadeTelemetry.activeAdapterId,
    activeAdapterSha256: cascadeTelemetry.activeAdapterSha256,
    cascade: cascadeTelemetry,
    safetyNotice: SAFETY_NOTICE,
  });
}

/**
 * Deterministic 5-stage autonomous pick-and-place state machine (0 PL/SIL; zero direct actuation).
 * Every stage validates watchdogs (SW HOLD, hand intrusion, stand drift, arm load guard),
 * verifies tactile + visual outcomes before advancing, caps grasp retries at <= 3, and
 * auto-ratchets verified picks into signed Cell Swap Memory on RELEASE_VERIFY.
 */
export function advanceAutonomyStage(
  workspaceDir,
  {
    cellState = null,
    event = "step",
    verifiedVisual = false,
    servoTelemetry = null,
    iphoneParticipant = null,
    targetLabel = null,
    containerLabel = null,
    containerState = null,
    targetPresent = null,
    continuousLoop = null,
    sizeMm = [32, 16, 10],
    graspXyzM = null,
    graspJointsDeg = null,
    placeJointsDeg = null,
    note = "",
  } = {},
) {
  const presetId = cellState?.preset || "so-arm101";
  const wsState = readWatchSpaceState(workspaceDir, presetId);
  const nowIso = new Date().toISOString();
  const prev = wsState.autonomy || defaultWatchSpaceState(presetId).autonomy;
  const st = servoTelemetry || cellState?.servoTelemetry || null;
  const ip = iphoneParticipant || cellState?.iphoneParticipant || wsState.iphoneParticipant || null;
  const loadGuard = checkCompliantLoadGuard(st);
  const tactile = verifyTactileGrasp(st);
  const standDrift = Boolean(
    ip?.connected &&
      (ip.standStable === false || (Number.isFinite(Number(ip.standMovedMm)) && Number(ip.standMovedMm) > DEFAULT_STAND_DRIFT_LIMIT_MM)),
  );
  const swHold = Boolean(cellState?.estop?.softwareHold);
  const handIntrusion = Boolean(wsState.handIntrusion);
  const ev = String(event || "step").trim().toLowerCase();
  const resolvedTarget = targetLabel || prev.targetLabel || wsState.decisions?.[0]?.label || "red_block";
  const resolvedContainer = containerLabel || prev.containerLabel || wsState.standingOrder?.targetContainer?.label || "open_box";
  const rawCState = typeof containerState === "string" && containerState.trim()
    ? containerState.trim().toLowerCase()
    : (ev === "container_open" ? "open" : (ev === "container_closed" ? "closed" : (ev === "container_unclear" ? "unknown" : null)));
  const normalizedContainerState = ["open", "closed", "blocked", "unknown"].includes(rawCState) ? rawCState : null;
  const containerBlockedOrClosed = Boolean(
    normalizedContainerState === "closed" ||
    normalizedContainerState === "blocked" ||
    normalizedContainerState === "unknown" ||
    ev === "container_closed" ||
    ev === "container_unclear",
  );
  const effectiveContinuousLoop = typeof continuousLoop === "boolean" ? continuousLoop : Boolean(prev.continuousLoop);

  let nextStage = prev.stage || "IDLE";
  let retries = Number(prev.retries) || 0;
  let reason = "";
  let watchdogReason = null;
  let operatorAlert = null;
  let ratchetedEntryId = prev.ratchetedEntryId || null;
  let recommendedAction = null;

  if (ev === "reset") {
    nextStage = "IDLE";
    retries = 0;
    reason = "Autonomy state machine reset to IDLE (0 torque).";
  } else if (swHold || handIntrusion || standDrift || (loadGuard.tripped && !["IDLE", "WATCHING_IDLE", "CONTAINER_OPEN_CHECK", "BOX_CLOSED_STOP", "RELEASE_VERIFY", "RATCHET_MEMORY"].includes(prev.stage))) {
    nextStage = "HOLD_WATCHDOG";
    watchdogReason = swHold
      ? "Software HOLD latched"
      : handIntrusion
        ? wsState.handIntrusionDetail || "Human hand intrusion detected"
        : standDrift
          ? `Helper sensor stand moved ${ip.standMovedMm} mm (> ${DEFAULT_STAND_DRIFT_LIMIT_MM} mm)`
          : loadGuard.reason;
    reason = `Fail-closed HOLD_WATCHDOG: ${watchdogReason}. Engage/verify hardwired ISO 13850 E-stop and clear fault before resetting.`;
    recommendedAction = "software_hold";
  } else if (ev === "watch" || ev === "parked_clear") {
    nextStage = "WATCHING_IDLE";
    retries = 0;
    reason = `Arm parked high and clear; watching workspace for settled '${resolvedTarget}' and verifying '${resolvedContainer}' is open.`;
    recommendedAction = "watch_workspace";
  } else if (containerBlockedOrClosed && prev.stage !== "HOLD_WATCHDOG") {
    nextStage = "BOX_CLOSED_STOP";
    const statusWord = normalizedContainerState || "closed";
    operatorAlert = `Target container '${resolvedContainer}' appears ${statusWord}; stopping and holding clear (0 PL/SIL). Open '${resolvedContainer}' and resume when ready.`;
    reason = operatorAlert;
    recommendedAction = "notify_box_closed_stop";
  } else {
    switch (prev.stage) {
      case "WATCHING_IDLE":
        if (targetPresent === true || ev === "brick_detected") {
          if (normalizedContainerState === "open") {
            nextStage = "SCAN_WIGGLE";
            retries = 0;
            reason = `Settled '${resolvedTarget}' detected and '${resolvedContainer}' confirmed open; starting active-perception wiggle scan.`;
            recommendedAction = "wiggle_scan_plan";
          } else {
            nextStage = "CONTAINER_OPEN_CHECK";
            retries = 0;
            reason = `Settled '${resolvedTarget}' detected; checking whether '${resolvedContainer}' is open and unobstructed before descending.`;
            recommendedAction = "verify_container_open";
          }
        } else {
          nextStage = "WATCHING_IDLE";
          reason = `Watching workspace (arm parked clear); no settled '${resolvedTarget}' waiting on pedestal.`;
          recommendedAction = "watch_workspace";
        }
        break;
      case "CONTAINER_OPEN_CHECK":
        if (normalizedContainerState === "open" || verifiedVisual || ev === "container_open") {
          nextStage = "SCAN_WIGGLE";
          retries = 0;
          reason = `Target container '${resolvedContainer}' confirmed open and clear; starting active-perception wiggle scan.`;
          recommendedAction = "wiggle_scan_plan";
        } else {
          nextStage = "CONTAINER_OPEN_CHECK";
          reason = `Awaiting visual confirmation that '${resolvedContainer}' is open (pass containerState='open' or 'closed').`;
          recommendedAction = "verify_container_open";
        }
        break;
      case "BOX_CLOSED_STOP":
        if (normalizedContainerState === "open" || ev === "container_open") {
          nextStage = "SCAN_WIGGLE";
          retries = 0;
          reason = `Target container '${resolvedContainer}' confirmed open; resuming active-perception wiggle scan.`;
          recommendedAction = "wiggle_scan_plan";
        } else {
          nextStage = "BOX_CLOSED_STOP";
          operatorAlert = prev.operatorAlert || `Target container '${resolvedContainer}' is closed or blocked; holding clear until opened.`;
          reason = operatorAlert;
          recommendedAction = "notify_box_closed_stop";
        }
        break;
      case "IDLE":
        if (effectiveContinuousLoop && targetPresent === false) {
          nextStage = "WATCHING_IDLE";
          retries = 0;
          reason = `Standing order armed; arm parked clear watching for settled '${resolvedTarget}'.`;
          recommendedAction = "watch_workspace";
        } else {
          nextStage = "SCAN_WIGGLE";
          retries = 0;
          reason = "Start active-perception wiggle scan to clear arm shadow and refresh 3D World Mesh.";
          recommendedAction = "wiggle_scan_plan";
        }
        break;
      case "RATCHET_MEMORY":
        if (effectiveContinuousLoop) {
          nextStage = "WATCHING_IDLE";
          retries = 0;
          reason = `Cycle completed and ratcheted; returning arm to high-clear WATCHING_IDLE for next '${resolvedTarget}'.`;
          recommendedAction = "park_clear_and_watch";
        } else {
          nextStage = "SCAN_WIGGLE";
          retries = 0;
          reason = "Start active-perception wiggle scan to clear arm shadow and refresh 3D World Mesh.";
          recommendedAction = "wiggle_scan_plan";
        }
        break;
      case "SCAN_WIGGLE":
        nextStage = "ALIGN_HOVER";
        reason = "3D World Mesh refreshed; propose high-arch hover above target object.";
        recommendedAction = "propose_hover";
        break;
      case "ALIGN_HOVER":
        if (verifiedVisual || ev === "aligned") {
          nextStage = "COMPLIANT_DESCEND";
          reason = "Multi-camera XY alignment confirmed; descend vertically watching STS3215 arm loads.";
          recommendedAction = "propose_descend";
        } else {
          nextStage = "ALIGN_HOVER";
          reason = "Awaiting visual XY alignment verification before compliant descent.";
          recommendedAction = "verify_cameras";
        }
        break;
      case "COMPLIANT_DESCEND":
        nextStage = "CLAMP_VERIFY";
        reason = "Arm settled at grasp height with clear arm loads; propose gripper clamp and verify tactile resistance.";
        recommendedAction = "propose_clamp";
        break;
      case "CLAMP_VERIFY":
        if (tactile.grasped) {
          nextStage = "TEST_LIFT";
          reason = `${tactile.reason} Propose high-arch test lift clear of box rim.`;
          recommendedAction = "propose_lift";
        } else if (retries + 1 >= MAX_GRASP_RETRIES) {
          nextStage = "HOLD_WATCHDOG";
          retries += 1;
          watchdogReason = `Grasp whiff cap reached (${retries}/${MAX_GRASP_RETRIES}): ${tactile.reason}`;
          reason = `Stopped after ${MAX_GRASP_RETRIES} grasp retries; operator inspection required.`;
          recommendedAction = "escalate_human";
        } else {
          nextStage = "SCAN_WIGGLE";
          retries += 1;
          reason = `Grasp whiff (${retries}/${MAX_GRASP_RETRIES}): ${tactile.reason} Open jaws, lift clear, and re-scan.`;
          recommendedAction = "retry_rescan";
        }
        break;
      case "TEST_LIFT":
        if (tactile.grasped && (verifiedVisual || ev === "airborne")) {
          nextStage = "TRANSIT_PLACE";
          reason = "Brick verified airborne inside jaws (tactile + visual); propose high-arch transit over target box.";
          recommendedAction = "propose_transit_place";
        } else {
          nextStage = "SCAN_WIGGLE";
          retries += 1;
          reason = "Brick slipped during test lift; returning to SCAN_WIGGLE.";
          recommendedAction = "retry_rescan";
        }
        break;
      case "TRANSIT_PLACE":
        if (verifiedVisual || ev === "over_box") {
          nextStage = "RELEASE_VERIFY";
          reason = "Brick confirmed squarely over target box interior; propose gripper open (90%) to release.";
          recommendedAction = "propose_release";
        } else {
          nextStage = "TRANSIT_PLACE";
          reason = "Awaiting dual-camera confirmation over box interior before releasing.";
          recommendedAction = "verify_cameras";
        }
        break;
      case "RELEASE_VERIFY":
        if (!tactile.grasped && (verifiedVisual || ev === "released")) {
          nextStage = "RATCHET_MEMORY";
          const lbl = targetLabel || prev.targetLabel || "red_block";
          try {
            const rem = rememberEntry(workspaceDir, {
              label: lbl,
              role: "object",
              policy: "allow",
              sizeMm,
              xyz_m: graspXyzM || null,
              servoLoadPct: tactile.gripperLoadPct ?? 20,
              graspPrior: {
                dx_m: 0,
                dy_m: 0,
                dz_m: 0,
                yaw_deg: 0,
                gripper_pct: 5,
                expected_load_pct: 20,
                success_count: 1,
                failure_count: retries,
              },
              note: note || `Autonomy verified pick/place into ${containerLabel || prev.containerLabel || "open_box"} (0 PL/SIL).`,
              sourceTier: "operator",
              confidence: 0.98,
            });
            ratchetedEntryId = rem?.entry?.id || null;
          } catch {
            // non-fatal if workspace memory pack not initialized
          }
          reason = `Release verified inside '${containerLabel || prev.containerLabel || "open_box"}' and ratcheted into signed T1 Cell Swap Memory (${ratchetedEntryId || "skipped"}).`;
          recommendedAction = "complete";
        } else {
          nextStage = "RELEASE_VERIFY";
          reason = "Awaiting visual confirmation that object released cleanly into target box.";
          recommendedAction = "verify_cameras";
        }
        break;
      default:
        nextStage = "HOLD_WATCHDOG";
        watchdogReason = prev.watchdogReason || "Hold active; send event='reset' after clearing fault.";
        reason = watchdogReason;
        recommendedAction = "reset_after_clear";
    }
  }

  let highArchPreviewSteps = null;
  if (graspJointsDeg && placeJointsDeg && nextStage === "TRANSIT_PLACE") {
    highArchPreviewSteps = buildHighArchBenchSteps({
      presetId,
      startJointsDeg: graspJointsDeg,
      targetJointsDeg: placeJointsDeg,
      gripperPct: 5,
      labelPrefix: "High-arch place",
    });
  }

  const nextAutonomy = {
    ...prev,
    stage: nextStage,
    retries,
    maxRetries: MAX_GRASP_RETRIES,
    targetLabel: resolvedTarget,
    containerLabel: resolvedContainer,
    containerState: normalizedContainerState || (nextStage === "WATCHING_IDLE" || nextStage === "IDLE" ? null : prev.containerState || null),
    continuousLoop: effectiveContinuousLoop,
    operatorAlert,
    lastTransitionAt: nowIso,
    lastReason: reason,
    watchdogReason,
    recommendedAction,
    tactileGrasp: tactile,
    armLoadGuard: loadGuard,
    ratchetedEntryId,
    highArchPreviewSteps,
    history: [{ tsUtc: nowIso, from: prev.stage, to: nextStage, event: ev, reason }, ...(prev.history || [])].slice(0, 16),
  };

  const saved = saveWatchSpaceState(workspaceDir, { ...wsState, autonomy: nextAutonomy });
  if (nextStage === "HOLD_WATCHDOG") {
    try {
      revokeAutonomyLease(workspaceDir, `autonomy_watchdog:${watchdogReason || "hold"}`);
    } catch {
      // non-fatal
    }
  }
  return { ok: !["HOLD_WATCHDOG", "BOX_CLOSED_STOP"].includes(nextStage), autonomy: nextAutonomy, watchSpace: saved, safetyNotice: SAFETY_NOTICE };
}
