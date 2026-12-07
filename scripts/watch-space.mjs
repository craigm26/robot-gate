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

import { SAFETY_NOTICE, computeArmLinks3D, evaluateSweptPlan, sha256Hex } from "./geometry-kernel.mjs";

export const WATCH_SPACE_SCHEMA = "graft.watch_space/0.1";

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
      localVlmModel: "gemma4:e4b-it-qat",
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
      model: null,
      lastLatencyMs: null,
      note: "Opt-in loopback Ollama only (127.0.0.1:11434)",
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
  if (typeof patch.localVlmModel === "string" && patch.localVlmModel.trim()) {
    so.localVlmModel = patch.localVlmModel.trim().slice(0, 80);
  }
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

/* Strictly opt-in loopback-only local Ollama VLM client (127.0.0.1:11434) */
async function callLocalOllamaJson({ model, prompt, images = null, temperature = 0, numPredict = 64, timeoutMs = 1200, think = undefined }) {
  const t0 = Date.now();
  try {
    const body = {
      model,
      prompt,
      stream: false,
      format: "json",
      options: { temperature, num_predict: numPredict },
      ...(images ? { images } : {}),
      ...(think !== undefined ? { think } : {}),
    };
    const res = await fetch("http://127.0.0.1:11434/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - t0;
    if (!res.ok) return { reachable: false, latencyMs, parsed: null, error: `Ollama HTTP ${res.status}` };
    const data = await res.json();
    let parsed = null;
    try {
      parsed = JSON.parse(String(data?.response || "{}"));
    } catch {
      parsed = null;
    }
    return { reachable: true, latencyMs, parsed, error: parsed ? null : "Unparseable local VLM JSON" };
  } catch (err) {
    return {
      reachable: false,
      latencyMs: Date.now() - t0,
      parsed: null,
      error: err?.name === "TimeoutError" ? "Local Ollama timed out" : "Local Ollama offline (deterministic policy active)",
    };
  }
}

export async function queryLocalOllamaVlmFit(obj, standingOrder, { timeoutMs = 1200 } = {}) {
  const model = standingOrder?.localVlmModel || "gemma4:e4b-it-qat";
  const prompt = [
    'You are a concise robotics standing-order classifier. Reply ONLY valid JSON: {"allow": true|false, "reason": "short reason"}.',
    `Standing order: ${standingOrder?.goal || "Tidy small fitting objects into box."}`,
    `Candidate object: label=${obj.label}, size_mm=${JSON.stringify(obj.sizeMm)}, container=${standingOrder?.targetContainer?.label || "open_box"}.`,
    "Reject hands, fragile items, liquids, electronics, tools, or anything unsafe.",
  ].join("\n");
  const res = await callLocalOllamaJson({ model, prompt, temperature: 0, numPredict: 64, timeoutMs });
  if (res.parsed && typeof res.parsed.allow === "boolean") {
    return {
      reachable: true,
      used: true,
      model,
      latencyMs: res.latencyMs,
      allow: res.parsed.allow,
      reason: String(res.parsed.reason || "Local VLM decision").slice(0, 140),
    };
  }
  return {
    reachable: res.reachable,
    used: false,
    model,
    latencyMs: res.latencyMs,
    allow: null,
    reason: res.error === "Unparseable local VLM JSON" ? "Unparseable local VLM JSON; fell back to deterministic policy" : res.error,
  };
}

export async function queryLocalOllamaVlmScene({ imageBase64, standingOrder, timeoutMs = 15000, source = "local_vlm" } = {}) {
  const model = standingOrder?.localVlmModel || "gemma4:e4b-it-qat";
  if (!imageBase64 || typeof imageBase64 !== "string") {
    return { reachable: false, used: false, model, latencyMs: 0, handPresent: false, objects: [], summary: "", reason: "No live camera frame available" };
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
  const res = await callLocalOllamaJson({ model, prompt, images: [cleanB64], temperature: 0.1, numPredict: 360, timeoutMs, think: false });
  if (!res.parsed || typeof res.parsed !== "object") {
    return {
      reachable: res.reachable,
      used: false,
      model,
      latencyMs: res.latencyMs,
      handPresent: false,
      objects: [],
      summary: "",
      reason: res.error || "Local Ollama vision unavailable",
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
    model,
    latencyMs: res.latencyMs,
    handPresent: Boolean(res.parsed.hand_present),
    objects: objs,
    summary: String(res.parsed.summary || "").slice(0, 180),
    reason: `Local VLM ${model} (${res.latencyMs}ms): ${objs.length} object(s)`,
  };
}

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

  return {
    id: String(raw.id || `obj-${idx + 1}-${sha256Hex(String(raw.label || "obj") + idx).slice(0, 6)}`),
    label: String(raw.label || raw.name || `object_${idx + 1}`),
    role: String(raw.role || "object"),
    note: raw.note ? String(raw.note) : "",
    source: String(raw.source || "observation"),
    sourceTag: raw.sourceTag || null,
    zone: raw.zone ? String(raw.zone).toLowerCase() : "bench",
    medianM: Number.isFinite(Number(raw.median_m)) ? round4(Number(raw.median_m)) : null,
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

  let lastVlmStatus = { ...wsState.localVlmStatus, enabled: Boolean(so.useLocalVlm) };
  let vlmSceneResult = null;
  if (so.useLocalVlm && liveFrameBase64) {
    const vlmSource = liveFrameSource === "side" && iphoneLive ? (resolvedIphone.hasLidar ? "iphone_lidar" : "iphone_rgb") : "local_vlm";
    vlmSceneResult = await queryLocalOllamaVlmScene({ imageBase64: liveFrameBase64, standingOrder: so, source: vlmSource });
    lastVlmStatus = {
      enabled: true,
      reachable: vlmSceneResult.reachable,
      model: vlmSceneResult.model,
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
  let handIntrusion = false;
  let handIntrusionDetail = null;
  const decisions = [];
  let bestPlan = null;

  for (const obj of nextTracked) {
    if (obj.source === "oakd_detect" && (obj.zone === "far" || (obj.medianM !== null && obj.medianM > 0.78))) {
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "SKIP_OUT_OF_BENCH_ZONE",
        reason: `Outside bench zone (zone=${obj.zone}${obj.medianM ? `, depth=${obj.medianM}m` : ""}); ignored.`,
      }));
      continue;
    }

    if (obj.source === "oakd_detect" && armLinks3D) {
      const occ = checkSelfArmOcclusion(obj.xyz_m, armLinks3D, 0.055);
      if (occ.occluded) {
        decisions.push(makeDecision(obj, nowIso, {
          verdict: "SKIP_SELF_ARM_OCCLUSION",
          reason: `Overlaps robot's own ${occ.nearestLink} link (${occ.minDistMm} mm); filtered as self-occlusion.`,
        }));
        continue;
      }
    }

    const sem = evaluateSemanticPolicy(obj, so);
    if (sem.intrusion) {
      handIntrusion = true;
      handIntrusionDetail = sem.reason;
      decisions.push(makeDecision(obj, nowIso, { verdict: "HOLD_HAND_INTRUSION", actionTier: "BLOCKED", reason: sem.reason }));
      continue;
    }
    if (obj.alreadyInBox) {
      decisions.push(makeDecision(obj, nowIso, { verdict: "SKIP_ALREADY_IN_BOX", reason: `Already inside '${so.targetContainer.label}'.` }));
      continue;
    }
    if (!sem.allowed) {
      decisions.push(makeDecision(obj, nowIso, { verdict: sem.code, reason: sem.reason }));
      continue;
    }

    const fit = evaluateGeometricFit(obj.sizeMm, so.targetContainer.interiorMm, so.gripperMaxWidthMm, so.targetContainer.clearanceMarginMm);
    if (!fit.fits) {
      decisions.push(makeDecision(obj, nowIso, { verdict: fit.code, reason: fit.reason, fit }));
      continue;
    }
    if (obj.settledS < so.settleTimeS) {
      decisions.push(makeDecision(obj, nowIso, {
        verdict: "WAIT_SETTLING",
        actionTier: "WAIT",
        reason: `Fits container (${fit.reason}); waiting for object to settle (${obj.settledS}s / ${so.settleTimeS}s).`,
        fit,
      }));
      continue;
    }

    let vlmNote = null;
    if (so.useLocalVlm && !vlmSceneResult?.used) {
      const vlm = await queryLocalOllamaVlmFit(obj, so);
      lastVlmStatus = { enabled: true, reachable: vlm.reachable, model: vlm.model, lastLatencyMs: vlm.latencyMs, note: vlm.reason };
      if (vlm.used && vlm.allow === false) {
        decisions.push(makeDecision(obj, nowIso, {
          verdict: "SKIP_LOCAL_VLM_REJECTED",
          reason: `Local VLM (${vlm.model}, ${vlm.latencyMs}ms): ${vlm.reason}`,
          fit,
        }));
        continue;
      }
      if (vlm.used) vlmNote = `Local VLM (${vlm.model}, ${vlm.latencyMs}ms): ${vlm.reason}`;
    } else if (vlmSceneResult?.used && obj.note) {
      vlmNote = `Local VLM (${vlmSceneResult.model}, ${vlmSceneResult.latencyMs}ms): ${obj.note}`;
    }

    const wsMinZ = Number(workspace.min_m?.[2] ?? 0);
    const wsMaxZ = Number(workspace.max_m?.[2] ?? 0.25);
    const hoverZ = round4(clamp(Math.max(obj.xyz_m[2], containerXyz[2]) + 0.08, wsMinZ + 0.06, wsMaxZ - 0.03));
    const placeZ = round4(clamp(containerXyz[2] + 0.02, wsMinZ + 0.05, hoverZ));
    const steps = [
      { label: `Hover over ${obj.label}`, target_m: [obj.xyz_m[0], obj.xyz_m[1], hoverZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN, gripper_open: true },
      { label: `Grasp ${obj.label}`, target_m: [obj.xyz_m[0], obj.xyz_m[1], obj.xyz_m[2]], velocity_mps: round4(so.maxVelocityMps * 0.65), force_n: so.maxForceN, gripper_close: true },
      { label: `Lift ${obj.label}`, target_m: [obj.xyz_m[0], obj.xyz_m[1], hoverZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN },
      { label: `Place in ${so.targetContainer.label}`, target_m: [containerXyz[0], containerXyz[1], placeZ], velocity_mps: so.maxVelocityMps, force_n: so.maxForceN, gripper_open: true },
    ];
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

    const leaseExpired = Boolean(so.leaseExpiresAt && Date.parse(so.leaseExpiresAt) < nowMs);
    let verdict = "SHADOW_WOULD_ACT";
    let actionTier = "L0_SHADOW";
    if (swHold) {
      verdict = "HOLD_SW_HOLD";
      actionTier = "BLOCKED";
    } else if (!evalRes.approved) {
      verdict = "GATE_DENY";
      actionTier = "BLOCKED";
    } else if (wsState.mode === "autonomous_l3" && trustLevel === "L3_AUTONOMOUS" && !leaseExpired) {
      verdict = "AUTONOMOUS_ELIGIBLE";
      actionTier = "L3_STANDING_ORDER";
    } else if (wsState.mode === "assist_l1" && trustLevel !== "L0_OBSERVE") {
      verdict = "PROPOSE_READY";
      actionTier = "L1_ASSIST";
    }

    const detail = evalRes.approved
      ? `${fit.reason} Swept gate PASS (+${round1(evalRes.minMarginMm)} mm, ${steps.length} steps)${vlmNote ? `. ${vlmNote}` : ""}.`
      : `${fit.reason} Gate DENY (${(evalRes.denyCodes || []).join(", ") || evalRes.reason}).`;

    decisions.push(
      makeDecision(obj, nowIso, {
        containerLabel: so.targetContainer.label,
        containerXyz_m: containerXyz,
        verdict,
        actionTier,
        reason: detail,
        fit,
        gateApproved: evalRes.approved,
        minMarginMm: round1(evalRes.minMarginMm),
        planHash: evalRes.planHash,
        steps,
      }),
    );

    if (evalRes.approved && !bestPlan) {
      bestPlan = {
        planHash: evalRes.planHash,
        objectId: obj.id,
        label: obj.label,
        containerLabel: so.targetContainer.label,
        verdict,
        minMarginMm: round1(evalRes.minMarginMm),
        steps,
        goal: evalRes.goal,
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
      : decisions.some((d) => d.verdict === "AUTONOMOUS_ELIGIBLE")
        ? "AUTONOMOUS_ELIGIBLE"
        : decisions.some((d) => d.verdict === "PROPOSE_READY")
          ? "PROPOSE_READY"
          : decisions.some((d) => d.verdict === "SHADOW_WOULD_ACT")
            ? "WOULD_ACT"
            : wsState.enabled
              ? "WATCHING"
              : "IDLE";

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
        reason: d.reason,
        planHash: d.planHash ? d.planHash.slice(0, 12) : null,
      });
    }
  }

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
    trackedObjects: nextTracked,
    decisions,
    decisionLog: nextLog.slice(0, 24),
    lastPlan: bestPlan,
    localVlmStatus: lastVlmStatus,
    safetyNotice: SAFETY_NOTICE,
  });
}
