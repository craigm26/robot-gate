/**
 * Graft Robotics Cell Scaffolder & On-Disk State Loader - Node.js ESM (>=20), no npm install
 *
 * Manages cell workspaces signed with pqc-hybrid-v1 (ML-DSA-65 + Ed25519; both must verify):
 * - scaffoldCell / scaffoldRobotCell, updateBoundsAndResign, readOssStackStatus, loadCellState
 * - Cryptographic verification of ROBOT.md, envelope.json, trust_ladder.json, audit_log.jsonl
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  ALLOWED_TOOLS, SAFETY_NOTICE, TRUST_ORDER,
  canonicalizeJcs, computeAnalyticalJoints, deriveKidFromPublicKey, evaluateSweptPlan,
  generateCellKeypair, getPreset, getTrustTier, isValidBox, normalizePresetId, normalizeTrustLevel,
  sha256Hex, signCanonicalObject, signRecord, verifyCanonicalObject, verifyRecord,
} from "./geometry-kernel.mjs";
import { PROFILE_ED25519, PROFILE_HYBRID, describeProfile, generateHybridKeypair, tryLoadPublicKey } from "./pqsig.mjs";

const ZERO_HASH = "0".repeat(64);
// ROBOT.md signature footer, byte-identical to robot-md (robot_md.manifest_sig) and
// robot-md-gateway (manifest_provenance):
//   <!-- ROBOT-MD-SIG v=3 kid=<kid> pq_kid=<8 hex> sig=pqc-hybrid-v1.<ed25519>.<ml-dsa> -->
//   <!-- ROBOT-MD-SIG v=2 kid=<kid> sig=<base64> -->          (Ed25519 only, classical)
// Both sign MANIFEST_SIG_CONTEXT + the body (content up to, not including, the newline before the
// footer). The optional v= also matches the older unversioned footer (Ed25519 over the bare body),
// still verified here as legacy, classical signature only.
export const MANIFEST_SIG_CONTEXT = "robot-md/manifest-signature/v2\n";
const MANIFEST_SIG_V2_CONTEXT = MANIFEST_SIG_CONTEXT;
const SIG_FOOTER_RE =
  /\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?<v>\d+)\s+)?kid=(?<kid>\S+)(?:\s+pq_kid=(?<pqKid>[0-9a-f]{8}))?\s+sig=(?<sig>[A-Za-z0-9+/=._-]+)\s*-->\s*$/;
const WORKBENCH_CONTEXT_SCHEMA = "graft.workbench_context/0.1";
const CAMERA_CAL_SCHEMA = "graft.camera_calibration/0.1";
const STAGE_NAMES = Object.freeze(["manifest_provenance", "hardware_drift", "regression_suite", "audit_integrity"]);
const DIFF_EPS = 1e-9;

function manifestPreimage(body) {
  return Buffer.concat([Buffer.from(MANIFEST_SIG_CONTEXT, "utf8"), Buffer.from(body, "utf8")]);
}

// Hybrid key files written by robot-gate and this scaffolder (pqc-hybrid-v1 JSON); the legacy
// Ed25519 PEM names are still read so older cells verify (classical signature only).
export const CELL_PRIVATE_KEY_REL = ".robot-gate/keys/robot_gate.key.json";
export const CELL_PUBLIC_KEY_REL = ".robot-gate/keys/robot_gate.pub.json";
const LEGACY_PRIVATE_KEY_REL = ".robot-gate/keys/robot_gate.key.pem";
const LEGACY_PUBLIC_KEY_REL = ".robot-gate/keys/robot_gate.pub.pem";

/* Safe Filesystem & Runtime Persistence Helpers */
const ensureDir = (dirPath) => fs.mkdirSync(dirPath, { recursive: true });
const fmtVec = (v) => `[${v.map((n) => Number(Number(n).toFixed(4))).join(", ")}]`;
const yamlStr = (s) => JSON.stringify(String(s ?? ""));

function safeReadText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function safeReadJson(filePath) {
  const txt = safeReadText(filePath);
  if (txt === null) return null;
  try {
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

function writeAtomic(filePath, content, mode = undefined) {
  ensureDir(path.dirname(filePath));
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, content, mode !== undefined ? { mode } : undefined);
  fs.renameSync(tmpPath, filePath);
  if (mode !== undefined) {
    try {
      fs.chmodSync(filePath, mode);
    } catch {
      // ignore chmod failures on restricted filesystems
    }
  }
}

function writeJsonAtomic(filePath, obj, mode = 0o644) {
  writeAtomic(filePath, JSON.stringify(obj, null, 2) + "\n", mode);
}

export function getDefaultStateDir(fallbackDataDir) {
  const base = fallbackDataDir || path.join(process.env.GRAFT_DATA_DIR || os.tmpdir(), "graft-robotics-state");
  ensureDir(base);
  return base;
}

function runtimeStatePath(workspaceDir, fallbackDataDir) {
  const key = sha256Hex(path.resolve(workspaceDir || process.cwd())).slice(0, 16);
  return path.join(getDefaultStateDir(fallbackDataDir), `cell-${key}.json`);
}

export const readRuntimeState = (workspaceDir, fallbackDataDir) => safeReadJson(runtimeStatePath(workspaceDir, fallbackDataDir)) || {};

export function writeRuntimeState(workspaceDir, fallbackDataDir, nextState) {
  writeJsonAtomic(runtimeStatePath(workspaceDir, fallbackDataDir), nextState, 0o600);
  return nextState;
}

export function patchRuntimeState(workspaceDir, fallbackDataDir, patch) {
  return writeRuntimeState(workspaceDir, fallbackDataDir, {
    ...readRuntimeState(workspaceDir, fallbackDataDir),
    ...patch,
    updatedAt: new Date().toISOString(),
  });
}

/* Lightweight YAML Helpers */
function extractYamlScalar(text, key) {
  if (!text) return null;
  const m = new RegExp(`^\\s*${key}:\\s*["']?([^"'\\n#]+)["']?`, "m").exec(text);
  return m ? m[1].trim() : null;
}

/**
 * The part of YAML that ROBOT.md and gate.yaml use: maps, lists in both styles (`[a, b]`, or one
 * `- item` per line), and plain values. A line it does not know (a comment, prose) is skipped.
 */
function parseYamlLite(text) {
  const lines = String(text || "").split(/\r?\n/)
    .map((l) => ({ indent: l.length - l.trimStart().length, body: l.trim() }))
    .filter((l) => l.body && !l.body.startsWith("#") && l.body !== "---");
  const KEY = /^(?:"([^"]+)"|([A-Za-z_][\w.-]*)):(?:\s+(.*))?$/;
  const scalar = (raw) => {
    const v = raw.trim();
    if (/^\[.*\]$/.test(v)) return v.slice(1, -1).trim() ? v.slice(1, -1).split(",").map(scalar) : [];
    const q = /^(["'])(.*)\1$/.exec(v);
    if (q) return q[2];
    const plain = v.replace(/\s+#.*$/, "");
    return plain !== "" && Number.isFinite(Number(plain)) ? Number(plain) : plain;
  };
  let i = 0;
  const isItem = (l) => l.body === "-" || l.body.startsWith("- ");
  const block = (indent) => {
    if (i < lines.length && isItem(lines[i])) {
      const list = [];
      while (i < lines.length && lines[i].indent === indent && isItem(lines[i])) {
        const rest = lines[i].body.slice(1).trimStart();
        if (KEY.test(rest)) {
          const inner = indent + lines[i].body.length - rest.length;
          lines[i] = { indent: inner, body: rest };
          list.push(block(inner));
        } else {
          i += 1;
          list.push(rest ? scalar(rest) : block(i < lines.length ? lines[i].indent : 0));
        }
      }
      return list;
    }
    const map = {};
    while (i < lines.length && lines[i].indent >= indent) {
      const m = lines[i].indent === indent && !isItem(lines[i]) ? KEY.exec(lines[i].body) : null;
      i += 1;
      if (!m) continue;
      const key = m[1] ?? m[2];
      if (m[3] !== undefined && !/^(#|[|>][+-]?$)/.test(m[3])) map[key] ??= scalar(m[3]);
      else if (i < lines.length && (lines[i].indent > indent || (lines[i].indent === indent && isItem(lines[i])))) map[key] ??= block(lines[i].indent);
    }
    return map;
  };
  return lines.length ? block(lines[0].indent) : {};
}

const numbers = (v, n) => (Array.isArray(v) && v.length === n && v.every((x) => typeof x === "number" && Number.isFinite(x)) ? v : null);
const positive = (v) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : null);

/** The limits written in a ROBOT.md, whoever made it. What is not there, or cannot be read, is null. */
function readRobotMdLimits(robotMdText) {
  const doc = parseYamlLite(String(robotMdText || "").split(/^---\s*$\n\n?#\s/m)[0]);
  const embodiments = doc.embodiments && typeof doc.embodiments === "object" ? doc.embodiments : {};
  const embodiment = Object.keys(embodiments)[0] ?? null;
  const own = embodiment ? embodiments[embodiment] : doc;
  const mm = doc.physics?.workspace?.bounds_mm ?? doc.workspace?.bounds_mm;
  const box = own?.workspace_box_m ?? mm;
  const axes = ["x", "y", "z"].map((k) => numbers(box?.[k], 2)?.map((v) => (box === mm ? v / 1000 : v)));
  const workspace = axes.every(Boolean) ? { min_m: axes.map((p) => p[0]), max_m: axes.map((p) => p[1]) } : null;
  const boxes = own?.exclusion_boxes_m;
  const keepOuts = boxes === undefined ? [] : Array.isArray(boxes)
    ? boxes.map((k, i) => ({ id: String(k?.name ?? k?.id ?? `keepout_${i + 1}`), min_m: numbers(k?.min_m ?? k?.min, 3), max_m: numbers(k?.max_m ?? k?.max, 3) }))
    : [null];
  return {
    embodiment,
    workspace: isValidBox(workspace) ? workspace : null,
    keepOuts: keepOuts.every((k) => k && isValidBox(k)) ? keepOuts : null,
    maxVelocityMps: positive(own?.max_tcp_velocity_mps ?? own?.limits?.max_tcp_velocity_mps),
    maxForceN: positive(own?.max_contact_force_n ?? own?.limits?.max_contact_force_n),
  };
}

/**
 * Speed and force that set-up signs, when they are not the preset's own. For the SO-ARM101 the
 * lower pair is the owner's decision for new cells (2026-12-26). `robot-gate init` signs the same
 * pair (PRESET_EMBODIMENTS in robot-gate/src/robot_gate/manifest.py). Keep the two equal.
 */
const SIGNED_LIMITS = Object.freeze({ "so-arm101": Object.freeze({ maxVelocityMps: 0.15, maxForceN: 15 }) });

/** The limits a scaffold with these choices would sign. The setup card shows these, not a table of its own. */
export function plannedBounds({ preset = "demo-arm", mountHeightMm = 0, addChassisKeepOut = false, cncTendingTemplate = "none" } = {}) {
  const presetId = normalizePresetId(preset);
  const presetObj = getPreset(presetId);
  const workspace = { min_m: presetObj.workspace.min_m.map(Number), max_m: presetObj.workspace.max_m.map(Number) };
  const keepOuts = presetObj.keepOuts.map((k) => ({ id: k.id, min_m: k.min_m.map(Number), max_m: k.max_m.map(Number) }));
  const parsedMountMm = Number(mountHeightMm);
  if (Number.isFinite(parsedMountMm) && parsedMountMm > 5) {
    const floorZ = -Math.round(parsedMountMm) / 1000;
    workspace.min_m[2] = Math.min(workspace.min_m[2], floorZ);
    for (let i = keepOuts.length - 1; i >= 0; i -= 1) {
      if (/tabletop|floor|bench_plane/i.test(keepOuts[i].id) && keepOuts[i].max_m[2] >= -0.005) keepOuts.splice(i, 1);
    }
    if (addChassisKeepOut) keepOuts.push({ id: "chassis_deck", min_m: [-0.14, -0.12, floorZ], max_m: [0.10, 0.12, 0.0] });
  }
  for (const ko of buildCncTendingKeepOuts(cncTendingTemplate, workspace)) {
    const existingIdx = keepOuts.findIndex((k) => k.id === ko.id);
    if (existingIdx >= 0) keepOuts[existingIdx] = ko;
    else keepOuts.push(ko);
  }
  const limits = { ...(SIGNED_LIMITS[presetId] || { maxVelocityMps: presetObj.limits.maxVelocityMps, maxForceN: presetObj.limits.maxForceN }) };
  return { workspace, keepOuts, limits };
}

/** What a scaffold writes. A copy of each one that is already there is kept first. */
const SCAFFOLD_FILES = Object.freeze([
  "ROBOT.md", "envelope.json", ".robot-gate/envelope.json", "gate.yaml",
  "foreseen_changes.yaml", "hardware_safety_boundary.json", "gateway/bearers.yaml",
  "gateway/start-gateway.sh", ".robot-gate/trust_ladder.json", ".robot-gate/gate_receipt.json",
]);

/** Copy the files a scaffold would replace into a dated folder. Returns that folder, or null when there were none. */
function keepOldCellFiles(absDir) {
  const old = SCAFFOLD_FILES.filter((rel) => fs.existsSync(path.join(absDir, rel)));
  if (old.length === 0) return null;
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const rel = path.join(".robot-gate", "replaced", stamp);
  for (const f of old) {
    const to = path.join(absDir, rel, f);
    fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
    fs.copyFileSync(path.join(absDir, f), to);
  }
  return rel;
}

/** A file is signed when it carries a signature, not because it was written beside one. */
function carriesSignature(absDir, rel) {
  const text = safeReadText(path.join(absDir, rel)) || "";
  if (rel.endsWith(".json")) return Boolean(safeReadJson(path.join(absDir, rel))?.signature);
  return SIG_FOOTER_RE.test(text) || /^# FORESEEN-SIG /m.test(text);
}

function resolveConfiguredPath(absDir, gateYaml, keys, fallbackRel) {
  for (const k of Array.isArray(keys) ? keys : [keys]) {
    const rel = extractYamlScalar(gateYaml, k);
    if (rel && rel !== "null" && rel !== "~") return path.resolve(absDir, rel);
  }
  return fallbackRel ? path.resolve(absDir, fallbackRel) : null;
}

function parseYamlBool(raw) {
  if (typeof raw === "boolean") return raw;
  return ["true", "yes", "1"].includes(String(raw ?? "").trim().toLowerCase());
}

function parseYamlNullableString(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim().replace(/^["']|["']$/g, "");
  return !s || s.toLowerCase() === "null" || s === "~" ? null : s;
}

/* Workbench Context, Camera Calibration, Gate Receipt & SPOC Persistence */
function normalizeStageStatus(rawStatus, passedFlag) {
  if (typeof rawStatus === "string") {
    const u = rawStatus.trim().toUpperCase();
    if (u === "PASS" || u === "PASSED" || u === "OK") return "PASS";
    if (u === "NOT_MEASURED" || u === "UNMEASURED" || u === "SKIPPED" || u === "UNKNOWN") return "NOT_MEASURED";
    if (u === "FAIL" || u === "FAILED" || u === "DENY" || u === "ERROR") return "FAIL";
  }
  return passedFlag === true ? "PASS" : passedFlag === false ? "FAIL" : "NOT_MEASURED";
}

export function readWorkbenchContext(workspaceDir) {
  const saved = safeReadJson(path.join(path.resolve(workspaceDir || process.cwd()), ".robot-gate", "workbench_context.json"));
  return {
    schema: WORKBENCH_CONTEXT_SCHEMA,
    posedJoints: null,
    teachWaypoints: [],
    lastSshProbes: [],
    cameraPrefs: {},
    updatedAt: null,
    ...(saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {}),
  };
}

export function writeWorkbenchContext(workspaceDir, patch = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const next = { ...readWorkbenchContext(absDir) };
  if (patch && typeof patch === "object" && !Array.isArray(patch)) {
    for (const [k, v] of Object.entries(patch)) {
      if (v !== undefined) next[k] = v;
    }
  }
  next.schema = WORKBENCH_CONTEXT_SCHEMA;
  next.updatedAt = new Date().toISOString();
  writeJsonAtomic(path.join(absDir, ".robot-gate", "workbench_context.json"), next, 0o644);
  return next;
}

export function readCameraCalibration(workspaceDir) {
  const saved = safeReadJson(path.join(path.resolve(workspaceDir || process.cwd()), ".robot-gate", "camera_cal.json"));
  return saved && typeof saved === "object" && !Array.isArray(saved) ? saved : null;
}

export function writeCameraCalibration(workspaceDir, cal) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const calPath = path.join(absDir, ".robot-gate", "camera_cal.json");
  if (cal === null || cal?.reset === true || cal?.clear === true) {
    try {
      fs.unlinkSync(calPath);
    } catch {
      // already absent
    }
    return null;
  }
  const next = {
    schema: CAMERA_CAL_SCHEMA,
    calibrated: true,
    ...(readCameraCalibration(absDir) || {}),
    ...(cal && typeof cal === "object" && !Array.isArray(cal) ? cal : {}),
    updatedAt: new Date().toISOString(),
  };
  if (cal && typeof cal === "object" && cal.calibrated !== undefined) next.calibrated = Boolean(cal.calibrated);
  writeJsonAtomic(calPath, next, 0o644);
  return next;
}

export function readGateReceiptSummary(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateYaml = safeReadText(path.join(absDir, "gate.yaml"));
  const rawTtl = Number(extractYamlScalar(gateYaml, "receipt_ttl_s"));
  const ttlSeconds = Number.isFinite(rawTtl) && rawTtl > 0 ? Math.round(rawTtl) : 3600;
  const receiptPath = resolveConfiguredPath(absDir, gateYaml, "receipt_path", ".robot-gate/gate_receipt.json");
  const raw = safeReadJson(receiptPath) || safeReadJson(path.join(absDir, ".robot-gate", "gate_receipt.json"));

  const computeAgeInfo = (tsUtc) => {
    const parsedMs = tsUtc ? Date.parse(tsUtc) : Number.NaN;
    const ageSeconds = Number.isFinite(parsedMs) ? Math.max(0, Math.round((Date.now() - parsedMs) / 1000)) : null;
    return { ageSeconds, ttlSeconds, expired: ageSeconds !== null && ttlSeconds > 0 && ageSeconds > ttlSeconds };
  };

  const emptyStages = {
    manifest_provenance: "NOT_MEASURED",
    hardware_drift: "NOT_MEASURED",
    regression_suite: "NOT_MEASURED",
    audit_integrity: "NOT_MEASURED",
  };
  if (!raw || typeof raw !== "object") {
    return {
      present: false, format: "none", passed: false, simOnlyPassed: false, tsUtc: null,
      ageSeconds: null, ttlSeconds, expired: false, embodiment: null, fingerprint: null,
      ...emptyStages, stages: emptyStages, stageDetails: [], needsLiveCheck: true,
    };
  }

  if (Array.isArray(raw.stages)) {
    const stageMap = { ...emptyStages };
    const stageDetails = [];
    for (const st of raw.stages) {
      if (!st || typeof st !== "object" || !st.name) continue;
      const status = normalizeStageStatus(st.status, st.passed);
      if (STAGE_NAMES.includes(st.name)) stageMap[st.name] = status;
      stageDetails.push({
        name: String(st.name),
        status,
        passed: status === "PASS",
        summary: typeof st.summary === "string" ? st.summary : null,
        metrics: st.metrics && typeof st.metrics === "object" ? st.metrics : null,
      });
    }
    const tsUtc = raw.ts_utc || raw.tsUtc || null;
    const { ageSeconds, expired } = computeAgeInfo(tsUtc);
    const allStagesPassed = Boolean(raw.passed) && stageMap.hardware_drift === "PASS";
    return {
      present: true, format: "python_4stage", passed: Boolean(raw.passed) && !expired,
      simOnlyPassed: Boolean(raw.sim_only_passed ?? raw.passed), tsUtc, ageSeconds, ttlSeconds, expired,
      embodiment: raw.embodiment || raw.cellName || null, fingerprint: raw.fingerprint || null,
      ...stageMap, stages: stageMap, stageDetails, needsLiveCheck: !allStagesPassed || expired,
    };
  }

  const verdictAllow = String(raw.verdict || "").toUpperCase() === "ALLOW";
  const jsStages = {
    manifest_provenance: verdictAllow ? "PASS" : "FAIL",
    hardware_drift: "NOT_MEASURED",
    regression_suite: verdictAllow ? "PASS" : "FAIL",
    audit_integrity: verdictAllow ? "PASS" : "NOT_MEASURED",
  };
  const tsUtc = raw.tsUtc || raw.ts_utc || null;
  const { ageSeconds, expired } = computeAgeInfo(tsUtc);
  return {
    present: true, format: "js_receipt", passed: verdictAllow && !expired, simOnlyPassed: verdictAllow,
    tsUtc, ageSeconds, ttlSeconds, expired,
    embodiment: raw.cellName || raw.preset || null, fingerprint: raw.envelopeSha256 || raw.planHash || null,
    ...jsStages, stages: jsStages,
    stageDetails: STAGE_NAMES.map((name) => ({
      name,
      status: jsStages[name],
      passed: jsStages[name] === "PASS",
      summary: name === "hardware_drift" ? "Run live hardware check (L0) to measure drift" : raw.goal || null,
      metrics: null,
    })),
    needsLiveCheck: true,
  };
}

export function readGatewayConfigHints(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const attestEnv = safeReadText(path.join(absDir, "gateway-attestation.env"));
  const m = attestEnv ? /^\s*(?:export\s+)?ROBOT_MD_ATTESTATION_KID\s*=\s*["']?([^"'\r\n#]+)["']?/m.exec(attestEnv) : null;
  const attestationKid = m && m[1].trim() ? m[1].trim() : null;

  const spocPath = path.join(absDir, ".robot-gate", "spoc_lease.json");
  if (!fs.existsSync(spocPath)) {
    return {
      attestationKid,
      spocStatus: "CLEAR",
      spocLease: { present: false, active: false, expired: false, holder: null, actor: null, expiresAtUtc: null },
    };
  }
  const raw = safeReadJson(spocPath);
  if (!raw || typeof raw !== "object") return { attestationKid, spocStatus: "TAMPERED", spocLease: null };

  const expiresEpoch = Number(raw.expires_epoch_s);
  const expired = Number.isFinite(expiresEpoch) && Date.now() / 1000 > expiresEpoch;
  const holder = raw.holder ? String(raw.holder) : null;
  const active = String(raw.status || "").toLowerCase() === "active" && !expired;
  return {
    attestationKid,
    spocStatus: active && holder ? `LOCKED (${holder})` : expired ? "EXPIRED" : "CLEAR",
    spocLease: { present: true, active, expired, holder, actor: raw.actor || null, expiresAtUtc: raw.expires_at_utc || null },
  };
}

/* Open-Source Stack Lineage & Strictly Opt-In Integrations Inspector */
function findLocalExecutableSync(binName) {
  const dirs = (process.env.PATH || "").split(path.delimiter).filter(Boolean);
  for (const extra of [path.join(os.homedir(), ".local", "bin"), path.join(os.homedir(), ".local", "share", "uv", "tools", binName, "bin")]) {
    if (!dirs.includes(extra)) dirs.push(extra);
  }
  for (const dir of dirs) {
    try {
      const candidate = path.join(dir, binName);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
    } catch {
      // ignore
    }
  }
  return null;
}

function hasUvToolInstalledSync(toolName) {
  try {
    const toolDir = path.join(os.homedir(), ".local", "share", "uv", "tools", toolName);
    return fs.existsSync(toolDir) && fs.statSync(toolDir).isDirectory();
  } catch {
    return false;
  }
}

export function parseGateIntegrations(gateYamlText) {
  const result = {
    robot_md_gateway: { enabled: false },
    robot_md: { enabled: false },
    rcan: { enabled: false },
    rrf: { enabled: false, url: null },
    castor_hal: { enabled: false },
    cell_memory: { enabled: false },
    local_vlm: { enabled: false },
    micro_head: { enabled: false },
  };
  if (!gateYamlText || typeof gateYamlText !== "string") return result;

  let inIntegrations = false, integrationsIndent = 0, activeKey = null, keyIndent = 0;
  for (const rawLine of gateYamlText.split(/\r?\n/)) {
    const stripped = rawLine.replace(/#.*$/, "");
    if (!stripped.trim()) continue;
    const indent = stripped.search(/\S/);
    const trimmed = stripped.trim();

    if (!inIntegrations) {
      if (indent === 0 && /^integrations\s*:/.test(trimmed)) {
        inIntegrations = true;
        integrationsIndent = indent;
        activeKey = null;
      }
      continue;
    }
    if (indent <= integrationsIndent) {
      inIntegrations = false;
      activeKey = null;
      continue;
    }
    const secMatch = trimmed.match(/^(robot_md_gateway|robot_md|rcan|rrf|castor_hal|cell_memory|local_vlm|micro_head)\s*:\s*(.*)$/);
    if (secMatch && (activeKey === null || indent <= keyIndent)) {
      activeKey = secMatch[1];
      keyIndent = indent;
      const inlineVal = secMatch[2].trim();
      if (inlineVal === "true" || inlineVal === "false") result[activeKey].enabled = parseYamlBool(inlineVal);
      continue;
    }
    if (activeKey && indent > keyIndent) {
      const kv = trimmed.match(/^([A-Za-z0-9_]+)\s*:\s*(.*)$/);
      if (kv && kv[1] === "enabled") result[activeKey].enabled = parseYamlBool(kv[2].trim());
      else if (kv && kv[1] === "url" && activeKey === "rrf") result.rrf.url = parseYamlNullableString(kv[2].trim());
    }
  }
  return result;
}

export function normalizeOptInConfig(optIn = {}) {
  const src = optIn && typeof optIn === "object" ? optIn : {};
  const rrfUrl = parseYamlNullableString(src.rrfUrl ?? src.rrf_url ?? null);
  const rrf = src.rrf !== undefined ? Boolean(src.rrf) : Boolean(rrfUrl);
  return {
    robotMdGateway: Boolean(src.robotMdGateway ?? src.robot_md_gateway ?? false),
    robotMd: Boolean(src.robotMd ?? src.robot_md ?? false),
    rcan: Boolean(src.rcan ?? false),
    rrf,
    rrfUrl: rrf ? rrfUrl : null,
    castorHal: Boolean(src.castorHal ?? src.castor_hal ?? false),
    cellMemory: Boolean(src.cellMemory ?? src.cell_memory ?? src.enableCellMemory ?? false),
    localVlm: Boolean(src.localVlm ?? src.local_vlm ?? src.enableLocalVlm ?? false),
    microHead: Boolean(src.microHead ?? src.micro_head ?? src.enableMicroHead ?? false),
  };
}

export function readOssStackStatus(workspaceDir, { gatewayReachable = false } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const integrations = parseGateIntegrations(safeReadText(path.join(absDir, "gate.yaml")));
  const hasTool = (name, alt = null) =>
    Boolean(findLocalExecutableSync(name) || (alt && findLocalExecutableSync(alt)) || hasUvToolInstalledSync(name));
  const hasRcanKeysFile =
    fs.existsSync(path.join(absDir, ".well-known", "rcan-keys.json")) || fs.existsSync(path.join(absDir, "rcan-keys.json"));
  let hasRrfKeys = false;
  try {
    const rrfDir = path.join(absDir, "keys", "rrf");
    hasRrfKeys = fs.existsSync(rrfDir) && fs.readdirSync(rrfDir).some((f) => f.endsWith(".pem") || f.endsWith(".json"));
  } catch {
    hasRrfKeys = false;
  }
  const hasCellMemoryPack = fs.existsSync(path.join(absDir, ".robot-gate", "memory", "cell_memory.graftmem.json"));
  let hasMicroHeadAdapter = false;
  try {
    const adDir = path.join(absDir, ".robot-gate", "memory", "adapters");
    hasMicroHeadAdapter = fs.existsSync(adDir) && fs.readdirSync(adDir).some((f) => /\.(onnx|json)$/i.test(f));
  } catch {
    hasMicroHeadAdapter = false;
  }

  return {
    schema: "graft.oss_stack/0.1",
    offlineFirst: true,
    core: {
      bounded_embodiment: {
        package: "bounded-embodiment", spec: "graft.envelope/0.2", canonical: "RFC8785-JCS", signing: "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
        active: true, offline: true,
        description: "Envelope 0.2 spatial and limit bounds, RFC 8785 JCS canonicalization, signed with ML-DSA-65 (FIPS 204) and Ed25519; both must verify.",
      },
      robot_md: {
        spec: "ROBOT.md/1.1", version: "1.1", active: true, offline: true,
        description: "Signed ROBOT.md v1.1 charter manifest with workspace bounds, keep-outs, and 0 PL/SIL safety boundary.",
      },
      graft_core: {
        package: "graft-core", spec: "graft.swept_path/0.2", active: true, offline: true,
        description: "Deterministic Kay-Kajiya continuous swept-path collision and margin verifier (Rust/JS kernel parity).",
      },
    },
    optIn: {
      robot_md_gateway: {
        id: "robot_md_gateway", label: "robot-md-gateway (:8080)", extra: "gateway",
        enabled: Boolean(integrations.robot_md_gateway.enabled),
        detected: Boolean(hasTool("robot-md-gateway") || gatewayReachable),
        optInCmd: 'uv tool install "robot-gate[gateway]"',
        description: "Optional local loopback (:8080) bearer enforcement and SPOC attestation gateway.",
      },
      robot_md: {
        id: "robot_md", label: "robot-md", extra: "robot-md",
        enabled: Boolean(integrations.robot_md.enabled), detected: hasTool("robot-md"),
        optInCmd: 'uv tool install "robot-gate[robot-md]"',
        description: "Optional ROBOT.md CLI and schema authoring toolkit.",
      },
      rcan: {
        id: "rcan", label: "RCAN (rcan-keys.json)", extra: "rcan",
        enabled: Boolean(integrations.rcan.enabled), detected: Boolean(hasTool("rcan") || hasRcanKeysFile),
        optInCmd: 'uv tool install "robot-gate[rcan]"',
        description: "Optional RCAN protocol and /.well-known/rcan-keys.json key-set verification.",
      },
      rrf: {
        id: "rrf", label: "RRF Key Resolver", extra: null,
        enabled: Boolean(integrations.rrf.enabled), detected: Boolean(hasRrfKeys || integrations.rrf.url),
        url: integrations.rrf.url || null,
        optInCmd: "robot-gate init --rrf-url https://robotregistryfoundation.org",
        description: "Optional Robot Registry Foundation (RRF) key-set resolver (offline local keys by default).",
      },
      castor_hal: {
        id: "castor_hal", label: "castor-hal", extra: "hal",
        enabled: Boolean(integrations.castor_hal.enabled), detected: hasTool("castor-hal", "castor"),
        optInCmd: 'uv tool install "robot-gate[hal]"',
        description: "Optional Serial/CAN/ROS 2 hardware abstraction drivers for physical actuators.",
      },
      cell_memory: {
        id: "cell_memory", label: "Cell Swap Memory (.graftmem)", extra: "memory",
        enabled: Boolean(integrations.cell_memory.enabled), detected: hasCellMemoryPack,
        optInCmd: 'uv tool install "robot-gate[memory]"',
        description: "Optional Tier-1 signed Cell Swap Memory (graft.cell_memory/0.1, <10ms lookup, 0 PL/SIL).",
      },
      local_vlm: {
        id: "local_vlm", label: "Local VLM (Ollama/vLLM/llama.cpp)", extra: "vlm",
        enabled: Boolean(integrations.local_vlm.enabled), detected: Boolean(hasTool("ollama") || hasTool("vllm") || hasTool("llama-server")),
        optInCmd: 'uv tool install "robot-gate[vlm]"',
        description: "Optional Tier-2 loopback-only local VLM critic with adjustable LoRA adapters (0 PL/SIL).",
      },
      micro_head: {
        id: "micro_head", label: "T1 ONNX Micro-Head", extra: "memory",
        enabled: Boolean(integrations.micro_head.enabled), detected: hasMicroHeadAdapter,
        optInCmd: 'uv tool install "robot-gate[memory]"',
        description: "Optional ultra-small Tier-1 ONNX grasp/contact micro-head runner (<5MB, 0 PL/SIL).",
      },
    },
  };
}

/* Keypair, Signature, and Hash-Chain Verification */
export function ensureCellKeypair(workspaceDir) {
  const privPath = path.join(workspaceDir, CELL_PRIVATE_KEY_REL);
  const pubPath = path.join(workspaceDir, CELL_PUBLIC_KEY_REL);
  const keysDir = path.dirname(privPath);
  const existingPriv = safeReadText(privPath);
  const existingPub = safeReadText(pubPath);

  if (existingPriv && existingPub) {
    try {
      fs.chmodSync(privPath, 0o600);
    } catch {
      // ignore
    }
    const pub = tryLoadPublicKey(existingPub);
    return {
      privateKeyText: existingPriv,
      publicKeyText: existingPub,
      kid: deriveKidFromPublicKey(existingPub),
      pqKid: pub ? pub.pqKid : null,
      privPath,
      pubPath,
      created: false,
    };
  }

  // A legacy Ed25519-only cell (robot_gate.key.pem) cannot sign new records. Upgrade it: keep the
  // Ed25519 half (so the kid stays the same) and add an ML-DSA-65 half, written as hybrid JSON.
  ensureDir(keysDir);
  const legacyPriv = safeReadText(path.join(workspaceDir, LEGACY_PRIVATE_KEY_REL));
  let kp;
  if (legacyPriv && legacyPriv.includes("PRIVATE KEY")) {
    const up = generateHybridKeypair(legacyPriv);
    kp = {
      privateKeyText: up.privateKeyJson,
      publicKeyText: up.publicKeyJson,
      kid: deriveKidFromPublicKey(up.publicPem),
      pqKid: up.pqKid,
    };
  } else {
    kp = generateCellKeypair();
  }
  repointGateYamlKeys(workspaceDir);
  writeAtomic(privPath, kp.privateKeyText, 0o600);
  writeAtomic(pubPath, kp.publicKeyText, 0o644);
  return {
    privateKeyText: kp.privateKeyText,
    publicKeyText: kp.publicKeyText,
    kid: kp.kid,
    pqKid: kp.pqKid,
    privPath,
    pubPath,
    created: true,
  };
}

/** Point gate.yaml at the hybrid key files when it still names the legacy PEM files. */
function repointGateYamlKeys(workspaceDir) {
  const gatePath = path.join(workspaceDir, "gate.yaml");
  const text = safeReadText(gatePath);
  if (!text) return;
  const next = text
    .replaceAll(LEGACY_PUBLIC_KEY_REL, CELL_PUBLIC_KEY_REL)
    .replaceAll(LEGACY_PRIVATE_KEY_REL, CELL_PRIVATE_KEY_REL);
  if (next !== text) writeAtomic(gatePath, next, 0o644);
}

function normalizePublicKeyList(publicKeyOrList) {
  if (!publicKeyOrList) return [];
  const rawList = Array.isArray(publicKeyOrList) ? publicKeyOrList : [publicKeyOrList];
  const out = [];
  const seen = new Set();
  for (const item of rawList) {
    const text =
      typeof item === "string" ? item : item && typeof item === "object" ? item.text || item.pem : null;
    if (typeof text === "string" && text.trim().length > 0 && !seen.has(text)) {
      seen.add(text);
      out.push(text);
    }
  }
  return out;
}

function looksLikePublicKeyText(text) {
  if (!text) return false;
  if (text.includes("BEGIN PUBLIC KEY")) return true;
  if (!text.trimStart().startsWith("{")) return false;
  try {
    const doc = JSON.parse(text);
    // Never treat a private key file as a trusted public key source.
    if (doc && doc.ed25519 && doc.ed25519.sec) return false;
    if (doc && doc.ml_dsa && (doc.ml_dsa.seed || doc.ml_dsa.sec)) return false;
  } catch {
    return false;
  }
  return tryLoadPublicKey(text) !== null;
}

/**
 * Resolves trusted workspace public keys in priority order (each may be pqc-hybrid-v1 key-file
 * JSON or a legacy Ed25519 PEM):
 * 1. `public_key_path` declared in `gate.yaml`
 * 2. `.robot-gate/keys/robot_gate.pub.json` (then legacy `robot_gate.pub.pem`)
 * 3. `keys/manifest-ed25519-public.pem`
 * 4. `keys/rrf/<kid>.json` / `keys/rrf/<kid>.pem` (when `kid` is a safe identifier)
 * Each entry: { path, text, pem (same as text, kept for older callers), source, profile }.
 */
export function resolveCellPublicKeys(workspaceDir, { gateYamlText = null, kid = null } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateText = gateYamlText !== null ? gateYamlText : safeReadText(path.join(absDir, "gate.yaml"));
  const candidates = [];
  const configuredPath = resolveConfiguredPath(absDir, gateText, "public_key_path", null);
  if (configuredPath) candidates.push({ path: configuredPath, source: "gate_yaml" });
  candidates.push({ path: path.join(absDir, CELL_PUBLIC_KEY_REL), source: "robot_gate_keys" });
  candidates.push({ path: path.join(absDir, LEGACY_PUBLIC_KEY_REL), source: "robot_gate_keys_legacy" });
  candidates.push({
    path: path.join(absDir, "keys", "manifest-ed25519-public.pem"),
    source: "manifest_keys",
  });
  if (typeof kid === "string" && /^[A-Za-z0-9._-]+$/.test(kid)) {
    candidates.push({ path: path.join(absDir, "keys", "rrf", `${kid}.json`), source: "rrf_keys" });
    candidates.push({ path: path.join(absDir, "keys", "rrf", `${kid}.pem`), source: "rrf_keys" });
  }

  const seenPaths = new Set();
  const seenTexts = new Set();
  const keys = [];
  for (const c of candidates) {
    const normPath = path.resolve(c.path);
    if (seenPaths.has(normPath)) continue;
    seenPaths.add(normPath);
    const text = safeReadText(normPath);
    if (!text || !looksLikePublicKeyText(text) || seenTexts.has(text)) continue;
    seenTexts.add(text);
    const loaded = tryLoadPublicKey(text);
    keys.push({
      path: normPath,
      text,
      pem: text,
      source: c.source,
      profile: loaded && loaded.isHybrid ? PROFILE_HYBRID : PROFILE_ED25519,
    });
  }
  return keys;
}

/** Sign ROBOT.md (body before the footer) with the cell's hybrid key: a v=3 footer, exactly as
 * `robot-md sign-manifest` writes it. */
export function signRobotMdContent(bodyWithoutFooter, privateKeyText, kid) {
  const body = bodyWithoutFooter.replace(/\n+$/, "");
  const pub = tryLoadPublicKey(privateKeyText);
  if (!pub || !pub.isHybrid || !pub.pqKid) {
    throw new Error("ROBOT.md v=3 footers need a pqc-hybrid-v1 key (ML-DSA-65 + Ed25519)");
  }
  const sig = signRecord(manifestPreimage(body), privateKeyText);
  return `${body}\n<!-- ROBOT-MD-SIG v=3 kid=${kid} pq_kid=${pub.pqKid} sig=${sig} -->\n`;
}

/** Legacy classical Ed25519 v=2 ROBOT.md signer (kept for RCAN v=2 backward-compat tests). */
export function signRobotMdContentV2(bodyWithoutFooter, privateKeyPem, kid) {
  const bodyWithoutNl = String(bodyWithoutFooter || "").replace(/\r?\n$/, "");
  const sig = crypto.sign(null, Buffer.from(`${MANIFEST_SIG_V2_CONTEXT}${bodyWithoutNl}`, "utf8"), privateKeyPem).toString("base64");
  return `${bodyWithoutNl}\n<!-- ROBOT-MD-SIG v=2 kid=${kid} sig=${sig} -->\n`;
}

export function patchExistingRobotMdBounds(existingRobotMd, normalizedWs) {
  if (typeof existingRobotMd !== "string" || !existingRobotMd.includes("bounds_mm:")) return null;
  const match = SIG_FOOTER_RE.exec(existingRobotMd);
  const body = match ? existingRobotMd.slice(0, match.index) : existingRobotMd;
  const boundsIdx = body.indexOf("bounds_mm:");
  if (boundsIdx < 0) return null;

  const minsMm = normalizedWs.min_m.map((v) => Math.round(Number(v) * 1000));
  const maxsMm = normalizedWs.max_m.map((v) => Math.round(Number(v) * 1000));
  let tail = body.slice(boundsIdx);
  let replacedAxes = 0;

  for (const [axis, lo, hi] of [["x", minsMm[0], maxsMm[0]], ["y", minsMm[1], maxsMm[1]], ["z", minsMm[2], maxsMm[2]]]) {
    const blockRe = new RegExp(`(^([ \\t]+)${axis}:\\r?\\n)(\\2[ \\t]+-\\s*-?\\d+(?:\\.\\d+)?\\r?\\n)(\\2[ \\t]+-\\s*-?\\d+(?:\\.\\d+)?)`, "m");
    const flowRe = new RegExp(`(^([ \\t]+)${axis}:\\s*\\[)\\s*-?\\d+(?:\\.\\d+)?\\s*,\\s*-?\\d+(?:\\.\\d+)?\\s*(\\])`, "m");
    if (blockRe.test(tail)) {
      tail = tail.replace(blockRe, (_m, head, indent, line1) => {
        const dashIndent = line1.match(/^([ \t]+-\s*)/)?.[1] || `${indent}  - `;
        return `${head}${dashIndent}${lo}\n${dashIndent}${hi}`;
      });
      replacedAxes += 1;
    } else if (flowRe.test(tail)) {
      tail = tail.replace(flowRe, `$1${lo}, ${hi}$3`);
      replacedAxes += 1;
    }
  }
  return replacedAxes === 3 ? `${body.slice(0, boundsIdx)}${tail}` : null;
}

/** First verified result across keys, else the first failure (fail closed). */
function verifyAcrossKeys(keys, attempt) {
  let firstFail = null;
  for (const key of keys) {
    const r = attempt(key);
    if (r.ok) return r;
    firstFail = firstFail || r;
  }
  return firstFail || { ok: false, profile: null, reason: "no public key available" };
}

export function verifyRobotMdSignature(robotMdText, publicKeyOrList, { requirePq = false } = {}) {
  if (!robotMdText || typeof robotMdText !== "string") {
    return { hasFooter: false, signed: false, valid: false, kid: null, sig: null, sha256: null, profile: null };
  }
  const sha256 = sha256Hex(robotMdText);
  const match = SIG_FOOTER_RE.exec(robotMdText);
  if (!match) {
    return { hasFooter: false, signed: false, valid: false, kid: null, sig: null, sha256, profile: null };
  }
  const { v: version = null, kid, sig } = match.groups;
  const pqKid = match.groups.pqKid || null;
  const body = robotMdText.slice(0, match.index);
  const footerVersion = version === null || version === undefined ? "legacy" : version;
  const keys = normalizePublicKeyList(publicKeyOrList);
  const isHybridSig = sig.startsWith(`${PROFILE_HYBRID}.`);
  let res;
  if (footerVersion === "3") {
    res = pqKid
      ? verifyAcrossKeys(keys, (key) => verifyRecord(manifestPreimage(body), sig, key, { alg: PROFILE_HYBRID, requirePq, pqKid }))
      : { ok: false, profile: null, reason: "v=3 footer carries no pq_kid" };
  } else if (footerVersion === "2") {
    res = pqKid || isHybridSig
      ? { ok: false, profile: null, reason: "v=2 footer carries a hybrid signature" }
      : verifyAcrossKeys(keys, (key) => verifyRecord(manifestPreimage(body), sig, key, { alg: "ed25519", requirePq }));
  } else if (footerVersion === "legacy") {
    // Older unversioned footer: Ed25519 over the bare body, with or without the newline before
    // the footer. Classical signature only; refused for hybrid keys and under requirePq.
    if (pqKid || isHybridSig) {
      res = { ok: false, profile: null, reason: "unversioned footer carries a hybrid signature; re-sign to v=3" };
    } else {
      const payloads = [Buffer.from(body, "utf8"), Buffer.from(`${body}\n`, "utf8")];
      res = verifyAcrossKeys(keys, (key) => {
        let first = null;
        for (const p of payloads) {
          const r = verifyRecord(p, sig, key, { alg: "ed25519", requirePq });
          if (r.ok) return r;
          first = first || r;
        }
        return first;
      });
    }
  } else {
    res = { ok: false, profile: null, reason: `unknown ROBOT-MD-SIG footer version v=${version}` };
  }
  return {
    hasFooter: true,
    signed: res.ok,
    valid: res.ok,
    version: version ? Number(version) : 1,
    kid,
    pqKid,
    sig,
    sha256,
    footerVersion,
    profile: res.ok ? res.profile : null,
    profileLabel: res.ok ? describeProfile(res.profile) : "invalid",
    reason: res.reason,
  };
}

export function verifyEnvelopeSignature(envelopeObj, publicKeyOrList, { requirePq = false } = {}) {
  if (!envelopeObj || typeof envelopeObj !== "object" || !envelopeObj.signature) {
    return { signed: false, valid: false, kid: null, sha256: null, profile: null };
  }
  const { signature, ...unsigned } = envelopeObj;
  let canonical;
  try {
    canonical = canonicalizeJcs(unsigned);
  } catch {
    return { signed: false, valid: false, kid: null, sha256: null, profile: null };
  }
  const computedSha = sha256Hex(canonical);
  const keys = normalizePublicKeyList(publicKeyOrList);
  const fail = (kid, reason) => ({ signed: false, valid: false, kid, sha256: computedSha, profile: null, reason });

  // bounded-embodiment Envelope 0.2 signature list: [{ alg, kid, pq_kid?, sig }].
  // Envelope 0.2's schema only allows {alg, kid, sig} with base64url values, so robot-gate writes the
  // hybrid as bounded-embodiment's two entries, "Ed25519" + "ML-DSA-65" over the same bytes. An
  // Ed25519 entry is paired with an ML-DSA-65 entry and checked as one pqc-hybrid-v1 signature.
  // Every entry must verify; at least one must be present; an unpaired ML-DSA-65 entry fails.
  if (Array.isArray(signature)) {
    if (signature.length === 0) return fail(null, "no signature entries");
    let firstKid = null;
    let verifiedProfiles = [];
    const mlEntries = signature.filter((e) => e && typeof e === "object" && e.alg === "ML-DSA-65" && typeof e.sig === "string");
    const usedMl = new Set();
    for (const entry of signature) {
      if (!entry || typeof entry !== "object" || typeof entry.sig !== "string") {
        return fail(firstKid, "malformed signature entry");
      }
      if (!firstKid && entry.kid) firstKid = entry.kid;
      const alg = typeof entry.alg === "string" ? entry.alg : null;
      if (alg !== PROFILE_HYBRID && alg !== "Ed25519" && alg !== "ed25519") continue;
      const check = (sig, a) =>
        verifyAcrossKeys(keys, (key) =>
          verifyCanonicalObject(unsigned, sig, key, {
            alg: a,
            requirePq,
            pqKid: typeof entry.pq_kid === "string" ? entry.pq_kid : null,
          }),
        );
      let r = null;
      if (alg !== PROFILE_HYBRID) {
        for (const ml of mlEntries) {
          if (usedMl.has(ml)) continue;
          const pr = check(`${PROFILE_HYBRID}.${entry.sig}.${ml.sig}`, PROFILE_HYBRID);
          if (pr.ok) {
            usedMl.add(ml);
            r = pr;
            break;
          }
        }
      }
      if (!r) r = check(entry.sig, alg);
      if (!r.ok) return fail(entry.kid || firstKid, r.reason);
      verifiedProfiles.push(r.profile);
    }
    if (mlEntries.some((m) => !usedMl.has(m))) {
      return fail(firstKid, "ML-DSA-65 entry has no matching Ed25519 entry; both halves are required");
    }
    if (verifiedProfiles.length === 0) return fail(firstKid, "no supported signature entry");
    const profile = verifiedProfiles.every((p) => p === PROFILE_HYBRID) ? PROFILE_HYBRID : PROFILE_ED25519;
    return { signed: true, valid: true, kid: firstKid, sha256: computedSha, profile, reason: "ok" };
  }

  // graft.envelope/0.2 detached object: { alg?, kid, pq_kid?, sha256, sig, ... }.
  const shaOk = !signature.sha256 || signature.sha256 === computedSha;
  const alg = typeof signature.alg === "string" ? signature.alg : null;
  const r = verifyAcrossKeys(keys, (key) =>
    verifyCanonicalObject(unsigned, signature.sig, key, {
      alg,
      requirePq,
      pqKid: typeof signature.pq_kid === "string" ? signature.pq_kid : null,
    }),
  );
  const valid = Boolean(shaOk && r.ok);
  return {
    signed: valid,
    valid,
    kid: signature.kid || null,
    sha256: computedSha,
    profile: valid ? r.profile : null,
    reason: shaOk ? r.reason : "sha256 mismatch (tampered envelope)",
  };
}

function escapeNonAsciiJson(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    out += code >= 0x80 ? `\\u${code.toString(16).padStart(4, "0")}` : str[i];
  }
  return out;
}

export function verifyAuditChain(auditLogPath, publicKeyPem = null) {
  const text = safeReadText(auditLogPath);
  const lines = text ? text.split(/\r?\n/).filter((l) => l.trim().length > 0) : [];
  if (!lines.length) return { valid: true, count: 0, lastHash: ZERO_HASH, errors: [], entries: [], format: "empty" };

  const pems = normalizePublicKeyList(publicKeyPem);
  let prevHash = ZERO_HASH, seenJs = false, seenPy = false;
  const errors = [], entries = [];

  for (let i = 0; i < lines.length; i++) {
    let parsed;
    try {
      parsed = JSON.parse(lines[i]);
    } catch {
      errors.push(`Line ${i + 1}: malformed JSON`);
      continue;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      errors.push(`Line ${i + 1}: expected JSON object`);
      continue;
    }

    if (("hash" in parsed || "prev_hash" in parsed) && !("entryHash" in parsed)) {
      seenPy = true;
      if (parsed.prev_hash !== prevHash) errors.push(`Line ${i + 1}: prev_hash chain break`);
      if (typeof parsed.hash !== "string" || !parsed.hash.length) {
        errors.push(`Line ${i + 1}: missing hash field`);
        entries.push(parsed);
        continue;
      }
      const { hash: _h, ...unsigned } = parsed;
      try {
        const jcsStr = canonicalizeJcs(unsigned);
        const jcsHex = sha256Hex(jcsStr);
        const asciiHex = sha256Hex(escapeNonAsciiJson(jcsStr));
        if (![jcsHex, `sha256:${jcsHex}`, asciiHex, `sha256:${asciiHex}`].includes(parsed.hash)) {
          errors.push(`Line ${i + 1}: hash mismatch (tampered record)`);
        }
      } catch {
        errors.push(`Line ${i + 1}: non-canonical Python audit entry`);
        continue;
      }
      prevHash = parsed.hash;
      entries.push(parsed);
      continue;
    }

    if ("entryHash" in parsed || "prevHash" in parsed) {
      seenJs = true;
      if (parsed.seq !== i + 1) errors.push(`Line ${i + 1}: expected seq ${i + 1}, got ${parsed.seq}`);
      if (parsed.prevHash !== prevHash) errors.push(`Line ${i + 1}: prevHash chain break`);
      const { entryHash, signature, ...unsigned } = parsed;
      try {
        if (sha256Hex(canonicalizeJcs(unsigned)) !== entryHash) errors.push(`Line ${i + 1}: entryHash mismatch (tampered record)`);
      } catch {
        errors.push(`Line ${i + 1}: non-canonical entry`);
        continue;
      }
      if (pems.length > 0 && signature) {
        const r = verifyAcrossKeys(pems, (key) => verifyRecord(entryHash, signature, key));
        if (!r.ok) errors.push(`Line ${i + 1}: invalid audit entry signature (${r.reason})`);
      }
      prevHash = entryHash || prevHash;
      entries.push(parsed);
      continue;
    }

    errors.push(`Line ${i + 1}: unrecognized audit entry format (missing hash/entryHash)`);
    entries.push(parsed);
  }

  return {
    valid: errors.length === 0,
    count: entries.length,
    lastHash: prevHash,
    errors,
    entries,
    format: seenJs && seenPy ? "mixed" : seenPy ? "python" : seenJs ? "js" : "empty",
  };
}

/**
 * One line in the cell's record. Null when this account may not write it: a gate with its own Linux
 * account keeps the cell's record itself, and a record must never stand in the way of a HOLD.
 */
export function appendAuditEntry(workspaceDir, event, details = {}, actor = "graft-workbench") {
  try {
    return writeAuditEntry(workspaceDir, event, details, actor);
  } catch (err) {
    if (err?.code === "EACCES" || err?.code === "EPERM") return null;
    throw err;
  }
}

function writeAuditEntry(workspaceDir, event, details, actor) {
  const auditPath = path.join(workspaceDir, ".robot-gate", "audit_log.jsonl");
  const chain = verifyAuditChain(auditPath);
  ensureDir(path.dirname(auditPath));

  if (chain.count === 0 || chain.format === "python") {
    const decision = typeof details?.decision === "string" ? details.decision : typeof details?.verdict === "string" ? details.verdict : "ALLOW";
    const payload = {
      ts: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      event,
      decision,
      prev_hash: chain.lastHash,
      details: { actor, ...(details && typeof details === "object" ? details : {}) },
    };
    const fullEntry = { ...payload, hash: sha256Hex(canonicalizeJcs(payload)) };
    fs.appendFileSync(auditPath, canonicalizeJcs(fullEntry) + "\n", "utf8");
    return fullEntry;
  }

  const unsigned = { seq: chain.count + 1, tsUtc: new Date().toISOString(), event, actor, details, prevHash: chain.lastHash };
  const entryHash = sha256Hex(canonicalizeJcs(unsigned));
  // Legacy JS-format ledger: sign the entry hash with the cell's hybrid key when there is one.
  const privText = safeReadText(path.join(workspaceDir, CELL_PRIVATE_KEY_REL));
  const signature = privText ? signRecord(entryHash, privText) : null;
  const fullEntry = { ...unsigned, entryHash, ...(signature ? { signature } : {}) };
  fs.appendFileSync(auditPath, canonicalizeJcs(fullEntry) + "\n", "utf8");
  return fullEntry;
}

/* Document Builders (ROBOT.md v1.1, Envelope 0.2, gate.yaml, foreseen_changes, boundary, gateway) */
export function renderRobotMdBody({ cellName, organization, presetId, presetObj, workspace, keepOuts, limits, trustLevel = "L0_OBSERVE" }) {
  const wsMin = workspace.min_m, wsMax = workspace.max_m;
  const keepOutYaml = keepOuts.length === 0
    ? "  []"
    : keepOuts.map((k) => `  - name: ${yamlStr(k.id)}\n    id: ${yamlStr(k.id)}\n    min: ${fmtVec(k.min_m)}\n    max: ${fmtVec(k.max_m)}\n    min_m: ${fmtVec(k.min_m)}\n    max_m: ${fmtVec(k.max_m)}`).join("\n");
  const keepOutTable = keepOuts.length === 0
    ? "| _(none)_ | - | - |"
    : keepOuts.map((k) => `| \`${k.id}\` | \`${fmtVec(k.min_m)}\` | \`${fmtVec(k.max_m)}\` |`).join("\n");
  const toolsList = Array.isArray(presetObj?.allowedTools) && presetObj.allowedTools.length > 0 ? presetObj.allowedTools : ALLOWED_TOOLS;
  const toolsYaml = toolsList.map((t) => `  - ${yamlStr(t)}`).join("\n");

  return `---
schema_version: "1.1"
organization: ${yamlStr(organization)}
cell_name: ${yamlStr(cellName)}
robot_name: ${yamlStr(cellName)}
robot_id: ${yamlStr(cellName.toLowerCase().replace(/[^a-z0-9_-]+/g, "-"))}
preset: ${yamlStr(presetId)}
embodiment: ${yamlStr(presetObj.embodiment)}
hal_driver: ${yamlStr(presetObj.driver)}
dof: ${presetObj.dof}
frame_id: ${yamlStr(presetObj.frameId || "base_link")}
starting_trust_level: ${trustLevel}
hardware_safety_boundary:
  pl_sil_credit: 0
  statement: ${yamlStr(SAFETY_NOTICE)}
  iso_13850_hardwired_estop_required: true
  iso_13849_safety_relay_required: true
  software_hold_is_not_estop: true
workspace_box_m:
  x: [${wsMin[0]}, ${wsMax[0]}]
  y: [${wsMin[1]}, ${wsMax[1]}]
  z: [${wsMin[2]}, ${wsMax[2]}]
exclusion_boxes_m:
${keepOutYaml}
max_tcp_velocity_mps: ${limits.maxVelocityMps}
max_contact_force_n: ${limits.maxForceN}
min_bus_voltage_v: ${presetObj.busVoltageMinV ?? 10.8}
max_temp_c: ${presetObj.maxTempC ?? 58.0}
limits:
  max_tcp_velocity_mps: ${limits.maxVelocityMps}
  max_contact_force_n: ${limits.maxForceN}
  min_bus_voltage_v: ${presetObj.busVoltageMinV ?? 10.8}
  max_temp_c: ${presetObj.maxTempC ?? 58.0}
allowed_tools:
${toolsYaml}
---

# ${cellName} - ROBOT.md Charter v1.1

> **Hardware Safety Boundary (0 PL/SIL Credit):** ${SAFETY_NOTICE}

## Identity & Embodiment

- **Organization:** ${organization}
- **Preset:** \`${presetId}\` (${presetObj.label})
- **Driver:** \`${presetObj.driver}\` (${presetObj.dof}-DoF, frame \`${presetObj.frameId || "base_link"}\`)
- **Starting Trust Tier:** \`${trustLevel}\` (looks only, no moves, until a person raises it)

## Signed Workspace Envelope (metres)

- **Keep-In Workspace:** \`min ${fmtVec(wsMin)}\` .. \`max ${fmtVec(wsMax)}\`
- **Velocity Ceiling:** \`${limits.maxVelocityMps} m/s\`
- **Contact Force Ceiling:** \`${limits.maxForceN} N\`

### Declared Keep-Out Zones

| Zone ID | Min (m) | Max (m) |
| --- | --- | --- |
${keepOutTable}

## Change Control (EU 2023/1230 Art. 3(16))

- **Tightening** (shrinking workspace, adding/expanding keep-outs, lowering limits) may be re-signed without trust demotion.
- **Widening** (expanding workspace, removing/shrinking keep-outs, raising limits) is a substantial modification that automatically demotes trust to \`L0_OBSERVE\` and requires human re-verification.
`;
}

export function buildSignedEnvelopeObject({
  cellName, organization, presetId, presetObj, workspace, keepOuts, limits, privateKeyText, kid,
}) {
  const unsigned = {
    schema: "graft.envelope/0.2",
    cell_name: cellName,
    organization,
    preset: presetId,
    embodiment: presetObj.embodiment,
    dof: presetObj.dof,
    frame_id: presetObj.frameId || "base_link",
    workspace: { min_m: workspace.min_m.map(Number), max_m: workspace.max_m.map(Number) },
    keep_outs: keepOuts.map((k) => ({ id: String(k.id), min_m: k.min_m.map(Number), max_m: k.max_m.map(Number) })),
    limits: { max_velocity_mps: Number(limits.maxVelocityMps), max_force_n: Number(limits.maxForceN) },
    home_m: presetObj.home_m.map(Number),
    hardware_safety_boundary: {
      pl_sil_credit: 0,
      iso_13850_hardwired_estop_required: true,
      iso_13849_safety_relay_required: true,
      software_hold_is_not_estop: true,
    },
    updated_at: new Date().toISOString(),
  };
  return privateKeyText ? { ...unsigned, signature: signCanonicalObject(unsigned, privateKeyText, kid) } : unsigned;
}

export function renderGateYaml({ cellName, presetId, kid = null, optIn = {} }) {
  const norm = normalizeOptInConfig(optIn);
  return `# Graft Robotics Gate Configuration (v0.6.2)
schema: "graft.gate/0.2"
cell_name: ${yamlStr(cellName)}
preset: ${yamlStr(presetId)}
manifest_path: "./ROBOT.md"
charter_path: "./ROBOT.md"
envelope_path: "./.robot-gate/envelope.json"
trust_ladder_path: "./.robot-gate/trust_ladder.json"
audit_path: "./.robot-gate/audit_log.jsonl"
audit_log_path: "./.robot-gate/audit_log.jsonl"
receipt_path: "./.robot-gate/gate_receipt.json"
public_key_path: "./${CELL_PUBLIC_KEY_REL}"
private_key_path: "./${CELL_PRIVATE_KEY_REL}"
${kid ? `signing_kid: ${yamlStr(kid)}\n` : ""}hardware_safety_boundary_path: "./hardware_safety_boundary.json"
starting_trust_level: "L0_OBSERVE"
fail_closed: true
require_envelope_signature: true
require_charter_signature: true
require_motion_precheck: true
integrations:
  robot_md_gateway:
    enabled: ${norm.robotMdGateway}
  robot_md:
    enabled: ${norm.robotMd}
  rcan:
    enabled: ${norm.rcan}
  rrf:
    enabled: ${norm.rrf}
    url: ${norm.rrfUrl ? yamlStr(norm.rrfUrl) : "null"}
  castor_hal:
    enabled: ${norm.castorHal}
  cell_memory:
    enabled: ${norm.cellMemory}
  local_vlm:
    enabled: ${norm.localVlm}
  micro_head:
    enabled: ${norm.microHead}
gateway:
  host: "127.0.0.1"
  port: 8080
  bearers_file: "./gateway/bearers.yaml"
cell_bridge:
  host: "127.0.0.1"
  port: 8785
`;
}

function renderForeseenChangesYaml({ cellName, presetId, organization = "Graft Robotics", privateKeyText = null, kid = null }) {
  const declaredBy = String(organization || cellName || "Integrators").trim() || "Integrators";
  const body = `# Foreseen changes for this cell (draft format 0.1).
# Declare only changes your risk assessment actually covers. Anything not listed
# goes to a named person for review. Edit and re-sign: robot-gate foreseen sign --dir .
version: 0.1-draft
declared_by: ${yamlStr(declaredBy)}
declared_on: '${new Date().toISOString().slice(0, 10)}'
risk_assessment_ref: 'PENDING-RA-REF (replace with your ISO 12100 risk assessment ref and re-sign)'
cell_name: ${yamlStr(cellName)}
preset: ${yamlStr(presetId)}
rules:
  - kind: limits
    direction: tighter_only
  - kind: hardware
    remeasure: true
  - kind: task
    paths:
      - skills/*
      - policies/*
  - kind: checks
    allow_added: true
  - kind: software
    log_only: true
    review_on: major_version`;
  if (privateKeyText && kid) {
    const pub = tryLoadPublicKey(privateKeyText);
    const pqKidPart = pub && pub.pqKid ? ` pq_kid=${pub.pqKid}` : "";
    const sig = signRecord(Buffer.from(body.replace(/\n+$/, ""), "utf8"), privateKeyText);
    return `${body}\n# FORESEEN-SIG kid=${kid}${pqKidPart} sig=${sig}\n`;
  }
  return `${body}\n`;
}

function buildHardwareSafetyBoundary({ cellName, presetId, organization = "Graft Robotics" }) {
  const plainDecl =
    "Graft Robotics software (robot-gate, graft-core, robot-md-gateway) is a software-only pre-flight check and audit layer. It claims 0 PL/SIL risk-reduction credit, is NOT a safety component under EU 2023/1230, and NEVER replaces a hardwired ISO 13850 emergency stop or ISO 13849-1 safety relays.";
  return {
    schema_version: "0.1-draft",
    status: "draft_template",
    cell_id: String(cellName || `${presetId}-cell-1`),
    embodiment: String(presetId || "so-arm101").replace(/-/g, "_"),
    rrn: null,
    organization: String(organization || "REPLACE: Manufacturer or System Integrator Legal Name"),
    updated_at_utc: new Date().toISOString(),
    software_pl_sil_credit: 0,
    zero_pl_sil_credit: true,
    non_safety_component_declaration: plainDecl,
    canonical_safety_boundary: plainDecl,
    safety_plc: {
      manufacturer: "REPLACE: e.g. Pilz / Siemens / Sick",
      model: "REPLACE: e.g. PNOZmulti 2 PNOZ m B0",
      firmware_version: "REPLACE: firmware revision",
      certificate_ref: "REPLACE: TUV / DGUV / Notified Body certificate number",
    },
    estop_circuit: {
      circuit_id: "REPLACE: e.g. ES-CELL-01",
      standard: "ISO 13850",
      stop_category: "0",
      hardwired_independent_of_host: true,
      actuators_power_removed: true,
      notes: "Hardwired emergency stop circuit removes actuator energy independently of host OS and robot-gate.",
    },
    functional_safety: {
      standard: "ISO 13849-1:2023",
      target_pl: "PLd",
      category: "Cat 3",
      sistema_report_ref: "REPLACE: e.g. SISTEMA-CELL-01-revA.pdf",
      sistema_sha256: null,
    },
    risk_assessment: {
      standard: "ISO 12100:2010",
      document_ref: "REPLACE: e.g. RA-2027-014",
      revision: "rev A",
      assessor: "REPLACE: Responsible safety engineer or consultant",
      date: new Date().toISOString().slice(0, 10),
    },
  };
}

function renderBearersYaml({ cellName, tokenHex, tokenSha256 }) {
  return `# Graft Robotics Gateway Bearers (chmod 0600, loopback-only)
# Starting bearer is strictly L0_OBSERVE (read-only / shadow-check / stop only; NO actuate scope).
bind_constraint: "127.0.0.1"
cell_name: ${yamlStr(cellName)}
bearers:
  - id: "local-l0-observe"
    tier: "L0_OBSERVE"
    loopback_only: true
    scopes:
      - "observe"
      - "shadow_check"
      - "estop"
    token_prefix: "graft_l0_${tokenHex.slice(0, 8)}"
    token_sha256: "${tokenSha256}"
    token: "graft_l0_${tokenHex}"
    created_at: "${new Date().toISOString()}"
`;
}

function renderStartGatewayScript() {
  return `#!/usr/bin/env bash
set -euo pipefail

# Graft Robotics Loopback Enforcement Gateway Launcher
# Software pre-flight boundary only (0 PL/SIL). Pair with hardwired ISO 13850 E-stop.

SCRIPT_DIR="$(cd "$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
CELL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

export ROBOT_MD_PATH="$CELL_DIR/ROBOT.md"
export ROBOT_MD_ENVELOPE_PATH="$CELL_DIR/.robot-gate/envelope.json"
export ROBOT_MD_BEARERS_FILE="$CELL_DIR/gateway/bearers.yaml"
export ROBOT_MD_MOTION_PRECHECK=1
export ROBOT_MD_REQUIRE_ENVELOPE_SIGNATURE=1

PORT="\${GRAFT_GATEWAY_PORT:-8080}"

exec uvx --from 'robot-md-gateway>=0.5.0a11' robot-md-gateway serve \\
  --host 127.0.0.1 \\
  --port "$PORT" \\
  --robot-md "$ROBOT_MD_PATH" \\
  --bearers "$ROBOT_MD_BEARERS_FILE"
`;
}

function formatTrustObject(tier, { leaseExpiresAt = null, cleanRuns = 0 } = {}) {
  return {
    level: tier.level,
    levelNumber: tier.levelNumber,
    label: tier.label,
    motionAllowed: tier.motionAllowed,
    speedScale: tier.speedScale,
    forceScale: tier.forceScale,
    leaseExpiresAt,
    cleanRuns,
  };
}

function buildTrustLadderInit(reason = "cell_scaffold_init") {
  const tier = getTrustTier("L0_OBSERVE");
  const tsUtc = new Date().toISOString();
  const entryUnsigned = { seq: 1, tsUtc, from: null, to: "L0_OBSERVE", reason, prevHash: ZERO_HASH };
  const entryHash = sha256Hex(canonicalizeJcs(entryUnsigned));
  return {
    schema: "graft.trust_ladder/0.2",
    ...formatTrustObject(tier),
    updatedAt: tsUtc,
    head_sha256: entryHash,
    history: [{ ...entryUnsigned, entryHash }],
  };
}

function appendTrustLadderTransition(existingLadder, toLevel, reason, extra = {}) {
  const ladder = existingLadder && Array.isArray(existingLadder.history) ? structuredClone(existingLadder) : buildTrustLadderInit("recovered_init");
  const tier = getTrustTier(toLevel);
  const tsUtc = new Date().toISOString();
  const last = ladder.history[ladder.history.length - 1];
  const entryUnsigned = { seq: ladder.history.length + 1, tsUtc, from: ladder.level, to: tier.level, reason, prevHash: last?.entryHash || last?.sha256 || ZERO_HASH };
  const entryHash = sha256Hex(canonicalizeJcs(entryUnsigned));

  Object.assign(ladder, formatTrustObject(tier, {
    leaseExpiresAt: tier.level === "L0_OBSERVE" ? null : extra.leaseExpiresAt !== undefined ? extra.leaseExpiresAt : ladder.leaseExpiresAt || null,
    cleanRuns: extra.resetCleanRuns ? 0 : typeof extra.cleanRuns === "number" ? extra.cleanRuns : ladder.cleanRuns || 0,
  }));
  ladder.updatedAt = tsUtc;
  ladder.head_sha256 = entryHash;
  ladder.history.push({ ...entryUnsigned, entryHash });
  return ladder;
}

function persistReceiptFiles(absDir, signedReceipt) {
  const gateReceiptPath = path.join(absDir, ".robot-gate", "gate_receipt.json");
  const motionReceiptPath = path.join(absDir, ".robot-gate", "motion_receipt.json");
  const serialized = JSON.stringify(signedReceipt, null, 2) + "\n";
  writeAtomic(motionReceiptPath, serialized, 0o644);
  const existing = safeReadJson(gateReceiptPath);
  const isPythonLatch = Boolean(
    existing &&
      existing.schema !== "graft.gate_receipt/0.2" &&
      (typeof existing.workspace_fingerprint === "string" || typeof existing.passed === "boolean" || (existing.stages && typeof existing.stages === "object")),
  );
  if (!isPythonLatch) writeAtomic(gateReceiptPath, serialized, 0o644);
}

/* Bounds Diff Calculator (Tighten vs Widen) */
export function computeBoundsDiff(oldEnvelope, newEnvelope, oldLimits = null, newLimits = null) {
  const changes = [];
  let widened = false, tightened = false;
  const axes = ["x", "y", "z"];
  const record = (isWiden, entry) => {
    if (isWiden) widened = true;
    else tightened = true;
    changes.push({ ...entry, direction: isWiden ? "WIDENED" : "TIGHTENED" });
  };

  if (oldEnvelope?.workspace && newEnvelope?.workspace) {
    for (let i = 0; i < 3; i++) {
      const dMin = Number(newEnvelope.workspace.min_m[i]) - Number(oldEnvelope.workspace.min_m[i]);
      const dMax = Number(newEnvelope.workspace.max_m[i]) - Number(oldEnvelope.workspace.max_m[i]);
      if (Math.abs(dMin) > DIFF_EPS) {
        record(dMin < 0, { target: `workspace.${axes[i]}_min`, from: oldEnvelope.workspace.min_m[i], to: newEnvelope.workspace.min_m[i], deltaM: Number(dMin.toFixed(4)) });
      }
      if (Math.abs(dMax) > DIFF_EPS) {
        record(dMax > 0, { target: `workspace.${axes[i]}_max`, from: oldEnvelope.workspace.max_m[i], to: newEnvelope.workspace.max_m[i], deltaM: Number(dMax.toFixed(4)) });
      }
    }
  }

  const oldKos = new Map((oldEnvelope?.keepOuts || oldEnvelope?.keep_outs || []).map((k) => [k.id, k]));
  const newKos = new Map((newEnvelope?.keepOuts || newEnvelope?.keep_outs || []).map((k) => [k.id, k]));
  for (const [id, oldBox] of oldKos.entries()) {
    const newBox = newKos.get(id);
    if (!newBox) {
      record(true, { target: `keepOut.${id}`, detail: `Keep-out '${id}' removed` });
      continue;
    }
    for (let i = 0; i < 3; i++) {
      const dMin = Number(newBox.min_m[i]) - Number(oldBox.min_m[i]);
      const dMax = Number(newBox.max_m[i]) - Number(oldBox.max_m[i]);
      if (Math.abs(dMin) > DIFF_EPS) {
        record(dMin > 0, { target: `keepOut.${id}.${axes[i]}_min`, from: oldBox.min_m[i], to: newBox.min_m[i], detail: `Keep-out '${id}' ${dMin > 0 ? "shrunk" : "expanded"} on -${axes[i]}` });
      }
      if (Math.abs(dMax) > DIFF_EPS) {
        record(dMax < 0, { target: `keepOut.${id}.${axes[i]}_max`, from: oldBox.max_m[i], to: newBox.max_m[i], detail: `Keep-out '${id}' ${dMax < 0 ? "shrunk" : "expanded"} on +${axes[i]}` });
      }
    }
  }
  for (const [id] of newKos.entries()) {
    if (!oldKos.has(id)) record(false, { target: `keepOut.${id}`, detail: `Keep-out '${id}' added` });
  }

  if (oldLimits && newLimits) {
    for (const key of ["maxVelocityMps", "maxForceN"]) {
      if (newLimits[key] !== undefined && oldLimits[key] !== undefined && Math.abs(newLimits[key] - oldLimits[key]) > DIFF_EPS) {
        record(newLimits[key] > oldLimits[key], { target: `limits.${key}`, from: oldLimits[key], to: newLimits[key] });
      }
    }
  }
  return { classification: widened ? "WIDENED" : tightened ? "TIGHTENED" : "UNCHANGED", widened, tightened, changes };
}

export const CNC_TENDING_TEMPLATES = Object.freeze({
  "cnc-haas-vf2": Object.freeze({
    label: "Haas VF-2 VMC tending cell",
    keepOuts: [
      { id: "cnc_enclosure_wall", min_m: [-1.15, 0.42, 0.0], max_m: [1.15, 1.15, 1.40] },
      { id: "cnc_door_frame_header", min_m: [-0.65, 0.28, 0.72], max_m: [0.65, 0.52, 1.40] },
      { id: "fixture_tray_deck", min_m: [-0.45, -0.45, -0.04], max_m: [0.45, 0.22, 0.015] },
    ],
  }),
  "cnc-tormach-1100mx": Object.freeze({
    label: "Tormach 1100MX mill tending cell",
    keepOuts: [
      { id: "cnc_enclosure_wall", min_m: [-0.95, 0.36, 0.0], max_m: [0.95, 0.95, 1.15] },
      { id: "cnc_door_frame_header", min_m: [-0.52, 0.24, 0.62], max_m: [0.52, 0.46, 1.15] },
      { id: "fixture_tray_deck", min_m: [-0.38, -0.38, -0.04], max_m: [0.38, 0.20, 0.015] },
    ],
  }),
  "cnc-fanuc-robodrill": Object.freeze({
    label: "FANUC ROBODRILL tending cell",
    keepOuts: [
      { id: "cnc_enclosure_wall", min_m: [-1.10, 0.40, 0.0], max_m: [1.10, 1.10, 1.35] },
      { id: "cnc_door_frame_header", min_m: [-0.60, 0.26, 0.68], max_m: [0.60, 0.50, 1.35] },
      { id: "fixture_tray_deck", min_m: [-0.42, -0.42, -0.04], max_m: [0.42, 0.22, 0.015] },
    ],
  }),
  "generic-vmc": Object.freeze({
    label: "Generic VMC CNC tending cell",
    keepOuts: [
      { id: "cnc_enclosure_wall", min_m: [-1.05, 0.38, 0.0], max_m: [1.05, 1.05, 1.30] },
      { id: "cnc_door_frame_header", min_m: [-0.55, 0.25, 0.66], max_m: [0.55, 0.48, 1.30] },
      { id: "fixture_tray_deck", min_m: [-0.40, -0.40, -0.04], max_m: [0.40, 0.20, 0.015] },
    ],
  }),
});

export function buildCncTendingKeepOuts(templateId, workspace = null) {
  const key = String(templateId || "none").trim().toLowerCase();
  if (!key || key === "none") return [];
  const tpl = CNC_TENDING_TEMPLATES[key];
  if (!tpl) {
    throw new Error(`Unknown cncTendingTemplate '${templateId}'. Allowed: none, ${Object.keys(CNC_TENDING_TEMPLATES).join(", ")}`);
  }
  const wsMin = Array.isArray(workspace?.min_m) ? workspace.min_m.map(Number) : null;
  const wsMax = Array.isArray(workspace?.max_m) ? workspace.max_m.map(Number) : null;
  return tpl.keepOuts.map((k) => {
    const min_m = k.min_m.map((v, i) => (wsMin ? Math.max(v, wsMin[i] - 0.05) : v));
    const max_m = k.max_m.map((v, i) => (wsMax ? Math.min(v, wsMax[i] + 0.05) : v));
    return { id: k.id, min_m, max_m };
  });
}

/* Public API: scaffoldCell / scaffoldRobotCell */
export function scaffoldCell({
  workspaceDir, preset = "demo-arm", cellName, organization = "Graft Robotics Lab",
  optIn = {}, mountHeightMm = 0, addChassisKeepOut = false, cncTendingTemplate = "none",
  enableCellMemory = undefined, enableLocalVlm = undefined, enableMicroHead = undefined,
} = {}) {
  if (!workspaceDir) throw new Error("workspaceDir is required for scaffoldCell");
  const mergedOptIn = {
    ...(optIn && typeof optIn === "object" ? optIn : {}),
    ...(enableCellMemory !== undefined ? { cellMemory: Boolean(enableCellMemory) } : {}),
    ...(enableLocalVlm !== undefined ? { localVlm: Boolean(enableLocalVlm) } : {}),
    ...(enableMicroHead !== undefined ? { microHead: Boolean(enableMicroHead) } : {}),
  };
  const absDir = path.resolve(workspaceDir);
  const replacedDir = keepOldCellFiles(absDir);
  ensureDir(path.join(absDir, ".robot-gate", "keys"));
  ensureDir(path.join(absDir, "gateway"));

  const presetId = normalizePresetId(preset);
  const presetObj = getPreset(presetId);
  const resolvedCellName = cellName?.trim() || `${presetId}-cell-01`;
  const resolvedOrg = organization?.trim() || "Graft Robotics Lab";
  const kp = ensureCellKeypair(absDir);

  const resolvedCncTemplate = String(cncTendingTemplate || "none").trim().toLowerCase() || "none";
  const { workspace, keepOuts, limits } = plannedBounds({ preset: presetId, mountHeightMm, addChassisKeepOut, cncTendingTemplate: resolvedCncTemplate });

  const robotMdSigned = signRobotMdContent(
    renderRobotMdBody({ cellName: resolvedCellName, organization: resolvedOrg, presetId, presetObj, workspace, keepOuts, limits, trustLevel: "L0_OBSERVE" }),
    kp.privateKeyText,
    kp.kid,
  );
  writeAtomic(path.join(absDir, "ROBOT.md"), robotMdSigned, 0o644);

  const signedEnvelope = buildSignedEnvelopeObject({
    cellName: resolvedCellName, organization: resolvedOrg, presetId, presetObj, workspace, keepOuts, limits, privateKeyText: kp.privateKeyText, kid: kp.kid,
  });
  const envelopeJsonText = JSON.stringify(signedEnvelope, null, 2) + "\n";
  writeAtomic(path.join(absDir, "envelope.json"), envelopeJsonText, 0o644);
  writeAtomic(path.join(absDir, ".robot-gate", "envelope.json"), envelopeJsonText, 0o644);

  writeAtomic(path.join(absDir, "gate.yaml"), renderGateYaml({ cellName: resolvedCellName, presetId, kid: kp.kid, optIn: mergedOptIn }), 0o644);
  writeAtomic(path.join(absDir, "foreseen_changes.yaml"), renderForeseenChangesYaml({ cellName: resolvedCellName, presetId, organization: resolvedOrg, privateKeyText: kp.privateKeyText, kid: kp.kid }), 0o644);
  writeJsonAtomic(path.join(absDir, "hardware_safety_boundary.json"), buildHardwareSafetyBoundary({ cellName: resolvedCellName, presetId, organization: resolvedOrg }), 0o644);

  const tokenHex = crypto.randomBytes(24).toString("hex");
  writeAtomic(path.join(absDir, "gateway", "bearers.yaml"), renderBearersYaml({ cellName: resolvedCellName, tokenHex, tokenSha256: sha256Hex(`graft_l0_${tokenHex}`) }), 0o600);
  writeAtomic(path.join(absDir, "gateway", "start-gateway.sh"), renderStartGatewayScript(), 0o755);
  // A ladder that robot-gate wrote stays the gate's own: it is lowered to L0, not replaced.
  const ladderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const oldLadder = safeReadJson(ladderPath);
  if (isGateTrustFile(oldLadder)) demoteGateTrustFile(ladderPath, oldLadder, "L0_OBSERVE", "cell_scaffold_init");
  else writeJsonAtomic(ladderPath, buildTrustLadderInit("cell_scaffold_init"), 0o644);

  // .robot-gate/gate_receipt.json (pqc-hybrid-v1 signed L0 home-pose receipt)
  const initialEval = evaluateSweptPlan({
    goal: "Initial L0_OBSERVE charter & home-pose verification",
    steps: [{ label: "Home perch check", tool: "arm.home", target_m: presetObj.home_m }],
    startTcp_m: presetObj.home_m,
    envelope: { workspace, keepOuts },
    limits, trustLevel: "L0_OBSERVE", signatureValid: true, softwareHold: false, mode: "preview", initialized: true,
  });
  const robotMdSha256 = sha256Hex(robotMdSigned);
  const receiptUnsigned = {
    schema: "graft.gate_receipt/0.2",
    receiptId: `rcpt-${sha256Hex(initialEval.planHash + initialEval.tsUtc).slice(0, 12)}`,
    cellName: resolvedCellName, preset: presetId, verdict: initialEval.approved ? "ALLOW" : "DENY",
    denyCodes: initialEval.denyCodes, trustLevel: "L0_OBSERVE", shadowOnly: true,
    planHash: initialEval.planHash, goal: initialEval.goal, minMarginMm: initialEval.minMarginMm,
    checkLatencyUs: initialEval.checkLatencyUs, robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256,
    tsUtc: initialEval.tsUtc, safetyBoundary: SAFETY_NOTICE,
  };
  const signedReceipt = { ...receiptUnsigned, signature: signCanonicalObject(receiptUnsigned, kp.privateKeyText, kp.kid) };
  writeJsonAtomic(path.join(absDir, ".robot-gate", "gate_receipt.json"), signedReceipt, 0o644);

  const auditEntry = appendAuditEntry(absDir, "CELL_SCAFFOLDED", {
    cellName: resolvedCellName, organization: resolvedOrg, preset: presetId, cncTendingTemplate: resolvedCncTemplate, trustLevel: "L0_OBSERVE",
    kid: kp.kid, robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256, receiptId: signedReceipt.receiptId, replacedDir,
  }, "cell-scaffolder");
  const files = [...SCAFFOLD_FILES, CELL_PRIVATE_KEY_REL, CELL_PUBLIC_KEY_REL, ".robot-gate/audit_log.jsonl"];

  return {
    ok: true, workspaceDir: absDir, cellName: resolvedCellName, organization: resolvedOrg, preset: presetId,
    cncTendingTemplate: resolvedCncTemplate, keepOutIds: keepOuts.map((k) => k.id),
    kid: kp.kid, robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256,
    receipt: signedReceipt, auditEntry, ossStack: readOssStackStatus(absDir),
    signedLimits: { workspace, keepOuts, limits },
    replacedDir,
    files,
    signedFiles: SCAFFOLD_FILES.filter((f) => carriesSignature(absDir, f)),
  };
}

export const scaffoldRobotCell = scaffoldCell;

/* Public API: updateBoundsAndResign */
export function updateBoundsAndResign({ workspaceDir, workspace, keepOuts, limits = null } = {}) {
  if (!workspaceDir) throw new Error("workspaceDir is required for updateBoundsAndResign");
  const absDir = path.resolve(workspaceDir);
  if (!isValidBox(workspace)) {
    return { ok: false, code: "INVALID_ENVELOPE_BOX", error: "Workspace AABB must have finite min_m < max_m on all 3 axes" };
  }
  const normalizedKeepOuts = Array.isArray(keepOuts)
    ? keepOuts.map((k, idx) => ({ id: String(k.id || k.name || `keepout_${idx + 1}`), min_m: (k.min_m || k.min || []).map(Number), max_m: (k.max_m || k.max || []).map(Number) }))
    : [];
  for (const ko of normalizedKeepOuts) {
    if (!isValidBox(ko)) return { ok: false, code: "INVALID_ENVELOPE_BOX", error: `Keep-out '${ko.id}' must have finite min_m < max_m on all 3 axes` };
  }
  const normalizedWs = { min_m: (workspace.min_m || workspace.min).map(Number), max_m: (workspace.max_m || workspace.max).map(Number) };

  const existingEnv = safeReadJson(path.join(absDir, ".robot-gate", "envelope.json")) || safeReadJson(path.join(absDir, "envelope.json"));
  const existingRobotMd = safeReadText(path.join(absDir, "ROBOT.md"));
  const signedNow = readSignedBounds(existingEnv, existingRobotMd);
  if (signedNow.problem) return { ok: false, code: "BOUNDS_UNREADABLE", error: signedNow.problem };
  const presetId = presetOfCell(existingEnv, existingRobotMd, safeReadText(path.join(absDir, "gate.yaml")));
  const presetObj = getPreset(presetId);
  const cellName = existingEnv?.cell_name || extractYamlScalar(existingRobotMd, "cell_name") || `${presetId}-cell-01`;
  const organization = existingEnv?.organization || extractYamlScalar(existingRobotMd, "organization") || "Graft Robotics Lab";

  const oldEnvelope = { workspace: signedNow.workspace, keepOuts: signedNow.keepOuts };
  const oldLimits = signedNow.limits;
  const nextLimits = {
    maxVelocityMps: limits?.maxVelocityMps !== undefined ? Number(limits.maxVelocityMps) : oldLimits.maxVelocityMps,
    maxForceN: limits?.maxForceN !== undefined ? Number(limits.maxForceN) : oldLimits.maxForceN,
  };
  if (!Number.isFinite(nextLimits.maxVelocityMps) || nextLimits.maxVelocityMps <= 0 || !Number.isFinite(nextLimits.maxForceN) || nextLimits.maxForceN <= 0) {
    return { ok: false, code: "NON_FINITE_COMMAND", error: "Velocity and force limits must be positive finite numbers" };
  }

  const surgicalBody = patchExistingRobotMdBounds(existingRobotMd, normalizedWs);
  if (surgicalBody === null && existingRobotMd) {
    // ROBOT.md is written new below. Approver phones, stop devices and more than one arm would be lost.
    const keysOf = (text) => new Set([...text.matchAll(/^\s*(?:- )?([A-Za-z_][\w-]*):(?:\s|$)/gm)].map((m) => m[1]));
    const known = keysOf(renderRobotMdBody({ cellName, organization, presetId, presetObj, workspace: normalizedWs, keepOuts: [{ id: "k", min_m: [0, 0, 0], max_m: [1, 1, 1] }], limits: oldLimits }));
    const lost = [...keysOf(existingRobotMd)].filter((k) => !known.has(k));
    if (lost.length > 0) {
      return { ok: false, code: "ROBOT_MD_HAS_MORE", error: `This ROBOT.md holds entries that a save from here would delete (${lost.slice(0, 6).join(", ")}). Nothing was changed. Edit the limits in ROBOT.md, then sign it: robot-gate sign --dir ${absDir}` };
    }
  }

  const diff = computeBoundsDiff(oldEnvelope, { workspace: normalizedWs, keepOuts: normalizedKeepOuts }, oldLimits, nextLimits);
  const kp = ensureCellKeypair(absDir);
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  let trustLadder = safeReadJson(trustLadderPath) || buildTrustLadderInit("recovered_init");
  const prevTrustLevel = trustLadder.level;
  let demotedToL0 = false;
  if (diff.widened) {
    demotedToL0 = true;
    trustLadder = isGateTrustFile(trustLadder)
      ? demoteGateTrustFile(trustLadderPath, trustLadder, "L0_OBSERVE", "bounds_widened_auto_demote")
      : appendTrustLadderTransition(trustLadder, "L0_OBSERVE", "bounds_widened_auto_demote", { resetCleanRuns: true, leaseExpiresAt: null });
    if (!isGateTrustFile(trustLadder)) writeJsonAtomic(trustLadderPath, trustLadder, 0o644);
  }

  const bodyToSign = surgicalBody !== null
    ? surgicalBody
    : renderRobotMdBody({ cellName, organization, presetId, presetObj, workspace: normalizedWs, keepOuts: normalizedKeepOuts, limits: nextLimits, trustLevel: trustLadder.level });
  const robotMdSigned = signRobotMdContent(bodyToSign, kp.privateKeyText, kp.kid);
  writeAtomic(path.join(absDir, "ROBOT.md"), robotMdSigned, 0o644);

  const signedEnvelope = buildSignedEnvelopeObject({
    cellName, organization, presetId, presetObj, workspace: normalizedWs, keepOuts: normalizedKeepOuts, limits: nextLimits, privateKeyText: kp.privateKeyText, kid: kp.kid,
  });
  const envelopeText = JSON.stringify(signedEnvelope, null, 2) + "\n";
  const rootEnvPath = path.join(absDir, "envelope.json");
  if (surgicalBody === null || fs.existsSync(rootEnvPath)) writeAtomic(rootEnvPath, envelopeText, 0o644);
  writeAtomic(path.join(absDir, ".robot-gate", "envelope.json"), envelopeText, 0o644);

  const robotMdSha256 = sha256Hex(robotMdSigned);
  const receiptUnsigned = {
    schema: "graft.gate_receipt/0.2",
    receiptId: `rcpt-${sha256Hex(signedEnvelope.signature.sha256 + Date.now()).slice(0, 12)}`,
    cellName, preset: presetId, verdict: "ALLOW", denyCodes: [],
    trustLevel: trustLadder.level, shadowOnly: trustLadder.level === "L0_OBSERVE",
    planHash: signedEnvelope.signature.sha256, goal: `Bounds ${diff.classification} & re-signed (pqc-hybrid-v1)`,
    minMarginMm: 0, checkLatencyUs: 0.1, robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256,
    tsUtc: new Date().toISOString(), safetyBoundary: SAFETY_NOTICE,
  };
  const signedReceipt = { ...receiptUnsigned, signature: signCanonicalObject(receiptUnsigned, kp.privateKeyText, kp.kid) };
  persistReceiptFiles(absDir, signedReceipt);

  const auditEntry = appendAuditEntry(absDir, diff.widened ? "BOUNDS_WIDENED_DEMOTED_L0" : "BOUNDS_UPDATED_RESIGNED", {
    classification: diff.classification, changes: diff.changes, demotedToL0,
    previousTrustLevel: prevTrustLevel, newTrustLevel: trustLadder.level, kid: kp.kid,
    robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256,
  }, "cell-scaffolder");

  return {
    ok: true, classification: diff.classification, widened: diff.widened, tightened: diff.tightened,
    changes: diff.changes, demotedToL0, previousTrustLevel: prevTrustLevel, newTrustLevel: trustLadder.level,
    kid: kp.kid, robotMdSha256, envelopeSha256: signedEnvelope.signature.sha256, receipt: signedReceipt, auditEntry,
  };
}

/* Gate-authoritative trust file (robot-gate.trust_ladder/1)
 *
 * Once robot-gate has served a cell, `.robot-gate/trust_ladder.json` is the gate's own Trust
 * Ladder and the one authoritative store. The Workbench reads it (top-level mirror `level`,
 * `levelNumber`, `cleanRuns`), may write a demotion into it in the gate's own format (demotion
 * is always allowed), and never raises a tier in it: promotion goes through robot-gate with a
 * signed approval. robot-gate adopts only lower tiers from disk.
 */
export const GATE_TRUST_AUTHORITY = "robot-gate";

export function isGateTrustFile(ladder) {
  return Boolean(
    ladder && typeof ladder === "object" &&
      (ladder.authority === GATE_TRUST_AUTHORITY || (ladder.robots && typeof ladder.robots === "object" && !Array.isArray(ladder.robots))),
  );
}

export function isGateTrustAuthoritative(workspaceDir) {
  return isGateTrustFile(safeReadJson(path.join(path.resolve(workspaceDir), ".robot-gate", "trust_ladder.json")));
}

function gateTrustRobotId(ladder) {
  if (typeof ladder.robot_id === "string" && ladder.robot_id) return ladder.robot_id;
  const ids = Object.keys(ladder.robots || {});
  return ids.length ? ids[0] : null;
}

function gateTrustLevelNumber(ladder) {
  const rid = gateTrustRobotId(ladder);
  const rec = rid ? ladder.robots?.[rid] : null;
  const fromRobot = rec ? normalizeTrustLevel(rec.level) : null;
  const fromMirror = normalizeTrustLevel(ladder.level);
  const nums = [fromRobot, fromMirror].filter(Boolean).map((l) => TRUST_ORDER.indexOf(l));
  return nums.length ? Math.min(...nums) : 0;
}

/** Write a demotion into the gate's trust file in the gate's own format. Never raises a tier. */
function demoteGateTrustFile(trustLadderPath, ladder, level, reason) {
  const target = normalizeTrustLevel(level) || "L0_OBSERVE";
  const targetNum = TRUST_ORDER.indexOf(target);
  const curNum = gateTrustLevelNumber(ladder);
  if (targetNum >= curNum) {
    return { ...ladder, refused: targetNum > curNum, code: targetNum > curNum ? "TRUST_GATE_AUTHORITATIVE" : undefined };
  }
  const next = structuredClone(ladder);
  const rid = gateTrustRobotId(next);
  const ts = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  if (rid) {
    next.robots = next.robots || {};
    const rec = next.robots[rid] || { robot_id: rid, demotions: 0 };
    rec.level = targetNum;
    rec.clean_runs_at_level = 0;
    rec.demotions = Number(rec.demotions || 0) + 1;
    rec.last_event = `demoted:${TRUST_ORDER[curNum]}->${target} (${reason})`;
    rec.updated_at = Date.now() / 1000;
    next.robots[rid] = rec;
    const entry = {
      ts,
      robot_id: rid,
      event: "trust.auto_demote",
      details: { from: TRUST_ORDER[curNum], to: target, reason, source: "graft-workbench" },
      prev_sha256: next.head_sha256 || ZERO_HASH,
    };
    const sha = sha256Hex(canonicalizeJcs(entry));
    next.history = [...(Array.isArray(next.history) ? next.history : []), { ...entry, sha256: sha }].slice(-100);
    next.head_sha256 = sha;
  }
  next.level = target;
  next.levelNumber = targetNum;
  next.cleanRuns = 0;
  next.leaseExpiresAt = null;
  next.updatedAt = ts;
  writeJsonAtomic(trustLadderPath, next, 0o644);
  return next;
}

/* On-Disk Trust Tier & Receipt Helpers */
export function setTrustTierOnDisk({ workspaceDir, level, reason = "operator_change", leaseExpiresAt = null, cleanRuns = undefined }) {
  const absDir = path.resolve(workspaceDir);
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const onDisk = safeReadJson(trustLadderPath);
  if (isGateTrustFile(onDisk)) {
    const prevLevel = TRUST_ORDER[gateTrustLevelNumber(onDisk)];
    const res = demoteGateTrustFile(trustLadderPath, onDisk, level, reason);
    if (!res.refused && res.level !== prevLevel) {
      appendAuditEntry(absDir, "TRUST_TIER_CHANGED", { from: prevLevel, to: res.level, reason, authority: GATE_TRUST_AUTHORITY }, "graft-workbench");
    }
    return res;
  }
  const existing = onDisk || buildTrustLadderInit("recovered_init");
  const prevLevel = existing.level;
  const updated = appendTrustLadderTransition(existing, level, reason, { leaseExpiresAt, cleanRuns });
  writeJsonAtomic(trustLadderPath, updated, 0o644);
  appendAuditEntry(absDir, TRUST_ORDER.indexOf(level) > TRUST_ORDER.indexOf(prevLevel) ? "TRUST_TIER_PROMOTED" : "TRUST_TIER_CHANGED", {
    from: prevLevel, to: level, reason, leaseExpiresAt,
  }, "graft-workbench");
  return updated;
}

export function incrementCleanRunsOnDisk(workspaceDir) {
  const trustLadderPath = path.join(path.resolve(workspaceDir), ".robot-gate", "trust_ladder.json");
  const existing = safeReadJson(trustLadderPath);
  if (!existing) return null;
  // robot-gate records clean runs itself from its own receipts; never add one to its file.
  if (isGateTrustFile(existing)) return existing;
  existing.cleanRuns = (existing.cleanRuns || 0) + 1;
  existing.updatedAt = new Date().toISOString();
  writeJsonAtomic(trustLadderPath, existing, 0o644);
  return existing;
}

export function recordSignedReceiptOnDisk({ workspaceDir, receipt }) {
  const absDir = path.resolve(workspaceDir);
  const privText = safeReadText(path.join(absDir, CELL_PRIVATE_KEY_REL));
  const pubText = safeReadText(path.join(absDir, CELL_PUBLIC_KEY_REL));
  let finalReceipt = { ...receipt };
  if (privText && pubText && !finalReceipt.signature) {
    const { signature: _s, ...unsigned } = finalReceipt;
    finalReceipt = { ...unsigned, signature: signCanonicalObject(unsigned, privText, deriveKidFromPublicKey(pubText)) };
  }
  persistReceiptFiles(absDir, finalReceipt);
  appendAuditEntry(absDir, finalReceipt.verdict === "ALLOW" ? "MOTION_VERIFIED_ALLOW" : "MOTION_VERIFIED_DENY", {
    receiptId: finalReceipt.receiptId, planHash: finalReceipt.planHash, verdict: finalReceipt.verdict,
    denyCodes: finalReceipt.denyCodes || [], trustLevel: finalReceipt.trustLevel, minMarginMm: finalReceipt.minMarginMm,
  }, "graft-workbench");
  return finalReceipt;
}

/* Bench Info & State Loader */
function getLanIp() {
  try {
    for (const iface of Object.values(os.networkInterfaces())) {
      for (const info of iface || []) {
        if (info.family === "IPv4" && !info.internal) return info.address;
      }
    }
  } catch {
    // ignore
  }
  return "127.0.0.1";
}

function buildBenchInfo(workspaceDir, presetId, cellUrl) {
  let port = "8785";
  try {
    const u = new URL(cellUrl);
    if (u.port) port = u.port;
  } catch {
    // default
  }
  const quotedDir = `'${String(workspaceDir).replace(/'/g, "'\\''")}'`;
  return {
    lanUrl: `http://${getLanIp()}:${port}`,
    command: `uvx --from 'robot-gate[server]' robot-gate bench --dir ${quotedDir} --port ${port}`,
    remoteControlCmd: `robot-gate connect --client antigravity --robot ${presetId} --out ${quotedDir}`,
  };
}

function projectEnvelopeBounds(envObj) {
  const round6 = (arr) => (Array.isArray(arr) ? arr.slice(0, 3).map((n) => Math.round(Number(n) * 1e6) / 1e6) : null);
  let wsMin = null, wsMax = null, keepOuts = [];
  if (envObj?.workspace && Array.isArray(envObj.workspace.zones)) {
    const keepIn = envObj.workspace.zones.find((z) => z?.kind === "keep_in" && z?.box);
    if (keepIn) {
      wsMin = round6(keepIn.box.min_m);
      wsMax = round6(keepIn.box.max_m);
    }
    keepOuts = envObj.workspace.zones
      .filter((z) => z?.kind === "keep_out" && z?.box)
      .map((z) => ({ id: String(z.id || z.name || ""), min_m: round6(z.box.min_m), max_m: round6(z.box.max_m) }));
  } else if (envObj?.workspace && Array.isArray(envObj.workspace.min_m)) {
    wsMin = round6(envObj.workspace.min_m);
    wsMax = round6(envObj.workspace.max_m);
    keepOuts = (Array.isArray(envObj.keep_outs) ? envObj.keep_outs : []).map((z) => ({
      id: String(z.id || z.name || ""), min_m: round6(z.min_m || z.min), max_m: round6(z.max_m || z.max),
    }));
  }
  keepOuts.sort((a, b) => a.id.localeCompare(b.id));
  const maxSpeed = Number(envObj?.limits?.max_velocity_mps ?? envObj?.limits?.maxVelocityMps ?? envObj?.motion?.max_speed_mps ?? NaN);
  const maxForce = Number(envObj?.limits?.max_force_n ?? envObj?.limits?.maxForceN ?? envObj?.force?.max_contact_force_n ?? NaN);
  return {
    workspace: { min_m: wsMin, max_m: wsMax },
    keepOuts,
    maxSpeed: Number.isFinite(maxSpeed) ? Math.round(maxSpeed * 1e6) / 1e6 : null,
    maxForce: Number.isFinite(maxForce) ? Math.round(maxForce * 1e6) / 1e6 : null,
  };
}

function assembleCellState({ absDir, initialized, cellName, presetId, cellUrl, gatewayUrl, trust, runtime, workspace, keepOuts, limits, tcp_m, joints, charter, receipts, auditChainValid, boundsProblem = null }) {
  const hw = runtime.hardware || { serialPorts: [], cameras: [], bridgeReachable: false, gatewayReachable: false };
  return {
    workspaceDir: absDir,
    initialized,
    cellName,
    preset: presetId,
    mode: hw.gatewayReachable ? "gateway_live" : hw.bridgeReachable ? "bridge_live" : "simulation",
    cellUrl,
    gatewayUrl,
    trust,
    estop: {
      hardwareStatus: runtime.estop?.hardwareStatus || "UNVERIFIED_REQUIRED",
      softwareHold: Boolean(runtime.estop?.softwareHold),
      holdReason: runtime.estop?.holdReason || null,
    },
    safetyNotice: SAFETY_NOTICE,
    envelope: { workspace, keepOuts },
    limits,
    boundsProblem,
    tcp_m,
    joints,
    hardware: {
      serialPorts: hw.serialPorts || [],
      cameras: hw.cameras || [],
      bridgeReachable: Boolean(hw.bridgeReachable),
      gatewayReachable: Boolean(hw.gatewayReachable),
    },
    charter,
    receipts,
    auditChainValid,
    lastProposal: runtime.lastProposal || null,
    ossStack: readOssStackStatus(absDir, { gatewayReachable: Boolean(hw.gatewayReachable) }),
    bench: buildBenchInfo(absDir, presetId, cellUrl),
  };
}

/** Which arm a cell on disk is for, from the first of its files that names one the Workbench knows. */
function presetOfCell(envDisk, robotMdText, gateYamlText) {
  const embodiments = parseYamlLite(robotMdText).embodiments;
  const names = [
    envDisk?.preset, extractYamlScalar(robotMdText, "preset"), extractYamlScalar(robotMdText, "model"),
    extractYamlScalar(gateYamlText, "preset"), extractYamlScalar(gateYamlText, "embodiment"),
    ...(embodiments && typeof embodiments === "object" ? Object.keys(embodiments) : []),
  ];
  const known = names.map((n) => (n ? normalizePresetId(n) : null)).filter((id) => id && id !== "demo-arm");
  return known[0] || "demo-arm";
}

/**
 * The limits a cell on disk is signed with: envelope.json first, then ROBOT.md. A preset's numbers
 * never stand in for them. What cannot be read makes `problem`, and then every move is refused.
 */
function readSignedBounds(envDisk, robotMdText) {
  const md = readRobotMdLimits(robotMdText);
  const zones = Array.isArray(envDisk?.workspace?.zones) ? envDisk.workspace.zones : [];
  const asBox = (b) => ({ min_m: b.min_m.map(Number), max_m: b.max_m.map(Number) });
  const keepIn = zones.find((z) => z?.kind === "keep_in" && isValidBox(z.box));
  const workspace = isValidBox(envDisk?.workspace) ? envDisk.workspace : keepIn ? asBox(keepIn.box) : md.workspace;

  const listed = Array.isArray(envDisk?.keep_outs) ? envDisk.keep_outs : Array.isArray(envDisk?.keepOuts) ? envDisk.keepOuts : null;
  const keepOuts = listed
    ? listed.map((k) => ({ id: k.id, min_m: k.min_m, max_m: k.max_m }))
    : zones.length > 0
      ? zones.filter((z) => z && (z.kind === "keep_out" || z.kind === "exclusion") && isValidBox(z.box))
        .map((z, idx) => ({ id: String(z.id || `keepout_${idx + 1}`), ...asBox(z.box) }))
      : md.keepOuts;
  const maxVelocityMps = positive(Number(envDisk?.limits?.max_velocity_mps ?? envDisk?.motion?.max_speed_mps)) ?? md.maxVelocityMps;
  const maxForceN = positive(Number(envDisk?.limits?.max_force_n ?? envDisk?.force?.max_contact_force_n)) ?? md.maxForceN;

  const missing = [
    !workspace && "the workspace box", !keepOuts && "the keep-out boxes",
    !maxVelocityMps && "the speed limit", !maxForceN && "the force limit",
  ].filter(Boolean);
  return {
    workspace: workspace || { min_m: [0, 0, 0], max_m: [0, 0, 0] },
    keepOuts: keepOuts || [],
    limits: { maxVelocityMps: maxVelocityMps ?? 0, maxForceN: maxForceN ?? 0 },
    problem: missing.length ? `The signed limits of this cell cannot be read: ${missing.join(", ")}. Every move is refused here. Check ROBOT.md, then sign it: robot-gate sign` : null,
  };
}

/**
 * Loads the complete CellState for workspaceDir.
 * - Never throws on empty, missing, or uninitialized directories.
 * - Uninitialized dirs return initialized: false with demo-arm ready in 0 seconds.
 * - Initialized dirs verify ROBOT.md + envelope.json signatures (pqc-hybrid-v1, or legacy Ed25519 reported as
 *   classical only) and the audit_log.jsonl hash chain.
 */
export function loadCellState(workspaceDir, fallbackDataDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const cellUrl = process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785";
  const gatewayUrl = process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080";
  const runtime = readRuntimeState(absDir, fallbackDataDir);

  const gateYamlDisk = safeReadText(path.join(absDir, "gate.yaml"));
  const robotMdPath = resolveConfiguredPath(absDir, gateYamlDisk, ["manifest_path", "charter_path"], "ROBOT.md");
  const trustPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const receiptPath = resolveConfiguredPath(absDir, gateYamlDisk, "receipt_path", ".robot-gate/gate_receipt.json");
  const auditPath = resolveConfiguredPath(absDir, gateYamlDisk, ["audit_path", "audit_log_path"], ".robot-gate/audit_log.jsonl");
  const robotMdDisk = safeReadText(robotMdPath) || safeReadText(path.join(absDir, "ROBOT.md"));

  const envCandidatePaths = [];
  for (const p of [resolveConfiguredPath(absDir, gateYamlDisk, "envelope_path", null), path.join(absDir, ".robot-gate", "envelope.json"), path.join(absDir, "envelope.json")]) {
    if (!p) continue;
    const norm = path.resolve(p);
    if (!envCandidatePaths.includes(norm) && fs.existsSync(norm)) envCandidatePaths.push(norm);
  }
  const existingEnvelopes = envCandidatePaths.map((p) => {
    const text = safeReadText(p);
    let json = null;
    if (text !== null) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) json = parsed;
      } catch {
        json = null;
      }
    }
    return { path: p, text, json };
  });

  const primaryEnvEntry = existingEnvelopes.find((e) => e.json !== null) || existingEnvelopes[0] || null;
  const envDisk = primaryEnvEntry?.json || null;
  const envDiskText = primaryEnvEntry?.text || null;
  const footerMatch = robotMdDisk ? SIG_FOOTER_RE.exec(robotMdDisk) : null;
  const resolvedPubKeys = resolveCellPublicKeys(absDir, {
    gateYamlText: gateYamlDisk,
    kid: footerMatch ? footerMatch.groups.kid : null,
  });
  const pubKeyPems = resolvedPubKeys.map((k) => k.pem);

  if (!robotMdDisk && existingEnvelopes.length === 0) {
    const presetId = normalizePresetId(runtime.preset || "demo-arm");
    const presetObj = getPreset(presetId);
    const cellName = runtime.cellName || `${presetId}-demo`;
    const organization = runtime.organization || "Graft Robotics Demo";
    const planned = plannedBounds({ preset: presetId });
    const workspace = runtime.envelope?.workspace || planned.workspace;
    const keepOuts = runtime.envelope?.keepOuts || planned.keepOuts;
    const limits = runtime.limits || planned.limits;
    const trust = formatTrustObject(getTrustTier(runtime.trust?.level || "L0_OBSERVE"), {
      leaseExpiresAt: runtime.trust?.leaseExpiresAt ?? null,
      cleanRuns: runtime.trust?.cleanRuns ?? 0,
    });
    const tcp_m = Array.isArray(runtime.tcp_m) && runtime.tcp_m.length === 3 ? runtime.tcp_m : presetObj.home_m;
    const previewRobotMd = renderRobotMdBody({ cellName, organization, presetId, presetObj, workspace, keepOuts, limits, trustLevel: trust.level });
    const previewEnv = buildSignedEnvelopeObject({ cellName, organization, presetId, presetObj, workspace, keepOuts, limits, privateKeyText: null, kid: null });
    return assembleCellState({
      absDir, initialized: false, cellName, presetId, cellUrl, gatewayUrl, trust, runtime, workspace, keepOuts, limits, tcp_m,
      joints: computeAnalyticalJoints(presetId, tcp_m, runtime.joints),
      charter: {
        signed: false, kid: null, signatureProfile: null, signatureProfileLabel: "unsigned", sha256: sha256Hex(previewRobotMd),
        robotMdText: previewRobotMd, envelopeJsonText: JSON.stringify(previewEnv, null, 2) + "\n", gateYamlText: renderGateYaml({ cellName, presetId }),
      },
      receipts: Array.isArray(runtime.receipts) ? runtime.receipts : [],
      auditChainValid: true,
    });
  }

  const presetId = presetOfCell(envDisk, robotMdDisk, gateYamlDisk);
  const presetObj = getPreset(presetId);
  const cellName =
    envDisk?.cell_name || envDisk?.machine?.id || extractYamlScalar(robotMdDisk, "cell_name") || extractYamlScalar(robotMdDisk, "robot_name") || extractYamlScalar(gateYamlDisk, "embodiment") || `${presetId}-cell-01`;

  const { workspace, keepOuts, limits, problem: boundsProblem } = readSignedBounds(envDisk, robotMdDisk);

  const robotSig = robotMdDisk ? verifyRobotMdSignature(robotMdDisk, pubKeyPems) : { signed: true, valid: true, kid: null, sha256: null };
  let envSig = { signed: true, valid: true, kid: null, sha256: null };
  let allEnvelopesValid = true;
  if (existingEnvelopes.length > 0) {
    let refBoundsCanonical = null;
    for (let i = 0; i < existingEnvelopes.length; i++) {
      const entry = existingEnvelopes[i];
      if (!entry.json) {
        allEnvelopesValid = false;
        continue;
      }
      const reqSig = Boolean(entry.json.signature || entry.json.schema === "graft.envelope/0.2" || !robotMdDisk);
      const sigRes = verifyEnvelopeSignature(entry.json, pubKeyPems);
      if (i === 0) envSig = sigRes;
      if (reqSig && !sigRes.valid) allEnvelopesValid = false;
      try {
        const canon = canonicalizeJcs(projectEnvelopeBounds(entry.json));
        if (refBoundsCanonical === null) refBoundsCanonical = canon;
        else if (canon !== refBoundsCanonical) allEnvelopesValid = false;
      } catch {
        allEnvelopesValid = false;
      }
    }
  }

  const charterSigned = Boolean((robotMdDisk ? robotSig.valid : true) && allEnvelopesValid);
  const kid = robotSig.kid || envSig.kid || (pubKeyPems[0] ? deriveKidFromPublicKey(pubKeyPems[0]) : null);
  // Weakest verified profile across ROBOT.md and the envelope(s): any classical-only part makes the
  // whole charter "ed25519 (classical signature only)".
  const verifiedProfiles = [robotMdDisk ? robotSig.profile : null, existingEnvelopes.length > 0 ? envSig.profile : null].filter(Boolean);
  const signatureProfile = !charterSigned
    ? null
    : verifiedProfiles.length > 0 && verifiedProfiles.every((p) => p === PROFILE_HYBRID)
      ? PROFILE_HYBRID
      : verifiedProfiles.length > 0
        ? PROFILE_ED25519
        : null;
  const auditResult = verifyAuditChain(auditPath, pubKeyPems);

  const diskTrust = safeReadJson(trustPath);
  const pyRobotTrust = diskTrust?.robots && typeof diskTrust.robots === "object" ? diskTrust.robots[cellName] || Object.values(diskTrust.robots)[0] || null : null;
  const trustLevel = diskTrust?.level !== undefined ? diskTrust.level : pyRobotTrust?.level !== undefined ? pyRobotTrust.level : "L0_OBSERVE";
  const trust = formatTrustObject(getTrustTier(trustLevel), {
    leaseExpiresAt: diskTrust?.leaseExpiresAt ?? null,
    cleanRuns: diskTrust?.cleanRuns ?? pyRobotTrust?.clean_runs_at_level ?? 0,
  });
  // Which store this tier came from: robot-gate's own ladder (authoritative) or a Workbench-only cell.
  trust.authority = isGateTrustFile(diskTrust) ? GATE_TRUST_AUTHORITY : "workbench-local";

  const diskReceipt = safeReadJson(receiptPath);
  const receipts = Array.isArray(runtime.receipts) ? [...runtime.receipts] : [];
  if (diskReceipt) {
    const id = diskReceipt.receiptId || diskReceipt.planHash;
    if (!receipts.some((r) => (r.receiptId || r.planHash) === id)) receipts.push(diskReceipt);
  }

  const tcp_m =
    Array.isArray(runtime.tcp_m) && runtime.tcp_m.length === 3
      ? runtime.tcp_m
      : Array.isArray(envDisk?.home_m) && envDisk.home_m.length === 3
        ? envDisk.home_m
        : presetObj.home_m;

  return assembleCellState({
    absDir, initialized: true, cellName, presetId, cellUrl, gatewayUrl, trust, runtime, workspace, keepOuts, limits, tcp_m,
    joints: computeAnalyticalJoints(presetId, tcp_m, runtime.joints),
    charter: {
      signed: charterSigned, kid, signatureProfile, signatureProfileLabel: describeProfile(signatureProfile),
      sha256: robotSig.sha256 || envSig.sha256 || sha256Hex(envDiskText || ""),
      robotMdText: robotMdDisk || "", envelopeJsonText: envDiskText || "", gateYamlText: gateYamlDisk || "",
    },
    receipts,
    boundsProblem,
    auditChainValid: auditResult.valid,
  });
}
