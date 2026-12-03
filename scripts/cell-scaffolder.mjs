/**
 * Graft Robotics Cell Scaffolder & On-Disk State Loader - Node.js ESM (>=20), no npm install
 *
 * Manages cell workspaces signed with pqc-hybrid-v1 (ML-DSA-65 + Ed25519; both must verify):
 * - scaffoldCell / scaffoldRobotCell({ workspaceDir, preset, cellName, organization, optIn })
 * - updateBoundsAndResign({ workspaceDir, workspace, keepOuts, limits })
 * - readOssStackStatus(workspaceDir)
 * - loadCellState(workspaceDir, fallbackDataDir)
 * - Cryptographic verification of ROBOT.md, envelope.json, trust_ladder.json, audit_log.jsonl
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  ALLOWED_TOOLS,
  SAFETY_NOTICE,
  TRUST_ORDER,
  canonicalizeJcs,
  computeAnalyticalJoints,
  deriveKidFromPublicKey,
  evaluateSweptPlan,
  generateCellKeypair,
  getPreset,
  getTrustTier,
  isValidBox,
  normalizePresetId,
  sha256Hex,
  signCanonicalObject,
  signRecord,
  verifyCanonicalObject,
  verifyRecord,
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
const SIG_FOOTER_RE =
  /\n<!--\s*ROBOT-MD-SIG\s+(?:v=(?<v>\d+)\s+)?kid=(?<kid>\S+)(?:\s+pq_kid=(?<pqKid>[0-9a-f]{8}))?\s+sig=(?<sig>[A-Za-z0-9+/=._-]+)\s*-->\s*$/;

function manifestPreimage(body) {
  return Buffer.concat([Buffer.from(MANIFEST_SIG_CONTEXT, "utf8"), Buffer.from(body, "utf8")]);
}

// Hybrid key files written by robot-gate and this scaffolder (pqc-hybrid-v1 JSON); the legacy
// Ed25519 PEM names are still read so older cells verify (classical signature only).
export const CELL_PRIVATE_KEY_REL = ".robot-gate/keys/robot_gate.key.json";
export const CELL_PUBLIC_KEY_REL = ".robot-gate/keys/robot_gate.pub.json";
const LEGACY_PRIVATE_KEY_REL = ".robot-gate/keys/robot_gate.key.pem";
const LEGACY_PUBLIC_KEY_REL = ".robot-gate/keys/robot_gate.pub.pem";

/* -------------------------------------------------------------------------- */
/*  Safe Filesystem & Runtime Persistence Helpers                             */
/* -------------------------------------------------------------------------- */

function ensureDir(dirPath) {
  fs.mkdirSync(dirPath, { recursive: true });
}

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

export function getDefaultStateDir(fallbackDataDir) {
  const base = fallbackDataDir || path.join(process.env.GRAFT_DATA_DIR || os.tmpdir(), "graft-robotics-state");
  ensureDir(base);
  return base;
}

function runtimeStatePath(workspaceDir, fallbackDataDir) {
  const dir = getDefaultStateDir(fallbackDataDir);
  const key = sha256Hex(path.resolve(workspaceDir || process.cwd())).slice(0, 16);
  return path.join(dir, `cell-${key}.json`);
}

export function readRuntimeState(workspaceDir, fallbackDataDir) {
  return safeReadJson(runtimeStatePath(workspaceDir, fallbackDataDir)) || {};
}

export function writeRuntimeState(workspaceDir, fallbackDataDir, nextState) {
  const filePath = runtimeStatePath(workspaceDir, fallbackDataDir);
  writeAtomic(filePath, JSON.stringify(nextState, null, 2) + "\n", 0o600);
  return nextState;
}

export function patchRuntimeState(workspaceDir, fallbackDataDir, patch) {
  const prev = readRuntimeState(workspaceDir, fallbackDataDir);
  const merged = { ...prev, ...patch, updatedAt: new Date().toISOString() };
  return writeRuntimeState(workspaceDir, fallbackDataDir, merged);
}

/* -------------------------------------------------------------------------- */
/*  Workbench Context, Camera Calibration, Gate Receipt & SPOC Persistence    */
/* -------------------------------------------------------------------------- */

const WORKBENCH_CONTEXT_SCHEMA = "graft.workbench_context/0.1";
const CAMERA_CAL_SCHEMA = "graft.camera_calibration/0.1";
const STAGE_NAMES = Object.freeze([
  "manifest_provenance",
  "hardware_drift",
  "regression_suite",
  "audit_integrity",
]);

function normalizeStageStatus(rawStatus, passedFlag) {
  if (typeof rawStatus === "string") {
    const upper = rawStatus.trim().toUpperCase();
    if (upper === "PASS" || upper === "PASSED" || upper === "OK") return "PASS";
    if (upper === "NOT_MEASURED" || upper === "UNMEASURED" || upper === "SKIPPED" || upper === "UNKNOWN") {
      return "NOT_MEASURED";
    }
    if (upper === "FAIL" || upper === "FAILED" || upper === "DENY" || upper === "ERROR") {
      return "FAIL";
    }
  }
  if (passedFlag === true) return "PASS";
  if (passedFlag === false) return "FAIL";
  return "NOT_MEASURED";
}

/**
 * Read-only loader for `.robot-gate/workbench_context.json`.
 * Never creates directories or writes to disk on empty/uninitialized workspaces.
 */
export function readWorkbenchContext(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const ctxPath = path.join(absDir, ".robot-gate", "workbench_context.json");
  const saved = safeReadJson(ctxPath);
  return {
    schema: WORKBENCH_CONTEXT_SCHEMA,
    posedJoints: null,
    teachWaypoints: [],
    lastSshProbes: [],
    updatedAt: null,
    ...(saved && typeof saved === "object" && !Array.isArray(saved) ? saved : {}),
  };
}

/**
 * Shallow-merges `patch` into `.robot-gate/workbench_context.json` atomically.
 * Undefined values in `patch` are ignored so partial updates do not clobber sibling fields.
 */
export function writeWorkbenchContext(workspaceDir, patch = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const ctxPath = path.join(absDir, ".robot-gate", "workbench_context.json");
  const prev = readWorkbenchContext(absDir);
  const next = { ...prev };
  if (patch && typeof patch === "object" && !Array.isArray(patch)) {
    for (const [k, v] of Object.entries(patch)) {
      if (v !== undefined) next[k] = v;
    }
  }
  next.schema = WORKBENCH_CONTEXT_SCHEMA;
  next.updatedAt = new Date().toISOString();
  writeAtomic(ctxPath, JSON.stringify(next, null, 2) + "\n", 0o644);
  return next;
}

/**
 * Read-only loader for `.robot-gate/camera_cal.json`.
 * Returns `null` when no overhead camera calibration has been saved yet.
 */
export function readCameraCalibration(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const calPath = path.join(absDir, ".robot-gate", "camera_cal.json");
  const saved = safeReadJson(calPath);
  if (!saved || typeof saved !== "object" || Array.isArray(saved)) return null;
  return saved;
}

/**
 * Persists overhead camera homography/affine calibration to `.robot-gate/camera_cal.json`.
 * Pass `null` or `{ reset: true }` / `{ clear: true }` to remove an existing calibration.
 */
export function writeCameraCalibration(workspaceDir, cal) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const calPath = path.join(absDir, ".robot-gate", "camera_cal.json");
  if (cal === null || cal?.reset === true || cal?.clear === true) {
    try {
      fs.unlinkSync(calPath);
    } catch {
      // ignore if already absent
    }
    return null;
  }
  const prev = readCameraCalibration(absDir) || {};
  const next = {
    schema: CAMERA_CAL_SCHEMA,
    calibrated: true,
    ...prev,
    ...(cal && typeof cal === "object" && !Array.isArray(cal) ? cal : {}),
    updatedAt: new Date().toISOString(),
  };
  if (cal && typeof cal === "object" && cal.calibrated !== undefined) {
    next.calibrated = Boolean(cal.calibrated);
  }
  writeAtomic(calPath, JSON.stringify(next, null, 2) + "\n", 0o644);
  return next;
}

/**
 * Reads `.robot-gate/gate_receipt.json` (or `receipt_path` from `gate.yaml`) and returns
 * normalized Stage 1-4 statuses (`PASS` | `NOT_MEASURED` | `FAIL`) for both Python
 * `robot-gate` 4-stage receipts and JS Workbench receipts.
 */
export function readGateReceiptSummary(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateYaml = safeReadText(path.join(absDir, "gate.yaml"));
  const configuredRel = extractYamlScalar(gateYaml, "receipt_path");
  const rawTtl = Number(extractYamlScalar(gateYaml, "receipt_ttl_s"));
  const ttlSeconds = Number.isFinite(rawTtl) && rawTtl > 0 ? Math.round(rawTtl) : 3600;
  const receiptPath =
    configuredRel && configuredRel !== "null" && configuredRel !== "~"
      ? path.resolve(absDir, configuredRel)
      : path.join(absDir, ".robot-gate", "gate_receipt.json");
  const raw = safeReadJson(receiptPath) || safeReadJson(path.join(absDir, ".robot-gate", "gate_receipt.json"));

  const computeAgeInfo = (tsUtc) => {
    let ageSeconds = null;
    if (tsUtc) {
      const parsedMs = Date.parse(tsUtc);
      if (Number.isFinite(parsedMs)) {
        ageSeconds = Math.max(0, Math.round((Date.now() - parsedMs) / 1000));
      }
    }
    const expired = ageSeconds !== null && ttlSeconds > 0 && ageSeconds > ttlSeconds;
    return { ageSeconds, ttlSeconds, expired };
  };

  if (!raw || typeof raw !== "object") {
    const emptyStages = {
      manifest_provenance: "NOT_MEASURED",
      hardware_drift: "NOT_MEASURED",
      regression_suite: "NOT_MEASURED",
      audit_integrity: "NOT_MEASURED",
    };
    return {
      present: false,
      format: "none",
      passed: false,
      simOnlyPassed: false,
      tsUtc: null,
      ageSeconds: null,
      ttlSeconds,
      expired: false,
      embodiment: null,
      fingerprint: null,
      ...emptyStages,
      stages: emptyStages,
      stageDetails: [],
      needsLiveCheck: true,
    };
  }

  if (Array.isArray(raw.stages)) {
    const stageMap = {
      manifest_provenance: "NOT_MEASURED",
      hardware_drift: "NOT_MEASURED",
      regression_suite: "NOT_MEASURED",
      audit_integrity: "NOT_MEASURED",
    };
    const stageDetails = [];
    for (const st of raw.stages) {
      if (!st || typeof st !== "object" || !st.name) continue;
      const status = normalizeStageStatus(st.status, st.passed);
      if (STAGE_NAMES.includes(st.name)) {
        stageMap[st.name] = status;
      }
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
      present: true,
      format: "python_4stage",
      passed: Boolean(raw.passed) && !expired,
      simOnlyPassed: Boolean(raw.sim_only_passed ?? raw.passed),
      tsUtc,
      ageSeconds,
      ttlSeconds,
      expired,
      embodiment: raw.embodiment || raw.cellName || null,
      fingerprint: raw.fingerprint || null,
      ...stageMap,
      stages: stageMap,
      stageDetails,
      needsLiveCheck: !allStagesPassed || expired,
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
    present: true,
    format: "js_receipt",
    passed: verdictAllow && !expired,
    simOnlyPassed: verdictAllow,
    tsUtc,
    ageSeconds,
    ttlSeconds,
    expired,
    embodiment: raw.cellName || raw.preset || null,
    fingerprint: raw.envelopeSha256 || raw.planHash || null,
    ...jsStages,
    stages: jsStages,
    stageDetails: STAGE_NAMES.map((name) => ({
      name,
      status: jsStages[name],
      passed: jsStages[name] === "PASS",
      summary: name === "hardware_drift" ? "Run live hardware check (L0) to measure drift" : (raw.goal || null),
      metrics: null,
    })),
    needsLiveCheck: true,
  };
}

/**
 * Read-only workspace hints for public gateway attestation kid (from `gateway-attestation.env`)
 * and local SPOC authority lease (`.robot-gate/spoc_lease.json`). Never reads private keys or tokens.
 */
export function readGatewayConfigHints(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  let attestationKid = null;
  const attestEnv = safeReadText(path.join(absDir, "gateway-attestation.env"));
  if (attestEnv) {
    const m = /^\s*(?:export\s+)?ROBOT_MD_ATTESTATION_KID\s*=\s*["']?([^"'\r\n#]+)["']?/m.exec(attestEnv);
    if (m && m[1].trim()) attestationKid = m[1].trim();
  }

  const spocPath = path.join(absDir, ".robot-gate", "spoc_lease.json");
  let spocStatus = null;
  let spocLease = null;
  if (fs.existsSync(spocPath)) {
    const raw = safeReadJson(spocPath);
    if (!raw || typeof raw !== "object") {
      spocStatus = "TAMPERED";
    } else {
      const nowEpoch = Date.now() / 1000;
      const expiresEpoch = Number(raw.expires_epoch_s);
      const expired = Number.isFinite(expiresEpoch) && nowEpoch > expiresEpoch;
      const holder = raw.holder ? String(raw.holder) : null;
      const active = String(raw.status || "").toLowerCase() === "active" && !expired;
      spocStatus = active && holder ? `LOCKED (${holder})` : expired ? "EXPIRED" : "CLEAR";
      spocLease = {
        present: true,
        active,
        expired,
        holder,
        actor: raw.actor || null,
        expiresAtUtc: raw.expires_at_utc || null,
      };
    }
  } else {
    spocStatus = "CLEAR";
    spocLease = { present: false, active: false, expired: false, holder: null, actor: null, expiresAtUtc: null };
  }

  return { attestationKid, spocStatus, spocLease };
}

/* -------------------------------------------------------------------------- */
/*  Open-Source Stack Lineage & Strictly Opt-In Integrations Inspector        */
/* -------------------------------------------------------------------------- */

function findLocalExecutableSync(binName) {
  const dirs = [];
  if (process.env.PATH) {
    for (const d of process.env.PATH.split(path.delimiter)) {
      if (d) dirs.push(d);
    }
  }
  const localBin = path.join(os.homedir(), ".local", "bin");
  if (!dirs.includes(localBin)) dirs.push(localBin);
  const uvToolsBin = path.join(os.homedir(), ".local", "share", "uv", "tools", binName, "bin");
  if (!dirs.includes(uvToolsBin)) dirs.push(uvToolsBin);

  for (const dir of dirs) {
    try {
      const candidate = path.join(dir, binName);
      if (fs.existsSync(candidate)) {
        const st = fs.statSync(candidate);
        if (st.isFile()) return candidate;
      }
    } catch {
      // ignore permission/path errors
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

function parseYamlBool(raw) {
  if (typeof raw === "boolean") return raw;
  const s = String(raw ?? "").trim().toLowerCase();
  if (s === "true" || s === "yes" || s === "1") return true;
  return false;
}

function parseYamlNullableString(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim().replace(/^["']|["']$/g, "");
  if (!s || s.toLowerCase() === "null" || s === "~") return null;
  return s;
}

export function parseGateIntegrations(gateYamlText) {
  const result = {
    robot_md_gateway: { enabled: false },
    robot_md: { enabled: false },
    rcan: { enabled: false },
    rrf: { enabled: false, url: null },
    castor_hal: { enabled: false },
  };
  if (!gateYamlText || typeof gateYamlText !== "string") return result;

  const lines = gateYamlText.split(/\r?\n/);
  let inIntegrations = false;
  let integrationsIndent = 0;
  let activeKey = null;
  let keyIndent = 0;

  for (const rawLine of lines) {
    const strippedComment = rawLine.replace(/#.*$/, "");
    if (!strippedComment.trim()) continue;
    const indent = strippedComment.search(/\S/);
    const trimmed = strippedComment.trim();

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

    const secMatch = trimmed.match(/^(robot_md_gateway|robot_md|rcan|rrf|castor_hal)\s*:\s*(.*)$/);
    if (secMatch && (activeKey === null || indent <= keyIndent)) {
      activeKey = secMatch[1];
      keyIndent = indent;
      const inlineVal = secMatch[2].trim();
      if (inlineVal === "true" || inlineVal === "false") {
        result[activeKey].enabled = parseYamlBool(inlineVal);
      }
      continue;
    }

    if (activeKey && indent > keyIndent) {
      const kv = trimmed.match(/^([A-Za-z0-9_]+)\s*:\s*(.*)$/);
      if (kv) {
        const k = kv[1];
        const v = kv[2].trim();
        if (k === "enabled") {
          result[activeKey].enabled = parseYamlBool(v);
        } else if (k === "url" && activeKey === "rrf") {
          result.rrf.url = parseYamlNullableString(v);
        }
      }
    }
  }

  return result;
}

export function normalizeOptInConfig(optIn = {}) {
  const src = optIn && typeof optIn === "object" ? optIn : {};
  const rrfUrl = parseYamlNullableString(src.rrfUrl ?? src.rrf_url ?? null);
  const rrfEnabled =
    src.rrf !== undefined
      ? Boolean(src.rrf)
      : Boolean(rrfUrl);
  const robotMdGateway = Boolean(src.robotMdGateway ?? src.robot_md_gateway ?? false);
  const robotMd = Boolean(src.robotMd ?? src.robot_md ?? false);
  const rcan = Boolean(src.rcan ?? false);
  const castorHal = Boolean(src.castorHal ?? src.castor_hal ?? false);
  return {
    robotMdGateway,
    robotMd,
    rcan,
    rrf: rrfEnabled,
    rrfUrl: rrfEnabled ? rrfUrl : null,
    castorHal,
  };
}

/**
 * Deterministic, strictly offline inspector of Graft Robotics' open-source spec core
 * (`bounded-embodiment`, `ROBOT.md/1.1`, `graft-core`) and strictly opt-in layers
 * (`robot-md-gateway`, `robot-md`, `rcan`, `rrf`, `castor-hal`).
 *
 * Makes ZERO network calls. All opt-in layers default to `enabled: false` unless
 * explicitly enabled under `integrations:` in `gate.yaml`.
 */
export function readOssStackStatus(workspaceDir, { gatewayReachable = false } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateYaml = safeReadText(path.join(absDir, "gate.yaml"));
  const integrations = parseGateIntegrations(gateYaml);

  const gwBin = findLocalExecutableSync("robot-md-gateway") || hasUvToolInstalledSync("robot-md-gateway");
  const rmdBin = findLocalExecutableSync("robot-md") || hasUvToolInstalledSync("robot-md");
  const rcanBin = findLocalExecutableSync("rcan") || hasUvToolInstalledSync("rcan");
  const castorBin =
    findLocalExecutableSync("castor-hal") ||
    findLocalExecutableSync("castor") ||
    hasUvToolInstalledSync("castor-hal");

  const hasRcanKeysFile =
    fs.existsSync(path.join(absDir, ".well-known", "rcan-keys.json")) ||
    fs.existsSync(path.join(absDir, "rcan-keys.json"));
  let hasRrfKeys = false;
  try {
    const rrfDir = path.join(absDir, "keys", "rrf");
    if (fs.existsSync(rrfDir) && fs.readdirSync(rrfDir).some((f) => f.endsWith(".pem") || f.endsWith(".json"))) {
      hasRrfKeys = true;
    }
  } catch {
    hasRrfKeys = false;
  }

  return {
    schema: "graft.oss_stack/0.1",
    offlineFirst: true,
    core: {
      bounded_embodiment: {
        package: "bounded-embodiment",
        spec: "graft.envelope/0.2",
        canonical: "RFC8785-JCS",
        signing: "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
        active: true,
        offline: true,
        description:
          "Envelope 0.2 spatial and limit bounds, RFC 8785 JCS canonicalization, signed with ML-DSA-65 (FIPS 204) and Ed25519; both must verify.",
      },
      robot_md: {
        spec: "ROBOT.md/1.1",
        version: "1.1",
        active: true,
        offline: true,
        description: "Signed ROBOT.md v1.1 charter manifest with workspace bounds, keep-outs, and 0 PL/SIL safety boundary.",
      },
      graft_core: {
        package: "graft-core",
        spec: "graft.swept_path/0.2",
        active: true,
        offline: true,
        description: "Deterministic Kay-Kajiya continuous swept-path collision and margin verifier (Rust/JS kernel parity).",
      },
    },
    optIn: {
      robot_md_gateway: {
        id: "robot_md_gateway",
        label: "robot-md-gateway (:8080)",
        extra: "gateway",
        enabled: Boolean(integrations.robot_md_gateway.enabled),
        detected: Boolean(gwBin || gatewayReachable),
        optInCmd: 'uv tool install "robot-gate[gateway]"',
        description: "Optional local loopback (:8080) bearer enforcement and SPOC attestation gateway.",
      },
      robot_md: {
        id: "robot_md",
        label: "robot-md",
        extra: "robot-md",
        enabled: Boolean(integrations.robot_md.enabled),
        detected: Boolean(rmdBin),
        optInCmd: 'uv tool install "robot-gate[robot-md]"',
        description: "Optional ROBOT.md CLI and schema authoring toolkit.",
      },
      rcan: {
        id: "rcan",
        label: "RCAN (rcan-keys.json)",
        extra: "rcan",
        enabled: Boolean(integrations.rcan.enabled),
        detected: Boolean(rcanBin || hasRcanKeysFile),
        optInCmd: 'uv tool install "robot-gate[rcan]"',
        description: "Optional RCAN protocol and /.well-known/rcan-keys.json key-set verification.",
      },
      rrf: {
        id: "rrf",
        label: "RRF Key Resolver",
        extra: null,
        enabled: Boolean(integrations.rrf.enabled),
        detected: Boolean(hasRrfKeys || integrations.rrf.url),
        url: integrations.rrf.url || null,
        optInCmd: "robot-gate init --rrf-url https://robotregistryfoundation.org",
        description: "Optional Robot Registry Foundation (RRF) key-set resolver (offline local keys by default).",
      },
      castor_hal: {
        id: "castor_hal",
        label: "castor-hal",
        extra: "hal",
        enabled: Boolean(integrations.castor_hal.enabled),
        detected: Boolean(castorBin),
        optInCmd: 'uv tool install "robot-gate[hal]"',
        description: "Optional Serial/CAN/ROS 2 hardware abstraction drivers for physical robots.",
      },
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Keypair, Signature, and Hash-Chain Verification                           */
/* -------------------------------------------------------------------------- */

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

  const configuredRel = extractYamlScalar(gateText, "public_key_path");
  if (configuredRel && configuredRel !== "null" && configuredRel !== "~") {
    candidates.push({ path: path.resolve(absDir, configuredRel), source: "gate_yaml" });
  }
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
    if (code >= 0x80) {
      out += `\\u${code.toString(16).padStart(4, "0")}`;
    } else {
      out += str[i];
    }
  }
  return out;
}

export function verifyAuditChain(auditLogPath, publicKeyPem = null) {
  const text = safeReadText(auditLogPath);
  if (text === null) {
    return { valid: true, count: 0, lastHash: ZERO_HASH, errors: [], entries: [], format: "empty" };
  }
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length === 0) {
    return { valid: true, count: 0, lastHash: ZERO_HASH, errors: [], entries: [], format: "empty" };
  }
  const pems = normalizePublicKeyList(publicKeyPem);
  let prevHash = ZERO_HASH;
  const errors = [];
  const entries = [];
  let seenJs = false;
  let seenPy = false;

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

    const isPythonFormat =
      ("hash" in parsed || "prev_hash" in parsed) && !("entryHash" in parsed);
    const isJsFormat = "entryHash" in parsed || "prevHash" in parsed;

    if (isPythonFormat) {
      seenPy = true;
      const recordedPrev = parsed.prev_hash;
      const recordedHash = parsed.hash;
      if (recordedPrev !== prevHash) {
        errors.push(`Line ${i + 1}: prev_hash chain break`);
      }
      if (typeof recordedHash !== "string" || recordedHash.length === 0) {
        errors.push(`Line ${i + 1}: missing hash field`);
        entries.push(parsed);
        continue;
      }
      const { hash: _ignoredHash, ...unsigned } = parsed;
      let jcsStr;
      try {
        jcsStr = canonicalizeJcs(unsigned);
      } catch {
        errors.push(`Line ${i + 1}: non-canonical Python audit entry`);
        continue;
      }
      const jcsHex = sha256Hex(jcsStr);
      const asciiHex = sha256Hex(escapeNonAsciiJson(jcsStr));
      const hashMatches =
        recordedHash === `sha256:${jcsHex}` ||
        recordedHash === jcsHex ||
        recordedHash === `sha256:${asciiHex}` ||
        recordedHash === asciiHex;
      if (!hashMatches) {
        errors.push(`Line ${i + 1}: hash mismatch (tampered record)`);
      }
      prevHash = recordedHash;
      entries.push(parsed);
      continue;
    }

    if (isJsFormat) {
      seenJs = true;
      const expectedSeq = i + 1;
      if (parsed.seq !== expectedSeq) {
        errors.push(`Line ${i + 1}: expected seq ${expectedSeq}, got ${parsed.seq}`);
      }
      if (parsed.prevHash !== prevHash) {
        errors.push(`Line ${i + 1}: prevHash chain break`);
      }
      const { entryHash, signature, ...unsigned } = parsed;
      let computedHash;
      try {
        computedHash = sha256Hex(canonicalizeJcs(unsigned));
      } catch {
        errors.push(`Line ${i + 1}: non-canonical entry`);
        continue;
      }
      if (computedHash !== entryHash) {
        errors.push(`Line ${i + 1}: entryHash mismatch (tampered record)`);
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

  const format = seenJs && seenPy ? "mixed" : seenPy ? "python" : seenJs ? "js" : "empty";
  return {
    valid: errors.length === 0,
    count: entries.length,
    lastHash: prevHash,
    errors,
    entries,
    format,
  };
}

export function appendAuditEntry(workspaceDir, event, details = {}, actor = "graft-workbench") {
  const auditPath = path.join(workspaceDir, ".robot-gate", "audit_log.jsonl");
  const chain = verifyAuditChain(auditPath);

  // Use canonical Python/bounded-embodiment RFC 8785 JCS SHA-256 format (`prev_hash` / `hash`)
  // for all new and Python-format ledgers so `robot-gate verify` and `robot-gate verify-audit`
  // verify byte-identically across JS and Python. Preserve legacy JS format only if already present.
  if (chain.count === 0 || chain.format === "python") {
    const decision =
      details && typeof details.decision === "string"
        ? details.decision
        : details && typeof details.verdict === "string"
          ? details.verdict
          : "ALLOW";
    const ts = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    const payload = {
      ts,
      event,
      decision,
      prev_hash: chain.lastHash,
      details: { actor, ...(details && typeof details === "object" ? details : {}) },
    };
    const hash = sha256Hex(canonicalizeJcs(payload));
    const fullEntry = { ...payload, hash };
    ensureDir(path.dirname(auditPath));
    fs.appendFileSync(auditPath, canonicalizeJcs(fullEntry) + "\n", "utf8");
    return fullEntry;
  }

  const seq = chain.count + 1;
  const prevHash = chain.lastHash;
  const tsUtc = new Date().toISOString();

  const unsigned = {
    seq,
    tsUtc,
    event,
    actor,
    details,
    prevHash,
  };
  const entryHash = sha256Hex(canonicalizeJcs(unsigned));

  // Legacy JS-format ledger: sign the entry hash with the cell's hybrid key when there is one.
  const privText = safeReadText(path.join(workspaceDir, CELL_PRIVATE_KEY_REL));
  const signature = privText ? signRecord(entryHash, privText) : null;

  const fullEntry = {
    ...unsigned,
    entryHash,
    ...(signature ? { signature } : {}),
  };

  ensureDir(path.dirname(auditPath));
  fs.appendFileSync(auditPath, canonicalizeJcs(fullEntry) + "\n", "utf8");
  return fullEntry;
}

/* -------------------------------------------------------------------------- */
/*  Document Builders (ROBOT.md v1.1, Envelope 0.2, gate.yaml, etc.)          */
/* -------------------------------------------------------------------------- */

function fmtVec(v) {
  return `[${v.map((n) => Number(Number(n).toFixed(4))).join(", ")}]`;
}

function yamlStr(s) {
  return JSON.stringify(String(s ?? ""));
}

export function renderRobotMdBody({
  cellName,
  organization,
  presetId,
  presetObj,
  workspace,
  keepOuts,
  limits,
  trustLevel = "L0_OBSERVE",
}) {
  const wsMin = workspace.min_m;
  const wsMax = workspace.max_m;
  const keepOutYaml =
    keepOuts.length === 0
      ? "  []"
      : keepOuts
          .map(
            (k) =>
              `  - name: ${yamlStr(k.id)}\n    id: ${yamlStr(k.id)}\n    min: ${fmtVec(k.min_m)}\n    max: ${fmtVec(k.max_m)}\n    min_m: ${fmtVec(k.min_m)}\n    max_m: ${fmtVec(k.max_m)}`,
          )
          .join("\n");

  const keepOutTable =
    keepOuts.length === 0
      ? "| _(none)_ | - | - |"
      : keepOuts
          .map((k) => `| \`${k.id}\` | \`${fmtVec(k.min_m)}\` | \`${fmtVec(k.max_m)}\` |`)
          .join("\n");

  const toolsYaml = ALLOWED_TOOLS.map((t) => `  - ${yamlStr(t)}`).join("\n");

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
- **Starting Trust Tier:** \`${trustLevel}\` (0% physical actuation until human promotes after physical ISO 13850 E-stop verification)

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
  cellName,
  organization,
  presetId,
  presetObj,
  workspace,
  keepOuts,
  limits,
  privateKeyText,
  kid,
}) {
  const unsigned = {
    schema: "graft.envelope/0.2",
    cell_name: cellName,
    organization,
    preset: presetId,
    embodiment: presetObj.embodiment,
    dof: presetObj.dof,
    frame_id: presetObj.frameId || "base_link",
    workspace: {
      min_m: workspace.min_m.map(Number),
      max_m: workspace.max_m.map(Number),
    },
    keep_outs: keepOuts.map((k) => ({
      id: String(k.id),
      min_m: k.min_m.map(Number),
      max_m: k.max_m.map(Number),
    })),
    limits: {
      max_velocity_mps: Number(limits.maxVelocityMps),
      max_force_n: Number(limits.maxForceN),
    },
    home_m: presetObj.home_m.map(Number),
    hardware_safety_boundary: {
      pl_sil_credit: 0,
      iso_13850_hardwired_estop_required: true,
      iso_13849_safety_relay_required: true,
      software_hold_is_not_estop: true,
    },
    updated_at: new Date().toISOString(),
  };

  if (!privateKeyText) {
    return unsigned;
  }

  const signature = signCanonicalObject(unsigned, privateKeyText, kid);
  return {
    ...unsigned,
    signature,
  };
}

export function renderGateYaml({ cellName, presetId, kid = null, optIn = {} }) {
  const normOptIn = normalizeOptInConfig(optIn);
  const rrfUrlYaml = normOptIn.rrfUrl ? yamlStr(normOptIn.rrfUrl) : "null";
  return `# Graft Robotics Gate Configuration (v0.6.1)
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
    enabled: ${normOptIn.robotMdGateway}
  robot_md:
    enabled: ${normOptIn.robotMd}
  rcan:
    enabled: ${normOptIn.rcan}
  rrf:
    enabled: ${normOptIn.rrf}
    url: ${rrfUrlYaml}
  castor_hal:
    enabled: ${normOptIn.castorHal}
gateway:
  host: "127.0.0.1"
  port: 8080
  bearers_file: "./gateway/bearers.yaml"
cell_bridge:
  host: "127.0.0.1"
  port: 8785
`;
}

function renderForeseenChangesYaml({ cellName, presetId }) {
  return `# EU 2023/1230 Art. 3(16) & ISO 10218:2025 Foreseen Changes Register
schema: "graft.foreseen_changes/1.0"
cell_name: ${yamlStr(cellName)}
preset: ${yamlStr(presetId)}
foreseen_non_substantial_changes:
  - id: "workspace_tighten"
    description: "Inward workspace reduction within originally validated bounds"
    requires_resign: true
    demotes_trust_to_l0: false
  - id: "keepout_add_or_expand"
    description: "Adding a new keep-out AABB or expanding an existing exclusion zone"
    requires_resign: true
    demotes_trust_to_l0: false
  - id: "limit_reduction"
    description: "Reducing max_tcp_velocity_mps or max_contact_force_n"
    requires_resign: true
    demotes_trust_to_l0: false
substantial_modifications_requiring_l0_demotion:
  - id: "workspace_widen"
    description: "Any outward expansion of workspace_box_m"
    requires_resign: true
    demotes_trust_to_l0: true
    requires_iso_12100_review: true
  - id: "keepout_shrink_or_remove"
    description: "Shrinking or removing any declared exclusion box"
    requires_resign: true
    demotes_trust_to_l0: true
    requires_iso_12100_review: true
  - id: "limit_increase"
    description: "Increasing max TCP velocity or contact force ceiling"
    requires_resign: true
    demotes_trust_to_l0: true
    requires_iso_12100_review: true
  - id: "hardware_or_sensor_swap"
    description: "Replacing end-effector, actuator bus, or hard_gate sensor"
    requires_resign: true
    demotes_trust_to_l0: true
    requires_iso_12100_review: true
`;
}

function buildHardwareSafetyBoundary({ cellName, presetId }) {
  return {
    schema: "graft.hardware_safety_boundary/1.0",
    cell_name: cellName,
    preset: presetId,
    pl_sil_credit: "0 PL/SIL",
    pl_sil_numeric: 0,
    iso_13850_hardwired_estop_required: true,
    iso_13849_safety_relay_required: true,
    software_hold_is_not_estop: true,
    statement: SAFETY_NOTICE,
    standards_reference: [
      "ISO 10218-1:2025",
      "ISO 10218-2:2025",
      "ISO 13850",
      "ISO 13849-1",
      "ISO/TS 15066",
      "EU 2023/1230",
    ],
    created_at: new Date().toISOString(),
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

function buildTrustLadderInit(reason = "cell_scaffold_init") {
  const tier = getTrustTier("L0_OBSERVE");
  const tsUtc = new Date().toISOString();
  const entryUnsigned = {
    seq: 1,
    tsUtc,
    from: null,
    to: "L0_OBSERVE",
    reason,
    prevHash: ZERO_HASH,
  };
  const entryHash = sha256Hex(canonicalizeJcs(entryUnsigned));

  return {
    schema: "graft.trust_ladder/0.2",
    level: tier.level,
    levelNumber: tier.levelNumber,
    label: tier.label,
    motionAllowed: tier.motionAllowed,
    speedScale: tier.speedScale,
    forceScale: tier.forceScale,
    leaseExpiresAt: null,
    cleanRuns: 0,
    updatedAt: tsUtc,
    history: [
      {
        ...entryUnsigned,
        entryHash,
      },
    ],
  };
}

function appendTrustLadderTransition(existingLadder, toLevel, reason, extra = {}) {
  const ladder = existingLadder && Array.isArray(existingLadder.history)
    ? structuredClone(existingLadder)
    : buildTrustLadderInit("recovered_init");
  const tier = getTrustTier(toLevel);
  const tsUtc = new Date().toISOString();
  const last = ladder.history[ladder.history.length - 1];
  const prevHash = last?.entryHash || ZERO_HASH;
  const seq = ladder.history.length + 1;

  const entryUnsigned = {
    seq,
    tsUtc,
    from: ladder.level,
    to: tier.level,
    reason,
    prevHash,
  };
  const entryHash = sha256Hex(canonicalizeJcs(entryUnsigned));

  ladder.level = tier.level;
  ladder.levelNumber = tier.levelNumber;
  ladder.label = tier.label;
  ladder.motionAllowed = tier.motionAllowed;
  ladder.speedScale = tier.speedScale;
  ladder.forceScale = tier.forceScale;
  ladder.leaseExpiresAt =
    tier.level === "L0_OBSERVE"
      ? null
      : extra.leaseExpiresAt !== undefined
        ? extra.leaseExpiresAt
        : ladder.leaseExpiresAt || null;
  if (extra.resetCleanRuns) {
    ladder.cleanRuns = 0;
  } else if (typeof extra.cleanRuns === "number") {
    ladder.cleanRuns = extra.cleanRuns;
  }
  ladder.updatedAt = tsUtc;
  ladder.history.push({ ...entryUnsigned, entryHash });
  return ladder;
}

/* -------------------------------------------------------------------------- */
/*  Bounds Diff Calculator (Tighten vs Widen)                                 */
/* -------------------------------------------------------------------------- */

const DIFF_EPS = 1e-9;

export function computeBoundsDiff(oldEnvelope, newEnvelope, oldLimits = null, newLimits = null) {
  const changes = [];
  let widened = false;
  let tightened = false;

  const oldWs = oldEnvelope?.workspace;
  const newWs = newEnvelope?.workspace;

  if (oldWs && newWs) {
    const axes = ["x", "y", "z"];
    for (let i = 0; i < 3; i++) {
      const dMin = Number(newWs.min_m[i]) - Number(oldWs.min_m[i]);
      const dMax = Number(newWs.max_m[i]) - Number(oldWs.max_m[i]);
      if (dMin < -DIFF_EPS) {
        widened = true;
        changes.push({
          target: `workspace.${axes[i]}_min`,
          direction: "WIDENED",
          from: oldWs.min_m[i],
          to: newWs.min_m[i],
          deltaM: Number(dMin.toFixed(4)),
        });
      } else if (dMin > DIFF_EPS) {
        tightened = true;
        changes.push({
          target: `workspace.${axes[i]}_min`,
          direction: "TIGHTENED",
          from: oldWs.min_m[i],
          to: newWs.min_m[i],
          deltaM: Number(dMin.toFixed(4)),
        });
      }

      if (dMax > DIFF_EPS) {
        widened = true;
        changes.push({
          target: `workspace.${axes[i]}_max`,
          direction: "WIDENED",
          from: oldWs.max_m[i],
          to: newWs.max_m[i],
          deltaM: Number(dMax.toFixed(4)),
        });
      } else if (dMax < -DIFF_EPS) {
        tightened = true;
        changes.push({
          target: `workspace.${axes[i]}_max`,
          direction: "TIGHTENED",
          from: oldWs.max_m[i],
          to: newWs.max_m[i],
          deltaM: Number(dMax.toFixed(4)),
        });
      }
    }
  }

  const oldKos = new Map((oldEnvelope?.keepOuts || oldEnvelope?.keep_outs || []).map((k) => [k.id, k]));
  const newKos = new Map((newEnvelope?.keepOuts || newEnvelope?.keep_outs || []).map((k) => [k.id, k]));

  // Check removed or modified keep-outs
  for (const [id, oldBox] of oldKos.entries()) {
    const newBox = newKos.get(id);
    if (!newBox) {
      widened = true;
      changes.push({
        target: `keepOut.${id}`,
        direction: "WIDENED",
        detail: `Keep-out '${id}' removed`,
      });
      continue;
    }
    const axes = ["x", "y", "z"];
    for (let i = 0; i < 3; i++) {
      const dMin = Number(newBox.min_m[i]) - Number(oldBox.min_m[i]);
      const dMax = Number(newBox.max_m[i]) - Number(oldBox.max_m[i]);
      // For keep-outs, shrinking (increasing min or decreasing max) WIDENS allowed space!
      if (dMin > DIFF_EPS) {
        widened = true;
        changes.push({
          target: `keepOut.${id}.${axes[i]}_min`,
          direction: "WIDENED",
          from: oldBox.min_m[i],
          to: newBox.min_m[i],
          detail: `Keep-out '${id}' shrunk on -${axes[i]}`,
        });
      } else if (dMin < -DIFF_EPS) {
        tightened = true;
        changes.push({
          target: `keepOut.${id}.${axes[i]}_min`,
          direction: "TIGHTENED",
          from: oldBox.min_m[i],
          to: newBox.min_m[i],
          detail: `Keep-out '${id}' expanded on -${axes[i]}`,
        });
      }

      if (dMax < -DIFF_EPS) {
        widened = true;
        changes.push({
          target: `keepOut.${id}.${axes[i]}_max`,
          direction: "WIDENED",
          from: oldBox.max_m[i],
          to: newBox.max_m[i],
          detail: `Keep-out '${id}' shrunk on +${axes[i]}`,
        });
      } else if (dMax > DIFF_EPS) {
        tightened = true;
        changes.push({
          target: `keepOut.${id}.${axes[i]}_max`,
          direction: "TIGHTENED",
          from: oldBox.max_m[i],
          to: newBox.max_m[i],
          detail: `Keep-out '${id}' expanded on +${axes[i]}`,
        });
      }
    }
  }

  // Check newly added keep-outs (always TIGHTENED)
  for (const [id] of newKos.entries()) {
    if (!oldKos.has(id)) {
      tightened = true;
      changes.push({
        target: `keepOut.${id}`,
        direction: "TIGHTENED",
        detail: `Keep-out '${id}' added`,
      });
    }
  }

  // Optional velocity/force limit comparison
  if (oldLimits && newLimits) {
    if (
      newLimits.maxVelocityMps !== undefined &&
      oldLimits.maxVelocityMps !== undefined &&
      Math.abs(newLimits.maxVelocityMps - oldLimits.maxVelocityMps) > DIFF_EPS
    ) {
      const isWiden = newLimits.maxVelocityMps > oldLimits.maxVelocityMps;
      if (isWiden) widened = true;
      else tightened = true;
      changes.push({
        target: "limits.maxVelocityMps",
        direction: isWiden ? "WIDENED" : "TIGHTENED",
        from: oldLimits.maxVelocityMps,
        to: newLimits.maxVelocityMps,
      });
    }
    if (
      newLimits.maxForceN !== undefined &&
      oldLimits.maxForceN !== undefined &&
      Math.abs(newLimits.maxForceN - oldLimits.maxForceN) > DIFF_EPS
    ) {
      const isWiden = newLimits.maxForceN > oldLimits.maxForceN;
      if (isWiden) widened = true;
      else tightened = true;
      changes.push({
        target: "limits.maxForceN",
        direction: isWiden ? "WIDENED" : "TIGHTENED",
        from: oldLimits.maxForceN,
        to: newLimits.maxForceN,
      });
    }
  }

  const classification = widened ? "WIDENED" : tightened ? "TIGHTENED" : "UNCHANGED";
  return {
    classification,
    widened,
    tightened,
    changes,
  };
}

/* -------------------------------------------------------------------------- */
/*  Public API: scaffoldCell                                                  */
/* -------------------------------------------------------------------------- */

export function scaffoldCell({
  workspaceDir,
  preset = "demo-arm",
  cellName,
  organization = "Graft Robotics Lab",
  optIn = {},
} = {}) {
  if (!workspaceDir) {
    throw new Error("workspaceDir is required for scaffoldCell");
  }

  const absDir = path.resolve(workspaceDir);
  ensureDir(absDir);
  ensureDir(path.join(absDir, ".robot-gate", "keys"));
  ensureDir(path.join(absDir, "gateway"));

  const presetId = normalizePresetId(preset);
  const presetObj = getPreset(presetId);
  const resolvedCellName = cellName?.trim() || `${presetId}-cell-01`;
  const resolvedOrg = organization?.trim() || "Graft Robotics Lab";

  const kp = ensureCellKeypair(absDir);

  const workspace = {
    min_m: presetObj.workspace.min_m.map(Number),
    max_m: presetObj.workspace.max_m.map(Number),
  };
  const keepOuts = presetObj.keepOuts.map((k) => ({
    id: k.id,
    min_m: k.min_m.map(Number),
    max_m: k.max_m.map(Number),
  }));
  const limits = {
    maxVelocityMps: presetObj.limits.maxVelocityMps,
    maxForceN: presetObj.limits.maxForceN,
  };

  // 1. ROBOT.md (v1.1 + pqc-hybrid-v1 signature footer)
  const robotMdBody = renderRobotMdBody({
    cellName: resolvedCellName,
    organization: resolvedOrg,
    presetId,
    presetObj,
    workspace,
    keepOuts,
    limits,
    trustLevel: "L0_OBSERVE",
  });
  const robotMdSigned = signRobotMdContent(robotMdBody, kp.privateKeyText, kp.kid);
  const robotMdPath = path.join(absDir, "ROBOT.md");
  writeAtomic(robotMdPath, robotMdSigned, 0o644);

  // 2. envelope.json + .robot-gate/envelope.json (Envelope 0.2 + pqc-hybrid-v1 signature over RFC 8785 JCS)
  const signedEnvelope = buildSignedEnvelopeObject({
    cellName: resolvedCellName,
    organization: resolvedOrg,
    presetId,
    presetObj,
    workspace,
    keepOuts,
    limits,
    privateKeyText: kp.privateKeyText,
    kid: kp.kid,
  });
  const envelopeJsonText = JSON.stringify(signedEnvelope, null, 2) + "\n";
  const rootEnvelopePath = path.join(absDir, "envelope.json");
  const dotEnvelopePath = path.join(absDir, ".robot-gate", "envelope.json");
  writeAtomic(rootEnvelopePath, envelopeJsonText, 0o644);
  writeAtomic(dotEnvelopePath, envelopeJsonText, 0o644);

  // 3. gate.yaml (all opt-in integrations default to enabled: false unless explicitly opted in)
  const gateYamlText = renderGateYaml({ cellName: resolvedCellName, presetId, kid: kp.kid, optIn });
  const gateYamlPath = path.join(absDir, "gate.yaml");
  writeAtomic(gateYamlPath, gateYamlText, 0o644);

  // 4. foreseen_changes.yaml
  const foreseenPath = path.join(absDir, "foreseen_changes.yaml");
  writeAtomic(foreseenPath, renderForeseenChangesYaml({ cellName: resolvedCellName, presetId }), 0o644);

  // 5. hardware_safety_boundary.json
  const boundaryObj = buildHardwareSafetyBoundary({ cellName: resolvedCellName, presetId });
  const boundaryPath = path.join(absDir, "hardware_safety_boundary.json");
  writeAtomic(boundaryPath, JSON.stringify(boundaryObj, null, 2) + "\n", 0o644);

  // 6. gateway/bearers.yaml (chmod 0600, loopback-only L0 bearer)
  const tokenHex = crypto.randomBytes(24).toString("hex");
  const fullToken = `graft_l0_${tokenHex}`;
  const bearersText = renderBearersYaml({
    cellName: resolvedCellName,
    tokenHex,
    tokenSha256: sha256Hex(fullToken),
  });
  const bearersPath = path.join(absDir, "gateway", "bearers.yaml");
  writeAtomic(bearersPath, bearersText, 0o600);

  // 7. gateway/start-gateway.sh (chmod 0755)
  const startScriptPath = path.join(absDir, "gateway", "start-gateway.sh");
  writeAtomic(startScriptPath, renderStartGatewayScript(), 0o755);

  // 8. .robot-gate/trust_ladder.json (strictly L0_OBSERVE with SHA-256 hash chain)
  const trustLadder = buildTrustLadderInit("cell_scaffold_init");
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  writeAtomic(trustLadderPath, JSON.stringify(trustLadder, null, 2) + "\n", 0o644);

  // 9. .robot-gate/gate_receipt.json (pqc-hybrid-v1 signed L0 home-pose receipt)
  const initialEval = evaluateSweptPlan({
    goal: "Initial L0_OBSERVE charter & home-pose verification",
    steps: [{ label: "Home perch check", tool: "arm.home", target_m: presetObj.home_m }],
    startTcp_m: presetObj.home_m,
    envelope: { workspace, keepOuts },
    limits,
    trustLevel: "L0_OBSERVE",
    signatureValid: true,
    softwareHold: false,
    mode: "preview",
    initialized: true,
  });

  const receiptUnsigned = {
    schema: "graft.gate_receipt/0.2",
    receiptId: `rcpt-${sha256Hex(initialEval.planHash + initialEval.tsUtc).slice(0, 12)}`,
    cellName: resolvedCellName,
    preset: presetId,
    verdict: initialEval.approved ? "ALLOW" : "DENY",
    denyCodes: initialEval.denyCodes,
    trustLevel: "L0_OBSERVE",
    shadowOnly: true,
    planHash: initialEval.planHash,
    goal: initialEval.goal,
    minMarginMm: initialEval.minMarginMm,
    checkLatencyUs: initialEval.checkLatencyUs,
    robotMdSha256: sha256Hex(robotMdSigned),
    envelopeSha256: signedEnvelope.signature.sha256,
    tsUtc: initialEval.tsUtc,
    safetyBoundary: SAFETY_NOTICE,
  };
  const signedReceipt = {
    ...receiptUnsigned,
    signature: signCanonicalObject(receiptUnsigned, kp.privateKeyText, kp.kid),
  };
  const receiptPath = path.join(absDir, ".robot-gate", "gate_receipt.json");
  writeAtomic(receiptPath, JSON.stringify(signedReceipt, null, 2) + "\n", 0o644);

  // 10. .robot-gate/audit_log.jsonl (SHA-256 hash-chained init entry)
  const auditEntry = appendAuditEntry(
    absDir,
    "CELL_SCAFFOLDED",
    {
      cellName: resolvedCellName,
      organization: resolvedOrg,
      preset: presetId,
      trustLevel: "L0_OBSERVE",
      kid: kp.kid,
      robotMdSha256: sha256Hex(robotMdSigned),
      envelopeSha256: signedEnvelope.signature.sha256,
      receiptId: signedReceipt.receiptId,
    },
    "cell-scaffolder",
  );

  const ossStack = readOssStackStatus(absDir);

  return {
    ok: true,
    workspaceDir: absDir,
    cellName: resolvedCellName,
    organization: resolvedOrg,
    preset: presetId,
    kid: kp.kid,
    robotMdSha256: sha256Hex(robotMdSigned),
    envelopeSha256: signedEnvelope.signature.sha256,
    receipt: signedReceipt,
    auditEntry,
    ossStack,
    files: [
      "ROBOT.md",
      "envelope.json",
      ".robot-gate/envelope.json",
      "gate.yaml",
      "foreseen_changes.yaml",
      "hardware_safety_boundary.json",
      "gateway/bearers.yaml",
      "gateway/start-gateway.sh",
      CELL_PRIVATE_KEY_REL,
      CELL_PUBLIC_KEY_REL,
      ".robot-gate/trust_ladder.json",
      ".robot-gate/gate_receipt.json",
      ".robot-gate/audit_log.jsonl",
    ],
  };
}

export const scaffoldRobotCell = scaffoldCell;

/* -------------------------------------------------------------------------- */
/*  Public API: updateBoundsAndResign                                         */
/* -------------------------------------------------------------------------- */

export function updateBoundsAndResign({
  workspaceDir,
  workspace,
  keepOuts,
  limits = null,
} = {}) {
  if (!workspaceDir) {
    throw new Error("workspaceDir is required for updateBoundsAndResign");
  }
  const absDir = path.resolve(workspaceDir);

  if (!isValidBox(workspace)) {
    return {
      ok: false,
      code: "INVALID_ENVELOPE_BOX",
      error: "Workspace AABB must have finite min_m < max_m on all 3 axes",
    };
  }
  const normalizedKeepOuts = Array.isArray(keepOuts)
    ? keepOuts.map((k, idx) => ({
        id: String(k.id || k.name || `keepout_${idx + 1}`),
        min_m: (k.min_m || k.min || []).map(Number),
        max_m: (k.max_m || k.max || []).map(Number),
      }))
    : [];

  for (const ko of normalizedKeepOuts) {
    if (!isValidBox(ko)) {
      return {
        ok: false,
        code: "INVALID_ENVELOPE_BOX",
        error: `Keep-out '${ko.id}' must have finite min_m < max_m on all 3 axes`,
      };
    }
  }

  const normalizedWs = {
    min_m: (workspace.min_m || workspace.min).map(Number),
    max_m: (workspace.max_m || workspace.max).map(Number),
  };

  // Load existing envelope & metadata
  const existingEnv =
    safeReadJson(path.join(absDir, ".robot-gate", "envelope.json")) ||
    safeReadJson(path.join(absDir, "envelope.json"));
  const existingRobotMd = safeReadText(path.join(absDir, "ROBOT.md"));

  const presetId = normalizePresetId(
    existingEnv?.preset || extractYamlScalar(existingRobotMd, "preset") || "demo-arm",
  );
  const presetObj = getPreset(presetId);
  const cellName =
    existingEnv?.cell_name ||
    extractYamlScalar(existingRobotMd, "cell_name") ||
    `${presetId}-cell-01`;
  const organization =
    existingEnv?.organization ||
    extractYamlScalar(existingRobotMd, "organization") ||
    "Graft Robotics Lab";

  const oldEnvelope = existingEnv
    ? {
        workspace: existingEnv.workspace,
        keepOuts: existingEnv.keep_outs || existingEnv.keepOuts || [],
      }
    : {
        workspace: presetObj.workspace,
        keepOuts: presetObj.keepOuts,
      };

  const oldLimits = {
    maxVelocityMps: existingEnv?.limits?.max_velocity_mps ?? presetObj.limits.maxVelocityMps,
    maxForceN: existingEnv?.limits?.max_force_n ?? presetObj.limits.maxForceN,
  };

  const nextLimits = {
    maxVelocityMps:
      limits?.maxVelocityMps !== undefined
        ? Number(limits.maxVelocityMps)
        : oldLimits.maxVelocityMps,
    maxForceN:
      limits?.maxForceN !== undefined ? Number(limits.maxForceN) : oldLimits.maxForceN,
  };

  if (
    !Number.isFinite(nextLimits.maxVelocityMps) ||
    nextLimits.maxVelocityMps <= 0 ||
    !Number.isFinite(nextLimits.maxForceN) ||
    nextLimits.maxForceN <= 0
  ) {
    return {
      ok: false,
      code: "NON_FINITE_COMMAND",
      error: "Velocity and force limits must be positive finite numbers",
    };
  }

  const diff = computeBoundsDiff(
    oldEnvelope,
    { workspace: normalizedWs, keepOuts: normalizedKeepOuts },
    oldLimits,
    nextLimits,
  );

  const kp = ensureCellKeypair(absDir);

  // Load trust ladder & auto-demote to L0_OBSERVE on ANY widening
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  let trustLadder = safeReadJson(trustLadderPath) || buildTrustLadderInit("recovered_init");
  const prevTrustLevel = trustLadder.level;
  let demotedToL0 = false;

  if (diff.widened) {
    demotedToL0 = true;
    trustLadder = appendTrustLadderTransition(
      trustLadder,
      "L0_OBSERVE",
      "bounds_widened_auto_demote",
      { resetCleanRuns: true, leaseExpiresAt: null },
    );
    writeAtomic(trustLadderPath, JSON.stringify(trustLadder, null, 2) + "\n", 0o644);
  }

  // Re-render & re-sign ROBOT.md
  const robotMdBody = renderRobotMdBody({
    cellName,
    organization,
    presetId,
    presetObj,
    workspace: normalizedWs,
    keepOuts: normalizedKeepOuts,
    limits: nextLimits,
    trustLevel: trustLadder.level,
  });
  const robotMdSigned = signRobotMdContent(robotMdBody, kp.privateKeyText, kp.kid);
  writeAtomic(path.join(absDir, "ROBOT.md"), robotMdSigned, 0o644);

  // Re-sign envelope.json & .robot-gate/envelope.json
  const signedEnvelope = buildSignedEnvelopeObject({
    cellName,
    organization,
    presetId,
    presetObj,
    workspace: normalizedWs,
    keepOuts: normalizedKeepOuts,
    limits: nextLimits,
    privateKeyText: kp.privateKeyText,
    kid: kp.kid,
  });
  const envelopeText = JSON.stringify(signedEnvelope, null, 2) + "\n";
  writeAtomic(path.join(absDir, "envelope.json"), envelopeText, 0o644);
  writeAtomic(path.join(absDir, ".robot-gate", "envelope.json"), envelopeText, 0o644);

  // Write fresh signed gate receipt
  const receiptUnsigned = {
    schema: "graft.gate_receipt/0.2",
    receiptId: `rcpt-${sha256Hex(signedEnvelope.signature.sha256 + Date.now()).slice(0, 12)}`,
    cellName,
    preset: presetId,
    verdict: "ALLOW",
    denyCodes: [],
    trustLevel: trustLadder.level,
    shadowOnly: trustLadder.level === "L0_OBSERVE",
    planHash: signedEnvelope.signature.sha256,
    goal: `Bounds ${diff.classification} & re-signed (pqc-hybrid-v1)`,
    minMarginMm: 0,
    checkLatencyUs: 0.1,
    robotMdSha256: sha256Hex(robotMdSigned),
    envelopeSha256: signedEnvelope.signature.sha256,
    tsUtc: new Date().toISOString(),
    safetyBoundary: SAFETY_NOTICE,
  };
  const signedReceipt = {
    ...receiptUnsigned,
    signature: signCanonicalObject(receiptUnsigned, kp.privateKeyText, kp.kid),
  };
  writeAtomic(
    path.join(absDir, ".robot-gate", "gate_receipt.json"),
    JSON.stringify(signedReceipt, null, 2) + "\n",
    0o644,
  );

  // Append SHA-256 hash-chained & signed audit entry
  const auditEntry = appendAuditEntry(
    absDir,
    diff.widened ? "BOUNDS_WIDENED_DEMOTED_L0" : "BOUNDS_UPDATED_RESIGNED",
    {
      classification: diff.classification,
      changes: diff.changes,
      demotedToL0,
      previousTrustLevel: prevTrustLevel,
      newTrustLevel: trustLadder.level,
      kid: kp.kid,
      robotMdSha256: sha256Hex(robotMdSigned),
      envelopeSha256: signedEnvelope.signature.sha256,
    },
    "cell-scaffolder",
  );

  return {
    ok: true,
    classification: diff.classification,
    widened: diff.widened,
    tightened: diff.tightened,
    changes: diff.changes,
    demotedToL0,
    previousTrustLevel: prevTrustLevel,
    newTrustLevel: trustLadder.level,
    kid: kp.kid,
    robotMdSha256: sha256Hex(robotMdSigned),
    envelopeSha256: signedEnvelope.signature.sha256,
    receipt: signedReceipt,
    auditEntry,
  };
}

/* -------------------------------------------------------------------------- */
/*  On-Disk Trust Tier & Receipt Helpers                                      */
/* -------------------------------------------------------------------------- */

export function setTrustTierOnDisk({
  workspaceDir,
  level,
  reason = "operator_change",
  leaseExpiresAt = null,
  cleanRuns = undefined,
}) {
  const absDir = path.resolve(workspaceDir);
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const existing = safeReadJson(trustLadderPath) || buildTrustLadderInit("recovered_init");
  const prevLevel = existing.level;
  const updated = appendTrustLadderTransition(existing, level, reason, {
    leaseExpiresAt,
    cleanRuns,
  });
  writeAtomic(trustLadderPath, JSON.stringify(updated, null, 2) + "\n", 0o644);
  appendAuditEntry(
    absDir,
    TRUST_ORDER.indexOf(level) > TRUST_ORDER.indexOf(prevLevel)
      ? "TRUST_TIER_PROMOTED"
      : "TRUST_TIER_CHANGED",
    { from: prevLevel, to: level, reason, leaseExpiresAt },
    "graft-workbench",
  );
  return updated;
}

export function incrementCleanRunsOnDisk(workspaceDir) {
  const absDir = path.resolve(workspaceDir);
  const trustLadderPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const existing = safeReadJson(trustLadderPath);
  if (!existing) return null;
  existing.cleanRuns = (existing.cleanRuns || 0) + 1;
  existing.updatedAt = new Date().toISOString();
  writeAtomic(trustLadderPath, JSON.stringify(existing, null, 2) + "\n", 0o644);
  return existing;
}

export function recordSignedReceiptOnDisk({ workspaceDir, receipt }) {
  const absDir = path.resolve(workspaceDir);
  const privText = safeReadText(path.join(absDir, CELL_PRIVATE_KEY_REL));
  const pubText = safeReadText(path.join(absDir, CELL_PUBLIC_KEY_REL));

  let finalReceipt = { ...receipt };
  if (privText && pubText && !finalReceipt.signature) {
    const kid = deriveKidFromPublicKey(pubText);
    const { signature: _ignored, ...unsigned } = finalReceipt;
    finalReceipt = {
      ...unsigned,
      signature: signCanonicalObject(unsigned, privText, kid),
    };
  }

  writeAtomic(
    path.join(absDir, ".robot-gate", "gate_receipt.json"),
    JSON.stringify(finalReceipt, null, 2) + "\n",
    0o644,
  );
  appendAuditEntry(
    absDir,
    finalReceipt.verdict === "ALLOW" ? "MOTION_VERIFIED_ALLOW" : "MOTION_VERIFIED_DENY",
    {
      receiptId: finalReceipt.receiptId,
      planHash: finalReceipt.planHash,
      verdict: finalReceipt.verdict,
      denyCodes: finalReceipt.denyCodes || [],
      trustLevel: finalReceipt.trustLevel,
      minMarginMm: finalReceipt.minMarginMm,
    },
    "graft-workbench",
  );
  return finalReceipt;
}

/* -------------------------------------------------------------------------- */
/*  Lightweight YAML Fallback Parser (when ROBOT.md exists without envelope)  */
/* -------------------------------------------------------------------------- */

function extractYamlScalar(text, key) {
  if (!text) return null;
  const re = new RegExp(`^\\s*${key}:\\s*["']?([^"'\\n#]+)["']?`, "m");
  const m = re.exec(text);
  return m ? m[1].trim() : null;
}

function extractYamlPair(text, key) {
  if (!text) return null;
  const re = new RegExp(`^\\s*${key}:\\s*\\[\\s*([^\\]]+)\\s*\\]`, "m");
  const m = re.exec(text);
  if (!m) return null;
  const nums = m[1].split(",").map((s) => Number(s.trim()));
  return nums.length === 2 && nums.every(Number.isFinite) ? nums : null;
}

function getLanIp() {
  try {
    const nets = os.networkInterfaces();
    for (const iface of Object.values(nets)) {
      if (!iface) continue;
      for (const info of iface) {
        if (info.family === "IPv4" && !info.internal) {
          return info.address;
        }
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
  const lanIp = getLanIp();
  const quotedDir = `'${String(workspaceDir).replace(/'/g, "'\\''")}'`;
  return {
    lanUrl: `http://${lanIp}:${port}`,
    command: `uvx --from 'robot-gate[server]' robot-gate bench --dir ${quotedDir} --port ${port}`,
    remoteControlCmd: `robot-gate connect --client antigravity --robot ${presetId} --out ${quotedDir}`,
  };
}

/* -------------------------------------------------------------------------- */
/*  Public API: loadCellState                                                 */
/* -------------------------------------------------------------------------- */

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

  const gateYamlPath = path.join(absDir, "gate.yaml");
  const gateYamlDisk = safeReadText(gateYamlPath);

  const configuredManifestRel = extractYamlScalar(gateYamlDisk, "manifest_path") || extractYamlScalar(gateYamlDisk, "charter_path");
  const robotMdPath =
    configuredManifestRel && configuredManifestRel !== "null" && configuredManifestRel !== "~"
      ? path.resolve(absDir, configuredManifestRel)
      : path.join(absDir, "ROBOT.md");
  const trustPath = path.join(absDir, ".robot-gate", "trust_ladder.json");
  const configuredReceiptRel = extractYamlScalar(gateYamlDisk, "receipt_path");
  const receiptPath =
    configuredReceiptRel && configuredReceiptRel !== "null" && configuredReceiptRel !== "~"
      ? path.resolve(absDir, configuredReceiptRel)
      : path.join(absDir, ".robot-gate", "gate_receipt.json");
  const configuredAuditRel = extractYamlScalar(gateYamlDisk, "audit_path") || extractYamlScalar(gateYamlDisk, "audit_log_path");
  const auditPath =
    configuredAuditRel && configuredAuditRel !== "null" && configuredAuditRel !== "~"
      ? path.resolve(absDir, configuredAuditRel)
      : path.join(absDir, ".robot-gate", "audit_log.jsonl");

  const robotMdDisk = safeReadText(robotMdPath) || safeReadText(path.join(absDir, "ROBOT.md"));
  const configuredEnvRel = extractYamlScalar(gateYamlDisk, "envelope_path");
  const configuredEnvPath =
    configuredEnvRel && configuredEnvRel !== "null" && configuredEnvRel !== "~"
      ? path.resolve(absDir, configuredEnvRel)
      : null;
  const dotEnvPath = path.join(absDir, ".robot-gate", "envelope.json");
  const rootEnvPath = path.join(absDir, "envelope.json");

  // Collect every distinct existing envelope file to prevent split-brain tamper bypasses
  const envCandidatePaths = [];
  for (const p of [configuredEnvPath, dotEnvPath, rootEnvPath]) {
    if (!p) continue;
    const norm = path.resolve(p);
    if (!envCandidatePaths.includes(norm) && fs.existsSync(norm)) {
      envCandidatePaths.push(norm);
    }
  }
  const existingEnvelopes = envCandidatePaths.map((p) => {
    const text = safeReadText(p);
    let json = null;
    if (text !== null) {
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          json = parsed;
        }
      } catch {
        json = null;
      }
    }
    return { path: p, text, json };
  });

  const primaryEnvEntry =
    existingEnvelopes.find((e) => e.json !== null) || existingEnvelopes[0] || null;
  const envDisk = primaryEnvEntry?.json || null;
  const envDiskText = primaryEnvEntry?.text || null;
  const footerMatch = robotMdDisk ? SIG_FOOTER_RE.exec(robotMdDisk) : null;
  const resolvedPubKeys = resolveCellPublicKeys(absDir, {
    gateYamlText: gateYamlDisk,
    kid: footerMatch ? footerMatch.groups.kid : null,
  });
  const pubKeyPems = resolvedPubKeys.map((k) => k.pem);
  const primaryPubKeyPem = pubKeyPems[0] || null;

  const initialized = Boolean(robotMdDisk || existingEnvelopes.length > 0);

  /* --- Uninitialized: Demo-Ready CellState (works in 0 seconds!) --- */
  if (!initialized) {
    const presetId = normalizePresetId(runtime.preset || "demo-arm");
    const presetObj = getPreset(presetId);
    const cellName = runtime.cellName || `${presetId}-demo`;
    const organization = runtime.organization || "Graft Robotics Demo";

    const workspace = runtime.envelope?.workspace || presetObj.workspace;
    const keepOuts = runtime.envelope?.keepOuts || presetObj.keepOuts;
    const limits = runtime.limits || {
      maxVelocityMps: presetObj.limits.maxVelocityMps,
      maxForceN: presetObj.limits.maxForceN,
    };

    const trustTier = getTrustTier(runtime.trust?.level || "L0_OBSERVE");
    const trust = {
      level: trustTier.level,
      levelNumber: trustTier.levelNumber,
      label: trustTier.label,
      motionAllowed: trustTier.motionAllowed,
      speedScale: trustTier.speedScale,
      forceScale: trustTier.forceScale,
      leaseExpiresAt: runtime.trust?.leaseExpiresAt ?? null,
      cleanRuns: runtime.trust?.cleanRuns ?? 0,
    };

    const tcp_m =
      Array.isArray(runtime.tcp_m) && runtime.tcp_m.length === 3
        ? runtime.tcp_m
        : presetObj.home_m;
    const joints = computeAnalyticalJoints(presetId, tcp_m, runtime.joints);

    const previewRobotMd = renderRobotMdBody({
      cellName,
      organization,
      presetId,
      presetObj,
      workspace,
      keepOuts,
      limits,
      trustLevel: trust.level,
    });
    const previewEnv = buildSignedEnvelopeObject({
      cellName,
      organization,
      presetId,
      presetObj,
      workspace,
      keepOuts,
      limits,
      privateKeyText: null,
      kid: null,
    });
    const previewGateYaml = renderGateYaml({ cellName, presetId });

    const hardware = runtime.hardware || {
      serialPorts: [],
      cameras: [],
      bridgeReachable: false,
      gatewayReachable: false,
    };
    const mode = hardware.gatewayReachable
      ? "gateway_live"
      : hardware.bridgeReachable
        ? "bridge_live"
        : "simulation";

    return {
      workspaceDir: absDir,
      initialized: false,
      cellName,
      preset: presetId,
      mode,
      cellUrl,
      gatewayUrl,
      trust,
      estop: {
        hardwareStatus: runtime.estop?.hardwareStatus || "UNVERIFIED_REQUIRED",
        softwareHold: Boolean(runtime.estop?.softwareHold),
        holdReason: runtime.estop?.holdReason || null,
      },
      safetyNotice: SAFETY_NOTICE,
      envelope: {
        workspace,
        keepOuts,
      },
      limits,
      tcp_m,
      joints,
      hardware: {
        serialPorts: hardware.serialPorts || [],
        cameras: hardware.cameras || [],
        bridgeReachable: Boolean(hardware.bridgeReachable),
        gatewayReachable: Boolean(hardware.gatewayReachable),
      },
      charter: {
        signed: false,
        kid: null,
        signatureProfile: null,
        signatureProfileLabel: "unsigned",
        sha256: sha256Hex(previewRobotMd),
        robotMdText: previewRobotMd,
        envelopeJsonText: JSON.stringify(previewEnv, null, 2) + "\n",
        gateYamlText: previewGateYaml,
      },
      receipts: Array.isArray(runtime.receipts) ? runtime.receipts : [],
      auditChainValid: true,
      lastProposal: runtime.lastProposal || null,
      ossStack: readOssStackStatus(absDir, { gatewayReachable: Boolean(hardware.gatewayReachable) }),
      bench: buildBenchInfo(absDir, presetId, cellUrl),
    };
  }

  /* --- Initialized: Load real files from disk & verify cryptography --- */
  const presetId = normalizePresetId(
    envDisk?.preset ||
      extractYamlScalar(robotMdDisk, "preset") ||
      extractYamlScalar(robotMdDisk, "model") ||
      extractYamlScalar(gateYamlDisk, "preset") ||
      "demo-arm",
  );
  const presetObj = getPreset(presetId);
  const cellName =
    envDisk?.cell_name ||
    envDisk?.machine?.id ||
    extractYamlScalar(robotMdDisk, "cell_name") ||
    extractYamlScalar(robotMdDisk, "robot_name") ||
    extractYamlScalar(gateYamlDisk, "embodiment") ||
    `${presetId}-cell-01`;

  // Resolve workspace & keepOuts from envelope.json (JS or Python envelope_version 0.2) or ROBOT.md YAML
  let workspace = envDisk?.workspace;
  let zonesKeepOuts = null;
  if (!isValidBox(workspace) && Array.isArray(envDisk?.workspace?.zones)) {
    const keepInZone = envDisk.workspace.zones.find(
      (z) => z && z.kind === "keep_in" && isValidBox(z.box),
    );
    if (keepInZone) {
      workspace = {
        min_m: keepInZone.box.min_m.map(Number),
        max_m: keepInZone.box.max_m.map(Number),
      };
    }
    zonesKeepOuts = envDisk.workspace.zones
      .filter((z) => z && (z.kind === "keep_out" || z.kind === "exclusion") && isValidBox(z.box))
      .map((z, idx) => ({
        id: String(z.id || `keepout_${idx + 1}`),
        min_m: z.box.min_m.map(Number),
        max_m: z.box.max_m.map(Number),
      }));
  }
  if (!isValidBox(workspace)) {
    const xPair = extractYamlPair(robotMdDisk, "x");
    const yPair = extractYamlPair(robotMdDisk, "y");
    const zPair = extractYamlPair(robotMdDisk, "z");
    workspace =
      xPair && yPair && zPair
        ? { min_m: [xPair[0], yPair[0], zPair[0]], max_m: [xPair[1], yPair[1], zPair[1]] }
        : presetObj.workspace;
  }

  const keepOuts = Array.isArray(envDisk?.keep_outs)
    ? envDisk.keep_outs.map((k) => ({ id: k.id, min_m: k.min_m, max_m: k.max_m }))
    : Array.isArray(envDisk?.keepOuts)
      ? envDisk.keepOuts.map((k) => ({ id: k.id, min_m: k.min_m, max_m: k.max_m }))
      : zonesKeepOuts !== null
        ? zonesKeepOuts
        : presetObj.keepOuts;

  const limits = {
    maxVelocityMps: Number(
      envDisk?.limits?.max_velocity_mps ??
        envDisk?.motion?.max_speed_mps ??
        extractYamlScalar(robotMdDisk, "max_tcp_velocity_mps") ??
        presetObj.limits.maxVelocityMps,
    ),
    maxForceN: Number(
      envDisk?.limits?.max_force_n ??
        envDisk?.force?.max_contact_force_n ??
        extractYamlScalar(robotMdDisk, "max_contact_force_n") ??
        presetObj.limits.maxForceN,
    ),
  };

  // Verify ROBOT.md & ALL existing envelope.json files (fail closed on tamper or split-brain divergence)
  const robotSig = robotMdDisk
    ? verifyRobotMdSignature(robotMdDisk, pubKeyPems)
    : { signed: true, valid: true, kid: null, sha256: null };

  let envSig = { signed: true, valid: true, kid: null, sha256: null };
  let allEnvelopesValid = true;
  if (existingEnvelopes.length > 0) {
    let refUnsignedCanonical = null;
    for (let i = 0; i < existingEnvelopes.length; i++) {
      const entry = existingEnvelopes[i];
      if (!entry.json) {
        allEnvelopesValid = false;
        continue;
      }
      const hasSig = Boolean(entry.json.signature);
      const isGraftSigned = Boolean(entry.json.schema === "graft.envelope/0.2");
      const reqSig = Boolean(hasSig || isGraftSigned || !robotMdDisk);
      const sigRes = verifyEnvelopeSignature(entry.json, pubKeyPems);
      if (i === 0) envSig = sigRes;
      if (reqSig && !sigRes.valid) {
        allEnvelopesValid = false;
      }
      try {
        const { signature: _ignoredSig, ...unsignedBody } = entry.json;
        const canon = canonicalizeJcs(unsignedBody);
        if (refUnsignedCanonical === null) {
          refUnsignedCanonical = canon;
        } else if (canon !== refUnsignedCanonical) {
          allEnvelopesValid = false;
        }
      } catch {
        allEnvelopesValid = false;
      }
    }
  }

  const charterSigned = Boolean(
    (robotMdDisk ? robotSig.valid : true) && allEnvelopesValid,
  );
  const kid = robotSig.kid || envSig.kid || (primaryPubKeyPem ? deriveKidFromPublicKey(primaryPubKeyPem) : null);
  // Weakest verified profile across ROBOT.md and the envelope(s): any classical-only part makes the
  // whole charter "ed25519 (classical signature only)".
  const verifiedProfiles = [robotMdDisk ? robotSig.profile : null, existingEnvelopes.length > 0 ? envSig.profile : null].filter(
    Boolean,
  );
  const signatureProfile = !charterSigned
    ? null
    : verifiedProfiles.length > 0 && verifiedProfiles.every((p) => p === PROFILE_HYBRID)
      ? PROFILE_HYBRID
      : verifiedProfiles.length > 0
        ? PROFILE_ED25519
        : null;

  // Verify SHA-256 hash chain of .robot-gate/audit_log.jsonl (both JS & Python formats)
  const auditResult = verifyAuditChain(auditPath, pubKeyPems);

  // Load trust ladder from disk (both JS flat format & Python robots-map format)
  const diskTrust = safeReadJson(trustPath);
  const pyRobotTrust =
    diskTrust && diskTrust.robots && typeof diskTrust.robots === "object"
      ? diskTrust.robots[cellName] || Object.values(diskTrust.robots)[0] || null
      : null;
  const trustLevel =
    diskTrust?.level !== undefined
      ? diskTrust.level
      : pyRobotTrust?.level !== undefined
        ? pyRobotTrust.level
        : "L0_OBSERVE";
  const trustTier = getTrustTier(trustLevel);
  const trust = {
    level: trustTier.level,
    levelNumber: trustTier.levelNumber,
    label: trustTier.label,
    motionAllowed: trustTier.motionAllowed,
    speedScale: trustTier.speedScale,
    forceScale: trustTier.forceScale,
    leaseExpiresAt: diskTrust?.leaseExpiresAt ?? null,
    cleanRuns: diskTrust?.cleanRuns ?? pyRobotTrust?.clean_runs_at_level ?? 0,
  };

  // Merge on-disk latest receipt with runtime receipts (deduplicated by receiptId)
  const diskReceipt = safeReadJson(receiptPath);
  const receipts = Array.isArray(runtime.receipts) ? [...runtime.receipts] : [];
  if (diskReceipt) {
    const id = diskReceipt.receiptId || diskReceipt.planHash;
    if (!receipts.some((r) => (r.receiptId || r.planHash) === id)) {
      receipts.push(diskReceipt);
    }
  }

  const tcp_m =
    Array.isArray(runtime.tcp_m) && runtime.tcp_m.length === 3
      ? runtime.tcp_m
      : Array.isArray(envDisk?.home_m) && envDisk.home_m.length === 3
        ? envDisk.home_m
        : presetObj.home_m;
  const joints = computeAnalyticalJoints(presetId, tcp_m, runtime.joints);

  const hardware = runtime.hardware || {
    serialPorts: [],
    cameras: [],
    bridgeReachable: false,
    gatewayReachable: false,
  };
  const mode = hardware.gatewayReachable
    ? "gateway_live"
    : hardware.bridgeReachable
      ? "bridge_live"
      : "simulation";

  return {
    workspaceDir: absDir,
    initialized: true,
    cellName,
    preset: presetId,
    mode,
    cellUrl,
    gatewayUrl,
    trust,
    estop: {
      hardwareStatus: runtime.estop?.hardwareStatus || "UNVERIFIED_REQUIRED",
      softwareHold: Boolean(runtime.estop?.softwareHold),
      holdReason: runtime.estop?.holdReason || null,
    },
    safetyNotice: SAFETY_NOTICE,
    envelope: {
      workspace,
      keepOuts,
    },
    limits,
    tcp_m,
    joints,
    hardware: {
      serialPorts: hardware.serialPorts || [],
      cameras: hardware.cameras || [],
      bridgeReachable: Boolean(hardware.bridgeReachable),
      gatewayReachable: Boolean(hardware.gatewayReachable),
    },
    charter: {
      signed: charterSigned,
      kid,
      signatureProfile,
      signatureProfileLabel: describeProfile(signatureProfile),
      sha256: robotSig.sha256 || envSig.sha256 || sha256Hex(envDiskText || ""),
      robotMdText: robotMdDisk || "",
      envelopeJsonText: envDiskText || "",
      gateYamlText: gateYamlDisk || "",
    },
    receipts,
    auditChainValid: auditResult.valid,
    lastProposal: runtime.lastProposal || null,
    ossStack: readOssStackStatus(absDir, { gatewayReachable: Boolean(hardware.gatewayReachable) }),
    bench: buildBenchInfo(absDir, presetId, cellUrl),
  };
}
