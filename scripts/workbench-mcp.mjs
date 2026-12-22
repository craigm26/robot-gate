#!/usr/bin/env node
/**
 * Graft Robotics Workbench MCP Server - Zero-Dependency Node.js ESM (>=20)
 *
 * Newline-delimited JSON-RPC 2.0 stdio (or opt-in `--http` Streamable HTTP) MCP server exposing:
 * - 16 model-callable tools + 22 app-only tools (_meta.ui.visibility: ["app"]) = 38 total
 * - 4 ui:// MCP App HTML resources (strict CSP, text/html;profile=mcp-app) + graft://cell/state
 *   interoperable with Antigravity, Anthropic (Claude Desktop/Code/Messages API), and OpenAI (Codex/ChatGPT Apps/Responses API)
 * - Live HTTP bridging to robot-gate (:8785), opt-in robot-md-gateway (:8080),
 *   OAK-D Lite depth (:8787), and iPhone LiDAR Side Cam (:8788/:8789, graft.lidar_sensor/0.1)
 * - Deterministic 5-stage Kay-Kajiya swept-path gate, pqc-hybrid-v1 (ML-DSA-65 + Ed25519) signing,
 *   Tighten/Widen auto-demotion, STS3215 load/contact-resistance telemetry, Watch Space 4-tier Latency Cascade,
 *   and signed Cell Swap Memory (graft.cell_memory/0.1) + adjustable LoRA/ONNX adapters.
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight check only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import {
  DEMO_ARM_PROFILES,
  DEMO_ENV_PRESETS,
  DEMO_FAULT_MODES,
  DEMO_PROVIDERS,
  DEMO_SETUPS,
  DEMO_TICKET_SPECS,
  DEMO_TIERS,
  buildInteropSnippets,
  exportDemoSimHandoff,
  getDemoStageState,
  runDemoEpisode,
  runHallucinationGuardDemo,
} from "./duckops-demo-engine.mjs";

import {
  getAllRobotStageVisuals,
  getAllRobotThumbnails,
  getCncStageVisual,
  getMotionProfile,
  getRobotVisual,
} from "./robot-visuals.mjs";
import {
  buildIntegratorSummary,
  deleteCatalogEntity,
  evaluateTrayCalibration,
  exportCatalogCsv,
  exportCatalogJson,
  getTrayRecipe,
  importCatalogCsv,
  importCatalogJson,
  listCellsByScope,
  matchesScope,
  normalizeGateUrl,
  parseScopeUri,
  registerDatacenterCell,
  startRecipeQueue,
  updateRecipeQueue,
  upsertCatalogCell,
  upsertClient,
  upsertFactory,
  upsertLine,
  upsertTrayRecipe,
} from "./integrator-catalog.mjs";

import {
  DEMO_MOVES,
  PRESET_LIST as KERNEL_PRESETS,
  SAFETY_NOTICE,
  TRUST_ORDER,
  buildDemoMovesForEnvelope,
  computeAnalyticalJoints,
  computeArmLinks3D,
  deriveMountGeometry,
  evaluateSweptPlan,
  getPreset,
  getPresetKinematics,
  getTrustTier,
  isValidBox,
  normalizePresetId,
  normalizeTrustLevel,
  probeLocalHardware,
  resolveDenyRecovery,
  sha256Hex,
  solveArmIK3D,
} from "./geometry-kernel.mjs";

import {
  appendAuditEntry,
  computeBoundsDiff,
  getDefaultStateDir,
  incrementCleanRunsOnDisk,
  isGateTrustAuthoritative,
  loadCellState,
  normalizeOptInConfig,
  patchRuntimeState,
  readCameraCalibration,
  readGateReceiptSummary,
  readGatewayConfigHints,
  readOssStackStatus,
  readRuntimeState,
  readWorkbenchContext,
  recordSignedReceiptOnDisk,
  plannedBounds,
  scaffoldCell,
  setTrustTierOnDisk,
  updateBoundsAndResign,
  writeCameraCalibration,
  writeWorkbenchContext,
} from "./cell-scaffolder.mjs";

import {
  BOB_NAMED_POSES,
  DEFAULT_DEPTH_URL,
  DEFAULT_LIDAR_HTTPS_URL,
  DEFAULT_LIDAR_URL,
  LIDAR_PARTICIPANT_SAFETY_NOTICE,
  SERVO_LOAD_SAFETY_NOTICE,
  SWARM_BRIDGE_SAFETY_NOTICE,
  createDepthClient,
  createLidarSensorClient,
  createLiveBridge,
  gateTraffic,
  normalizeIphoneParticipant,
  postHoldToGate,
  readHoldReply,
  summarizeServoTelemetry,
} from "./live-bridge.mjs";
import { HOLD_FAILED_MARK, glanceLines, glanceNextLine, glanceNoAnswer, glanceOf } from "./glance.mjs";

import {
  advanceAutonomyStage,
  buildLearningSweepPlan,
  buildSimulatedScenarioObjects,
  buildWiggleScanPlan,
  buildWorldModelSummary,
  cameraSourceLabel,
  configureWatchSpace,
  correlateMultiCameraEntities,
  inferMarkCameraSource,
  inferMarkEntityId,
  normalizeCameraSource,
  normalizeEntityId,
  readWatchSpaceState,
  resolveSensorRig3D,
  runWatchSpaceTick,
  saveWatchSpaceState,
} from "./watch-space.mjs";
import {
  DEFAULT_HEARTBEAT_TIMEOUT_S,
  DEFAULT_L3_LEASE_MIN,
  MAX_L3_LEASE_MIN,
  PENDING_PROPOSAL_REL,
  consumeAuthQrSession,
  createAuthQrSession,
  enrollTotpWithQrSvg,
  heartbeatAutonomyLease,
  mintAutonomyLease,
  readAutonomyLeaseSummary,
  revokeAutonomyLease,
  verify2faCode,
  verifyAutonomyLease,
} from "./autonomy-lease.mjs";
import {
  getLanAddresses,
  loadOrCreateSensorToken,
  pickPhoneAddress,
} from "./lidar-sensor-bridge.mjs";
import { renderQrSvg } from "./qr-svg.mjs";
import {
  buildWorldModelSweepBundle,
  readWorldModelSweepSummary,
  writeWorldModelSweep,
} from "./world-model-sweep.mjs";
import {
  exportWorldModelSimArtifacts,
  readWorldModelSimSummary,
} from "./world-model-sim.mjs";

import {
  CELL_MEMORY_SAFETY_NOTICE,
  CELL_MEMORY_SCHEMA,
  MONOTONIC_INVARIANT,
  activateAdapter,
  buildColabConsolidateCommand,
  exportTrainingJsonl,
  forgetEntry,
  getCellMemorySummary,
  getWorkbenchMemoryState,
  initCellMemory,
  listMemoryPacks,
  recallEntry,
  registerAdapter,
  rememberEntry,
  setCascadePolicy,
  swapMemoryPack,
  verifyCellMemory,
} from "./cell-memory.mjs";

import {
  buildCellProfileSummary,
  clearDefaultProfileCell,
  discoverLocalRealCells,
  hasCellCharterOnDisk as hasProfileCellCharterOnDisk,
  isEphemeralTestPath,
  isIsolatedDataDir,
  readCellProfile,
  recordCellActivity,
  resolveInitialCellWorkspace,
  setDefaultProfileCell,
} from "./cell-profile.mjs";

const execFileAsync = promisify(execFile);

const SERVER_NAME = "graft-robotics-workbench";
const SERVER_VERSION = "0.6.5";
const MCP_APP_MIME = "text/html;profile=mcp-app";
const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const UI_DIR = path.resolve(SCRIPT_DIR, "../ui");

function resolveDefaultDataBaseDir() {
  if (process.env.GRAFT_DATA_DIR) return process.env.GRAFT_DATA_DIR;
  try {
    const agyDataDir = path.join(os.homedir(), ".gemini", "antigravity", "plugin_data", "graft-robotics");
    if (fs.existsSync(agyDataDir)) return agyDataDir;
  } catch {
    // ignore
  }
  try {
    const xdg = process.env.XDG_CONFIG_HOME
      ? path.resolve(process.env.XDG_CONFIG_HOME)
      : path.join(os.homedir(), ".config");
    const sharedDir = path.join(xdg, "graft-robotics");
    fs.mkdirSync(sharedDir, { recursive: true, mode: 0o700 });
    return sharedDir;
  } catch {
    // ignore
  }
  return os.tmpdir();
}

const STATE_DIR = getDefaultStateDir(path.join(resolveDefaultDataBaseDir(), "graft-robotics-state"));
const ACTIVE_WORKSPACE_FILE = path.join(STATE_DIR, "active-workspace.json");

const UI_CSP_META = Object.freeze({
  ui: {
    csp: { connectDomains: [], resourceDomains: [], frameDomains: [], baseUriDomains: [] },
    prefersBorder: false,
  },
});

/* -------------------------------------------------------------------------- */
/*  ISO 10218-2:2025 Annex M (29 Regions) & Compliance Engine (0 PL/SIL)      */
/* -------------------------------------------------------------------------- */

const ANNEX_M_29_REGIONS = Object.freeze(
  Object.fromEntries(
    [
      ["skull_forehead", "Skull and forehead", 130, 130],
      ["face", "Face", 110, 65],
      ["neck_muscles", "Neck (sides and back)", 140, 150, 280, 300],
      ["neck_larynx", "Neck (front / larynx)", 140, 35],
      ["back_shoulders", "Back and shoulders", 210, 210, 420, 420],
      ["chest", "Chest", 120, 140, 240, 280],
      ["abdomen", "Abdomen", 140, 110, 280, 220],
      ["pelvis", "Pelvis", 210, 180, 420, 360],
      ["upper_arm_elbow", "Upper arm and elbow joint", 190, 150, 380, 300],
      ["lower_arm_wrist", "Lower arm and wrist joint", 180, 160, 360, 320],
      ["hand_back_dominant", "Back of dominant hand", 200, 140, 400, 280],
      ["hand_back_non_dominant", "Back of non-dominant hand", 190, 140, 380, 280],
      ["hand_palm_dominant", "Palm of dominant hand", 260, 140, 520, 280],
      ["hand_palm_non_dominant", "Palm of non-dominant hand", 260, 140, 520, 280],
      ["index_finger_pad_dominant", "Index finger pad (dominant)", 300, 140, 600, 280],
      ["index_finger_pad_non_dominant", "Index finger pad (non-dominant)", 270, 140, 540, 280],
      ["index_finger_end_dominant", "Index finger end joint (dominant)", 280, 140, 560, 280],
      ["index_finger_end_non_dominant", "Index finger end joint (non-dominant)", 220, 140, 440, 280],
      ["thenar_eminence", "Thenar eminence (thumb base)", 200, 140, 400, 280],
      ["hypothenar_eminence", "Hypothenar eminence (palm edge)", 200, 140, 400, 280],
      ["thumb_pad", "Thumb pad", 260, 140, 520, 280],
      ["middle_finger_pad", "Middle finger pad", 280, 140, 560, 280],
      ["ring_finger_pad", "Ring finger pad", 260, 140, 520, 280],
      ["little_finger_pad", "Little finger pad", 220, 140, 440, 280],
      ["thigh_knee", "Thigh and knee", 250, 220, 500, 440],
      ["lower_leg", "Lower leg (shin/calf)", 220, 130, 440, 260],
      ["ankle_joint", "Ankle joint", 200, 130, 400, 260],
      ["foot_dorsum", "Top of foot", 180, 130, 360, 260],
      ["lumbar_spine", "Lumbar spine / lower back", 210, 210, 420, 420],
    ].map(([id, area, qsP, qsF, trP = null, trF = null]) => [id, { id, area, qsP, qsF, trP, trF }]),
  ),
);

function evaluateAnnexMContact(bodyRegion, forceN, pressureNCm2 = null, transient = false) {
  const regionKey = String(bodyRegion || "").trim().toLowerCase();
  const mode = transient ? "transient" : "quasi_static";
  const f = Number(forceN);
  const p = pressureNCm2 !== null && pressureNCm2 !== undefined && pressureNCm2 !== "" ? Number(pressureNCm2) : null;
  const spec = ANNEX_M_29_REGIONS[regionKey];
  const reasons = [];

  if (!spec) {
    return {
      allowed: false,
      verdict: "DENY",
      body_region: regionKey || "(empty)",
      body_area: null,
      contact_mode: mode,
      force_n: Number.isFinite(f) ? f : null,
      max_force_n: null,
      pressure_n_cm2: p !== null && Number.isFinite(p) ? p : null,
      max_pressure_n_cm2: null,
      reasons: [`UNKNOWN_BODY_REGION: '${regionKey}' is not in the 29 ISO 10218-2:2025 Annex M regions (fail-closed)`],
      software_pl_sil_credit: 0,
      standard: "ISO 10218-2:2025 Annex M (pre-flight software reference only)",
    };
  }
  if (!Number.isFinite(f) || f < 0) reasons.push("INVALID_FORCE: force_n must be a finite non-negative number (fail-closed)");
  if (p !== null && (!Number.isFinite(p) || p < 0)) reasons.push("INVALID_PRESSURE: pressure_n_cm2 must be a finite non-negative number (fail-closed)");

  const maxF = mode === "quasi_static" ? spec.qsF : spec.trF;
  const maxP = mode === "quasi_static" ? spec.qsP : spec.trP;
  if (mode === "transient" && (maxF === null || maxP === null)) {
    reasons.push(`TRANSIENT_CONTACT_PROHIBITED: ISO 10218-2:2025 Annex M prohibits elevated transient contact for '${spec.id}' (${spec.area})`);
  } else {
    if (Number.isFinite(f) && maxF !== null && f > maxF) {
      reasons.push(`FORCE_LIMIT_EXCEEDED: ${f.toFixed(2)} N > ${maxF.toFixed(2)} N (${mode} limit for ${spec.id})`);
    }
    if (p !== null && Number.isFinite(p) && maxP !== null && p > maxP) {
      reasons.push(`PRESSURE_LIMIT_EXCEEDED: ${p.toFixed(2)} N/cm2 > ${maxP.toFixed(2)} N/cm2 (${mode} limit for ${spec.id})`);
    }
  }

  const allowed = reasons.length === 0;
  return {
    allowed,
    verdict: allowed ? "ALLOW" : "DENY",
    body_region: spec.id,
    body_area: spec.area,
    contact_mode: mode,
    force_n: Number.isFinite(f) ? f : null,
    max_force_n: maxF,
    pressure_n_cm2: p !== null && Number.isFinite(p) ? p : null,
    max_pressure_n_cm2: maxP,
    reasons,
    software_pl_sil_credit: 0,
    standard: "ISO 10218-2:2025 Annex M (pre-flight software reference only; physical PFL validation required)",
  };
}

async function resolveComplianceCellDir(workspaceDir, explicitWorkspaceArg) {
  if (explicitWorkspaceArg && fs.existsSync(workspaceDir)) return workspaceDir;
  if (fs.existsSync(path.join(workspaceDir, "gate.yaml")) || fs.existsSync(path.join(workspaceDir, "ROBOT.md"))) {
    return workspaceDir;
  }
  const st = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
  return st.liveCellDir && fs.existsSync(st.liveCellDir) ? st.liveCellDir : workspaceDir;
}

function parseJsonLoose(text) {
  const t = String(text || "").trim();
  if (!t) return null;
  try {
    return JSON.parse(t);
  } catch {
    const a = t.indexOf("{");
    const b = t.lastIndexOf("}");
    if (a >= 0 && b > a) {
      try {
        return JSON.parse(t.slice(a, b + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

async function runRobotGateCli(subArgs, timeoutMs = 15000) {
  const rgBin = await cmdExistsLocal("robot-gate");
  const bin = rgBin || "uvx";
  const finalArgs = rgBin ? subArgs : ["--from", "robot-gate>=0.5.1", "robot-gate", ...subArgs];
  try {
    const { stdout, stderr } = await execFileAsync(bin, finalArgs, { timeout: timeoutMs, maxBuffer: 2 * 1024 * 1024 });
    return { ok: true, exitCode: 0, json: parseJsonLoose(stdout), stdout: String(stdout || "").trim(), stderr: String(stderr || "").trim() };
  } catch (err) {
    const stdout = String(err?.stdout || "").trim();
    const stderr = String(err?.stderr || err?.message || "").trim();
    return { ok: false, exitCode: typeof err?.code === "number" ? err.code : 1, json: parseJsonLoose(stdout), stdout, stderr };
  }
}

const COMPLIANCE_CHECK_CMDS = Object.freeze({
  change_status: (d) => ["change", "status", "--dir", d, "--json"],
  spoc_status: (d) => ["spoc", "status", "--dir", d, "--json"],
  cra_hardening: (d) => ["cra", "hardening-check", "--dir", d, "--json"],
  boundary: (d) => ["boundary", "check", "--dir", d, "--json"],
  verify_audit: (d) => ["verify-audit", "--dir", d],
  registry_check: (d) => ["registry", "check", "--dir", d, "--json"],
  passport_verify: (d) => ["passport", "verify-chain", "--dir", d, "--json"],
  sensor_fabric: (d) => ["sensors", "status", "--dir", d, "--json"],
  interop_lease: (d) => ["interop", "status", "--dir", d, "--json"],
});

async function runSingleComplianceCheck(checkName, cellDir) {
  const name = String(checkName || "summary").trim().toLowerCase();
  const buildArgs = COMPLIANCE_CHECK_CMDS[name];
  if (!buildArgs) return { check: name, status: "FAIL", ok: false, detail: `Unknown compliance check '${name}'`, data: null };

  const res = await runRobotGateCli(buildArgs(cellDir), 12000);
  const j = res.json;
  let status = res.ok ? "PASS" : "WARN";
  if (j && typeof j === "object") {
    if (j.ok === false || j.valid === false || j.passed === false || j.can_run === false || j.status === "FAIL") status = "FAIL";
    else if (j.ok === true || j.valid === true || j.passed === true || j.can_run === true || j.status === "PASS" || j.status === "OK") status = "PASS";
  }

  let detail = "";
  if (j && typeof j === "object") {
    if (name === "boundary" && j.present === false) detail = "hardware_safety_boundary.json missing (run `robot-gate boundary init`)";
    else if (name === "cra_hardening" && j.summary && typeof j.summary === "object") {
      detail = `CRA/ISO 5.1.16: ${j.summary.pass ?? 0} pass, ${j.summary.warn ?? 0} warn, ${j.summary.fail ?? 0} fail`;
    } else if (name === "registry_check" && typeof j.applicable_count === "number") {
      detail = `${j.covered_count ?? 0}/${j.applicable_count} advisories covered (${j.coverage_pct ?? 0}% · ${j.exposed_count ?? 0} exposed, ${j.critical_exposed_count ?? 0} critical)`;
    } else if (Array.isArray(j.errors) && j.errors.length > 0) detail = String(j.errors[0]);
    else {
      for (const k of ["summary", "message", "reason", "status"]) {
        if (typeof j[k] === "string" && j[k].trim()) {
          detail = j[k].trim();
          break;
        }
      }
    }
  }
  if (!detail) {
    detail =
      (res.stdout || res.stderr || "")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .find((l) => l && !/^[{}[\]]$/.test(l)) || (res.ok ? "OK" : "Not configured in cell");
  }
  return { check: name, ok: res.ok && status === "PASS", status, detail: String(detail).slice(0, 220), data: j || null };
}

async function runComplianceSummary(cellDir) {
  const checks = ["boundary", "change_status", "spoc_status", "cra_hardening", "verify_audit", "registry_check", "passport_verify"];
  const results = await Promise.all(checks.map((c) => runSingleComplianceCheck(c, cellDir)));
  return {
    cellDir,
    checkedAt: new Date().toISOString(),
    passCount: results.filter((r) => r.status === "PASS").length,
    failCount: results.filter((r) => r.status === "FAIL").length,
    totalChecks: results.length,
    checks: results,
    byCheck: Object.fromEntries(results.map((r) => [r.check, r])),
    software_pl_sil_credit: 0,
    safety_note: "Software compliance artifacts provide 0 PL/SIL credit; pair with hardwired ISO 13850 E-stop and integrator risk assessment.",
  };
}

async function exportComplianceBundleInternal(bundle, opts, cellDir) {
  const kind = String(bundle || "eu_compliance_pack").trim().toLowerCase();
  const lang = ["en", "de", "fr"].includes(String(opts.lang || "").toLowerCase()) ? String(opts.lang).toLowerCase() : "en";
  const redact = Boolean(opts.redactSecrets ?? opts.redact_secrets ?? true);
  const bundleArgs = {
    eu_compliance_pack: ["compliance-pack", "--dir", cellDir, "--profile", "eu-2023-1230", "--lang", lang, "--json"],
    compliance_pack: ["compliance-pack", "--dir", cellDir, "--profile", "eu-2023-1230", "--lang", lang, "--json"],
    pld_evidence: ["evidence-export", "--dir", cellDir, ...(redact ? ["--redact-secrets"] : []), "--json"],
    pld_evidence_export: ["evidence-export", "--dir", cellDir, ...(redact ? ["--redact-secrets"] : []), "--json"],
    eu_shadow_report: ["eu-shadow-report", "--dir", cellDir, "--lang", lang, "--json"],
    digital_instructions: ["digital-instructions", "--dir", cellDir, "--lang", lang, "--json"],
    cra_sbom: ["cra", "sbom", "--dir", cellDir, "--json"],
  }[kind];
  if (!bundleArgs) {
    return { ok: false, bundle: kind, error: `Unknown bundle '${kind}'. Expected eu_compliance_pack, pld_evidence, eu_shadow_report, digital_instructions, or cra_sbom.` };
  }
  const res = await runRobotGateCli(bundleArgs, 25000);
  return {
    ok: res.ok,
    bundle: kind,
    lang,
    redactSecrets: kind.startsWith("pld") ? redact : undefined,
    cellDir,
    data: res.json || null,
    output: res.stdout || res.stderr || "",
    software_pl_sil_credit: 0,
  };
}

/* -------------------------------------------------------------------------- */
/*  Hardware-to-Driver Matcher (Local + Fleet SSH, Read-Only)                 */
/* -------------------------------------------------------------------------- */

const defDriver = (id, label, category, presetHint, patterns, packages, installCmd, checkKey, notes) =>
  Object.freeze({ id, label, category, presetHint, patterns, packages, installCmd, checkKey, notes });

const DRIVER_SIGNATURES = Object.freeze([
  defDriver("so-arm101", "SO-ARM101 / Feetech STS3215 Bus", "arm", "so-arm101", [/1a86:55d3/i, /1a86:7523/i, /1a86_usb_single_serial/i, /feetech/i, /sts3215/i, /ch343/i], ["robot-gate[server,so-arm101]", "so-arm101-actuator", "castor-hal"], 'uv tool install --force "robot-gate[server,so-arm101]"', "soArm101", "6-DoF serial bus servos; pair with L0_OBSERVE read-only telemetry before arming."),
  defDriver("microduck", "Pollen Robotics MicroDuck (14-DoF Biped)", "biped", "microduck", [/microduck/i, /pollen[-_ ]?robotics/i, /duckbench/i, /duck-studio/i, /robotd/i], ["opencastor>=3.1", "robot-gate[server]"], 'uv tool install "robot-gate[server]" && robot-gate microduck pair --host microduck.local --port 7788', "microduck", "RK3566 / Armbian robotd (50 Hz ONNX) + 15 Dynamixel v2 servos; pair via castor.microduck_bridge (:7788) or /run/robotd.sock."),
  defDriver("asimov-1", "Menlo.ai Asimov 1 (25-DoF Humanoid)", "humanoid", "asimov-1", [/asimov[-_ ]?1?/i, /menlo\.?ai/i, /robstride/i, /ethercat/i], ["castor-hal", "mujoco", "robot-gate[server]"], 'uv pip install castor-hal mujoco && uv tool install "robot-gate[server]"', "asimov", "25-DoF humanoid (48V bus / castor_hal.drivers.asimov1_mujoco + ROS 2 / SocketCAN bridge)."),
  defDriver("bittle-x", "Petoi Bittle X (Quadruped Robot Dog · BiBoard)", "quadruped", "bittle-x", [/bittle/i, /petoi/i, /biboard/i, /opencat/i, /303a:1001/i, /esp32.*bittle/i], ["pyserial", "bleak", "castor-hal", "robot-gate[server]"], 'uv pip install pyserial bleak castor-hal && uv tool install "robot-gate[server]"', "bittleX", "OpenCat serial (115200 baud USB-C BiBoard) or BLE quadruped controller; starts in L0_OBSERVE."),
  defDriver("dynamixel", "Dynamixel / U2D2 / FTDI Servo Bus", "arm", "so-arm101", [/0403:6014/i, /0403:6001/i, /robotis/i, /u2d2/i, /ftdi_usb/i, /dynamixel/i], ["dynamixel-sdk", "castor-hal", "robot-gate[server]"], 'uv pip install dynamixel-sdk castor-hal && uv tool install "robot-gate[server]"', "dynamixel", "Robotis/FTDI TTL/RS-485 bus."),
  defDriver("oak-d", "Luxonis OAK-D / DepthAI (MyriadX)", "depth-camera", null, [/03e7:2485/i, /03e7:f63b/i, /movidius/i, /luxonis/i, /myriad/i], ["depthai", "opencv-python-headless"], "uv pip install depthai opencv-python-headless", "depthai", "Stereo depth + RGB camera."),
  defDriver("realsense", "Intel RealSense Depth Camera", "depth-camera", null, [/8086:0b[0-9a-f]{2}/i, /realsense/i], ["pyrealsense2"], "uv pip install pyrealsense2", "realsense", "Intel D4xx/L515 RGB-D sensor."),
  defDriver("v4l2-camera", "USB V4L2 Bench / Wrist Camera", "camera", null, [/\/dev\/video0\b/i, /usb2\.0_cam/i, /arc international camera/i, /webcam/i, /uvc/i], ["ffmpeg", "v4l-utils"], "sudo apt-get install -y ffmpeg v4l-utils", "ffmpeg", "Streams MJPEG frames into Workbench Live Feed & Overhead Underlay."),
  defDriver("socketcan", "CAN / J1939 Mobile Base / Actuator Bus", "can-bus", null, [/\bcan\d+\b/i, /1d50:606f/i, /0c72:000c/i, /gs_usb/i, /pcan/i, /canable/i], ["python-can", "castor-hal", "can-utils"], "uv pip install python-can castor-hal && sudo apt-get install -y can-utils", "canUtils", "SocketCAN / J1939 motor & chassis interface."),
  defDriver("lidar", "2D Serial LiDAR (RPLIDAR / YDLIDAR / CP210x)", "lidar", null, [/10c4:ea60/i, /slab_usb_to_uart/i, /rplidar/i, /ydlidar/i, /slamtec/i], ["rplidar-roboticia", "pyserial"], "uv pip install rplidar-roboticia pyserial", "pyserial", "2D planar LiDAR for keep-out / obstacle feeds."),
  defDriver("esp32-mcu", "ESP32 / Arduino Robot Controller", "mcu", null, [/303a:[0-9a-f]{4}/i, /2341:[0-9a-f]{4}/i, /espressif/i, /arduino/i], ["pyserial", "esptool", "castor-hal"], "uv pip install pyserial esptool castor-hal", "pyserial", "Microcontroller bridge (Pup/Carbot/custom GPIO)."),
  defDriver("usb-audio", "USB Audio / Voice Speaker & Mic", "audio", null, [/1908:2070/i, /usb speaker/i, /usb audio/i, /microphone/i], ["alsa-utils"], "sudo apt-get install -y alsa-utils", "aplay", "Local voice prompts and bench audio alerts."),
  defDriver("ur-rtde", "Universal Robots UR5e / UR10e (RTDE)", "cobot", "ur5e", [/universal[-_ ]?robots/i, /\bur(?:3|5|10|16|20)e?\b/i, /ur[-_ ]?rtde/i], ["ur-rtde", "robot-gate[server]"], 'uv pip install ur-rtde && uv tool install "robot-gate[server]"', "urRtde", "Real-Time Data Exchange (TCP :30004) + ROS 2 Universal_Robots_ROS2_Driver."),
  defDriver("franka-fci", "Franka Robotics FR3 / Panda (FCI)", "cobot", "franka-fr3", [/franka/i, /panda[-_ ]?arm/i, /libfranka/i], ["franky-control", "robot-gate[server]"], 'uv pip install franky-control && uv tool install "robot-gate[server]"', "franka", "1 kHz Franka Control Interface (FCI) over real-time Ethernet."),
  defDriver("kinova-kortex", "Kinova Gen3 / Gen3 Lite (Kortex)", "cobot", "kinova-gen3", [/kinova/i, /kortex/i], ["kortex-api", "robot-gate[server]"], 'uv pip install kortex-api && uv tool install "robot-gate[server]"', "kinova", "Kinova Kortex gRPC/UDP interface + ros2_kortex."),
  defDriver("industrial-cobot-opcua", "Industrial Cobot (FANUC CRX / ABB GoFa / KUKA iiwa / Doosan)", "cobot", "fanuc-crx10", [/fanuc/i, /\bcrx\b/i, /abb[-_ ]?gofa/i, /iiwa/i, /kuka/i, /doosan/i], ["asyncua", "pymodbus", "robot-gate[server]"], 'uv pip install asyncua pymodbus && uv tool install "robot-gate[server]"', "asyncua", "OPC-UA / Modbus TCP / ROS 2 industrial cobot bridge."),
  defDriver("unitree-dds", "Unitree Go2 / G1 (CycloneDDS SDK2)", "robot", "unitree-go2", [/unitree/i, /\bgo2\b/i, /\bg1[-_ ]?humanoid\b/i, /cyclonedds/i], ["unitree-sdk2py", "cyclonedds", "robot-gate[server]"], 'uv pip install cyclonedds && uv tool install "robot-gate[server]"', "unitree", "Unitree DDS telemetry and locomotion interface over wired/Wi-Fi LAN."),
  defDriver("bosdyn-spot", "Boston Dynamics Spot (gRPC SDK)", "robot", "boston-spot", [/bosdyn/i, /boston[-_ ]?dynamics/i, /\bspot[-_ ]?robot\b/i], ["bosdyn-client", "bosdyn-mission", "robot-gate[server]"], 'uv pip install bosdyn-client bosdyn-mission && uv tool install "robot-gate[server]"', "bosdyn", "Spot gRPC E-stop + lease client (software lease gives 0 PL/SIL)."),
  defDriver("cnc-grbl-fluidnc", "CNC Controller (GRBL / FluidNC / Shapeoko / Smoothie)", "cnc", "cnc-grbl-mill", [/grbl/i, /fluidnc/i, /shapeoko/i, /smoothie/i, /carbide/i, /cnc[-_ ]?mill/i], ["pyserial", "robot-gate[server]"], 'uv pip install pyserial && uv tool install "robot-gate[server]"', "pyserial", "USB serial G-code streaming with spindle & clamp keep-out gating."),
  defDriver("cnc-mtconnect-linuxcnc", "Industrial CNC (Haas / Tormach PathPilot / LinuxCNC / FANUC FOCAS)", "cnc", "cnc-haas-vf2", [/haas/i, /tormach/i, /pathpilot/i, /linuxcnc/i, /mtconnect/i, /robodrill/i, /focas/i], ["asyncua", "pymodbus", "httpx", "robot-gate[server]"], 'uv pip install asyncua pymodbus httpx && uv tool install "robot-gate[server]"', "cncIndustrial", "MTConnect / OPC-UA / PathPilot / Modbus spindle & work-envelope bridge."),
  defDriver("ag-isobus-j1939", "Agriculture ISOBUS (ISO 11783) / SAE J1939 CAN Bus", "agriculture", "ag-isobus-tractor", [/isobus/i, /j1939/i, /iso[-_ ]?11783/i, /kvaser/i, /0bfd:/i, /tractor/i, /orchard/i, /farmbot/i], ["python-can", "cantools", "castor-hal", "can-utils"], "uv pip install python-can cantools castor-hal && sudo apt-get install -y can-utils", "canUtils", "ISOBUS / J1939 tractor, implement & autonomous ag-rover CAN bridge (ISO 18497)."),
  defDriver("ag-rtk-gnss", "RTK-GNSS Precision Receiver (u-blox ZED-F9P / Septentrio / Trimble)", "agriculture", "ag-isobus-tractor", [/1546:01a[789]/i, /u-?blox/i, /zed-?f9p/i, /septentrio/i, /trimble/i, /rtk[-_ ]?gnss/i], ["pyubx2", "pynmea2", "pyserial"], "uv pip install pyubx2 pynmea2 pyserial", "pyserial", "Centimeter-level RTK positioning for outdoor field bounds & headland keep-outs."),
]);

function matchHardwareDrivers({ usbLines = [], serialPorts = [], cameras = [], canIfaces = [], services = [], installed = {} } = {}) {
  const haystack = [...usbLines, ...serialPorts, ...cameras, ...canIfaces, ...services].filter(Boolean);
  const matches = [];
  for (const sig of DRIVER_SIGNATURES) {
    const matchedLine = haystack.find((line) => sig.patterns.some((re) => re.test(line)))?.trim();
    if (!matchedLine) continue;
    matches.push({
      id: sig.id,
      label: sig.label,
      category: sig.category,
      matchedBy: matchedLine,
      packages: sig.packages,
      installed: typeof installed[sig.checkKey] === "boolean" ? installed[sig.checkKey] : null,
      installCmd: sig.installCmd,
      presetHint: sig.presetHint,
      notes: sig.notes,
    });
  }
  return matches;
}

async function probeLocalDriverMatches(hwLocal = null) {
  const splitLines = (s) => String(s || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const [usbRes, canRes, svcRes, ffmpegBin, aplayBin, , canBin] = await Promise.all([
    execFileAsync("lsusb", [], { timeout: 1000, maxBuffer: 256 * 1024 }).catch(() => ({ stdout: "" })),
    execFileAsync("ip", ["-o", "link", "show", "type", "can"], { timeout: 800 }).catch(() => ({ stdout: "" })),
    execFileAsync("systemctl", ["--user", "list-units", "--type=service", "--state=active", "--no-legend"], { timeout: 800 }).catch(() => ({ stdout: "" })),
    cmdExistsLocal("ffmpeg"),
    cmdExistsLocal("aplay"),
    cmdExistsLocal("robot-gate"),
    cmdExistsLocal("candump"),
  ]);

  const usbLines = splitLines(usbRes.stdout);
  const canIfaces = splitLines(canRes.stdout);
  const services = [os.hostname(), ...splitLines(svcRes.stdout)];

  let hasSoArm101 = false;
  let hasDepthai = false;
  const toolPy = path.join(os.homedir(), ".local/share/uv/tools/robot-gate/bin/python");
  const probePy = fs.existsSync(toolPy) ? toolPy : "python3";
  try {
    const { stdout } = await execFileAsync(
      probePy,
      ["-c", "import importlib.util as u; print('so=' + ('1' if u.find_spec('so_arm101_actuator') else '0') + ',dai=' + ('1' if u.find_spec('depthai') else '0'))"],
      { timeout: 1200 },
    );
    hasSoArm101 = stdout.includes("so=1");
    hasDepthai = stdout.includes("dai=1");
  } catch {
    // leave false
  }
  if (!hasDepthai && probePy !== "python3") {
    try {
      const { stdout } = await execFileAsync("python3", ["-c", "import importlib.util as u; print('1' if u.find_spec('depthai') else '0')"], { timeout: 1200 });
      hasDepthai = stdout.trim() === "1";
    } catch {
      // leave false
    }
  }

  const serialPorts = Array.isArray(hwLocal?.serialPorts) ? hwLocal.serialPorts.slice() : [];
  try {
    if (fs.existsSync("/dev/serial/by-id")) {
      for (const f of fs.readdirSync("/dev/serial/by-id")) serialPorts.push(`/dev/serial/by-id/${f}`);
    }
  } catch {
    // ignore
  }

  const cameras = Array.isArray(hwLocal?.cameras) ? hwLocal.cameras.slice() : [];
  for (let i = 0; i < 2; i += 1) {
    try {
      const namePath = `/sys/class/video4linux/video${i}/name`;
      if (fs.existsSync(namePath)) cameras.push(`/dev/video${i} ${fs.readFileSync(namePath, "utf8").trim()}`);
    } catch {
      // ignore
    }
  }

  return {
    usbLines,
    canIfaces,
    recommendedDrivers: matchHardwareDrivers({
      usbLines,
      serialPorts,
      cameras,
      canIfaces,
      services,
      installed: {
        soArm101: hasSoArm101,
        depthai: hasDepthai,
        ffmpeg: Boolean(ffmpegBin),
        aplay: Boolean(aplayBin),
        canUtils: Boolean(canBin),
      },
    }),
  };
}

/* -------------------------------------------------------------------------- */
/*  Network Robot & SSH Host Discovery (Read-Only)                            */
/* -------------------------------------------------------------------------- */

const SAFE_SSH_TARGET_RE = /^[a-zA-Z0-9][a-zA-Z0-9._@:-]{0,127}$/;

function sanitizeSshTarget(raw) {
  const s = String(raw || "").trim();
  if (!s || s.startsWith("-") || !SAFE_SSH_TARGET_RE.test(s) || s.includes("..") || /\s/.test(s)) return null;
  return s;
}

function splitSshTargetPort(target) {
  const idx = target.lastIndexOf(":");
  if (idx > 0 && /^\d{1,5}$/.test(target.slice(idx + 1))) {
    const portNum = Number(target.slice(idx + 1));
    if (portNum >= 1 && portNum <= 65535) return { hostSpec: target.slice(0, idx), port: portNum };
  }
  return { hostSpec: target, port: null };
}

const KNOWN_MAC_OUI_ROLES = [
  { prefix: "2c:cf:67", role: "Raspberry Pi / Edge Robot" },
  { prefix: "d8:3a:dd", role: "Raspberry Pi / Edge Robot" },
  { prefix: "dc:a6:32", role: "Raspberry Pi / Edge Robot" },
  { prefix: "e4:5f:01", role: "Raspberry Pi / Edge Robot" },
  { prefix: "b8:27:eb", role: "Raspberry Pi / Edge Robot" },
  { prefix: "48:b0:2d", role: "NVIDIA Jetson / Edge Robot" },
  { prefix: "00:04:4b", role: "NVIDIA Jetson / Edge Robot" },
];

function inferDeviceRole({ name = "", osName = "", mac = "", isLaptop = false, hasCamera = false, hasActuatorBus = false } = {}) {
  const n = String(name || "").toLowerCase();
  const o = String(osName || "").toLowerCase();
  const m = String(mac || "").toLowerCase();
  if (hasActuatorBus) return isLaptop ? "Laptop + Robot Bus" : "Actuated Robot Cell";
  if (hasCamera) return isLaptop ? "Laptop + Webcam (Agentic Robot)" : "Vision / Webcam Robot Node";
  const oui = KNOWN_MAC_OUI_ROLES.find((e) => m.startsWith(e.prefix));
  if (oui) return oui.role;
  if (/\b(pi|raspi|jetson|orin|rover|bob|arm|bot|duck|bittle|spot|cobot)\b/.test(n)) return "Robot / Edge Node";
  if (isLaptop || o === "darwin" || o === "macos" || o === "windows") {
    return o === "darwin" || o === "macos"
      ? "Mac / Laptop (Agentic Host)"
      : o === "windows"
        ? "Windows PC / Laptop (Agentic Host)"
        : "Laptop (Agentic Robot Node)";
  }
  return o === "linux" ? "Linux Host / Agentic Robot" : "Agentic Device Candidate";
}

function buildHostCommands(target, displayName, { osName = null, optIn = {} } = {}) {
  const { hostSpec, port } = splitSshTargetPort(target);
  const pFlag = port ? ` -p ${port}` : "";
  const safeName = String(displayName || hostSpec.replace(/^.*@/, "")).replace(/[^a-zA-Z0-9._-]/g, "-") || "robot";
  const isWin = String(osName || "").toLowerCase() === "windows";
  const normOptIn = normalizeOptInConfig(optIn);

  const extras = ["server"];
  if (normOptIn.robotMd) extras.push("robot-md");
  else if (normOptIn.robotMdGateway) extras.push("gateway");
  if (normOptIn.rcan) extras.push("rcan");
  if (normOptIn.castorHal) extras.push("hal");
  const pkgSpec = `robot-gate[${extras.join(",")}]`;

  const safeRrfUrl = normOptIn.rrfUrl ? normOptIn.rrfUrl.replace(/[^a-zA-Z0-9:/._?=&%-]/g, "") : null;
  const initFlags = [];
  if (normOptIn.robotMd) initFlags.push("--with-gateway", "--with-robot-md");
  else if (normOptIn.robotMdGateway) initFlags.push("--with-gateway");
  if (normOptIn.rcan) initFlags.push("--with-rcan");
  if (normOptIn.rrf) initFlags.push(safeRrfUrl ? `--rrf-url ${safeRrfUrl}` : "--rrf-url https://robotregistryfoundation.org");
  if (normOptIn.castorHal) initFlags.push("--with-hal");
  const initSuffix = initFlags.length ? `; robot-gate init --preset so-arm101 ${initFlags.join(" ")}` : "";

  const bootstrapCmd = isWin
    ? `ssh${pFlag} -t ${hostSpec} "powershell -NoProfile -Command \\"uv tool install '${pkgSpec}'${initSuffix}; agy plugin install https://github.com/craigm26/robot-gate; agy remote-control start --name '${safeName}'\\""`
    : `ssh${pFlag} -t ${hostSpec} 'command -v uv >/dev/null 2>&1 || curl -LsSf https://astral.sh/uv/install.sh | sh; export PATH="$HOME/.local/bin:$PATH"; uv tool install "${pkgSpec}"${initSuffix}; command -v agy >/dev/null 2>&1 && agy plugin install https://github.com/craigm26/robot-gate && agy remote-control start --name "${safeName}" || echo "Install Antigravity CLI (agy) then run: agy plugin install https://github.com/craigm26/robot-gate"'`;

  const tunnelPorts =
    normOptIn.robotMdGateway || normOptIn.robotMd
      ? "-L 8785:127.0.0.1:8785 -L 8080:127.0.0.1:8080"
      : "-L 8785:127.0.0.1:8785";

  return {
    sshCmd: `ssh${pFlag} -t ${hostSpec} 'agy || bash -l'`,
    ideCmd: `antigravity --new-window --remote ssh-remote+${hostSpec}`,
    tunnelCmd: `ssh${pFlag} -N ${tunnelPorts} ${hostSpec}`,
    bootstrapCmd,
    optIn: normOptIn,
  };
}

function parseSshConfigFile(filePath, seen = new Set()) {
  const resolved = path.resolve(filePath.replace(/^~(?=\/|$)/, os.homedir()));
  if (seen.has(resolved) || !fs.existsSync(resolved)) return [];
  seen.add(resolved);
  let text = "";
  try {
    text = fs.readFileSync(resolved, "utf8");
  } catch {
    return [];
  }
  const hosts = [];
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim();
    const m = line.match(/^(\S+)\s+(.+)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim().replace(/^["']|["']$/g, "");
    if (key === "include") {
      for (const inc of val.split(/\s+/)) {
        hosts.push(...parseSshConfigFile(inc.startsWith("/") || inc.startsWith("~") ? inc : path.join(os.homedir(), ".ssh", inc), seen));
      }
      continue;
    }
    if (key === "host") {
      const aliases = val.split(/\s+/).filter((a) => a && !a.includes("*") && !a.includes("?") && !a.startsWith("!"));
      current = aliases.length ? { aliases, hostname: null, user: null, port: null } : null;
      if (current) hosts.push(current);
      continue;
    }
    if (!current) continue;
    if (key === "hostname") current.hostname = val;
    else if (key === "user") current.user = val;
    else if (key === "port" && /^\d+$/.test(val)) current.port = Number(val);
  }
  return hosts;
}

async function cmdExistsLocal(bin) {
  try {
    const { stdout } = await execFileAsync("sh", ["-c", `command -v "$1" 2>/dev/null || true`, "_", bin], { timeout: 1000 });
    return stdout.trim() || null;
  } catch {
    return null;
  }
}

function buildOptInPackageList({ hasRobotMdGateway = false, hasRobotMd = false, hasRcan = false, hasCastorHal = false } = {}) {
  return [
    ["robot-md-gateway", "gateway", hasRobotMdGateway],
    ["robot-md", "robot-md", hasRobotMd],
    ["rcan", "rcan", hasRcan],
    ["castor-hal", "hal", hasCastorHal],
  ].map(([pkg, extra, installed]) => ({
    id: pkg,
    package: pkg,
    extra,
    installed: Boolean(installed),
    optIn: true,
    installCmd: `uv tool install "robot-gate[${extra}]"`,
  }));
}

async function discoverNetworkHosts({ optIn = {} } = {}) {
  const normOptIn = normalizeOptInConfig(optIn);
  const byKey = new Map();
  const addHost = (entry) => {
    const key = String(entry.ip || entry.target || entry.name || "").toLowerCase();
    if (!key) return;
    const existing = byKey.get(key);
    if (existing) {
      if (!existing.ip && entry.ip) existing.ip = entry.ip;
      if (entry.online && !existing.online) existing.online = true;
      if (entry.os && !existing.os) existing.os = entry.os;
      if (entry.deviceRole && existing.deviceRole === "Agentic Device Candidate") existing.deviceRole = entry.deviceRole;
      if (existing.source === "LAN" && entry.source !== "LAN") {
        existing.source = entry.source;
        existing.name = entry.name || existing.name;
        existing.target = entry.target || existing.target;
      }
      return;
    }
    const cmds = buildHostCommands(entry.target, entry.name, { osName: entry.os, optIn: normOptIn });
    byKey.set(key, {
      id: key,
      name: entry.name,
      target: entry.target,
      ip: entry.ip || null,
      source: entry.source,
      online: Boolean(entry.online),
      os: entry.os || null,
      deviceRole: entry.deviceRole || inferDeviceRole(entry),
      hasAgy: entry.hasAgy ?? null,
      hasRobotGate: entry.hasRobotGate ?? null,
      hasRobotMd: entry.hasRobotMd ?? null,
      hasUv: entry.hasUv ?? null,
      missingCore: entry.missingCore ?? null,
      optInPackages: entry.optInPackages ?? null,
      devices: entry.devices || [],
      ...cmds,
    });
  };

  const localHostname = os.hostname();
  const localUser = os.userInfo().username || "robot";
  let localIp = "127.0.0.1";
  try {
    for (const list of Object.values(os.networkInterfaces())) {
      const addr = (list || []).find((a) => a && a.family === "IPv4" && !a.internal);
      if (addr) {
        localIp = addr.address;
        break;
      }
    }
  } catch {
    // ignore
  }
  const [localAgy, localRg, localUv, localRmdGw, localRmdCli, localRcan, localCastor] = await Promise.all(
    ["agy", "robot-gate", "uv", "robot-md-gateway", "robot-md", "rcan", "castor-hal"].map(cmdExistsLocal),
  );
  const localPluginInstalled = fs.existsSync(path.join(os.homedir(), ".gemini", "config", "plugins", "graft-robotics", "plugin.json"));
  const localMissingCore = [
    !localUv && "uv",
    !localRg && "robot-gate[server]",
    !localAgy && "agy",
    !localPluginInstalled && "graft-robotics",
  ].filter(Boolean);
  const localDev = scanLocalDevDevices();
  addHost({
    name: `${localHostname} (this host)`,
    target: `${localUser}@${localHostname}.local`,
    ip: localIp,
    source: "LOCAL",
    online: true,
    os: os.platform(),
    hasAgy: Boolean(localAgy),
    hasRobotGate: Boolean(localRg),
    hasRobotMd: Boolean(localRmdGw || localRmdCli),
    hasUv: Boolean(localUv),
    missingCore: localMissingCore,
    optInPackages: buildOptInPackageList({ hasRobotMdGateway: localRmdGw, hasRobotMd: localRmdCli, hasRcan: localRcan, hasCastorHal: localCastor }),
    hasCamera: localDev.cameras.length > 0,
    hasActuatorBus: localDev.serialPorts.length > 0,
    devices: [...localDev.serialPorts.slice(0, 2), ...localDev.cameras.slice(0, 2)],
  });

  for (const cfg of parseSshConfigFile(path.join(os.homedir(), ".ssh", "config"))) {
    for (const alias of cfg.aliases) {
      addHost({
        name: alias,
        target: cfg.port ? `${alias}:${cfg.port}` : alias,
        ip: cfg.hostname && /^\d+\.\d+\.\d+\.\d+$/.test(cfg.hostname) ? cfg.hostname : null,
        source: "SSH CONFIG",
        online: true,
        os: null,
      });
    }
  }

  const [tsRes, avahiSshRes, avahiWsRes, avahiRmdRes, neighRes] = await Promise.allSettled([
    execFileAsync("tailscale", ["status", "--json"], { timeout: 1400, maxBuffer: 1024 * 1024 }),
    execFileAsync("avahi-browse", ["-rt", "_ssh._tcp", "--parsable"], { timeout: 1200, maxBuffer: 512 * 1024 }),
    execFileAsync("avahi-browse", ["-rt", "_workstation._tcp", "--parsable"], { timeout: 1200, maxBuffer: 512 * 1024 }),
    execFileAsync("avahi-browse", ["-rt", "_robot-md._tcp", "--parsable"], { timeout: 1000, maxBuffer: 256 * 1024 }),
    execFileAsync("ip", ["-4", "neigh", "show"], { timeout: 800, maxBuffer: 512 * 1024 }),
  ]);

  if (tsRes.status === "fulfilled" && tsRes.value.stdout) {
    try {
      const ts = JSON.parse(tsRes.value.stdout);
      for (const peer of Object.values(ts.Peer || {})) {
        const ip = Array.isArray(peer.TailscaleIPs) ? peer.TailscaleIPs[0] : null;
        const dns = typeof peer.DNSName === "string" ? peer.DNSName.replace(/\.$/, "") : null;
        const shortName = peer.HostName || (dns ? dns.split(".")[0] : ip);
        const osName = String(peer.OS || "").toLowerCase();
        if (!shortName || osName === "ios" || osName === "android") continue;
        addHost({
          name: shortName,
          target: `${localUser}@${dns || ip || shortName}`,
          ip,
          source: "TAILSCALE",
          online: Boolean(peer.Online),
          os: peer.OS || null,
          isLaptop: osName === "windows" || osName === "macos" || osName === "darwin",
        });
      }
    } catch {
      // ignore invalid JSON
    }
  }

  const parseAvahi = (res, sourceLabel, defaultRole = null) => {
    if (res.status !== "fulfilled" || !res.value.stdout) return;
    for (const line of res.value.stdout.split(/\r?\n/)) {
      if (!line.startsWith("=")) continue;
      const parts = line.split(";");
      const ip = parts[7] || "";
      if (parts.length < 9 || !ip || ip.includes(":")) continue;
      const svcName = (parts[3] || "").replace(/\s*\[[0-9a-f:]+\]\s*$/i, "").trim();
      const hostFqdn = parts[6] || "";
      const port = Number(parts[8] || 22);
      const hostTarget = hostFqdn || ip;
      addHost({
        name: svcName || hostFqdn.replace(/\.local$/, "") || ip,
        target: sourceLabel === "mDNS SSH" && port && port !== 22 ? `${localUser}@${hostTarget}:${port}` : `${localUser}@${hostTarget}`,
        ip,
        source: sourceLabel,
        online: true,
        os: "linux",
        deviceRole: defaultRole,
      });
    }
  };
  parseAvahi(avahiRmdRes, "mDNS ROBOT-MD", "Robot-MD Node");
  parseAvahi(avahiSshRes, "mDNS SSH", null);
  parseAvahi(avahiWsRes, "mDNS HOST", "Laptop / Workstation (Agentic Host)");

  if (neighRes.status === "fulfilled" && neighRes.value.stdout) {
    let lanCount = 0;
    for (const line of neighRes.value.stdout.split(/\r?\n/)) {
      const m = line.match(/^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-f:]+)\s+(\S+)/i);
      if (!m) continue;
      const [, ip, mac, stRaw] = m;
      const st = stRaw.toUpperCase();
      if (st === "FAILED" || st === "INCOMPLETE" || ip.endsWith(".1") || byKey.has(ip)) continue;
      if (++lanCount > 24) break;
      addHost({ name: ip, target: `${localUser}@${ip}`, ip, mac: mac.toLowerCase(), source: "LAN", online: st === "REACHABLE" || st === "DELAY", os: null });
    }
  }

  return Array.from(byKey.values());
}

async function probeRemoteSshHost(rawTarget, { optIn = {} } = {}) {
  const normOptIn = normalizeOptInConfig(optIn);
  const target = sanitizeSshTarget(rawTarget);
  if (!target) {
    return { ok: false, target: String(rawTarget || ""), reachable: false, error: "Invalid SSH target. Use format user@host, alias, or IP[:port]." };
  }
  const { hostSpec, port } = splitSshTargetPort(target);
  const sshArgs = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=4", "-o", "StrictHostKeyChecking=accept-new"];
  if (port) sshArgs.push("-p", String(port));
  const remoteCmd =
    'export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; ' +
    'OS_NAME="$(uname -s 2>/dev/null || echo unknown)"; LAPTOP="no"; ' +
    'if [ "$OS_NAME" = "Darwin" ]; then system_profiler SPHardwareDataType 2>/dev/null | grep -qi "Book" && LAPTOP="yes"; ' +
    'elif [ -d /sys/class/power_supply/BAT0 ] || [ -d /sys/class/power_supply/BAT1 ]; then LAPTOP="yes"; fi; ' +
    'CAMS="$(ls /dev/video* 2>/dev/null | head -n 4 | tr \'\\n\' \',\')"; ' +
    'if [ -z "$CAMS" ] && [ "$OS_NAME" = "Darwin" ]; then CAMS="$(system_profiler SPCameraDataType 2>/dev/null | awk -F: \'/Model ID|Unique ID/{next} /^    [A-Za-z0-9]/{gsub(/^ +|:$/,"",$1); print "webcam:"$1}\' | head -n 2 | tr \'\\n\' \',\')"; fi; ' +
    'SERIALS="$(ls /dev/serial/by-id/* /dev/ttyACM* /dev/ttyUSB* /dev/cu.usb* 2>/dev/null | head -n 6 | tr \'\\n\' \',\')"; ' +
    'RMD_FILE="$(ls "$HOME/ROBOT.md" "$HOME/bob/ROBOT.md" "$HOME/robot/ROBOT.md" 2>/dev/null | head -n 1)"; ' +
    'printf "HOST=%s\\nOS=%s\\nARCH=%s\\nLAPTOP=%s\\nAGY=%s\\nRG=%s\\nRMD_GW=%s\\nRMD_CLI=%s\\nRCAN=%s\\nCASTOR=%s\\nUV=%s\\nPLUGIN=%s\\nRMD_FILE=%s\\nFFMPEG=%s\\nDEV=%s\\nCAMS=%s\\nCAN=%s\\nUSB_START\\n" ' +
    '"$(hostname 2>/dev/null || echo unknown)" "$OS_NAME" "$(uname -m 2>/dev/null || echo unknown)" "$LAPTOP" ' +
    '"$(command -v agy 2>/dev/null || echo MISSING)" "$(command -v robot-gate 2>/dev/null || echo MISSING)" ' +
    '"$(command -v robot-md-gateway 2>/dev/null || echo MISSING)" "$(command -v robot-md 2>/dev/null || echo MISSING)" ' +
    '"$(command -v rcan 2>/dev/null || echo MISSING)" "$(command -v castor-hal 2>/dev/null || command -v castor 2>/dev/null || echo MISSING)" ' +
    '"$(command -v uv 2>/dev/null || echo MISSING)" "$(test -f "$HOME/.gemini/config/plugins/graft-robotics/plugin.json" && echo INSTALLED || echo MISSING)" ' +
    '"${RMD_FILE:-NONE}" "$(command -v ffmpeg 2>/dev/null || echo MISSING)" "${SERIALS}${CAMS}" "$CAMS" ' +
    '"$(ip -o link show type can 2>/dev/null | awk -F: \'{print $2}\' | tr \'\\n\' \',\')"; lsusb 2>/dev/null || true';
  sshArgs.push(hostSpec, remoteCmd);

  const cmds = buildHostCommands(target, hostSpec.replace(/^.*@/, ""), { optIn: normOptIn });
  try {
    const { stdout } = await execFileAsync("ssh", sshArgs, { timeout: 7500, maxBuffer: 256 * 1024 });
    const kv = {};
    const usbLines = [];
    let inUsb = false;
    for (const line of stdout.split(/\r?\n/)) {
      if (line.trim() === "USB_START") { inUsb = true; continue; }
      if (inUsb) { if (line.trim()) usbLines.push(line.trim()); continue; }
      const idx = line.indexOf("=");
      if (idx > 0) kv[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
    const splitCsv = (v) => (v || "").split(",").map((s) => s.trim()).filter(Boolean);
    const hasVal = (v) => Boolean(v && v !== "MISSING" && v !== "NONE");
    const devices = splitCsv(kv.DEV);
    const cameras = splitCsv(kv.CAMS);
    const serialPorts = devices.filter((d) => d.includes("tty") || d.includes("serial") || d.includes("cu.usb"));
    const canIfaces = splitCsv(kv.CAN);
    const hasAgy = hasVal(kv.AGY);
    const hasRobotGate = hasVal(kv.RG);
    const hasRobotMdGateway = hasVal(kv.RMD_GW);
    const hasRobotMdCli = hasVal(kv.RMD_CLI);
    const hasRobotMd = hasRobotMdGateway || hasRobotMdCli;
    const hasRcan = hasVal(kv.RCAN);
    const hasCastorHal = hasVal(kv.CASTOR);
    const hasUv = hasVal(kv.UV);
    const hasPlugin = kv.PLUGIN === "INSTALLED";
    const hasRobotMdFile = hasVal(kv.RMD_FILE);
    const isLaptop = kv.LAPTOP === "yes";
    const hasCamera = cameras.length > 0 || devices.some((d) => d.includes("video") || d.startsWith("webcam:"));
    const hasActuatorBus = serialPorts.length > 0 || canIfaces.length > 0;
    const deviceRole = inferDeviceRole({ name: kv.HOST || hostSpec, osName: kv.OS || "", isLaptop, hasCamera, hasActuatorBus });

    const missingCore = [!hasUv && "uv", !hasRobotGate && "robot-gate[server]", !hasAgy && "agy", !hasPlugin && "graft-robotics"].filter(Boolean);
    const optInPackages = buildOptInPackageList({ hasRobotMdGateway, hasRobotMd: hasRobotMdCli, hasRcan, hasCastorHal });
    const recommendedDrivers = matchHardwareDrivers({
      usbLines,
      serialPorts,
      cameras: cameras.length ? cameras : devices.filter((d) => d.includes("video") || d.startsWith("webcam:")),
      canIfaces,
      services: [kv.HOST || hostSpec],
      installed: { ffmpeg: hasVal(kv.FFMPEG) },
    });

    if (!hasRobotGate) {
      recommendedDrivers.unshift({
        id: "graft-core-agent-node",
        label: hasCamera ? "Graft Core + Vision Agent Node" : "Graft Core Agent Node",
        category: "agent-node",
        matchedBy: `${deviceRole} (${kv.OS || "host"}${hasCamera ? ", webcam detected" : ""})`,
        packages: ["robot-gate[server]"],
        installed: false,
        optIn: false,
        installCmd: 'uv tool install "robot-gate[server]"',
        presetHint: "demo-arm",
        notes: "Turns any laptop, desktop, or SBC with SSH access into an offline signed L0_OBSERVE ROBOT.md cell (0 PL/SIL).",
      });
    }
    if (normOptIn.robotMdGateway && !hasRobotMdGateway) {
      recommendedDrivers.push({
        id: "robot-md-gateway-opt-in",
        label: "robot-md-gateway (:8080, Opt-In)",
        category: "opt-in-gateway",
        matchedBy: "Operator opted in to robot-md-gateway",
        packages: ["robot-md-gateway"],
        installed: false,
        optIn: true,
        installCmd: 'uv tool install "robot-gate[gateway]"',
        presetHint: null,
        notes: "Optional local loopback (:8080) bearer enforcement and SPOC attestation gateway (0 PL/SIL).",
      });
    }

    return {
      ok: true,
      target,
      reachable: true,
      hostname: kv.HOST || hostSpec,
      os: kv.OS || null,
      arch: kv.ARCH || null,
      isLaptop,
      hasCamera,
      deviceRole,
      hasAgy,
      agyPath: hasAgy ? kv.AGY : null,
      hasRobotGate,
      robotGatePath: hasRobotGate ? kv.RG : null,
      hasRobotMd,
      hasRobotMdGateway,
      robotMdPath: hasRobotMdGateway ? kv.RMD_GW : hasRobotMdCli ? kv.RMD_CLI : null,
      hasRcan,
      hasCastorHal,
      hasUv,
      hasPlugin,
      hasRobotMdFile,
      robotMdFilePath: hasRobotMdFile ? kv.RMD_FILE : null,
      missingCore,
      missingPackages: missingCore,
      optInPackages,
      devices,
      cameras,
      usbCount: usbLines.length,
      recommendedDrivers,
      ...buildHostCommands(target, kv.HOST || hostSpec.replace(/^.*@/, ""), { osName: kv.OS, optIn: normOptIn }),
    };
  } catch (err) {
    const firstLine = String(err?.stderr || err?.message || "SSH probe failed").trim().split(/\r?\n/)[0] || "SSH probe failed";
    return {
      ok: false,
      target,
      reachable: false,
      hasAgy: null,
      hasRobotGate: null,
      hasRobotMd: null,
      hasPlugin: null,
      missingCore: [],
      missingPackages: [],
      optInPackages: buildOptInPackageList(),
      devices: [],
      error: firstLine,
      ...cmds,
    };
  }
}

async function launchAntigravitySshWindow(rawTarget) {
  const target = sanitizeSshTarget(rawTarget);
  if (!target) return { ok: false, launched: false, error: "Invalid SSH target." };
  const { hostSpec } = splitSshTargetPort(target);
  const cmds = buildHostCommands(target, hostSpec.replace(/^.*@/, ""));
  const ideBin = (await cmdExistsLocal("antigravity")) || (await cmdExistsLocal("antigravity-ide"));
  const hasGui = Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
  if (!ideBin || !hasGui) {
    return {
      ok: true,
      launched: false,
      target,
      reason: !ideBin
        ? "antigravity IDE binary not found on PATH; use the copied SSH command."
        : "Headless session (no DISPLAY/WAYLAND); run the copied command on your workstation.",
      ...cmds,
    };
  }
  try {
    const child = spawn(ideBin, ["--new-window", "--remote", `ssh-remote+${hostSpec}`], { detached: true, stdio: "ignore" });
    child.unref();
    return { ok: true, launched: true, target, message: `Opened Antigravity IDE SSH window for ${hostSpec}`, ...cmds };
  } catch (err) {
    return { ok: false, launched: false, target, error: err instanceof Error ? err.message : String(err), ...cmds };
  }
}

/* -------------------------------------------------------------------------- */
/*  Workspace Resolution, Receipts & Workbench Chat (Information Only)        */
/* -------------------------------------------------------------------------- */

function getActiveWorkspaceDir() {
  return resolveInitialCellWorkspace({
    activeWorkspaceFile: ACTIVE_WORKSPACE_FILE,
    cwd: process.cwd(),
  }).workspaceDir;
}

function setActiveWorkspaceDir(workspaceDir, { cellName = null, preset = null, connected = false, setAsDefault = false } = {}) {
  if (!workspaceDir || typeof workspaceDir !== "string") return getActiveWorkspaceDir();
  const abs = path.resolve(workspaceDir);
  const isolated = isIsolatedDataDir();
  const allowPersistActive = isolated || !isEphemeralTestPath(abs);
  if (allowPersistActive) {
    try {
      fs.mkdirSync(STATE_DIR, { recursive: true });
      fs.writeFileSync(ACTIVE_WORKSPACE_FILE, JSON.stringify({ workspaceDir: abs, updatedAt: new Date().toISOString() }, null, 2) + "\n", { mode: 0o600 });
    } catch {
      // non-fatal
    }
  }
  if (hasProfileCellCharterOnDisk(abs)) {
    recordCellActivity(abs, { cellName, preset, connected, setAsDefault });
  }
  return abs;
}

function resolveWorkspaceContext(args) {
  const raw = args?.workspaceDir || args?.workspace_dir || (args?.filePath ? path.dirname(path.resolve(args.filePath)) : null);
  const explicitDir = raw && typeof raw === "string" && raw.trim() ? raw.trim() : null;
  const ctx = resolveInitialCellWorkspace({
    explicitDir,
    activeWorkspaceFile: ACTIVE_WORKSPACE_FILE,
    cwd: process.cwd(),
  });
  if (explicitDir) {
    setActiveWorkspaceDir(ctx.workspaceDir);
  }
  return ctx;
}

function resolveWorkspaceDir(args) {
  return resolveWorkspaceContext(args).workspaceDir;
}

function pushRuntimeReceipt(workspaceDir, receipt) {
  const prev = Array.isArray(readRuntimeState(workspaceDir, STATE_DIR).receipts) ? readRuntimeState(workspaceDir, STATE_DIR).receipts : [];
  const next = [receipt, ...prev.filter((r) => (r.receiptId || r.planHash) !== (receipt.receiptId || receipt.planHash))].slice(0, 100);
  patchRuntimeState(workspaceDir, STATE_DIR, { receipts: next });
  return next;
}

const CHAT_LOG_MAX = 500;
const CHAT_TEXT_MAX = 8000;
const SCENE_MARKS_SCHEMA = "graft.scene_marks/0.1";
const SCENE_MARK_ROLES = Object.freeze(["object", "target", "keep-out", "tool", "landmark", "unknown"]);
const SCENE_MARKS_MAX = 64;
const SCENE_IMAGE_MAX_BYTES = 6 * 1024 * 1024;
const SCENE_INFO_NOTICE =
  "Marks and chat are information only (0 PL/SIL). They never command motion or change trust; every move goes through propose_motion and the gate.";

function workspaceStateSubdir(workspaceDir) {
  const dir = path.join(STATE_DIR, `cell-${sha256Hex(path.resolve(workspaceDir || process.cwd())).slice(0, 16)}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function readChatLog(workspaceDir) {
  let raw = "";
  try {
    raw = fs.readFileSync(path.join(workspaceStateSubdir(workspaceDir), "chat.jsonl"), "utf8");
  } catch {
    return [];
  }
  const out = [];
  for (const line of raw.split("\n")) {
    if (!line.trim()) continue;
    try {
      const msg = JSON.parse(line);
      if (msg && Number.isFinite(msg.id) && typeof msg.text === "string") out.push(msg);
    } catch {
      // skip torn line
    }
  }
  return out;
}

function appendChatMessage(workspaceDir, { role, text, marks }) {
  const clean = String(text ?? "").replace(/\r\n/g, "\n").trim().slice(0, CHAT_TEXT_MAX);
  if (!clean) return { ok: false, error: "text is required" };
  const file = path.join(workspaceStateSubdir(workspaceDir), "chat.jsonl");
  const log = readChatLog(workspaceDir);
  const msg = { id: (log.length ? log[log.length - 1].id : 0) + 1, ts: new Date().toISOString(), role, text: clean };
  if (Array.isArray(marks) && marks.length) msg.marks = marks.map((m) => String(m).slice(0, 80)).slice(0, 32);
  log.push(msg);
  if (log.length > CHAT_LOG_MAX) {
    const tmp = `${file}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, log.slice(-CHAT_LOG_MAX).map((m) => JSON.stringify(m)).join("\n") + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  } else {
    fs.appendFileSync(file, JSON.stringify(msg) + "\n", { mode: 0o600 });
  }
  return { ok: true, message: msg };
}

function listChatMessages(workspaceDir, since) {
  const log = readChatLog(workspaceDir);
  const cursor = Number.isFinite(Number(since)) ? Number(since) : 0;
  return { ok: true, messages: log.filter((m) => m.id > cursor), cursor: log.length ? log[log.length - 1].id : 0, total: log.length };
}

async function postJsonSafe(url, { headers = {}, body, timeoutMs = 18000 } = {}) {
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return null;
    return await res.json().catch(() => ({}));
  } catch {
    return null;
  }
}

async function dispatchChatToLoadedLlm(workspaceDir, text, fullPrompt) {
  const cleanText = String(text || "").trim();
  const state = loadCellState(workspaceDir, STATE_DIR);
  const history = readChatLog(workspaceDir).slice(-10);
  const promptBody = String(fullPrompt || cleanText).trim();
  const multiTurnPrompt =
    history.length > 1
      ? `Recent Workbench chat history:\n${history.map((m) => `${m.role === "assistant" ? "Assistant" : "Operator"}: ${m.text}`).join("\n")}\n\nLatest operator message:\n${promptBody}`
      : promptBody;

  const lsAddr = process.env.ANTIGRAVITY_LS_ADDRESS;
  const csrf = process.env.ANTIGRAVITY_CSRF_TOKEN;
  if (lsAddr && csrf) {
    const data = await postJsonSafe(`http://${lsAddr.replace(/^https?:\/\//, "")}/product.v1.ConversationService/CreateConversation`, {
      headers: { "Connect-Protocol-Version": "1", "x-antigravity-csrf-token": csrf },
      body: {
        title: `Workbench: ${state.cellName || "robot-cell"}`,
        tags: ["graft-workbench"],
        prompt: [{ text: multiTurnPrompt }],
        ...(process.env.ANTIGRAVITY_PROJECT_ID ? { projectId: process.env.ANTIGRAVITY_PROJECT_ID } : {}),
      },
      timeoutMs: 8000,
    });
    if (data) return { ok: true, dispatched: true, async: true, backend: "antigravity_llm", conversationId: data?.conversation?.id || null };
  }

  const systemPrompt =
    `You are the Graft Robotics Workbench assistant. Active cell: ${state.cellName || "robot-cell"} (${state.preset || "so-arm101"}), ` +
    `its status now:\n${state.glance ? glanceText(state) : "not read"}\n` +
    "Chat is information only (0 PL/SIL): never say that something moved from chat. In an emergency the person uses the robot's own stop. Keep replies to 2-6 short lines.";

  const saveReply = (backend, reply) => {
    const clean = String(reply || "").trim();
    if (!clean) return null;
    const saved = appendChatMessage(workspaceDir, { role: "assistant", text: clean });
    return { ok: true, dispatched: true, async: false, backend, message: saved.message };
  };

  const geminiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
  if (geminiKey) {
    const model = process.env.GRAFT_GEMINI_MODEL || "gemini-2.5-flash";
    const data = await postJsonSafe(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(geminiKey)}`,
      { body: { systemInstruction: { parts: [{ text: systemPrompt }] }, contents: [{ role: "user", parts: [{ text: multiTurnPrompt }] }] } },
    );
    const out = saveReply(`gemini:${model}`, data?.candidates?.[0]?.content?.parts?.map((p) => p?.text || "").join(""));
    if (out) return out;
  }

  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  if (anthropicKey) {
    const model = process.env.GRAFT_ANTHROPIC_MODEL || "claude-sonnet-4-20250514";
    const data = await postJsonSafe("https://api.anthropic.com/v1/messages", {
      headers: { "x-api-key": anthropicKey, "anthropic-version": "2023-06-01" },
      body: { model, max_tokens: 600, system: systemPrompt, messages: [{ role: "user", content: multiTurnPrompt }] },
    });
    const out = saveReply(`anthropic:${model}`, Array.isArray(data?.content) ? data.content.map((c) => (c?.type === "text" ? c.text : "")).join("") : "");
    if (out) return out;
  }

  const openaiKey = process.env.OPENAI_API_KEY;
  if (openaiKey) {
    const model = process.env.GRAFT_OPENAI_MODEL || "gpt-4o-mini";
    const data = await postJsonSafe("https://api.openai.com/v1/chat/completions", {
      headers: { Authorization: `Bearer ${openaiKey}` },
      body: { model, messages: [{ role: "system", content: systemPrompt }, { role: "user", content: multiTurnPrompt }] },
    });
    const out = saveReply(`openai:${model}`, data?.choices?.[0]?.message?.content);
    if (out) return out;
  }

  const ollamaBase = (process.env.OLLAMA_HOST || "http://127.0.0.1:11434").replace(/\/+$/, "");
  try {
    const tagsRes = await fetch(`${ollamaBase}/api/tags`, { signal: AbortSignal.timeout(800) });
    if (tagsRes.ok) {
      const tags = await tagsRes.json();
      const firstModel = process.env.GRAFT_OLLAMA_MODEL || tags?.models?.[0]?.name;
      if (firstModel) {
        const gen = await postJsonSafe(`${ollamaBase}/api/chat`, {
          body: { model: firstModel, stream: false, messages: [{ role: "system", content: systemPrompt }, { role: "user", content: multiTurnPrompt }] },
          timeoutMs: 25000,
        });
        const out = saveReply(`ollama:${firstModel}`, gen?.message?.content);
        if (out) return out;
      }
    }
  } catch {
    // ollama not running
  }

  const cellUrl = (state.cellUrl || process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785").replace(/\/+$/, "");
  const bridgeData = await postJsonSafe(`${cellUrl}/v1/chat/command`, {
    body: { message: cleanText, provider: "auto", execute_if_approved: false, confirm_hardware_estop: false },
    timeoutMs: 4000,
  });
  if (bridgeData) {
    const baseReply = String(bridgeData.assistant_reply || bridgeData.reason || "").trim();
    const backend = bridgeData.llm_backend || "bridge_planner";
    const verdict = bridgeData.gate_verdict ? ` [Gate: ${bridgeData.gate_verdict}]` : "";
    const note = backend === "deterministic_local_parser" ? "\n(Local :8785 rule planner; open Workbench inside a conversation for full LLM reasoning.)" : "";
    const out = saveReply(backend, baseReply ? `${baseReply}${verdict}${note}` : "");
    if (out) return out;
  }

  return { ok: false, dispatched: false, async: false, backend: "none", error: "No attached Antigravity conversation, configured LLM API, or reachable :8785 chat planner." };
}

/* -------------------------------------------------------------------------- */
/*  Scene Marks, Depth Measurement (OAK-D + iPhone LiDAR), & Cell Enrichment  */
/* -------------------------------------------------------------------------- */

function scenePaths(workspaceDir) {
  const dir = workspaceStateSubdir(workspaceDir);
  return {
    dir,
    marks: path.join(dir, "scene_marks.json"),
    frame: path.join(dir, "scene_frame.jpg"),
    marked: path.join(dir, "scene_marked.jpg"),
    depthVis: path.join(dir, "scene_depth_vis.jpg"),
  };
}

const DEPTH_NOTICE =
  "Depth numbers are software depth estimates (OAK-D stereo or iPhone LiDAR), 0 PL/SIL information only. They never become gate bounds or keep-out zones.";

const depthClientFromEnv = () => createDepthClient({ depthUrl: process.env.GRAFT_DEPTH_URL || DEFAULT_DEPTH_URL });
const lidarClientFromEnv = () => createLidarSensorClient({ lidarUrl: process.env.GRAFT_LIDAR_URL || DEFAULT_LIDAR_URL });
const sanitizeSnapshotId = (v) => (typeof v === "string" && /^[A-Za-z0-9_-]{1,40}$/.test(v) ? v : null);
const round3 = (n) => (Number.isFinite(Number(n)) ? Math.round(Number(n) * 1000) / 1000 : null);
const round4 = (n) => Math.round(Number(n) * 10000) / 10000;

async function refreshOakdSceneFrame(workspaceDir, client) {
  try {
    const pair = await client.pair({ includeDepthVis: true });
    if (!pair?.ok || !pair.snapshot) return null;
    const snap = sanitizeSnapshotId(pair.snapshot);
    if (!snap) return null;
    await client.pin(snap).catch(() => {});
    const doc = readSceneMarks(workspaceDir);
    const p = scenePaths(workspaceDir);
    let savedFile = doc.frame?.file || null;
    if (pair.rgb_jpeg_b64 && fs.existsSync(path.join(workspaceDir, ".robot-gate"))) {
      fs.mkdirSync(path.dirname(p.frame), { recursive: true });
      fs.writeFileSync(p.frame, Buffer.from(pair.rgb_jpeg_b64, "base64"));
      savedFile = path.basename(p.frame);
    }
    if (pair.depth_vis_jpeg_b64 && fs.existsSync(path.join(workspaceDir, ".robot-gate"))) {
      fs.mkdirSync(path.dirname(p.depthVis), { recursive: true });
      fs.writeFileSync(p.depthVis, Buffer.from(pair.depth_vis_jpeg_b64, "base64"));
    }
    const nextFrame = {
      ...(doc.frame || {}),
      file: savedFile || "scene_frame.jpg",
      source: "oakd-lite",
      device: pair.device || "OAK-D Lite",
      snapshot: snap,
      capturedAt: new Date().toISOString(),
    };
    writeSceneMarks(workspaceDir, { ...doc, frame: nextFrame }, { bump: false });
    return nextFrame;
  } catch {
    return null;
  }
}

async function measureMarkDepth(mark, frame, workspaceDir = null) {
  const hasFrame = Boolean(frame && frame.file);
  const src = frame?.source || null;
  const now = new Date().toISOString();

  const tryIphoneLidarMeasure = async (snapId = null) => {
    const client = lidarClientFromEnv();
    const isBox = mark.kind === "box";
    const body = isBox
      ? { x: mark.x + mark.w * 0.5, y: mark.y + mark.h * 0.5, w: mark.w, h: mark.h }
      : { x: mark.x, y: mark.y, w: 0.04, h: 0.04 };
    const res = await client.measure(body);
    if (!res.ok) {
      return {
        ok: false,
        depth: {
          median_m: null,
          reason: `iPhone LiDAR depth unavailable (${res.error || "no valid pixels"})`,
          measured_at: now,
          source: "iphone-lidar",
          snapshot: sanitizeSnapshotId(snapId) || null,
        },
      };
    }
    return {
      ok: true,
      depth: {
        median_m: res.median_m ?? null,
        valid_pct: res.valid_pct ?? null,
        center_cam_m: Array.isArray(res.point_cam_m) ? res.point_cam_m.map(round3) : null,
        size_m: Array.isArray(res.box_size_mm) ? res.box_size_mm.map((v) => round3(v / 1000)) : null,
        spread_m: res.min_mm !== undefined && res.max_mm !== undefined ? [round3(res.min_mm / 1000), round3(res.max_mm / 1000)] : null,
        measured_at: now,
        source: "iphone-lidar",
        snapshot: sanitizeSnapshotId(snapId) || null,
        basis: "live frame",
      },
    };
  };

  if (src === "iphone-lidar") {
    return (await tryIphoneLidarMeasure(frame?.snapshot)).depth;
  }

  const isOak = src === "oakd-lite";
  if (hasFrame && !isOak) return undefined;

  const client = depthClientFromEnv();
  let snapshot = isOak ? sanitizeSnapshotId(frame.snapshot) : null;
  if (!snapshot) {
    if (isOak) {
      const refreshed = workspaceDir ? await refreshOakdSceneFrame(workspaceDir, client) : null;
      if (refreshed?.snapshot) {
        snapshot = refreshed.snapshot;
      } else {
        return { median_m: null, reason: "saved OAK-D frame has no depth snapshot id", measured_at: now, source: "oakd-lite" };
      }
    } else {
      const h = await client.health();
      if (!h.ok) {
        const lh = await lidarClientFromEnv().health().catch(() => ({ ok: false, connected: false }));
        if (lh?.connected && lh?.hasLidar) return (await tryIphoneLidarMeasure(lh.snapshot)).depth;
        return undefined;
      }
    }
  }

  let body = { kind: mark.kind, x: mark.x, y: mark.y, ...(mark.kind === "box" ? { w: mark.w, h: mark.h } : {}), ...(snapshot ? { snapshot } : {}) };
  let res = await client.measure(body);
  // Auto-refresh expired OAK-D snapshot so live marks stay grounded in fresh stereo depth
  if (!res.ok && res.status === 404 && workspaceDir) {
    const refreshed = await refreshOakdSceneFrame(workspaceDir, client);
    if (refreshed?.snapshot) {
      snapshot = refreshed.snapshot;
      body = { kind: mark.kind, x: mark.x, y: mark.y, ...(mark.kind === "box" ? { w: mark.w, h: mark.h } : {}), snapshot };
      res = await client.measure(body);
    }
  }
  if (!res.ok) {
    const lh = await lidarClientFromEnv().health().catch(() => ({ ok: false, connected: false }));
    if (lh?.connected && lh?.hasLidar) {
      const fallbackLidar = await tryIphoneLidarMeasure(lh.snapshot);
      if (fallbackLidar.ok) return fallbackLidar.depth;
    }
    const reason =
      res.status === 404
        ? `depth snapshot for this frame expired (${res.error}); re-freeze and mark again`
        : `depth sidecar unavailable (${res.error})`;
    return { median_m: null, reason, measured_at: now, source: "oakd-lite", snapshot: snapshot || null };
  }
  const depth = {
    median_m: res.median_m ?? null,
    valid_pct: res.valid_pct ?? null,
    center_cam_m: Array.isArray(res.center_cam_m) ? res.center_cam_m.map(round3) : null,
    size_m: Array.isArray(res.size_m) ? res.size_m.map(round3) : null,
    spread_m: Array.isArray(res.spread_mm) ? res.spread_mm.map((v) => round3(v / 1000)) : null,
    measured_at: res.measured_at || now,
    source: "oakd-lite",
    snapshot: res.snapshot || snapshot || null,
    basis: snapshot ? "marked frame" : "live frame",
    rotation_deg: res.rotation_deg ?? null,
  };
  if (depth.median_m === null) depth.reason = res.reason || "not enough valid stereo pixels";
  return depth;
}

function formatMarkDepth(d) {
  if (!d) return "";
  if (d.median_m === null || d.median_m === undefined) return ` | no depth: ${d.reason || "unknown"}`;
  const tag = d.source === "iphone-lidar" ? " [LiDAR]" : "";
  let out = ` |${tag} depth ~${d.median_m} m (${d.valid_pct}% valid`;
  if (Array.isArray(d.spread_m)) out += `, range ${d.spread_m[0]}-${d.spread_m[1]} m`;
  out += ")";
  if (Array.isArray(d.size_m)) out += `, size ~${Math.round(d.size_m[0] * 100)}x${Math.round(d.size_m[1] * 100)} cm`;
  if (Array.isArray(d.center_cam_m)) out += `, cam [${d.center_cam_m.join(", ")}] m`;
  if (d.basis === "live frame") out += " (live)";
  return out;
}

function readSceneMarks(workspaceDir) {
  const base = { schema: SCENE_MARKS_SCHEMA, revision: 0, updatedAt: null, frame: null, marks: [] };
  try {
    const doc = JSON.parse(fs.readFileSync(scenePaths(workspaceDir).marks, "utf8"));
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) return base;
    return { ...base, ...doc, marks: Array.isArray(doc.marks) ? doc.marks : [] };
  } catch {
    return base;
  }
}

function writeSceneMarks(workspaceDir, doc, { bump = false } = {}) {
  const p = scenePaths(workspaceDir);
  const prevRev = Number.isFinite(Number(doc.revision)) ? Number(doc.revision) : 0;
  const next = { ...doc, schema: SCENE_MARKS_SCHEMA, revision: bump ? prevRev + 1 : prevRev, updatedAt: new Date().toISOString() };
  const tmp = `${p.marks}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, p.marks);
  return next;
}

function expandTrayGridSpec(grid) {
  if (!grid || typeof grid !== "object") return { error: "trayGrid must be an object" };
  const rows = Number(grid.rows);
  const cols = Number(grid.cols);
  if (!Number.isInteger(rows) || rows < 1 || rows > 12) return { error: "trayGrid.rows must be an integer in 1..12" };
  if (!Number.isInteger(cols) || cols < 1 || cols > 12) return { error: "trayGrid.cols must be an integer in 1..12" };
  if (rows * cols > SCENE_MARKS_MAX) return { error: `trayGrid rows*cols (${rows * cols}) exceeds max ${SCENE_MARKS_MAX} marks` };
  const parsePt = (pt, name) => {
    if (!Array.isArray(pt) || pt.length !== 2) return { error: `trayGrid.${name} must be [x, y] in 0..1` };
    const x = Number(pt[0]);
    const y = Number(pt[1]);
    if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || x > 1 || y < 0 || y > 1) {
      return { error: `trayGrid.${name} coordinates must stay in 0..1` };
    }
    return { x, y };
  };
  const p00 = parsePt(grid.origin, "origin");
  if (p00.error) return p00;
  const p10 = cols > 1 ? parsePt(grid.colEnd, "colEnd") : p00;
  if (p10.error) return p10;
  const p01 = rows > 1 ? parsePt(grid.rowEnd, "rowEnd") : p00;
  if (p01.error) return p01;
  let p11;
  if (grid.diagEnd !== undefined && grid.diagEnd !== null) {
    p11 = parsePt(grid.diagEnd, "diagEnd");
    if (p11.error) return p11;
  } else {
    p11 = { x: p10.x + (p01.x - p00.x), y: p10.y + (p01.y - p00.y) };
    if (p11.x < 0 || p11.x > 1 || p11.y < 0 || p11.y > 1) {
      return { error: "trayGrid inferred far corner falls outside 0..1 image bounds; supply explicit diagEnd or adjust corners" };
    }
  }
  const prefix = String(grid.prefix ?? "tray").trim().replace(/[^A-Za-z0-9_-]+/g, "_").slice(0, 40) || "tray";
  const role = String(grid.role ?? "object").trim();
  const hasBox = grid.slotW !== undefined || grid.slotH !== undefined;
  const slotW = hasBox ? Number(grid.slotW) : null;
  const slotH = hasBox ? Number(grid.slotH) : null;
  if (hasBox && (!Number.isFinite(slotW) || !Number.isFinite(slotH) || slotW <= 0 || slotH <= 0 || slotW > 1 || slotH > 1)) {
    return { error: "trayGrid.slotW and trayGrid.slotH must be numbers in (0..1]" };
  }
  const noteBase = String(grid.note ?? "").trim();
  const specs = [];
  for (let r = 0; r < rows; r += 1) {
    const v = rows > 1 ? r / (rows - 1) : 0;
    for (let c = 0; c < cols; c += 1) {
      const u = cols > 1 ? c / (cols - 1) : 0;
      const cx = (1 - u) * (1 - v) * p00.x + u * (1 - v) * p10.x + (1 - u) * v * p01.x + u * v * p11.x;
      const cy = (1 - u) * (1 - v) * p00.y + u * (1 - v) * p10.y + (1 - u) * v * p01.y + u * v * p11.y;
      const label = `${prefix}_r${r + 1}_c${c + 1}`;
      const note = noteBase ? `${noteBase} (row ${r + 1}, col ${c + 1})` : `Tray grid slot row ${r + 1}, col ${c + 1}`;
      if (hasBox) {
        const x = Math.max(0, Math.min(1 - slotW, cx - slotW / 2));
        const y = Math.max(0, Math.min(1 - slotH, cy - slotH / 2));
        specs.push({ label, role, kind: "box", x: round4(x), y: round4(y), w: round4(slotW), h: round4(slotH), note });
      } else {
        specs.push({ label, role, kind: "point", x: round4(cx), y: round4(cy), note });
      }
    }
  }
  return {
    specs,
    meta: { rows, cols, prefix, role, kind: hasBox ? "box" : "point", corners: { origin: [round4(p00.x), round4(p00.y)], colEnd: [round4(p10.x), round4(p10.y)], rowEnd: [round4(p01.x), round4(p01.y)], diagEnd: [round4(p11.x), round4(p11.y)] } },
  };
}

function normalizeSceneMark(input, source) {
  const m = input && typeof input === "object" ? input : {};
  const label = String(m.label ?? "").trim().slice(0, 80);
  if (!label) return { error: "label is required" };
  const roleRaw = String(m.role ?? "unknown").trim().toLowerCase().replace(/[_\s]+/g, "-");
  const role = roleRaw === "keepout" ? "keep-out" : roleRaw === "ask" || roleRaw === "unknown/ask" ? "unknown" : roleRaw;
  if (!SCENE_MARK_ROLES.includes(role)) return { error: `role must be one of: ${SCENE_MARK_ROLES.join(", ")}` };
  const kind = String(m.kind ?? (m.w !== undefined || m.h !== undefined ? "box" : "point")).trim().toLowerCase();
  if (kind !== "box" && kind !== "point") return { error: "kind must be 'box' or 'point'" };
  const inUnit = (v) => Number.isFinite(Number(v)) && Number(v) >= 0 && Number(v) <= 1;
  if (!inUnit(m.x) || !inUnit(m.y)) return { error: "x and y must be numbers in 0..1 (normalized image coordinates)" };
  const out = { label, role, kind, x: round4(m.x), y: round4(m.y) };
  if (kind === "box") {
    if (!inUnit(m.w) || !inUnit(m.h) || Number(m.w) <= 0 || Number(m.h) <= 0) return { error: "a box needs w and h in (0..1]" };
    if (Number(m.x) + Number(m.w) > 1.0001 || Number(m.y) + Number(m.h) > 1.0001) return { error: "box must stay inside 0..1 image bounds" };
    out.w = round4(m.w);
    out.h = round4(m.h);
  }
  const note = String(m.note ?? "").trim().slice(0, 400);
  if (note) out.note = note;
  const entityId = normalizeEntityId(m.entityId || m.entity_id);
  if (entityId) out.entityId = entityId;
  const camSrc = normalizeCameraSource(m.cameraSource || m.camera_source);
  if (camSrc) out.cameraSource = camSrc;
  if (m.cameraPoseAtMark && typeof m.cameraPoseAtMark === "object") {
    out.cameraPoseAtMark = m.cameraPoseAtMark;
  }
  out.source = source === "model" ? "model" : "operator";
  return { mark: out };
}

function sameMarkGeometry(a, b) {
  return Boolean(a && b) && a.kind === b.kind && a.x === b.x && a.y === b.y && (a.w ?? null) === (b.w ?? null) && (a.h ?? null) === (b.h ?? null);
}

function upsertSceneMark(workspaceDir, input, source, extra = {}) {
  const res = normalizeSceneMark(input, source);
  if (res.error) return { ok: false, error: res.error };
  const doc = readSceneMarks(workspaceDir);
  const now = new Date().toISOString();
  const resolvedCam =
    res.mark.cameraSource ||
    normalizeCameraSource(extra.cameraSource) ||
    normalizeCameraSource(extra.depth?.source) ||
    normalizeCameraSource(doc.frame?.source) ||
    "oakd-lite";
  const wantId = typeof input?.id === "string" && input.id.trim() ? input.id.trim() : null;
  let idx = wantId ? doc.marks.findIndex((m) => m.id === wantId) : -1;
  if (wantId && idx < 0) return { ok: false, error: `no mark with id '${wantId}'` };
  if (idx < 0 && source === "model") {
    idx = doc.marks.findIndex(
      (m) =>
        m.source === "model" &&
        String(m.label).toLowerCase() === res.mark.label.toLowerCase() &&
        inferMarkCameraSource(m, doc.frame?.source) === resolvedCam,
    );
  }
  let mark;
  if (idx >= 0) {
    const prev = doc.marks[idx];
    const finalCam = res.mark.cameraSource || normalizeCameraSource(extra.cameraSource) || prev.cameraSource || resolvedCam;
    const finalEntityId =
      res.mark.entityId ||
      (input?.entityId === "" ? null : prev.entityId) ||
      inferMarkEntityId({ ...res.mark, id: prev.id }, doc.marks);
    mark = {
      ...res.mark,
      id: prev.id,
      cameraSource: finalCam,
      ...(finalEntityId ? { entityId: finalEntityId } : {}),
      source: prev.source || res.mark.source,
      createdAt: prev.createdAt || now,
      updatedAt: now,
      lastEditedBy: source,
    };
    if (res.mark.kind === "point") { delete mark.w; delete mark.h; }
    if (input?.note === undefined && prev.note && !mark.note) mark.note = prev.note;
    if (extra.cameraPoseAtMark && !mark.cameraPoseAtMark) mark.cameraPoseAtMark = extra.cameraPoseAtMark;
    else if (prev.cameraPoseAtMark && !mark.cameraPoseAtMark) mark.cameraPoseAtMark = prev.cameraPoseAtMark;
    const measured = extra.depth && extra.depth.median_m !== null && extra.depth.median_m !== undefined;
    if (measured || (extra.depth && !(sameMarkGeometry(prev, mark) && prev.depth?.median_m))) mark.depth = extra.depth;
    else if (sameMarkGeometry(prev, mark) && prev.depth) mark.depth = prev.depth;
    doc.marks[idx] = mark;
  } else {
    if (doc.marks.length >= SCENE_MARKS_MAX) return { ok: false, error: `at most ${SCENE_MARKS_MAX} marks; delete some first` };
    const finalEntityId = res.mark.entityId || inferMarkEntityId(res.mark, doc.marks);
    mark = {
      ...res.mark,
      cameraSource: resolvedCam,
      ...(finalEntityId ? { entityId: finalEntityId } : {}),
      id: `m-${sha256Hex(`${now}:${Math.random()}:${res.mark.label}`).slice(0, 8)}`,
      createdAt: now,
      updatedAt: now,
    };
    if (extra.cameraPoseAtMark && !mark.cameraPoseAtMark) mark.cameraPoseAtMark = extra.cameraPoseAtMark;
    if (extra.depth) mark.depth = extra.depth;
    doc.marks.push(mark);
  }
  return { ok: true, mark, doc: writeSceneMarks(workspaceDir, doc, { bump: true }) };
}

function decodeJpegDataUri(dataUri) {
  if (typeof dataUri !== "string") return null;
  const m = dataUri.match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=\s]+)$/);
  if (!m) return null;
  const buf = Buffer.from(m[1], "base64");
  if (buf.length < 4 || buf.length > SCENE_IMAGE_MAX_BYTES || buf[0] !== 0xff || buf[1] !== 0xd8) return null;
  return buf;
}

function writeSceneImages(workspaceDir, args) {
  const p = scenePaths(workspaceDir);
  const written = {};
  for (const [argKey, targetKey, filePath] of [
    ["frameDataUri", "frame", p.frame],
    ["markedDataUri", "marked", p.marked],
  ]) {
    if (args[argKey] !== undefined) {
      const buf = decodeJpegDataUri(args[argKey]);
      if (!buf) return { ok: false, error: `${argKey} must be a base64 JPEG data URI (data:image/jpeg;base64,...) under 6 MB` };
      fs.writeFileSync(filePath, buf, { mode: 0o600 });
      written[targetKey] = buf.length;
    }
  }
  return { ok: true, written };
}

function formatSceneMarksText(doc, correlations = null) {
  const lines = [];
  if (!doc.marks.length) {
    lines.push("No scene marks yet (mark objects on Workbench camera or call annotate_scene).");
  } else {
    lines.push(`${doc.marks.length} scene mark(s) (normalized 0..1, x right, y down):`);
    for (const m of doc.marks) {
      const geom = m.kind === "box" ? `box x=${m.x} y=${m.y} w=${m.w} h=${m.h}` : `point x=${m.x} y=${m.y}`;
      const cam = inferMarkCameraSource(m, doc.frame?.source);
      const eid = inferMarkEntityId(m, doc.marks);
      lines.push(
        `- [${m.id}] "${m.label}" role=${m.role} cam=${cameraSourceLabel(cam)}${eid ? ` entity=${eid}` : ""} ${geom} by ${m.source}${m.note ? ` note: ${m.note}` : ""}${formatMarkDepth(m.depth)}`,
      );
    }
  }
  const corr = correlations || correlateMultiCameraEntities({ sceneMarks: doc.marks, frameSource: doc.frame?.source });
  if (corr.commonReferences.length > 0) {
    lines.push(`Correlated multi-camera reference points (${corr.commonReferences.length}, 0 PL/SIL):`);
    for (const e of corr.commonReferences) {
      lines.push(`  * ${e.summary}`);
    }
  }
  if (doc.frame) {
    const srcLabel = {
      "oakd-lite": "OAK-D Lite",
      "usb-webcam": "USB webcam",
      "iphone-lidar": "iPhone LiDAR [LiDAR]",
      "iphone-rgb": "iPhone RGB [iPHONE]",
    }[doc.frame.source];
    lines.push(`Frame: ${doc.frame.capturedAt || "unknown time"} from ${doc.frame.device || "camera"}${srcLabel ? ` (${srcLabel})` : ""}.`);
  }
  if (doc.marks.some((m) => m.depth)) lines.push(DEPTH_NOTICE);
  lines.push(SCENE_INFO_NOTICE);
  return lines.join("\n");
}

function toStageMap(stages) {
  const byId = new Map((Array.isArray(stages) ? stages : []).map((s) => [s.id, s]));
  const pick = (id) => {
    const s = byId.get(id);
    return s ? { ok: Boolean(s.passed), passed: Boolean(s.passed), code: s.code, detail: s.detail } : { ok: true, passed: true, code: "OK", detail: "" };
  };
  return { charter: pick("charter"), bounds: pick("workspace"), keep_out: pick("keepout"), vel_force: pick("limits"), trust: pick("trust") };
}

function clampPct(value, fallback = 50) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.round(Math.max(0, Math.min(100, n)) * 10) / 10 : fallback;
}

function readGatewayBearerToken(workspaceDir) {
  const envToken = process.env.GRAFT_GATEWAY_TOKEN || process.env.ROBOT_MD_GATEWAY_TOKEN;
  if (envToken && envToken.trim()) return envToken.trim();
  try {
    const raw = fs.readFileSync(path.join(path.resolve(workspaceDir), "gateway", "bearers.yaml"), "utf8");
    const m = /^\s*token:\s*["']?([^"'\n#]+)["']?/m.exec(raw);
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
}

function isBridgeBoundToWorkspace(workspaceDir, stateLike) {
  if (!stateLike?.bridge?.reachable) return false;
  const liveDir = stateLike.liveCellDir || stateLike.bridge?.liveCellDir || null;
  if (!liveDir || typeof liveDir !== "string" || !liveDir.trim()) return true;
  try {
    return path.resolve(workspaceDir) === path.resolve(liveDir.trim());
  } catch {
    return false;
  }
}

function createBridgeForState(workspaceDir, stateLike = null) {
  return createLiveBridge({
    cellUrl: stateLike?.cellUrl || process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785",
    gatewayUrl: stateLike?.gatewayUrl || process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080",
    bearerToken: readGatewayBearerToken(workspaceDir),
  });
}

function mergeJointsWithLiveAndGripper(baseJoints, { liveJoints = null, poseJointsDeg = null, gripperPct = 50 } = {}) {
  const hasLive = Array.isArray(liveJoints) && liveJoints.length > 0;
  const liveById = new Map();
  const liveByName = new Map();
  if (hasLive) {
    for (const lj of liveJoints) {
      if (lj.id !== undefined && lj.id !== null) liveById.set(Number(lj.id), lj);
      if (lj.name) liveByName.set(String(lj.name).toLowerCase(), lj);
    }
  }

  const base = Array.isArray(baseJoints) ? baseJoints : [];
  if (base.length === 0 && hasLive) {
    return liveJoints.map((lj) => {
      const deg = Number(lj.deg ?? 0);
      const loadRatio = Number(lj.loadRatio ?? 0);
      const loadPct = Number.isFinite(Number(lj.loadPct)) ? Number(lj.loadPct) : Number((Math.abs(loadRatio) * 100).toFixed(1));
      return {
        id: lj.id,
        servoId: lj.id,
        name: lj.name,
        deg: Number(deg.toFixed(2)),
        rad: Number(((deg * Math.PI) / 180).toFixed(4)),
        minDeg: lj.name === "gripper" ? 0 : -180,
        maxDeg: lj.name === "gripper" ? 100 : 180,
        tempC: lj.tempC ?? 31.5,
        voltageV: lj.voltageV ?? 12.0,
        loadRatio,
        loadPct,
        followingErrorDeg: lj.followingErrorDeg ?? null,
        resistanceDetected: Boolean(lj.resistanceDetected ?? false),
        online: Boolean(lj.online),
        model: "STS3215",
      };
    });
  }

  return base.map((j, idx) => {
    const id = j.servoId ?? j.id ?? idx + 1;
    const nameKey = String(j.name || "").toLowerCase();
    const lj = hasLive ? liveById.get(Number(id)) || liveByName.get(nameKey) : null;

    if (lj) {
      const deg = Number.isFinite(lj.deg) ? Number(lj.deg) : Number(j.deg ?? 0);
      const loadRatio = Number.isFinite(lj.loadRatio) ? Number(lj.loadRatio) : Number(((j.loadPct ?? 0) / 100).toFixed(3));
      const loadPct = Number.isFinite(Number(lj.loadPct)) ? Number(lj.loadPct) : Number((Math.abs(loadRatio) * 100).toFixed(1));
      return {
        ...j,
        id: lj.id ?? id,
        servoId: lj.id ?? id,
        name: lj.name || j.name,
        deg: Number(deg.toFixed(2)),
        rad: Number(((deg * Math.PI) / 180).toFixed(4)),
        tempC: lj.tempC !== null && lj.tempC !== undefined ? lj.tempC : j.tempC,
        voltageV: lj.voltageV !== null && lj.voltageV !== undefined ? lj.voltageV : j.voltageV,
        loadRatio,
        loadPct,
        followingErrorDeg: lj.followingErrorDeg ?? null,
        resistanceDetected: Boolean(lj.resistanceDetected ?? false),
        online: Boolean(lj.online),
        model: j.model || "STS3215",
      };
    }

    let deg = Number(j.deg ?? 0);
    if (poseJointsDeg && typeof poseJointsDeg === "object" && Number.isFinite(Number(poseJointsDeg[j.name]))) {
      deg = Number(poseJointsDeg[j.name]);
    } else if (idx === 5 || nameKey === "gripper") {
      deg = clampPct(gripperPct, deg);
    }
    const loadRatio = Number.isFinite(Number(j.loadRatio)) ? Number(j.loadRatio) : Number((Number(j.loadPct ?? 0) / 100).toFixed(3));
    const loadPct = Number.isFinite(Number(j.loadPct)) ? Number(j.loadPct) : Number((Math.abs(loadRatio) * 100).toFixed(1));

    return {
      ...j,
      id,
      deg: Number(deg.toFixed(2)),
      rad: Number(((deg * Math.PI) / 180).toFixed(4)),
      loadRatio,
      loadPct,
      followingErrorDeg: j.followingErrorDeg ?? null,
      resistanceDetected: Boolean(j.resistanceDetected ?? false),
      online: Boolean(j.online ?? false),
    };
  });
}

function scanLocalDevDevices() {
  const serialSet = new Set();
  const cameraSet = new Set();
  try {
    for (const entry of fs.readdirSync("/dev/serial/by-id")) serialSet.add(path.posix.join("/dev/serial/by-id", entry));
  } catch {
    // ignore
  }
  try {
    for (const entry of fs.readdirSync("/dev")) {
      if (/^tty(?:ACM|USB)\d+$/.test(entry)) serialSet.add(path.posix.join("/dev", entry));
      else if (/^video\d+$/.test(entry)) cameraSet.add(path.posix.join("/dev", entry));
    }
  } catch {
    // ignore
  }
  return { serialPorts: Array.from(serialSet).sort(), cameras: Array.from(cameraSet).sort() };
}

function readGateEmbodiment(dirPath) {
  try {
    const raw = fs.readFileSync(path.join(dirPath, "gate.yaml"), "utf8");
    const m = /^\s*embodiment:\s*["']?([^"'\r\n#]+)["']?/m.exec(raw);
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
}

function hasCellCharterOnDisk(dirPath) {
  try {
    return (
      fs.existsSync(path.join(dirPath, "ROBOT.md")) ||
      fs.existsSync(path.join(dirPath, ".robot-gate", "envelope.json")) ||
      fs.existsSync(path.join(dirPath, "envelope.json"))
    );
  } catch {
    return false;
  }
}

function isTempTestDir(dirPath) {
  try {
    const abs = path.resolve(dirPath);
    const tmp = path.resolve(os.tmpdir());
    return abs === tmp || abs.startsWith(tmp + path.sep);
  } catch {
    return false;
  }
}

function canAutoBindToLiveCell(effectiveDir, baseState, liveCellDir, allowAutoBind, { forceOnLiveCheck = false, hasExplicitWorkspace = false } = {}) {
  if (!liveCellDir || path.resolve(liveCellDir) === path.resolve(effectiveDir) || !hasCellCharterOnDisk(liveCellDir)) return false;
  if (hasExplicitWorkspace && !forceOnLiveCheck) {
    if (baseState?.initialized || hasCellCharterOnDisk(effectiveDir) || fs.existsSync(path.join(effectiveDir, "gate.yaml"))) return false;
    if (isTempTestDir(effectiveDir)) return false;
  }
  if (isIsolatedDataDir() && isTempTestDir(effectiveDir) && !forceOnLiveCheck) return false;
  return Boolean(allowAutoBind || forceOnLiveCheck);
}

function resolveLiveCellDir(probeResult) {
  if (!probeResult?.bridgeReachable) return null;
  const reported = probeResult.activeCellDir;
  if (typeof reported === "string" && reported.trim()) {
    const abs = path.resolve(reported.trim());
    if (fs.existsSync(abs)) return abs;
  }
  const liveEmb = typeof probeResult.activeEmbodiment === "string" ? probeResult.activeEmbodiment.trim().toLowerCase() : "";
  if (!liveEmb) return null;

  const profile = readCellProfile();
  const discovered = discoverLocalRealCells().map((c) => c.workspaceDir);
  const candidates = [
    process.env.GRAFT_LIVE_CELL_DIR,
    profile.defaultCellDir,
    profile.lastConnectedCellDir,
    profile.lastOpenedCellDir,
    ...profile.recentCells.map((c) => c.workspaceDir),
    ...discovered,
    path.join(os.homedir(), "bob"),
    path.join(os.homedir(), "robot"),
    path.join(os.homedir(), "cell"),
  ];
  const seen = new Set();
  for (const cand of candidates) {
    if (!cand) continue;
    const abs = path.resolve(cand);
    if (seen.has(abs) || !hasCellCharterOnDisk(abs)) continue;
    seen.add(abs);
    const gateEmb = readGateEmbodiment(abs);
    if (gateEmb && gateEmb.toLowerCase() === liveEmb) return abs;
  }
  return null;
}

async function resolveRobotGateBin() {
  const fromPath = await cmdExistsLocal("robot-gate");
  if (fromPath) return fromPath;
  const localBin = path.join(os.homedir(), ".local", "bin", "robot-gate");
  return fs.existsSync(localBin) ? localBin : null;
}

async function runLiveHardwareCheck(cellDir, { rebaseline = false } = {}) {
  const absDir = path.resolve(cellDir);
  const tsUtc = new Date().toISOString();
  if (!hasCellCharterOnDisk(absDir) && !fs.existsSync(path.join(absDir, "gate.yaml"))) {
    return {
      ok: false,
      passed: false,
      readOnlyL0: true,
      cellDir: absDir,
      stages: [],
      output: `Cell directory '${absDir}' has no ROBOT.md or gate.yaml. Scaffold or bind a live cell first.`,
      error: "CELL_NOT_INITIALIZED",
      tsUtc,
    };
  }

  const rgBin = await resolveRobotGateBin();
  if (!rgBin) {
    return {
      ok: false,
      passed: false,
      readOnlyL0: true,
      cellDir: absDir,
      stages: [],
      output: "robot-gate CLI not found on PATH or ~/.local/bin/robot-gate.",
      error: "ROBOT_GATE_NOT_FOUND",
      tsUtc,
    };
  }

  const hadBaseline = fs.existsSync(path.join(absDir, "hardware_profile.json"));
  let snapshotOut = "";
  let snapshotOk = hadBaseline;
  let snapshotRan = false;
  if (!hadBaseline || rebaseline === true) {
    snapshotRan = true;
    try {
      const res = await execFileAsync(rgBin, ["snapshot", "--dir", absDir, "--live"], { timeout: 20000, maxBuffer: 1024 * 1024 });
      snapshotOk = true;
      snapshotOut = [res.stdout, res.stderr].filter(Boolean).join("\n").trim();
    } catch (err) {
      snapshotOk = false;
      snapshotOut = [err?.stdout, err?.stderr, err?.message].filter(Boolean).join("\n").trim();
    }
  }

  let checkOut = "";
  let checkOk = false;
  let checkExitCode = 0;
  try {
    const res = await execFileAsync(rgBin, ["check", "--dir", absDir, "--live"], { timeout: 25000, maxBuffer: 1024 * 1024 });
    checkOk = true;
    checkOut = [res.stdout, res.stderr].filter(Boolean).join("\n").trim();
  } catch (err) {
    checkExitCode = typeof err?.code === "number" ? err.code : 1;
    checkOut = [err?.stdout, err?.stderr, err?.message].filter(Boolean).join("\n").trim();
  }

  const receiptSummary = readGateReceiptSummary(absDir);
  const outputLines = [];
  if (snapshotRan) outputLines.push(`$ robot-gate snapshot --dir ${absDir} --live (${snapshotOk ? "OK" : "ERROR"})`, snapshotOut || "(no output)", "");
  outputLines.push(`$ robot-gate check --dir ${absDir} --live (${checkOk ? "PASS" : `EXIT ${checkExitCode}`})`, checkOut || "(no output)");
  const passed = Boolean(checkOk && receiptSummary.passed && !receiptSummary.expired);

  return {
    ok: passed,
    passed,
    snapshotOk,
    snapshotRan,
    checkExitCode,
    readOnlyL0: true,
    cellDir: absDir,
    stages: receiptSummary.stageDetails,
    stageMap: receiptSummary.stages,
    receiptSummary,
    hardware_drift: receiptSummary.hardware_drift,
    error: passed ? null : (checkOut || snapshotOut || `Live hardware check exited with code ${checkExitCode}`).trim(),
    output: outputLines.join("\n"),
    tsUtc,
  };
}

function probeTcpOrUnix(target, timeoutMs = 250) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (ok) => {
      if (!settled) {
        settled = true;
        resolve(ok);
      }
    };
    const sock = net.createConnection(target);
    sock.setTimeout(timeoutMs);
    sock.once("connect", () => { sock.destroy(); finish(true); });
    sock.once("timeout", () => { sock.destroy(); finish(false); });
    sock.once("error", () => { sock.destroy(); finish(false); });
  });
}

async function probeMicroduckEndpoints(workspaceDir) {
  const found = [];
  const pairing = safeReadJsonFile(path.join(workspaceDir, ".robot-gate", "microduck_pairing.json"));
  const sockPath = process.env.GRAFT_MICRODUCK_SOCKET || pairing?.socket_path || "/run/robotd.sock";
  if (fs.existsSync(sockPath)) {
    found.push({
      transport: "unix",
      socketPath: sockPath,
      reachable: await probeTcpOrUnix({ path: sockPath }, 250),
      label: `Local robotd (${sockPath})`,
      pairCmd: `robot-gate microduck pair --socket "${sockPath}" --dir .`,
    });
  }
  const thermalSockPath = process.env.GRAFT_MICRODUCK_THERMAL_SOCKET || "/run/thermald.sock";
  if (fs.existsSync(thermalSockPath)) {
    found.push({
      transport: "unix",
      socketPath: thermalSockPath,
      kind: "mlx90640_thermald",
      reachable: await probeTcpOrUnix({ path: thermalSockPath }, 250),
      label: `Local MLX90640 thermald (${thermalSockPath})`,
      pairCmd: `robot-gate microduck thermal --socket "${thermalSockPath}"`,
    });
  }
  const port = Number(process.env.GRAFT_MICRODUCK_PORT || pairing?.port || 7788);
  const thermalPort = Number(process.env.GRAFT_MICRODUCK_THERMAL_PORT || 7789);
  const hosts = Array.from(new Set([pairing?.host, "127.0.0.1", "microduck.local", "duckling.local"].filter(Boolean)));
  const [checks, thermalChecks] = await Promise.all([
    Promise.all(hosts.map(async (host) => ({ host, ok: await probeTcpOrUnix({ host, port }, 250) }))),
    Promise.all(hosts.map(async (host) => ({ host, ok: await probeTcpOrUnix({ host, port: thermalPort }, 250) }))),
  ]);
  for (const c of checks) {
    if (c.ok) {
      found.push({
        transport: "tcp",
        host: c.host,
        port,
        reachable: true,
        label: `microduck-bridge (${c.host}:${port})`,
        pairCmd: `robot-gate microduck pair --host ${c.host} --port ${port} --dir .`,
      });
    }
  }
  for (const tc of thermalChecks) {
    if (tc.ok) {
      found.push({
        transport: "tcp",
        host: tc.host,
        port: thermalPort,
        kind: "mlx90640_thermald",
        reachable: true,
        label: `MLX90640 thermald (${tc.host}:${thermalPort})`,
        pairCmd: `robot-gate microduck thermal --gate-url http://127.0.0.1:8785`,
      });
    }
  }
  return found;
}

function safeReadJsonFile(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function detectRoboticsEcosystem(workspaceDir) {
  const pluginDir = process.env.GRAFT_ROBOTICS_PLUGIN_DIR || path.join(os.homedir(), ".gemini", "config", "plugins", "robotics");
  const pluginManifest = safeReadJsonFile(path.join(pluginDir, "plugin.json"));
  let pluginSkills = [];
  try {
    const skillsDir = path.join(pluginDir, "skills");
    if (fs.existsSync(skillsDir)) {
      pluginSkills = fs.readdirSync(skillsDir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
    }
  } catch {
    pluginSkills = [];
  }
  const skillSet = new Set(pluginSkills);

  const tmpBase = (process.env.TMPDIR || os.tmpdir() || "/tmp").replace(/\/+$/, "");
  const uid = typeof process.getuid === "function" ? String(process.getuid()) : "0";
  const sessionPath = path.join(tmpBase, `mujoco_studio_session_${uid}.json`);
  let sessionFile = null;
  let statusFile = null;
  let studioWorkspace = null;
  let controlPort = null;
  let studioOk = null;
  let studioActive = false;

  const isRecentFile = (fp) => {
    try {
      return Date.now() - fs.statSync(fp).mtimeMs < 6 * 3600 * 1000;
    } catch {
      return false;
    }
  };
  const isPidAlive = (pid) => {
    const p = Number(pid);
    if (!Number.isInteger(p) || p <= 1) return null;
    try {
      process.kill(p, 0);
      return true;
    } catch (err) {
      return err?.code === "EPERM";
    }
  };

  const sessionDoc = safeReadJsonFile(sessionPath);
  if (sessionDoc && typeof sessionDoc === "object") {
    sessionFile = sessionPath;
    statusFile = typeof sessionDoc.status_file === "string" ? sessionDoc.status_file : null;
    studioWorkspace = typeof sessionDoc.workspace_dir === "string" ? sessionDoc.workspace_dir : null;
    controlPort = Number.isFinite(Number(sessionDoc.control_port)) ? Number(sessionDoc.control_port) : null;
    const statusDoc = statusFile ? safeReadJsonFile(statusFile) : null;
    if (statusDoc && typeof statusDoc === "object") studioOk = typeof statusDoc.ok === "boolean" ? statusDoc.ok : true;
    const pidAlive = sessionDoc.pid !== undefined ? isPidAlive(sessionDoc.pid) : null;
    studioActive = pidAlive === true || (pidAlive === null && Boolean(statusFile) && isRecentFile(statusFile));
  } else {
    try {
      const entries = fs.readdirSync(tmpBase, { withFileTypes: true }).filter((d) => d.isDirectory() && d.name.startsWith("mujoco_studio_")).slice(0, 12);
      for (const ent of entries) {
        const dirPath = path.join(tmpBase, ent.name);
        let foundStatus = fs.existsSync(path.join(dirPath, "status.json")) ? path.join(dirPath, "status.json") : null;
        if (!foundStatus) {
          try {
            for (const sub of fs.readdirSync(dirPath, { withFileTypes: true }).filter((s) => s.isDirectory()).slice(0, 8)) {
              const cand = path.join(dirPath, sub.name, "status.json");
              if (fs.existsSync(cand)) { foundStatus = cand; break; }
            }
          } catch {
            // ignore
          }
        }
        const stDoc = foundStatus ? safeReadJsonFile(foundStatus) : null;
        if (stDoc && typeof stDoc === "object") {
          statusFile = foundStatus;
          studioWorkspace = typeof stDoc.workspace_dir === "string" ? stDoc.workspace_dir : null;
          controlPort = Number.isFinite(Number(stDoc.control_port)) ? Number(stDoc.control_port) : null;
          studioOk = typeof stDoc.ok === "boolean" ? stDoc.ok : true;
          studioActive = isRecentFile(foundStatus);
          break;
        }
      }
    } catch {
      // ignore restricted TMPDIR
    }
  }

  const calPath = workspaceDir ? path.join(workspaceDir, ".robot_calibration.json") : null;
  let calPresent = false;
  let calUpdatedAt = null;
  let calAgeHours = null;
  let calStale = null;
  let calKeys = [];
  let calSurfaceZ = null;
  if (calPath && fs.existsSync(calPath)) {
    calPresent = true;
    const calDoc = safeReadJsonFile(calPath);
    if (calDoc && typeof calDoc === "object" && !Array.isArray(calDoc)) {
      calKeys = Object.keys(calDoc).sort();
      const sz = Number(calDoc.surface_z ?? calDoc.surface_z_cmd);
      if (Number.isFinite(sz)) calSurfaceZ = sz;
      calUpdatedAt = typeof calDoc.updated_at === "string" ? calDoc.updated_at : typeof calDoc.updatedAt === "string" ? calDoc.updatedAt : null;
      if (typeof calDoc.stale === "boolean") calStale = calDoc.stale;
    }
    try {
      const mtimeMs = fs.statSync(calPath).mtimeMs;
      if (!calUpdatedAt) calUpdatedAt = new Date(mtimeMs).toISOString();
      calAgeHours = Number(((Date.now() - mtimeMs) / 3600000).toFixed(2));
      if (calStale === null) calStale = calAgeHours > 24;
    } catch {
      // ignore
    }
  }

  const handoffPath = workspaceDir ? path.join(workspaceDir, ".robot-gate", "sim_handoff.json") : null;
  const handoffDoc = handoffPath ? safeReadJsonFile(handoffPath) : null;
  const worldModelSweep = readWorldModelSweepSummary(workspaceDir);
  const worldModelSim = readWorldModelSimSummary(workspaceDir);

  return {
    optIn: true,
    readOnly: true,
    singleBusOwner: "robot-gate (:8785)",
    googleRoboticsPlugin: {
      installed: Boolean(pluginManifest || pluginSkills.length > 0),
      path: pluginDir,
      version: pluginManifest?.version || null,
      skills: pluginSkills,
      hasMujocoStudio: skillSet.has("mujoco-studio-sidecar") || skillSet.has("studio"),
      hasObjectLocalization: skillSet.has("rgb-object-localization"),
      hasWorkspaceCalibration: skillSet.has("workspace-calibration"),
      hasSim2RealGauntlet: skillSet.has("sim2real-gauntlet"),
    },
    mujocoStudio: { active: studioActive, sessionFile, statusFile, workspaceDir: studioWorkspace, controlPort, ok: studioOk, sidecarUrl: "sidecar://robotics/mujoco_studio/" },
    workspaceCalibration: { present: calPresent, path: calPresent ? calPath : null, updatedAt: calUpdatedAt, ageHours: calAgeHours, stale: calStale, keys: calKeys, surfaceZ: calSurfaceZ },
    simHandoff: { present: Boolean(handoffDoc), path: handoffDoc ? handoffPath : null, exportedAt: handoffDoc?.exportedAt || null },
    worldModelSweep,
    worldModelSim,
  };
}

function discoverSavedSweepFrames(workspaceDir) {
  if (!workspaceDir) return {};
  const rgDir = path.join(workspaceDir, ".robot-gate");
  const framesDir = path.join(rgDir, "frames");
  const out = {};
  const pick = (key, candidate) => {
    try {
      if (fs.existsSync(candidate)) out[key] = candidate;
    } catch {
      // ignore
    }
  };
  pick("overhead", path.join(framesDir, "overhead_latest.jpg"));
  if (!out.overhead) pick("overhead", path.join(rgDir, "scene_frame.jpg"));
  pick("overheadDepth", path.join(rgDir, "scene_depth_vis.jpg"));
  pick("wrist", path.join(framesDir, "wrist_latest.jpg"));
  pick("side", path.join(framesDir, "side_latest.jpg"));
  pick("sideDepth", path.join(framesDir, "side_depth_vis.png"));
  return out;
}

function exportWorkspaceWorldModelSweep(
  workspaceDir,
  {
    state = null,
    sceneDoc = null,
    capturedCameras = null,
    correlations = null,
    iphoneParticipant = null,
    liveServos = null,
    learningSweep = null,
    trigger = "manual",
    createSimHandoffIfMissing = true,
  } = {},
) {
  const effectiveState = state || enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const effectiveScene = sceneDoc || readSceneMarks(workspaceDir);
  const marks = Array.isArray(effectiveScene?.marks) ? effectiveScene.marks : [];
  const effectiveIphone = iphoneParticipant || effectiveState.iphoneParticipant || null;
  const savedFrames = discoverSavedSweepFrames(workspaceDir);
  const activeJoints =
    liveServos?.connected && Array.isArray(liveServos.joints) && liveServos.joints.length > 0
      ? liveServos.joints
      : effectiveState.kinematics?.armLinks3D?.jointsDeg || effectiveState.joints || null;

  const exportedAt = new Date().toISOString();
  let frames = null;

  if (Array.isArray(capturedCameras) && capturedCameras.some((c) => c && c.connected)) {
    frames = [];
    const includedIds = new Set();
    for (const cap of capturedCameras) {
      if (!cap || !cap.connected) continue;
      const camId =
        cap.role === "overhead" ? "oakd_overhead" : cap.role === "side" ? "iphone_lidar" : "wrist_fk";
      includedIds.add(camId);
      frames.push({
        camera_id: camId,
        file_path: cap.savedPath || savedFrames[cap.role] || null,
        image_captured: Boolean(cap.savedPath),
        depth_file_path:
          camId === "oakd_overhead"
            ? savedFrames.overheadDepth || null
            : camId === "iphone_lidar"
              ? cap.depthSavedPath || savedFrames.sideDepth || null
              : null,
        depth_m:
          camId === "iphone_lidar" && Number.isFinite(Number(cap.centerDepthMm))
            ? Number((Number(cap.centerDepthMm) / 1000).toFixed(4))
            : null,
        joint_deg: activeJoints,
        online: true,
        timestamp: exportedAt,
        pose_label: `Live ${cap.role} capture (${cap.device || camId})`,
      });
    }
    for (const [camId, roleKey] of [
      ["oakd_overhead", "overhead"],
      ["wrist_fk", "wrist"],
      ["iphone_lidar", "side"],
    ]) {
      if (includedIds.has(camId)) continue;
      const rigCam =
        camId === "oakd_overhead"
          ? effectiveState.sensorRig?.oakd
          : camId === "wrist_fk"
            ? effectiveState.sensorRig?.wrist
            : effectiveState.sensorRig?.helper;
      if (savedFrames[roleKey] || rigCam?.online) {
        frames.push({
          camera_id: camId,
          file_path: savedFrames[roleKey] || null,
          image_captured: Boolean(savedFrames[roleKey]),
          depth_file_path:
            camId === "oakd_overhead"
              ? savedFrames.overheadDepth || null
              : camId === "iphone_lidar"
                ? savedFrames.sideDepth || null
                : null,
          depth_m:
            camId === "iphone_lidar" && Number.isFinite(Number(effectiveIphone?.centerDepthMm))
              ? Number((Number(effectiveIphone.centerDepthMm) / 1000).toFixed(4))
              : null,
          joint_deg: activeJoints,
          online: Boolean(rigCam?.online),
          timestamp: exportedAt,
          pose_label: `Rig reference (${camId})`,
        });
      }
    }
  }

  const bundle = buildWorldModelSweepBundle({
    workspaceDir,
    cellState: { ...effectiveState, iphoneParticipant: effectiveIphone },
    sensorRig3D: effectiveState.sensorRig || null,
    frames,
    sceneMarks: marks,
    correlatedEntities: correlations || null,
    envelope: effectiveState.envelope || null,
    sweepMetadata: {
      exportedAt,
      trigger,
      kind: learningSweep?.steps?.length ? "learning_sweep" : frames ? "live_multi_camera_capture" : "multi_camera_snapshot",
      planHash: learningSweep?.planHash || null,
      learningSweepSteps: Array.isArray(learningSweep?.steps) ? learningSweep.steps : null,
      joint_deg: activeJoints,
      iphoneParticipant: effectiveIphone,
      cameras: effectiveState.cameras || null,
      cameraCalibration: effectiveState.cameraCalibration || null,
      savedFrames,
    },
  });

  return writeWorldModelSweep(workspaceDir, bundle, {
    linkSimHandoff: true,
    createSimHandoffIfMissing,
  });
}

/* -------------------------------------------------------------------------- */
/*  One status: what the gate says now, for every reply that carries a cell   */
/* -------------------------------------------------------------------------- */

const STOP_FIRST = "Use the robot's own stop now: press the red E-stop, or cut its power.";
const STOP_LINE = "Software only (0 PL/SIL). In an emergency, use the robot's own stop: the red E-stop, or cut its power.";
const HOLD_NOT_CONFIRMED = "HOLD was sent, but the gate did not confirm it. The robot may still move.";
const NO_ANSWER_NOTHING_MOVED = "No answer from the gate. Nothing moved.";
const SIMULATION_ONLY = "SIMULATION ONLY. Nothing moved.";
const TERMS_NOT_KNOWN = "Trust level and motors: not known";
const REACH_WORDS = {
  hardwired_estop: "with the red E-stop within reach",
  power_switch: "with the power switch within reach",
  battery_or_unplug: "with the plug or battery within reach",
};
const stopLineOf = (state) => state?.glance?.stop_line || STOP_LINE;
const stopNowOf = (state) => state?.glance?.stop_now || STOP_FIRST;

/** "9:41 pm" today, "Dec 21 at 9:41 pm" on another day. */
function clockWords(iso, now = new Date()) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  const time = `${d.getHours() % 12 || 12}:${String(d.getMinutes()).padStart(2, "0")} ${d.getHours() < 12 ? "am" : "pm"}`;
  if (d.toDateString() === now.toDateString()) return time;
  return `${["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][d.getMonth()]} ${d.getDate()} at ${time}`;
}

/** Files only robot-gate writes. One of them in the folder means a real robot belongs to it. */
const GATE_RECORDS = ["hold.json", "serve.lock", "check.lock", "gate_decisions.jsonl", "device_bearers.json", "phone"];

/** A cell is real when a gate has ever answered for it, or its folder holds a gate's records. */
function isRealCell(workspaceDir, runtime = readRuntimeState(workspaceDir, STATE_DIR)) {
  if (runtime.gate?.seenAt) return true;
  const dir = path.join(path.resolve(workspaceDir), ".robot-gate");
  return GATE_RECORDS.some((f) => fs.existsSync(path.join(dir, f))) || isGateTrustAuthoritative(workspaceDir);
}

/** The cell folder the gate on this computer serves, read from its `GET /v1/health`. */
function gateServes(workspaceDir, gate) {
  const h = gate?.health?.ok && gate.health.data && typeof gate.health.data === "object" ? gate.health.data : null;
  if (!h) return readRuntimeState(workspaceDir, STATE_DIR).bridge?.liveCellDir ?? null;
  return resolveLiveCellDir({
    bridgeReachable: true,
    activeCellDir: h.workspace_dir ?? h.workspace ?? h.cell_dir ?? h.root_dir ?? h.dir ?? null,
    activeEmbodiment: h.embodiment ?? null,
  });
}

/**
 * Keep what one read of the gate said about this cell. `gate` is `bridge.readGate()`; `bound` says
 * whether that gate serves this folder. A read with no answer keeps the last good one, so a HOLD
 * stays a HOLD and "motors on" stays known, both with their time.
 */
async function recordGateRead(workspaceDir, bridge, gate, bound) {
  const dir = path.resolve(workspaceDir);
  // A HOLD does not wait behind other calls, so a slow read can end after a newer one, or after a
  // HOLD it was too early to see. Such a read says nothing about now.
  if (gate.askedAt < Math.max(gateReads.get(dir) ?? -1, holdPresses.get(dir) ?? -1)) return;
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  const prev = rt.gate || null;
  gateReads.set(dir, gate.askedAt);
  if (!gate.answered || !bound) {
    if (prev && prev.live !== false) patchRuntimeState(workspaceDir, STATE_DIR, { gate: { ...prev, live: false } });
    return;
  }
  const next = { ...(prev || {}), seenAt: prev?.seenAt || gate.readAt, live: true, good: gate.good };
  if (gate.good) {
    const r = gate.ready.data;
    Object.assign(next, {
      readAt: gate.readAt,
      hold: r.hold_latched,
      armed: typeof r.mode === "string" ? r.mode === "armed" || r.full_auto === true : null,
      tier: normalizeTrustLevel(r.tier),
      card: r.card && typeof r.card === "object" ? { waiting: r.card.waiting === true, expires_at_ms: r.card.expires_at_ms ?? null } : null,
      glance: glanceOf(r),
    });
  }
  const patch = { gate: next };
  if (gate.good && gate.ready.data.hold_latched) patch.holdFailed = null;
  patchRuntimeState(workspaceDir, STATE_DIR, patch);
  // The gate shows no HOLD, but one was pressed here. It is over only when a person released a HOLD
  // at the robot after that press. Otherwise the HOLD did not take, and the person has to know.
  if (gate.good && !gate.ready.data.hold_latched && rt.estop?.softwareHold) {
    const releasedAt = await bridge.readLastRelease();
    const rtNow = readRuntimeState(workspaceDir, STATE_DIR);
    const heldAt = rtNow.estop?.heldAt || null;
    if (!rtNow.estop?.softwareHold || heldAt !== (rt.estop.heldAt || null)) return;
    const heldAtSecond = toAuditSecond(heldAt);
    if (heldAtSecond && releasedAt && releasedAt > heldAtSecond) {
      patchRuntimeState(workspaceDir, STATE_DIR, {
        holdFailed: null,
        estop: { ...rtNow.estop, softwareHold: false, holdReason: null, heldAt: null, releasedAt },
      });
      if (hasCellCharterOnDisk(workspaceDir)) {
        appendAuditEntry(workspaceDir, "SOFTWARE_HOLD_FOLLOWED_GATE_RELEASE", { gateReleaseAt: releasedAt, heldAt }, "graft-workbench");
      }
    } else if (!rtNow.holdFailed) {
      patchRuntimeState(workspaceDir, STATE_DIR, { holdFailed: { at: heldAt || gate.readAt, reason: "the gate shows no HOLD" } });
    }
  }
}
/** When each cell's gate was last asked (performance.now()), so one tool call reads it once. */
const gateReads = new Map();
/** When a HOLD was last pressed here for each cell (performance.now()). */
const holdPresses = new Map();
/** Nothing was sent to a gate since this cell's gate was last read. */
const hasRecentRead = (workspaceDir) => (gateReads.get(path.resolve(workspaceDir)) ?? -1) > gateTraffic.lastPostAt;

/** Ask the gate now, and keep what it says about this cell. */
async function refreshGate(workspaceDir, { timeoutMs } = {}) {
  const bridge = createBridgeForState(workspaceDir);
  const gate = await bridge.readGate(timeoutMs ? { timeoutMs } : {});
  const serves = gate.answered ? gateServes(workspaceDir, gate) : null;
  const bound = gate.answered && (!serves || path.resolve(serves) === path.resolve(workspaceDir));
  await recordGateRead(workspaceDir, bridge, gate, bound);
  return { bridge, gate, bound, serves };
}

const chatAction = (text) => ({ text, place: "chat", place_words: "In the chat", screen: null, command: null });
const madeGlance = (fields) => ({
  schema: "robot-gate.glance/0.1", variant: null, also: null, hold: null, moving: null, stop_kind: "undeclared",
  stop_line: STOP_LINE, stop_now: STOP_FIRST, worked_out: true, ...fields,
});

function practiceGlance(state, held) {
  const tier = getTrustTier(state.trust?.level);
  const base = {
    trust: { tier: tier.level, label: tier.label, gloss: null, motors: null, line: `Practice trust level: ${tier.level}` },
    stop_line: "Software only (0 PL/SIL). This practice cell cannot stop a real robot.",
  };
  if (held) {
    return madeGlance({
      ...base, status: "hold", code: "practice_hold", short: "Practice HOLD",
      reason: "HOLD is on in this practice cell. No robot is connected.",
      action: chatAction("To go on practicing, use a new folder."),
    });
  }
  if (!state.initialized) {
    return madeGlance({
      ...base, status: "amber", code: "no_cell", short: "No cell set up",
      reason: "No cell is set up in this folder.",
      action: chatAction("Set up a cell here, or open the folder of your cell."),
    });
  }
  return madeGlance({
    ...base, status: "green", code: "practice", short: "Practice cell",
    reason: "This is a practice cell. No robot is connected, and nothing moves.",
    action: chatAction("Try a move. It is checked against this cell's bounds."),
  });
}

/** What this cell is doing now, from the last read of its gate and any HOLD pressed here. */
function cellGlance(state, rt, real) {
  const pressed = Boolean(rt.estop?.softwareHold);
  if (!real && !rt.holdFailed) return practiceGlance(state, pressed);
  const g = rt.gate || {};
  const last = g.glance || null;
  const live = g.live === true;
  const stop = last ? { stop_kind: last.stop_kind, stop_line: last.stop_line, stop_now: last.stop_now } : {};
  const at = g.readAt ? clockWords(g.readAt) : null;
  const lastTrust = last?.trust?.motors
    ? { ...last.trust, line: `When last read: ${last.trust.label}, motors ${last.trust.motors}.` }
    : { tier: null, label: "Trust level unknown", gloss: null, motors: null, line: TERMS_NOT_KNOWN };

  if (rt.holdFailed) {
    const stopNow = stop.stop_now || STOP_FIRST;
    return madeGlance({
      ...stop, status: "hold_failed", code: "hold_failed", short: "HOLD FAILED", reason: HOLD_NOT_CONFIRMED,
      action: { text: `${stopNow} Then press HOLD again.`, place: "robot", place_words: "At the arm", screen: null, command: null },
      trust: live && g.good && last ? last.trust : lastTrust,
    });
  }
  if (live && g.good) return last;
  if (live && !g.good) {
    // It answers, but not whether a HOLD is on: a HOLD it confirmed to this server still counts.
    return glanceOf(pressed ? { hold_latched: true } : {});
  }
  const none = glanceNoAnswer({ since: at });
  if (pressed || g.hold === true) {
    const since = g.hold === true ? at : clockWords(rt.estop?.heldAt);
    return madeGlance({
      ...stop, status: "hold", code: last?.status === "hold" ? last.code : "hold_latched", short: "No answer from the gate",
      reason: `HOLD is on${since ? `, as of ${since}` : ""}. The gate does not answer now.`,
      action: none.action, trust: lastTrust,
    });
  }
  return { ...none, ...stop, trust: lastTrust };
}

/**
 * The parts of a cell's state that only its gate can say: HOLD, motors, trust level, and the glance.
 * `base` is the state as this server has it. A practice cell keeps its own values.
 */
function gateOverlay(workspaceDir, base, rt = readRuntimeState(workspaceDir, STATE_DIR)) {
  const real = isRealCell(workspaceDir, rt);
  const g = rt.gate || {};
  const pressed = Boolean(rt.estop?.softwareHold);
  const failed = Boolean(rt.holdFailed);
  const estop = { ...base.estop, softwareHold: pressed, holdNotConfirmed: failed };
  if (real || failed) estop.softwareHold = !failed && (g.live && g.good ? g.hold === true : pressed || g.hold === true);
  if (estop.softwareHold && !pressed) estop.holdReason = g.glance?.hold?.given || g.glance?.hold?.words || "HOLD is on at the gate";
  if (!estop.softwareHold && !failed) estop.holdReason = null;

  const tier = real && g.tier ? getTrustTier(g.tier) : null;
  const trust = tier && tier.level !== base.trust?.level
    ? {
        ...base.trust, level: tier.level, levelNumber: tier.levelNumber, label: tier.label, motionAllowed: tier.motionAllowed,
        speedScale: tier.speedScale, forceScale: tier.forceScale, leaseExpiresAt: null,
      }
    : base.trust;
  const state = { ...base, estop, trust };
  const known = real && typeof g.armed === "boolean";
  return {
    estop,
    trust,
    armed: known ? g.armed : estop.softwareHold || failed ? false : Boolean(base.armed),
    mode: !real ? "sim" : g.live === true ? "live_bridge" : "no_answer",
    glance: cellGlance(state, rt, real),
    glanceCell: {
      kind: real || failed ? "real" : "practice",
      name: base.initialized || real ? base.cellName : null,
      read_at: real ? g.readAt || null : null,
    },
  };
}

const isCellState = (v) => Boolean(v && typeof v === "object" && typeof v.workspaceDir === "string" && v.estop && v.trust && v.envelope);

/**
 * Every reply that carries a cell's state leaves with the gate's answer in it. One tool call asks
 * the gate once; it asks again when the call itself sent the gate something after that read.
 */
async function withFreshGlance(result, startedAt) {
  const sc = result?.structuredContent;
  if (!sc || typeof sc !== "object") return result;
  for (const holder of [sc, sc.state]) {
    if (!isCellState(holder) || holder.glanceOfHeldCell) continue;
    const dir = path.resolve(holder.workspaceDir);
    if ((gateReads.get(dir) ?? -1) < startedAt || !hasRecentRead(dir)) await refreshGate(dir);
    Object.assign(holder, gateOverlay(dir, holder));
    if ("softwareHold" in holder) holder.softwareHold = holder.estop.softwareHold;
    if ("trustTier" in holder) holder.trustTier = holder.trust.level;
  }
  return result;
}

/** A HOLD is on here, or one was pressed here and the gate has not shown it: nothing starts. */
const holdBlocks = (state) => Boolean(state?.estop?.softwareHold || state?.estop?.holdNotConfirmed);

/** The one next step during a HOLD. A person at the robot releases it; no tool here can. */
function holdNextStep(state) {
  const g = state.glance || {};
  if (g.code === "practice_hold") {
    return "HOLD is on in this practice cell. No robot is connected. To go on practicing, use a new folder.";
  }
  if (state.estop?.holdNotConfirmed) return `${HOLD_NOT_CONFIRMED} ${stopNowOf(state)} Then press HOLD again.`;
  const reach = REACH_WORDS[g.stop_kind];
  return `HOLD is on. At the robot${reach ? `, ${reach}` : ""}, a person runs: robot-gate hold release --dir ${JSON.stringify(state.workspaceDir)}`;
}

/** The glance as the first lines of a reply. The AI reads the text, not the page. */
function glanceText(state) {
  const g = state.glance;
  const name = state.glanceCell?.name || null;
  if (g.status === "hold_failed") {
    return [`${HOLD_FAILED_MARK}  ${name ? `${name}: ` : ""}${g.reason}`, `  ${g.action.text}`, `  ${g.trust.line}`, `  ${g.stop_line}`].join("\n");
  }
  const lines = glanceLines(g, { name });
  if (state.glanceCell?.kind === "practice") {
    const mark = { green: "[OK] PRACTICE", amber: "[!] AMBER", hold: "[X] PRACTICE HOLD" }[g.status];
    lines[0] = `${mark}  ${name ? `${name}: ` : ""}${g.reason}`;
  }
  return lines.join("\n");
}

/** The gate on this computer serves another folder than the open one: say so, by name. */
function otherCellLine(state) {
  const other = state.bridge?.reachable && state.bridge.matchesWorkspace === false ? state.bridge.liveCellDir : null;
  return other ? `The gate on this computer serves another cell: ${other}. This status is not about that robot.` : null;
}

/** A cell whose signed limits cannot be read has no limits to check against: the answer is DENY. */
function refuseUnreadableBounds(proposal, state) {
  if (!state.boundsProblem) return proposal;
  const denyCodes = Array.from(new Set(["BOUNDS_UNREADABLE", ...proposal.denyCodes]));
  const stages = proposal.stages.map((st) => (st.id === "limits" ? { ...st, passed: false, status: "FAIL", code: "BOUNDS_UNREADABLE", detail: state.boundsProblem } : st));
  return { ...proposal, approved: false, denyCodes, stages, receiptPreview: { ...(proposal.receiptPreview || {}), verdict: "DENY", denyCodes } };
}

function resolveBridgeArmed(probeResult, softwareHold) {
  if (!probeResult?.bridgeReachable) return undefined;
  let armed;
  if (typeof probeResult.bobStatus?.armed === "boolean") armed = probeResult.bobStatus.armed;
  else if (typeof probeResult.health?.armed === "boolean") armed = probeResult.health.armed;
  else if (typeof probeResult.health?.mode === "string") armed = probeResult.health.mode.trim().toLowerCase() === "armed";
  if (armed === undefined) return undefined;
  return softwareHold ? false : armed;
}

function buildNextBridgePatch(baseState, probeResult, liveCellDir, overheadHealth = null, lidarHealth = null) {
  const cachedLidar = lidarHealth ? normalizeIphoneParticipant(lidarHealth) : null;
  return {
    cellUrl: baseState.cellUrl,
    gatewayUrl: baseState.gatewayUrl,
    reachable: probeResult.bridgeReachable,
    latencyMs: probeResult.bridgeLatencyMs,
    version: probeResult.health?.version ?? probeResult.health?.robot_gate_version ?? null,
    gatewayReachable: probeResult.gatewayReachable,
    gatewayLatencyMs: probeResult.gatewayLatencyMs,
    gatewayEndpoint: probeResult.gatewayEndpoint ?? null,
    gatewayService: probeResult.gatewayService ?? null,
    gatewayVersion: probeResult.gatewayVersion ?? null,
    gatewayAttestationKid: probeResult.gatewayAttestationKid ?? null,
    gatewayBearerTier: probeResult.gatewayBearerTier ?? null,
    spocStatus: probeResult.spocStatus ?? null,
    activeEmbodiment: probeResult.activeEmbodiment ?? null,
    liveCellDir,
    cameraConnected: Boolean(probeResult.cameraStatus?.connected ?? probeResult.health?.camera_connected ?? false),
    cameraDevice: probeResult.cameraStatus?.device ?? probeResult.cameraStatus?.video_device ?? probeResult.health?.camera_device ?? null,
    ...(overheadHealth !== null
      ? {
          overheadCameraConnected: Boolean(overheadHealth?.ok),
          overheadCameraDevice: overheadHealth?.ok
            ? overheadHealth.mxid
              ? `OAK-D Lite (${String(overheadHealth.mxid).slice(-4)})`
              : overheadHealth.device || "Overhead Camera (:8787)"
            : null,
          overheadHasDepth: Boolean(overheadHealth?.ok && (overheadHealth.mxid || overheadHealth.depth_valid_pct !== undefined)),
        }
      : {}),
    ...(cachedLidar
      ? {
          sideCameraConnected: cachedLidar.connected,
          sideHasLidar: cachedLidar.hasLidar,
          lidarHealth: cachedLidar,
        }
      : {}),
  };
}

function enrichCellState(
  workspaceDir,
  baseState,
  { probeResult = null, liveServos = null, localDev = null, overheadHealth = null, lidarHealth = null, liveCellDir = undefined, autoBoundLiveCell = false, resolvedFrom = null } = {},
) {
  const runtime = readRuntimeState(workspaceDir, STATE_DIR);
  const fromGate = gateOverlay(workspaceDir, { ...baseState, armed: runtime.armed }, runtime);
  baseState = { ...baseState, estop: fromGate.estop, trust: fromGate.trust };
  const bridgeReachable = probeResult ? Boolean(probeResult.bridgeReachable) : Boolean(runtime.bridge?.reachable ?? baseState.hardware?.bridgeReachable);
  const gatewayReachable = probeResult ? Boolean(probeResult.gatewayReachable) : Boolean(runtime.bridge?.gatewayReachable ?? baseState.hardware?.gatewayReachable);
  const resolvedLiveCellDir = liveCellDir !== undefined ? liveCellDir : probeResult ? resolveLiveCellDir(probeResult) : runtime.bridge?.liveCellDir ?? null;
  const bridgeMatchesWorkspace = !resolvedLiveCellDir || path.resolve(resolvedLiveCellDir) === path.resolve(workspaceDir);
  const activeBridgeForCell = bridgeReachable && bridgeMatchesWorkspace;

  let gripperPct = Number.isFinite(Number(runtime.gripperPct)) ? clampPct(runtime.gripperPct, 50) : 50;
  if (activeBridgeForCell && probeResult?.bridgeReachable && Number.isFinite(Number(probeResult.bobStatus?.gripper_pct))) {
    gripperPct = clampPct(probeResult.bobStatus.gripper_pct, gripperPct);
  }

  const gatewayHints = readGatewayConfigHints(workspaceDir);
  const pickBridge = (k, fallback = null) => probeResult?.[k] ?? runtime.bridge?.[k] ?? fallback;
  const bridge = {
    cellUrl: baseState.cellUrl,
    gatewayUrl: baseState.gatewayUrl,
    reachable: bridgeReachable,
    matchesWorkspace: bridgeMatchesWorkspace,
    latencyMs: probeResult ? probeResult.bridgeLatencyMs : runtime.bridge?.latencyMs ?? null,
    version: probeResult?.health?.version ?? probeResult?.health?.robot_gate_version ?? runtime.bridge?.version ?? null,
    gatewayReachable,
    gatewayLatencyMs: probeResult ? probeResult.gatewayLatencyMs : runtime.bridge?.gatewayLatencyMs ?? null,
    gatewayEndpoint: pickBridge("gatewayEndpoint"),
    gatewayService: pickBridge("gatewayService"),
    gatewayVersion: pickBridge("gatewayVersion"),
    gatewayAttestationKid: pickBridge("gatewayAttestationKid", gatewayHints.attestationKid ?? null),
    gatewayBearerTier: pickBridge("gatewayBearerTier"),
    spocStatus: pickBridge("spocStatus", gatewayHints.spocStatus ?? null),
    activeEmbodiment: pickBridge("activeEmbodiment"),
    liveCellDir: resolvedLiveCellDir,
    cameraConnected: Boolean(probeResult ? probeResult.cameraStatus?.connected ?? probeResult.health?.camera_connected ?? false : runtime.bridge?.cameraConnected ?? false),
    cameraDevice: probeResult?.cameraStatus?.device ?? probeResult?.cameraStatus?.video_device ?? probeResult?.health?.camera_device ?? runtime.bridge?.cameraDevice ?? null,
  };

  const gatewayInfo = {
    url: baseState.gatewayUrl,
    reachable: gatewayReachable,
    optIn: true,
    passive: true,
    status: gatewayReachable ? "active" : "opt_in_offline",
    latencyMs: bridge.gatewayLatencyMs,
    endpoint: bridge.gatewayEndpoint,
    service: bridge.gatewayService,
    version: bridge.gatewayVersion,
    attestationKid: bridge.gatewayAttestationKid,
    bearerTier: bridge.gatewayBearerTier,
    spocStatus: bridge.spocStatus,
    spocLease: gatewayHints.spocLease || null,
  };

  const workbenchContext = readWorkbenchContext(workspaceDir);
  const cameraCalibration = readCameraCalibration(workspaceDir);
  const gateReceiptStages = readGateReceiptSummary(workspaceDir);
  const ossStack = readOssStackStatus(workspaceDir, { gatewayReachable });

  const liveJoints =
    activeBridgeForCell && liveServos?.ok && Array.isArray(liveServos.joints) && liveServos.joints.length > 0
      ? liveServos.joints
      : activeBridgeForCell && Array.isArray(runtime.liveJoints) && runtime.liveJoints.length > 0
        ? runtime.liveJoints
        : null;

  const joints = mergeJointsWithLiveAndGripper(baseState.joints, {
    liveJoints,
    poseJointsDeg: runtime.poseJointsDeg || null,
    gripperPct,
  });

  const servoTelemetry = summarizeServoTelemetry(joints, {
    raw: liveServos?.raw || probeResult?.bobStatus || null,
    connected: Boolean(activeBridgeForCell && liveJoints),
    gripperPct,
    source: activeBridgeForCell && liveJoints ? "live_servos" : "sim",
  });

  const kinSpec = getPresetKinematics(baseState.preset);
  const armLinks3D = computeArmLinks3D(baseState.preset, joints, { gripperPct });
  const mount = deriveMountGeometry(baseState.workspace, baseState.keepOuts, workbenchContext?.mount || null);
  const kinematics = {
    presetId: kinSpec.presetId,
    armLinks3D,
    mount,
    jointLimitsDeg: armLinks3D.jointLimitsDeg,
    jointHeadroom: armLinks3D.jointHeadroom,
    allWithinSafeLimits: armLinks3D.allWithinSafeLimits,
    minJointHeadroomDeg: armLinks3D.minJointHeadroomDeg,
    toolPitchDeg: armLinks3D.toolPitchDeg,
    toolYawDeg: armLinks3D.toolYawDeg,
    toolRollDeg: armLinks3D.toolRollDeg,
    gripperPct: armLinks3D.gripperPct,
    presetGeometry: { d1: kinSpec.d1, L1: kinSpec.L1, L2: kinSpec.L2, L3: kinSpec.L3, maxReachM: kinSpec.maxReachM, convention: kinSpec.convention, isArmPreset: kinSpec.isArmPreset },
  };

  const serialPorts = localDev ? localDev.serialPorts : Array.isArray(baseState.hardware?.serialPorts) ? baseState.hardware.serialPorts : [];
  const cameras = localDev ? localDev.cameras : Array.isArray(baseState.hardware?.cameras) ? baseState.hardware.cameras : [];

  const cellBaseUrl = String(baseState.cellUrl || "http://127.0.0.1:8785").replace(/\/+$/, "");
  const depthBaseUrl = String(process.env.GRAFT_DEPTH_URL || DEFAULT_DEPTH_URL).replace(/\/+$/, "");
  const wristConnected = Boolean(bridge.cameraConnected);
  const overheadConnected = Boolean(overheadHealth ? overheadHealth.ok : runtime.bridge?.overheadCameraConnected ?? false);
  const overheadDevice = overheadHealth?.ok
    ? overheadHealth.mxid
      ? `OAK-D Lite (${String(overheadHealth.mxid).slice(-4)})`
      : overheadHealth.device || "Overhead Camera (:8787)"
    : runtime.bridge?.overheadCameraDevice ?? null;
  const overheadHasDepth = Boolean(overheadConnected && (overheadHealth ? Boolean(overheadHealth.mxid || overheadHealth.depth_valid_pct !== undefined) : Boolean(runtime.bridge?.overheadHasDepth)));

  const effectiveLidarSource = lidarHealth || runtime.bridge?.lidarHealth || null;
  const iphoneParticipant = normalizeIphoneParticipant(effectiveLidarSource, {
    fallbackConnected: Boolean(runtime.bridge?.sideCameraConnected),
    fallbackHasLidar: Boolean(runtime.bridge?.sideHasLidar),
  });

  const camerasStatus = {
    wrist: {
      id: "wrist",
      label: "Wrist Camera (:8785)",
      url: `${cellBaseUrl}/v1/camera/frame.jpg`,
      connected: wristConnected,
      device: bridge.cameraDevice || null,
      source: wristConnected ? "robot-gate" : null,
    },
    overhead: {
      id: "overhead",
      label: "Overhead / Depth Camera (:8787)",
      url: `${depthBaseUrl}/frame.jpg`,
      connected: overheadConnected,
      device: overheadDevice,
      hasDepth: overheadHasDepth,
      source: overheadConnected ? (overheadHasDepth ? "oakd-depth" : "overhead-http") : null,
    },
    side: {
      id: "side",
      schema: iphoneParticipant.schema,
      label: iphoneParticipant.deviceName || "iPhone LiDAR Side Cam (:8788)",
      url: iphoneParticipant.frameUrl,
      depthVisUrl: iphoneParticipant.depthVisUrl,
      active: iphoneParticipant.active,
      connected: iphoneParticipant.connected,
      hasLidar: iphoneParticipant.hasLidar,
      mode: iphoneParticipant.mode,
      sourceTag: iphoneParticipant.sourceTag,
      fps: iphoneParticipant.fps,
      snapshot: iphoneParticipant.snapshot,
      ageMs: iphoneParticipant.ageMs,
      centerDepthMm: iphoneParticipant.centerDepthMm,
      standMovedMm: iphoneParticipant.standMovedMm,
      standStable: iphoneParticipant.standStable,
      rgbSize: iphoneParticipant.rgbSize,
      depthSize: iphoneParticipant.depthSize,
      cameraPose4x4: iphoneParticipant.cameraPose4x4,
      source: iphoneParticipant.connected ? (iphoneParticipant.hasLidar ? "iphone-lidar" : "iphone-rgb") : null,
    },
    localDevices: cameras,
    anyConnected: Boolean(wristConnected || overheadConnected || iphoneParticipant.connected || cameras.length > 0),
  };

  let bridgeService = null;
  try {
    const unitDir = path.join(os.homedir(), ".config", "systemd", "user");
    if (fs.existsSync(unitDir)) {
      const unit = fs.readdirSync(unitDir).filter((f) => /robot[-_]?gate.*\.service$/i.test(f)).sort()[0];
      if (unit) {
        bridgeService = {
          manager: "systemd-user",
          unit,
          unitPath: path.join(unitDir, unit),
          restartCmd: `systemctl --user restart ${unit}`,
          statusCmd: `systemctl --user status ${unit} --no-pager`,
          portInUseHint: `Port already owned by ${unit}. Restart with: systemctl --user restart ${unit}`,
        };
      }
    }
  } catch {
    bridgeService = null;
  }

  const rawWatchSpace = readWatchSpaceState(workspaceDir, baseState.preset);
  const activeParticipants = Array.from(
    new Set([
      ...(Array.isArray(rawWatchSpace.activeParticipants) ? rawWatchSpace.activeParticipants : []),
      ...(overheadConnected ? ["[OAK-D]"] : []),
      ...(iphoneParticipant.connected && iphoneParticipant.sourceTag ? [iphoneParticipant.sourceTag] : []),
    ]),
  );
  const watchSpace = {
    ...rawWatchSpace,
    iphoneParticipant,
    activeParticipants,
  };
  const cellMemory = getCellMemorySummary(workspaceDir);
  const autonomyLease = readAutonomyLeaseSummary(workspaceDir, {
    softwareHoldOverride: holdBlocks(baseState),
  });
  const sceneDocForRig = readSceneMarks(workspaceDir);
  const sensorRig = resolveSensorRig3D({
    sensorRig: workbenchContext?.sensorRig || null,
    sceneMarks: sceneDocForRig?.marks || [],
    iphoneParticipant,
    cameras: camerasStatus,
    cellState: { ...baseState, workbenchContext },
  });

  const roboticsEcosystem = detectRoboticsEcosystem(workspaceDir);

  return {
    ...baseState,
    mode: fromGate.mode,
    armed: fromGate.armed,
    glance: fromGate.glance,
    glanceCell: fromGate.glanceCell,
    gripperPct,
    namedPoses: BOB_NAMED_POSES,
    mount,
    cameraPrefs: workbenchContext?.cameraPrefs && typeof workbenchContext.cameraPrefs === "object" ? workbenchContext.cameraPrefs : {},
    sensorRig,
    worldModelSweep: roboticsEcosystem.worldModelSweep,
    bridgeService,
    watchSpace,
    cellMemory,
    autonomyLease,
    kinematics,
    roboticsEcosystem,
    cameras: camerasStatus,
    iphoneParticipant,
    servoTelemetry,
    bridge,
    gatewayInfo,
    ossStack,
    workbenchContext,
    cameraCalibration,
    gateReceiptStages,
    liveCellDir: resolvedLiveCellDir,
    autoBoundLiveCell: Boolean(autoBoundLiveCell),
    hardware: { ...baseState.hardware, serialPorts, cameras, bridgeReachable, gatewayReachable },
    joints,
    robotVisual: getRobotVisual(baseState.preset),
    integratorCatalog: buildIntegratorSummary(workspaceDir),
    cellProfile: buildCellProfileSummary(workspaceDir, {
      resolvedFrom: autoBoundLiveCell ? "live_bridge" : resolvedFrom,
      liveCellDir: resolvedLiveCellDir,
    }),
  };
}

async function loadEnrichedCellState(
  workspaceDir,
  { probeLive = false, readServos = false, allowAutoBind = false, resolvedFrom = null, hasExplicitWorkspace = false } = {},
) {
  let effectiveDir = workspaceDir;
  let effectiveResolvedFrom = resolvedFrom;
  let baseState = loadCellState(effectiveDir, STATE_DIR);
  const localDev = scanLocalDevDevices();
  if (!probeLive) return enrichCellState(effectiveDir, baseState, { localDev, resolvedFrom: effectiveResolvedFrom });

  let bridge = createBridgeForState(effectiveDir, baseState);
  const [probeResult, overheadHealth, lidarHealth] = await Promise.all([
    bridge.probe(),
    depthClientFromEnv().health().catch(() => ({ ok: false })),
    lidarClientFromEnv().health().catch(() => ({ ok: false, connected: false })),
  ]);
  const liveCellDir = resolveLiveCellDir(probeResult);

  let autoBoundLiveCell = false;
  if (canAutoBindToLiveCell(effectiveDir, baseState, liveCellDir, allowAutoBind, { hasExplicitWorkspace })) {
    effectiveDir = setActiveWorkspaceDir(liveCellDir, { connected: true });
    baseState = loadCellState(effectiveDir, STATE_DIR);
    bridge = createBridgeForState(effectiveDir, baseState);
    autoBoundLiveCell = true;
    effectiveResolvedFrom = "live_bridge";
  }

  const bridgeMatchesEffectiveDir = !liveCellDir || path.resolve(liveCellDir) === path.resolve(effectiveDir);
  if (probeResult.bridgeReachable && bridgeMatchesEffectiveDir && hasCellCharterOnDisk(effectiveDir)) {
    recordCellActivity(effectiveDir, {
      cellName: baseState.cellName,
      preset: baseState.preset,
      connected: true,
    });
  } else if (hasCellCharterOnDisk(effectiveDir)) {
    recordCellActivity(effectiveDir, {
      cellName: baseState.cellName,
      preset: baseState.preset,
      connected: false,
    });
  }
  await recordGateRead(effectiveDir, bridge, probeResult.gate, probeResult.bridgeReachable && bridgeMatchesEffectiveDir);
  const liveServos = probeResult.bridgeReachable && bridgeMatchesEffectiveDir && readServos ? await bridge.readLiveServos() : null;

  const rt = readRuntimeState(effectiveDir, STATE_DIR);
  const patch = {
    bridge: buildNextBridgePatch(baseState, probeResult, liveCellDir, overheadHealth, lidarHealth),
    hardware: {
      ...(rt.hardware || baseState.hardware),
      serialPorts: localDev.serialPorts,
      cameras: localDev.cameras,
      bridgeReachable: probeResult.bridgeReachable,
      gatewayReachable: probeResult.gatewayReachable,
      probedAt: probeResult.probedAt,
    },
  };

  if (bridgeMatchesEffectiveDir && liveServos?.ok && Array.isArray(liveServos.joints) && liveServos.joints.length > 0) {
    patch.liveJoints = liveServos.joints;
    if (liveServos.gripperPositionPct !== null && liveServos.gripperPositionPct !== undefined) {
      patch.gripperPct = clampPct(liveServos.gripperPositionPct, rt.gripperPct ?? 50);
    }
  } else if (!probeResult.bridgeReachable || !bridgeMatchesEffectiveDir) {
    patch.liveJoints = null;
  }

  if (bridgeMatchesEffectiveDir && probeResult.bridgeReachable) {
    const probedArmed = resolveBridgeArmed(probeResult, readRuntimeState(effectiveDir, STATE_DIR).estop?.softwareHold);
    if (probedArmed !== undefined) patch.armed = probedArmed;
    if (Number.isFinite(Number(probeResult.bobStatus?.gripper_pct))) {
      patch.gripperPct = clampPct(probeResult.bobStatus.gripper_pct, rt.gripperPct ?? 50);
    }
  }

  patchRuntimeState(effectiveDir, STATE_DIR, patch);
  return enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR), {
    probeResult,
    liveServos,
    localDev,
    overheadHealth,
    lidarHealth,
    liveCellDir,
    autoBoundLiveCell,
    resolvedFrom: effectiveResolvedFrom,
  });
}

function formatIphoneBrief(ip) {
  if (!ip?.connected) return "offline";
  const depthPart = ip.hasLidar && ip.centerDepthMm !== null ? ` center=${ip.centerDepthMm}mm` : "";
  const driftPart = ip.standMovedMm ? ` drift=${ip.standMovedMm}mm${ip.standStable === false ? " UNSTABLE" : ""}` : "";
  return `${ip.sourceTag || "[iPHONE]"} LIVE ${ip.fps}fps${depthPart}${driftPart}`;
}

function formatServoBrief(st) {
  if (!st?.connected) return "sim";
  const loadPart = st.maxLoadJoint ? `maxLoad=${st.maxLoadPct}% (${st.maxLoadJoint})` : `maxLoad=${st.maxLoadPct}%`;
  const crPart = st.contactResistanceDetected
    ? ` [CONTACT RESISTANCE 0 PL/SIL: ${st.contactResistanceJoints.join(",") || "gripper"}]`
    : "";
  return `${st.onlineCount}/${st.totalCount} online ${loadPart}${crPart}`;
}

const axisText = (box) => ["x", "y", "z"].map((n, i) => `${n} ${box.min_m[i]} to ${box.max_m[i]}`).join(", ");

/** The cell in words: the glance, then only what a person or an AI needs next. The rest is data. */
function formatStateSummary(state, { compact = false } = {}) {
  const lines = [glanceText(state)];
  const other = otherCellLine(state);
  if (other) lines.push(other);
  if (state.boundsProblem) lines.push(state.boundsProblem);
  if (state.initialized && !state.charter.signed) lines.push("The signature of ROBOT.md or envelope.json does not check out. Moves are refused until the cell is signed again.");
  if (!compact && state.initialized && !state.boundsProblem) {
    lines.push(
      `Signed bounds, in metres: ${axisText(state.envelope.workspace)}. Keep out of: ${state.envelope.keepOuts.map((k) => k.id).join(", ") || "none declared"}. At most ${state.limits.maxVelocityMps} m/s and ${state.limits.maxForceN} N.`,
    );
  }
  if (!compact) lines.push(`Cell folder: ${state.workspaceDir}`);
  return lines.join("\n");
}

function buildDenyRemediation(proposal, state) {
  const tips = [];
  const ws = state.envelope.workspace;
  const hitSeg = (proposal.segments || []).find((s) => s.hitBox || s.collidingLink);
  if (proposal.denyCodes.includes("KEEPOUT_VIOLATION")) {
    const pfx = proposal.collidingLink && proposal.collidingLink !== "TCP" ? `${proposal.collisionType || "LINK_COLLISION"} on ${proposal.collidingLink}: ` : "";
    if (hitSeg?.hitBox?.safeZLiftM !== null && hitSeg?.hitBox?.safeZLiftM !== undefined) {
      tips.push(`${pfx}Raise Z to >= ${hitSeg.hitBox.safeZLiftM} m to clear '${hitSeg.hitBox.id}' by 50 mm, or route around it.`);
    } else if (hitSeg?.hitBox) {
      tips.push(`${pfx}Route outside keep-out '${hitSeg.hitBox.id}'.`);
    } else {
      tips.push(`${pfx}Route clear of all keep-out zones.`);
    }
  }
  if (proposal.denyCodes.includes("WORKSPACE_VIOLATION")) {
    tips.push(`Stay inside workspace X [${ws.min_m[0]}..${ws.max_m[0]}], Y [${ws.min_m[1]}..${ws.max_m[1]}], Z [${ws.min_m[2]}..${ws.max_m[2]}] m.`);
  }
  if (proposal.denyCodes.includes("VELOCITY_LIMIT_EXCEEDED") || proposal.denyCodes.includes("FORCE_LIMIT_EXCEEDED")) {
    tips.push(`Stay within signed limits (<=${state.limits.maxVelocityMps} m/s, <=${state.limits.maxForceN} N).`);
  }
  if (proposal.denyCodes.includes("ERR_INVALID_SIGNATURE")) tips.push("Check the change to ROBOT.md. Then sign it: `robot-gate sign`.");
  if (proposal.denyCodes.includes("JOINT_LIMIT_VIOLATION")) tips.push("Keep the joint angles inside the arm's joint limits.");
  if (proposal.denyCodes.includes("SOFTWARE_ESTOP_LATCHED")) tips.push(holdNextStep(state));
  return tips.join(" ");
}

function formatProposalSummary(proposal, state) {
  const real = state.glanceCell.kind === "real";
  const lines = [glanceText(state)];
  const other = otherCellLine(state);
  if (other) lines.push(other);
  if (state.mode === "no_answer") {
    return [...lines, `${proposal.goal}: not checked by the gate. ${NO_ANSWER_NOTHING_MOVED}`, `Plan hash: ${proposal.planHash}`].join("\n");
  }
  lines.push(
    proposal.approved
      ? `Check against this cell's bounds: ALLOW. ${proposal.goal}. Smallest gap: ${proposal.minMarginMm} mm. Nothing moved.`
      : `Check against this cell's bounds: DENY. ${proposal.goal}. Nothing moved.`,
  );
  if (!proposal.approved) {
    for (const st of proposal.stages.filter((x) => !x.passed)) lines.push(`  ${st.name}: ${st.detail}`);
    if (holdBlocks(state) && real) lines.push(`  The gate: ${state.glance.reason}`);
    const fix = buildDenyRemediation(proposal, state);
    if (fix) lines.push(`Next: ${fix}`);
  } else if (!real) {
    lines.push(`${SIMULATION_ONLY} execute_verified_motion runs this as a simulation too.`);
  } else if (!state.armed || state.trust.level === "L0_OBSERVE") {
    lines.push(`The gate takes no moves now. ${glanceNextLine(state.glance)}`);
  } else {
    lines.push("Next: ask the person. If they agree, call execute_verified_motion. The gate checks the move again, and a card waits on the phone for 30 seconds.");
  }
  lines.push(`Plan hash: ${proposal.planHash}`);
  return lines.join("\n");
}

/* -------------------------------------------------------------------------- */
/*  UI Resource Loader with Graceful Fallback                                 */
/* -------------------------------------------------------------------------- */

const UI_RESOURCES = Object.freeze({
  "ui://graft-robotics/workbench.html": {
    filename: "workbench.html",
    name: "Graft Robotics Workbench",
    description: "Interactive swept-path cockpit, bounds editor, signed charter viewer (pqc-hybrid-v1), receipt ledger, Watch Space, and bench toolkit.",
    mimeType: MCP_APP_MIME,
  },
  "ui://graft-robotics/motion-approval.html": {
    filename: "motion-approval.html",
    name: "Graft Motion Approval Card",
    description: "Inline card showing 5-stage swept-path verdict and human-in-the-loop motion confirmation.",
    mimeType: MCP_APP_MIME,
  },
  "ui://graft-robotics/cell-scaffolder.html": {
    filename: "cell-scaffolder.html",
    name: "Graft Cell Scaffolder Card",
    description: "Inline card for choosing a robot preset and scaffolding an L0_OBSERVE cell signed with ML-DSA-65 and Ed25519.",
    mimeType: MCP_APP_MIME,
  },
  "ui://graft-robotics/demo-stage.html": {
    filename: "demo-stage.html",
    name: "DuckOps Multi-Robot Demo Stage",
    description: "Focused multi-robot datacenter/factory demo card (Pollen MicroDuck + primary arm + Envelope 0.3 ZoneLease + Ticket-1 SensorFabric) interoperable with OpenAI, Anthropic, and Antigravity.",
    mimeType: MCP_APP_MIME,
  },
});

function buildFallbackHtml(title, uri, filename) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><title>${title}</title><style>body{margin:0;font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;padding:20px}.card{max-width:680px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;padding:20px}h1{font-size:18px;margin:0 0 8px}p{font-size:13px;color:#94a3b8;line-height:1.5}code{background:#0f172a;padding:2px 6px;border-radius:4px;color:#38bdf8}.warn{margin-top:12px;padding:10px 12px;border-radius:8px;background:#451a03;border:1px solid #b45309;color:#fde68a;font-size:12px}</style></head><body><div class="card"><h1>${title}</h1><p>MCP App resource <code>${uri}</code> served by <code>${SERVER_NAME} v${SERVER_VERSION}</code>. Asset <code>ui/${filename}</code> missing; inspect via <code>get_cell_status</code>.</p><div class="warn">${SAFETY_NOTICE}</div></div></body></html>\n`;
}

function readUiHtml(uri) {
  const meta = UI_RESOURCES[uri];
  if (!meta) return null;
  try {
    return fs.readFileSync(path.join(UI_DIR, meta.filename), "utf8");
  } catch {
    return buildFallbackHtml(meta.name, uri, meta.filename);
  }
}

/* -------------------------------------------------------------------------- */
/*  MCP Tool Definitions (EXACTLY 16 Model-Callable + 22 App-Only = 38 Tools) */
/* -------------------------------------------------------------------------- */

const APP_ONLY_META = Object.freeze({ ui: { visibility: ["app"] } });
const WORKBENCH_APP_ONLY_META = Object.freeze({
  ui: { resourceUri: "ui://graft-robotics/workbench.html", visibility: ["app"] },
  "ui/resourceUri": "ui://graft-robotics/workbench.html",
});
const DEMO_STAGE_APP_ONLY_META = Object.freeze({
  ui: { resourceUri: "ui://graft-robotics/demo-stage.html", visibility: ["app"] },
  "ui/resourceUri": "ui://graft-robotics/demo-stage.html",
});
const MODEL_AND_APP_META = Object.freeze({ ui: { visibility: ["model", "app"] } });
const uiMeta = (uri, extra = {}) => ({
  ui: { resourceUri: uri, visibility: ["model", "app"] },
  "ui/resourceUri": uri,
  "openai/outputTemplate": uri,
  "openai/widgetAccessible": true,
  ...extra,
});
const WS_PROP = { type: "string", description: "Optional robot cell workspace directory." };
const XYZ_PROP = { type: "array", items: { type: "number" }, minItems: 3, maxItems: 3 };
const PRESET_ENUM = [
  "demo-arm", "so-arm101", "ur5e", "ur10e", "fairino-fr5", "xarm6",
  "franka-fr3", "kinova-gen3", "fanuc-crx10", "kuka-iiwa14", "abb-gofa", "doosan-m1013", "aloha-bimanual",
  "asimov-1", "microduck", "bittle-x", "unitree-go2", "unitree-g1", "boston-spot", "turtlebot4", "clearpath-husky",
  "cnc-haas-vf2", "cnc-tormach-1100mx", "cnc-grbl-mill", "cnc-fanuc-robodrill",
  "ag-isobus-tractor", "ag-orchard-rover", "ag-greenhouse-gantry",
];

const TOOL_DEFINITIONS = [
  /* --- 16 Model-Callable Tools --- */
  {
    name: "open_workbench",
    description: "Open the Graft Robotics Workbench page: the cell's status, HOLD, a move preview, the Signed Bounds, ROBOT.md, records and the bench. Works on a real cell and on a practice cell.",
    inputSchema: {
      type: "object",
      properties: {
        tab: { type: "string", enum: ["cell", "bounds", "charter", "receipts", "bench", "demo"], description: "Initial tab to focus." },
        openTrust: { type: "string", description: "Optional Trust Ladder target hint (e.g. 'L1_ATOMIC')." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
    _meta: uiMeta("ui://graft-robotics/workbench.html", {
      "com.google.antigravity/ui": {
        entrypoints: [
          { type: "global", title: "Graft Robotics Workbench" },
          { type: "aux_pane", title: "Graft Robotics Workbench" },
        ],
      },
    }),
  },
  {
    name: "open_demo_stage",
    description: "Only when the person asks for the DuckOps demo: open a simulated multi-robot demo card. It is not about the person's own cell and never moves a robot (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        envPreset: { type: "string", enum: [...DEMO_ENV_PRESETS], description: "Floor environment preset." },
        armProfile: { type: "string", enum: [...DEMO_ARM_PROFILES], description: "Primary manipulator preset." },
        setup: { type: "string", enum: [...DEMO_SETUPS], description: "Verification setup to compare." },
        ticketSpec: { type: "string", enum: [...DEMO_TICKET_SPECS], description: "Ticket verification rule set." },
        faultMode: { type: "string", enum: [...DEMO_FAULT_MODES], description: "Injected judge fault mode." },
        perturbationTier: { type: "string", enum: [...DEMO_TIERS], description: "Camera perturbation tier (T0-T4)." },
        provider: { type: "string", enum: [...DEMO_PROVIDERS], description: "Sponsor planner backend (auto, anthropic, openai, ollama, deterministic)." },
        seed: { type: "number", description: "Scenario seed (default 17)." },
        incidentPrompt: { type: "string", description: "Plain-English incident ticket prompt." },
        autoRun: { type: "boolean", description: "Run the episode immediately when opening the card." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
    _meta: uiMeta("ui://graft-robotics/demo-stage.html", {
      "com.google.antigravity/ui": {
        entrypoints: [
          { type: "aux_pane", title: "DuckOps Demo Stage" },
        ],
      },
    }),
  },
  {
    name: "propose_motion",
    description: "Check a move against the cell's Signed Bounds and show the Motion Approval card. Accepts pose, target_mark+action, relative_m, joints_deg/joint_deltas_deg, gripper_pct, target_m, steps, or demoMove. Moves nothing and asks nobody. Call it before execute_verified_motion.",
    inputSchema: {
      type: "object",
      properties: {
        goal: { type: "string", description: "Short human-readable motion goal." },
        pose: { type: "string", enum: ["home", "ready", "inspect_mat", "retract"], description: "Named pose shorthand." },
        target_mark: { type: "string", description: "Scene mark label/id; builds hover/pick/place/inspect waypoints." },
        action: { type: "string", enum: ["hover", "pick", "place", "inspect"], default: "hover" },
        approach_m: { type: "number", default: 0.06, description: "Hover clearance above target_mark in metres." },
        relative_m: { ...XYZ_PROP, description: "Relative TCP nudge [dx, dy, dz] in metres." },
        joints_deg: { type: "object", description: "Absolute target joint angles in degrees." },
        joint_deltas_deg: { type: "object", description: "Relative joint angle deltas in degrees." },
        gripper_pct: { type: "number", minimum: 0, maximum: 100, description: "Gripper jaw opening % (0=closed, 100=open)." },
        target_m: { ...XYZ_PROP, description: "Target TCP [x, y, z] in metres." },
        velocity_mps: { type: "number", default: 0.15 },
        force_n: { type: "number", default: 5.0 },
        label: { type: "string" },
        demoMove: { type: "string", enum: ["safe_approach", "over_tray", "tray_collision", "workspace_breach", "home"] },
        steps: {
          type: "array",
          minItems: 1,
          description: "Ordered Cartesian waypoints checked continuously from current TCP.",
          items: {
            type: "object",
            required: ["target_m"],
            properties: {
              label: { type: "string" },
              tool: { type: "string", default: "arm.move_bounded" },
              target_m: XYZ_PROP,
              velocity_mps: { type: "number", default: 0.15 },
              force_n: { type: "number", default: 5.0 },
              gripper_open: { type: "boolean" },
              gripper_close: { type: "boolean" },
              gripper_pct: { type: "number" },
              joints_deg: { type: "object" },
            },
          },
        },
        cascadeProvenance: { type: "object", description: "Optional Latency Cascade provenance metadata (tierUsed, latencyMs, confidence, packId, packSha256, adapterId, adapterSha256, backend, model)." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
    _meta: uiMeta("ui://graft-robotics/motion-approval.html"),
  },
  {
    name: "execute_verified_motion",
    description: "Run a move that propose_motion allowed, by its exact planHash. On a real cell the gate checks the move and a card waits on the person's phone for 30 seconds: tell the person at once, then call this again with the same planHash to read the result. A plan with more than one waypoint is one card for each. Say 'moved' only when approval.state is 'moved'. On a practice cell it is a simulation, and needs humanConfirmed and estopVerified from the person. An `authorization` (signed RCAN AUTHORIZE) is only passed on; this tool never makes or changes one.",
    inputSchema: {
      type: "object",
      required: ["planHash"],
      properties: {
        planHash: { type: "string", description: "Exact SHA-256 planHash from propose_motion." },
        humanConfirmed: { type: "boolean", description: "Only for a practice cell or an older gate: true when the person said yes to this move in this chat." },
        estopVerified: { type: "boolean", description: "Only for a practice cell or an older gate: true when the person said that the robot's stop (a hardwired ISO 13850 E-stop, where there is one) was tested and is within reach." },
        authorization: {
          type: "object",
          description: "Signed RCAN AUTHORIZE (message type 45) from the approver's phone, forwarded to robot-gate unchanged. robot-gate verifies it; the Workbench never makes one.",
        },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
  },
  {
    name: "scaffold_robot_cell",
    description: "Set up a robot cell. Without writeNow it shows the setup card with the limits that would be signed. With writeNow it writes the cell and signs ROBOT.md and envelope.json (ML-DSA-65 + Ed25519). The cell starts at L0_OBSERVE. A folder that already holds a signed cell is refused unless replaceExisting is true, and always while its motors are on.",
    inputSchema: {
      type: "object",
      properties: {
        preset: { type: "string", enum: PRESET_ENUM, description: "Robot embodiment preset." },
        cellName: { type: "string" },
        organization: { type: "string" },
        workspaceDir: WS_PROP,
        writeNow: { type: "boolean", description: "Write & sign files (pqc-hybrid-v1: ML-DSA-65 + Ed25519) immediately if true; preview card if omitted/false." },
        replaceExisting: { type: "boolean", description: "Replace a signed cell that is already in this folder. Only after the person said yes to it. The old files are kept in a dated folder." },
        mountHeightMm: { type: "number", description: "Base height above tabletop in mm (0=tabletop, >0=pedestal/chassis)." },
        addChassisKeepOut: { type: "boolean", description: "Add protective chassis_deck keep-out under base when mountHeightMm > 0." },
        cncTendingTemplate: {
          type: "string",
          enum: ["none", "cnc-haas-vf2", "cnc-tormach-1100mx", "cnc-fanuc-robodrill", "generic-vmc"],
          description: "Optional CNC tending keep-out template adding signed cnc_enclosure_wall, cnc_door_frame_header, and fixture_tray_deck keep-outs (never widens bounds).",
        },
        clientName: { type: "string", description: "Optional integrator client name to organize this cell inside the local Fleet/Lines catalog." },
        factoryName: { type: "string", description: "Optional factory/site name under clientName." },
        lineName: { type: "string", description: "Optional production line name under factoryName." },
        trayRecipeId: { type: "string", description: "Optional default reusable tray recipe id (e.g. billet-3x3-6061) to link to this cell." },
        domain: { type: "string", enum: ["factory", "datacenter"], description: "Optional site domain ('factory' or 'datacenter')." },
        scopeUri: { type: "string", description: "Optional hierarchical Scope URI (e.g. scope://tenant/campus/hall/pod/row/aisle)." },
        tenant: { type: "string" },
        campus: { type: "string" },
        hall: { type: "string" },
        pod: { type: "string" },
        row: { type: "string" },
        aisle: { type: "string" },
        rack: { type: "string" },
        bay: { type: "string" },
        subfloor: { type: "string" },
        clearance: { type: "object", description: "Optional physical clearance metadata (crossbarCm, aisleWidthCm, grateType, cameraPolicy, elevationRangeU)." },
        gateUrl: { type: "string", description: "Optional single-bus-owner robot-gate HTTP(S) URL for this cell." },
        robotRole: { type: "string", description: "Optional swarm role (e.g. micro_inspector, heavy_manipulator, quadruped_patrol, cnc-tender)." },
        optIn: { type: "object", description: "Optional opt-in extras (robotMdGateway, robotMd, rcan, rrf, rrfUrl, castorHal, cellMemory, localVlm, microHead; all false by default)." },
        enableCellMemory: { type: "boolean", description: "Optional opt-in: enable Tier-1 Cell Swap Memory (default false)." },
        enableLocalVlm: { type: "boolean", description: "Optional opt-in: enable Tier-2 loopback local VLM (default false)." },
        enableMicroHead: { type: "boolean", description: "Optional opt-in: enable Tier-1 ONNX micro-head (default false)." },
        localVlmBackend: { type: "string", enum: ["ollama", "vllm", "llama_cpp"] },
        localVlmEndpoint: { type: "string" },
        localVlmModel: { type: "string" },
        localVlmAdapter: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: uiMeta("ui://graft-robotics/cell-scaffolder.html"),
  },
  {
    name: "software_hold",
    description: "Send a HOLD to the gate at once, no question first: the gate then refuses every move. Read holdAction.state: 'on', 'incomplete' (tell the person holdAction.do_now), 'failed' (no gate confirmed it: tell the person holdAction.do_now at once), or 'practice'. With scopeUri it holds every matching cell and names each one it did not reach. Software only (0 PL/SIL); it never replaces a hardwired ISO 13850 E-stop. Only a person at the robot releases a HOLD.",
    inputSchema: {
      type: "object",
      properties: {
        reason: { type: "string" },
        scopeUri: { type: "string", description: "Optional hierarchical Scope URI (e.g. scope://dc-ia/hall-2/pod-a/row-3) to propagate POST /v1/hold across all matching cells with a 0 PL/SIL receipt." },
        includeSwarmHold: { type: "boolean", description: "Also forward POST /v1/swarm/hold to the live robot-gate swarm board when reachable (default true when scopeUri is provided)." },
        gateUrl: { type: "string", description: "Optional override robot-gate URL for ShopSwarmBoard /v1/swarm/hold forwarding." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
  },
  {
    name: "get_cell_status",
    description: "Read the cell now. The text is the status, the reason and the one next step: repeat them to the person. The data holds the rest: Signed Bounds, trust level, signature check, records, joints, servo load, cameras, devices and services. Optional: cells by scope (`scopeUri`) and the shop board (`includeSwarmBoard`).",
    inputSchema: {
      type: "object",
      properties: {
        scopeUri: { type: "string", description: "Optional Scope URI filter (e.g. scope://dc-ia/hall-2) to include matching factory/datacenter cells from the local catalog." },
        domain: { type: "string", enum: ["factory", "datacenter"], description: "Optional domain filter when listing cells by scope." },
        includeSwarmBoard: { type: "boolean", description: "Optional: include live ShopSwarmBoard state from GET /v1/swarm/board (0 PL/SIL)." },
        gateUrl: { type: "string", description: "Optional override robot-gate URL for read-only ShopSwarmBoard inspection." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
  },
  {
    name: "open_charter_viewer",
    description: "Open the Workbench directly on the signed ROBOT.md v1.1 Charter & Envelope 0.2 viewer (.robotmd / .graftfork).",
    inputSchema: {
      type: "object",
      properties: { workspaceDir: { type: "string" }, filePath: { type: "string" } },
      additionalProperties: true,
    },
    _meta: uiMeta("ui://graft-robotics/workbench.html", {
      "com.google.antigravity/ui": {
        entrypoints: [{ type: "file", title: "Robot-MD Charter", extensions: [".robotmd", ".graftfork"] }],
      },
    }),
  },
  {
    name: "run_compliance_check",
    description: "Run offline Graft compliance checks (summary, boundary, change_status, spoc_status, cra_hardening, verify_audit, registry_check, passport_verify, sensor_fabric, interop_lease). 0 PL/SIL software records.",
    inputSchema: {
      type: "object",
      properties: {
        check: {
          type: "string",
          enum: ["summary", "boundary", "change_status", "spoc_status", "cra_hardening", "verify_audit", "registry_check", "passport_verify", "sensor_fabric", "interop_lease"],
          default: "summary",
        },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
  },
  {
    name: "check_annex_m_contact",
    description: "Check ISO 10218-2:2025 Annex M contact force/pressure limits across all 29 body regions (quasi-static or transient). Fails closed on unknown or prohibited transient regions. 0 PL/SIL software reference.",
    inputSchema: {
      type: "object",
      required: ["body_region", "force_n"],
      properties: {
        body_region: { type: "string", enum: Object.keys(ANNEX_M_29_REGIONS) },
        force_n: { type: "number" },
        pressure_n_cm2: { type: "number" },
        transient: { type: "boolean", default: false },
      },
      additionalProperties: true,
    },
  },
  {
    name: "export_compliance_bundle",
    description: "Export offline regulatory evidence bundles via robot-gate (eu_compliance_pack, pld_evidence, eu_shadow_report, digital_instructions, cra_sbom). 0 PL/SIL software artifacts.",
    inputSchema: {
      type: "object",
      required: ["bundle"],
      properties: {
        bundle: { type: "string", enum: ["eu_compliance_pack", "pld_evidence", "eu_shadow_report", "digital_instructions", "cra_sbom"] },
        lang: { type: "string", enum: ["en", "de", "fr"], default: "en" },
        redactSecrets: { type: "boolean", default: true },
        workspaceDir: WS_PROP,
      },
      additionalProperties: true,
    },
  },
  {
    name: "workbench_say",
    description: "Post a reply into the Workbench chat panel (optional 'marks' references). Information only (0 PL/SIL); never commands motion.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: {
        text: { type: "string", description: "Reply text (up to 8000 chars)." },
        marks: { type: "array", items: { type: "string" } },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: MODEL_AND_APP_META,
  },
  {
    name: "get_scene_marks",
    description: "Read camera scene marks (label, role, normalized 0..1 box/point, depth estimate), active iPhone LiDAR participant (:8788), optional live camera captures (wrist/overhead/side/both/all), side LiDAR 3D gap measurement, and live STS3215 servo load/contact-resistance telemetry. 0 PL/SIL information only.",
    inputSchema: {
      type: "object",
      properties: {
        includeDepth: { type: "boolean", description: "Attach OAK-D depth colormap image." },
        captureCamera: { type: "string", enum: ["none", "wrist", "overhead", "side", "both", "all"], description: "Live camera snapshot capture mode." },
        includeSideDepth: { type: "boolean", description: "Attach false-color iPhone LiDAR depth PNG when live." },
        measureSideGap: {
          type: "object",
          description: "Metric 3D + vertical gap in mm between two normalized 0..1 side LiDAR points { a: [x1,y1], b: [x2,y2] }.",
          properties: { a: { type: "array", items: { type: "number" } }, b: { type: "array", items: { type: "number" } } },
        },
        includeServos: { type: "boolean", description: "Include live read-only STS3215 servo angles, loadPct, and contact-resistance telemetry." },
        exportWorldModelSweep: { type: "boolean", description: "Export posed multi-camera world-model sweep (.robot-gate/world_model_sweep.json + transforms.json) alongside scene marks (0 PL/SIL)." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: MODEL_AND_APP_META,
  },
  {
    name: "annotate_scene",
    description: "Add or update a scene mark (normalized 0..1 box or point) OR expand a 3-corner/4-corner CNC fixture trayGrid into named slot marks (e.g. tray_r1_c1..tray_r3_c3) on the Workbench camera image; auto-measures OAK-D or iPhone LiDAR depth when applicable. 0 PL/SIL information only.",
    inputSchema: {
      type: "object",
      properties: {
        label: { type: "string" },
        role: { type: "string", enum: ["object", "target", "keep-out", "tool", "landmark", "unknown"] },
        kind: { type: "string", enum: ["box", "point"] },
        x: { type: "number", minimum: 0, maximum: 1 },
        y: { type: "number", minimum: 0, maximum: 1 },
        w: { type: "number", minimum: 0, maximum: 1 },
        h: { type: "number", minimum: 0, maximum: 1 },
        note: { type: "string" },
        id: { type: "string" },
        entityId: { type: "string", description: "Canonical physical object id shared across cameras (e.g. 'red_block') to correlate OAK-D, Wrist, and Side LiDAR sightings (0 PL/SIL)." },
        cameraSource: { type: "string", enum: ["oakd-lite", "usb-webcam", "iphone-lidar", "iphone-rgb"], description: "Camera view where this mark was drawn so overlays stay per-camera and correlate across views." },
        trayGrid: {
          type: "object",
          description: "Generate rows x cols named tray slot marks from 3 corners (origin, colEnd, rowEnd) plus optional perspective 4th corner (diagEnd) in normalized 0..1 camera coordinates. 0 PL/SIL information only.",
          properties: {
            rows: { type: "integer", minimum: 1, maximum: 12 },
            cols: { type: "integer", minimum: 1, maximum: 12 },
            origin: { type: "array", items: { type: "number" } },
            colEnd: { type: "array", items: { type: "number" } },
            rowEnd: { type: "array", items: { type: "number" } },
            diagEnd: { type: "array", items: { type: "number" } },
            prefix: { type: "string" },
            role: { type: "string", enum: ["object", "target", "keep-out", "tool", "landmark", "unknown"] },
            slotW: { type: "number", minimum: 0, maximum: 1 },
            slotH: { type: "number", minimum: 0, maximum: 1 },
            note: { type: "string" },
          },
        },
        trayRecipeId: {
          type: "string",
          description: "Optional saved integrator tray recipe id (e.g. billet-3x3-6061) to expand onto the camera image; optional trayGrid corners override defaultCorners.",
        },
        saveAsRecipe: {
          type: "object",
          description: "Optional metadata to save a mapped trayGrid as a reusable integrator tray recipe ({ name, material, pitchMm, partSizeMm, approachMm, clientId, lineId, notes }).",
        },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: MODEL_AND_APP_META,
  },
  {
    name: "watch_space",
    description: "Configure, tick, build active-perception wiggle scan plans, or advance the 5-stage bounded-autonomy state machine in Watch Space (Bounded Intuition) under a Standing Order: deterministic 3D jaw/container fit, semantic blocklists, active OAK-D + iPhone LiDAR participant metadata, optional loopback local VLM, tactile grasp & load watchdogs, and 5-stage Envelope 0.2 gate. Starts in shadow_l0 (0 torque). 0 PL/SIL; never energizes motors directly.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["status", "configure", "tick", "simulate", "wiggle_scan_plan", "learning_sweep_plan", "autonomy_step"] },
        enabled: { type: "boolean" },
        mode: { type: "string", enum: ["shadow_l0", "assist_l1", "autonomous_l3"] },
        goal: { type: "string" },
        targetContainer: {
          type: "object",
          properties: {
            label: { type: "string" },
            interiorMm: { type: "array", items: { type: "number" } },
            clearanceMarginMm: { type: "number" },
            xyz_m: { type: "array", items: { type: "number" } },
          },
          additionalProperties: true,
        },
        gripperMaxWidthMm: { type: "number" },
        allowedClasses: { type: "array", items: { type: "string" } },
        blockedClasses: { type: "array", items: { type: "string" } },
        settleTimeS: { type: "number" },
        maxVelocityMps: { type: "number" },
        maxForceN: { type: "number" },
        useLocalVlm: { type: "boolean" },
        localVlmBackend: { type: "string", enum: ["ollama", "vllm", "llama_cpp"] },
        localVlmEndpoint: { type: "string" },
        localVlmModel: { type: "string" },
        localVlmAdapter: { type: "string" },
        useCellMemory: { type: "boolean" },
        autoRatchetMemory: { type: "boolean" },
        t1ConfidenceThreshold: { type: "number", minimum: 0.3, maximum: 0.99 },
        t3EscalationEnabled: { type: "boolean" },
        leaseExpiresAt: { type: "string" },
        scenario: { type: "string", enum: ["fitting_brick", "oversized_box", "blocked_mug", "hand_intrusion", "clear"] },
        observedObjects: { type: "array", items: { type: "object", additionalProperties: true } },
        useLiveCamera: { type: "boolean" },
        cameraSource: { type: "string", enum: ["overhead", "wrist", "side"], description: "Live camera source ('overhead' OAK-D, 'wrist' USB, or 'side' iPhone LiDAR)." },
        panSweepDeg: { type: "array", items: { type: "number" }, description: "Optional pan sweep angles in degrees for action='wiggle_scan_plan' (default [-14, 0, 14])." },
        liftDeg: { type: "number", description: "Optional high-clear shoulder_lift angle in degrees for wiggle_scan_plan (default 12)." },
        elbowDeg: { type: "number", description: "Optional elbow_flex angle in degrees for wiggle_scan_plan (default 48)." },
        wristDeg: { type: "number", description: "Optional wrist_flex angle in degrees for wiggle_scan_plan (default 20)." },
        autonomyEvent: { type: "string", enum: ["step", "watch", "brick_detected", "container_open", "container_closed", "container_unclear", "parked_clear", "aligned", "airborne", "over_box", "released", "reset"], description: "Event trigger for action='autonomy_step'." },
        verifiedVisual: { type: "boolean", description: "Visual verification confirmation flag for action='autonomy_step'." },
        targetLabel: { type: "string", description: "Target object label for action='autonomy_step'." },
        containerLabel: { type: "string", description: "Target container label for action='autonomy_step'." },
        containerState: { type: "string", enum: ["open", "closed", "blocked", "unknown"], description: "Observed target container state (0 PL/SIL). Closed/blocked/unknown halts in BOX_CLOSED_STOP and alerts the operator." },
        targetPresent: { type: "boolean", description: "Whether the target object is settled on the pickup surface for standing-order WATCHING_IDLE trigger." },
        continuousLoop: { type: "boolean", description: "When true, completed cycles return to high-clear WATCHING_IDLE ready for the next object." },
        sizeMm: { type: "array", items: { type: "number" }, description: "Target object dimensions [L, W, H] in mm for memory ratcheting." },
        graspXyzM: { type: "array", items: { type: "number" }, description: "Verified grasp XYZ in metres for memory ratcheting." },
        graspJointsDeg: { type: "object", additionalProperties: true, description: "Optional grasp joint angles for high-arch transit preview." },
        placeJointsDeg: { type: "object", additionalProperties: true, description: "Optional target place joint angles for high-arch transit preview." },
        servoTelemetry: { type: "object", additionalProperties: true, description: "Optional STS3215 servo telemetry snapshot override for action='autonomy_step'." },
        note: { type: "string", description: "Optional note recorded when ratcheting a verified grasp into signed T1 memory." },
        exportWorldModelSweep: { type: "boolean", description: "Export posed multi-camera Learning Sweep bundle (.robot-gate/world_model_sweep.json + transforms.json, 0 PL/SIL)." },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: MODEL_AND_APP_META,
  },
  {
    name: "cell_memory",
    description: "Inspect or update Graft Robotics Signed Cell Swap Memory (graft.cell_memory/0.1, pqc-hybrid-v1 ML-DSA-65 + Ed25519), swap .graftmem packs, recall objects in <10ms (Tier-1), pin/activate LoRA or ONNX adapters, configure the 4-tier Latency Cascade (ollama|vllm|llama_cpp), verify signatures, or export Colab consolidation JSONL. 0 PL/SIL; never widens ROBOT.md bounds or overrides deterministic DENY.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: [
            "status",
            "remember",
            "recall",
            "swap",
            "list_packs",
            "register_adapter",
            "activate_adapter",
            "verify",
            "export_dataset",
            "set_cascade",
          ],
          default: "status",
        },
        packId: { type: "string" },
        pack_id: { type: "string" },
        createIfMissing: { type: "boolean" },
        cellId: { type: "string" },
        cell_id: { type: "string" },
        markId: { type: "string" },
        entryId: { type: "string" },
        id: { type: "string" },
        label: { type: "string" },
        role: { type: "string" },
        policy: { type: "string", enum: ["allow", "escalate_l1", "veto_hazard"] },
        hazardTags: { type: "array", items: { type: "string" } },
        hazard_tags: { type: "array", items: { type: "string" } },
        sizeMm: { type: "array", items: { type: "number" } },
        size_mm: { type: "array", items: { type: "number" } },
        xyz_m: XYZ_PROP,
        visualEmbedding: { type: "array", items: { type: "number" } },
        visual_embedding: { type: "array", items: { type: "number" } },
        graspPrior: { type: "object", additionalProperties: true },
        grasp_prior: { type: "object", additionalProperties: true },
        note: { type: "string" },
        sourceTier: { type: "string" },
        source_tier: { type: "string" },
        confidence: { type: "number" },
        servoLoadPct: { type: "number" },
        servo_load_pct: { type: "number" },
        threshold: { type: "number" },
        adapter: { type: "object", additionalProperties: true },
        adapterId: { type: "string" },
        kind: { type: "string", enum: ["lora_vlm", "onnx_grasp_head", "onnx_embedder", "micro_vla", "jepa_world_model", "jepa_360_encoder"] },
        baseModel: { type: "string" },
        base_model: { type: "string" },
        backend: { type: "string", enum: ["ollama", "vllm", "llama_cpp", "onnxruntime", "jepa_sidecar"] },
        pathOrRef: { type: "string" },
        path_or_ref: { type: "string" },
        sha256: { type: "string" },
        sizeMb: { type: "number" },
        size_mb: { type: "number" },
        evalMetrics: { type: "object", additionalProperties: true },
        eval_metrics: { type: "object", additionalProperties: true },
        active: { type: "boolean" },
        requirePq: { type: "boolean" },
        outPath: { type: "string" },
        out_path: { type: "string" },
        format: { type: "string", enum: ["all", "jsonl", "vlm_sft", "micro_head"] },
        t1Enabled: { type: "boolean" },
        t1_enabled: { type: "boolean" },
        t1ConfidenceThreshold: { type: "number" },
        t1_confidence_threshold: { type: "number" },
        autoRatchet: { type: "boolean" },
        auto_ratchet: { type: "boolean" },
        useLocalVlm: { type: "boolean" },
        t2LocalVlm: { type: "object", additionalProperties: true },
        t2_local_vlm: { type: "object", additionalProperties: true },
        localVlmBackend: { type: "string", enum: ["ollama", "vllm", "llama_cpp"] },
        localVlmEndpoint: { type: "string" },
        localVlmModel: { type: "string" },
        localVlmAdapter: { type: "string" },
        t3EscalationEnabled: { type: "boolean" },
        t3_escalation_enabled: { type: "boolean" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: MODEL_AND_APP_META,
  },

  /* --- 21 App-Only Tools (_meta.ui.visibility: ["app"]) --- */
  {
    name: "app_get_state",
    description: "App-only: retrieve current CellState (with optional demo preset switch, cell switch, or cross-client default profile cell pin).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        preset: { type: "string" },
        setDefaultCell: { type: "boolean" },
        clearDefaultCell: { type: "boolean" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_probe_hardware",
    description: "App-only: probe local devices, :8785/:8080/:8787/:8788 services, LAN/SSH hosts, persist Workbench context/calibration, or run read-only L0 live hardware check.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        includeNetwork: { type: "boolean" },
        probeSshHost: { type: "string" },
        openSshHost: { type: "string" },
        saveContext: { type: "object" },
        cameraCalibration: { type: "object" },
        runLiveCheck: { type: "boolean" },
        rebaseline: { type: "boolean" },
        optIn: { type: "object" },
        exportWorldModelSweep: { type: "boolean", description: "Opt-in: export posed multi-camera world-model sweep (.robot-gate/world_model_sweep.json + transforms.json, 0 PL/SIL)." },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_scaffold_cell",
    description: "App-only: write and sign a robot cell on disk. Refused over a signed cell unless replaceExisting is true, and always while its motors are on.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        preset: { type: "string" },
        cellName: { type: "string" },
        organization: { type: "string" },
        replaceExisting: { type: "boolean" },
        mountHeightMm: { type: "number" },
        addChassisKeepOut: { type: "boolean" },
        cncTendingTemplate: { type: "string" },
        clientName: { type: "string" },
        factoryName: { type: "string" },
        lineName: { type: "string" },
        trayRecipeId: { type: "string" },
        optIn: { type: "object" },
        enableCellMemory: { type: "boolean" },
        enableLocalVlm: { type: "boolean" },
        enableMicroHead: { type: "boolean" },
        localVlmBackend: { type: "string" },
        localVlmEndpoint: { type: "string" },
        localVlmModel: { type: "string" },
        localVlmAdapter: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_preview_motion",
    description: "App-only: run 5-stage deterministic swept-path pre-flight preview without actuating motors.",
    inputSchema: {
      type: "object",
      properties: {
        goal: { type: "string" },
        pose: { type: "string" },
        target_mark: { type: "string" },
        action: { type: "string", enum: ["hover", "pick", "place", "inspect"] },
        approach_m: { type: "number" },
        relative_m: XYZ_PROP,
        joints_deg: { type: "object" },
        joint_deltas_deg: { type: "object" },
        gripper_pct: { type: "number" },
        demoMove: { type: "string" },
        steps: { type: "array" },
        start: { type: "array" },
        startTcp_m: { type: "array" },
        target: { type: "array" },
        target_m: { type: "array" },
        target_xyz: { type: "array" },
        velocity_mps: { type: "number" },
        force_n: { type: "number" },
        label: { type: "string" },
        cascadeProvenance: { type: "object" },
        workspaceDir: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_execute_motion",
    description: "App-only: run an allowed plan by its planHash, or simulate it when dry_run=true. On a real cell read approval.state.",
    inputSchema: {
      type: "object",
      properties: {
        planHash: { type: "string" },
        plan_hash: { type: "string" },
        humanConfirmed: { type: "boolean" },
        estopVerified: { type: "boolean" },
        dry_run: { type: "boolean" },
        hold_ms: { type: "number" },
        workspaceDir: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_run_demo_sequence",
    description: "App-only: run the 6-move demo-arm sequence (4 ALLOW + 2 DENY) and emit receipts.",
    inputSchema: { type: "object", properties: { workspaceDir: { type: "string" } }, additionalProperties: true },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_update_bounds",
    description: "App-only: change the Signed Bounds and sign again. Wider limits drop the cell to L0_OBSERVE. Send baseSha256 (charter.sha256 of the state the edit was made from): a save from other limits is refused.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        workspace: { type: "object" },
        keepOuts: { type: "array" },
        keep_outs: { type: "array" },
        bounds: { type: "object" },
        limits: { type: "object" },
        baseSha256: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_set_trust_tier",
    description: "App-only: raise the trust level (a real cell's gate asks for a person's OK on the phone), lower it, send the L3 heartbeat or revoke the L3 lease. Read trustChange.ok: only the gate's answer counts.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        level: {
          oneOf: [
            { type: "string", enum: ["L0_OBSERVE", "L1_ATOMIC", "L1_ATOMIC_ASSIST", "L2_SUPERVISED", "L2_SKILL", "L3_FROZEN", "L3_AUTO", "L3_AUTONOMOUS", "L3_AUTONOMOUS_FROZEN"] },
            { type: "integer", enum: [0, 1, 2, 3] },
          ],
        },
        humanConfirmed: { type: "boolean" },
        workspaceClear: { type: "boolean" },
        estopVerified: { type: "boolean" },
        authCode: { type: "string", description: "Out-of-band 6-digit 2FA code (terminal challenge or offline RFC 6238 TOTP) required to unlock Tier 3 L3_AUTONOMOUS." },
        heartbeatOnly: { type: "boolean", description: "Refresh the 30s L3 dead-man heartbeat without changing trust tier; auto-demotes to L0_OBSERVE if expired." },
        revokeLease: { type: "boolean", description: "Immediately revoke any active L3 signed autonomy lease." },
        enrollTotp: { type: "boolean", description: "Enroll offline RFC 6238 TOTP authenticator for this cell and return one-time inline SVG QR for operator scan (app-only UI)." },
        forceRotate: { type: "boolean", description: "Explicit confirmation to rotate/replace an already-registered TOTP authenticator key (default false; protects remembered devices)." },
        authQr: { type: "boolean", description: "Generate a single-use 120s Auth QR SVG for an already-registered authenticator device to unlock L3 via iPhone scan (app-only UI)." },
        pollAuthSession: { type: "string", description: "Poll/consume a single-use Auth QR session ID after the operator approves on their registered phone (app-only UI)." },
        heartbeatTimeoutS: { type: "number", description: "L3 dead-man heartbeat timeout in seconds (10-60, default 30)." },
        reason: { type: "string" },
        leaseMinutes: { type: "number", description: "Lease TTL in minutes (default 60 for L3, max 240 / 4h)." },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_software_hold",
    description: "App-only: send a HOLD to the gate for this cell, or for every cell in scopeUri. Read holdAction.state (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        reason: { type: "string" },
        scopeUri: { type: "string" },
        includeSwarmHold: { type: "boolean" },
        gateUrl: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_clear_software_hold",
    description: "App-only: never releases a HOLD. A person releases it at the robot (`robot-gate hold release --dir <cell>`) or in the Cell Console with the clear token. This only updates the Workbench after the gate has recorded that person's release; otherwise it refuses and says what the person does.",
    inputSchema: {
      type: "object",
      properties: { workspaceDir: { type: "string" } },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_get_camera_frame",
    description: "App-only: fetch local camera snapshot (auto, oakd, overhead :8787, wrist/usb :8785, or side iPhone LiDAR :8788) as CSP-safe base64 data URI with availableCameras and iphoneParticipant.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", enum: ["auto", "oakd", "usb", "wrist", "overhead", "side"] },
        device: { type: "string" },
        detect: { type: "boolean" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_bob_move_pose",
    description: "App-only: check a named pose (home, ready, inspect_mat, retract), and with liveHardware=true ask the gate for it. On a real cell read approval.state.",
    inputSchema: {
      type: "object",
      required: ["pose"],
      properties: {
        pose: { type: "string", enum: ["home", "ready", "inspect_mat", "retract"] },
        liveHardware: { type: "boolean" },
        estopVerified: { type: "boolean" },
        speedPct: { type: "number" },
        gripperPct: { type: "number" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_command_gripper",
    description: "App-only: set, open or close the gripper. With liveHardware=true on a real cell it waits for a card on the phone: read approval.state.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["set", "open", "close"] },
        positionPct: { type: "number" },
        liveHardware: { type: "boolean" },
        estopVerified: { type: "boolean" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_arm_hardware",
    description: "App-only: lock the motors (armed=false), or ask the gate to turn them on. Read ok and words: only the gate's answer counts. On a real cell a person turns the motors on from the phone.",
    inputSchema: {
      type: "object",
      required: ["armed"],
      properties: {
        armed: { type: "boolean" },
        estopVerified: { type: "boolean" },
        autoCheck: { type: "boolean" },
        rebaseline: { type: "boolean" },
        promoteToL1: { type: "boolean" },
        humanConfirmed: { type: "boolean" },
        workspaceClear: { type: "boolean" },
        leaseMinutes: { type: "number", minimum: 1, maximum: 240 },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_run_compliance",
    description: "App-only: run compliance summary, single check, Annex M contact check, or evidence bundle export.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["summary", "check", "annex_m", "export"] },
        check: { type: "string" },
        bundle: { type: "string" },
        lang: { type: "string" },
        redactSecrets: { type: "boolean" },
        body_region: { type: "string" },
        force_n: { type: "number" },
        pressure_n_cm2: { type: "number" },
        transient: { type: "boolean" },
        workspaceDir: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_chat",
    description: "App-only: append, list, or dispatch Workbench chat messages. Information only (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["append", "list", "dispatch"] },
        text: { type: "string" },
        prompt: { type: "string" },
        since: { type: "number" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_scene_marks",
    description: "App-only: list, save, delete, clear, pin OAK-D snapshot, measure_side_gap on iPhone LiDAR side frames, manage dual-domain Factory & Datacenter Scope URI topology/recipes, propagate scoped segment HOLD, or proxy ShopSwarmBoard (/v1/swarm/*). 0 PL/SIL.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: [
            "list", "save", "delete", "clear", "pin", "measure_side_gap",
            "integrator_get", "integrator_upsert_client", "integrator_upsert_factory",
            "integrator_upsert_line", "integrator_upsert_cell", "integrator_upsert_tray_recipe",
            "integrator_delete", "integrator_apply_tray_recipe",
            "integrator_export_csv", "integrator_import_csv",
            "integrator_export_json", "integrator_import_json",
            "integrator_lidar_snap_tray", "integrator_queue_action",
            "integrator_register_datacenter_cell", "integrator_list_scope", "integrator_segment_hold",
            "swarm_board_get", "swarm_task_create", "swarm_task_claim", "swarm_task_complete", "swarm_segment_hold",
          ],
        },
        snapshot: { type: "string" },
        frameSource: { type: "string", enum: ["oakd-lite", "usb-webcam", "iphone-lidar", "iphone-rgb"] },
        mark: { type: "object" },
        id: { type: "string" },
        a: { type: "array", items: { type: "number" } },
        b: { type: "array", items: { type: "number" } },
        frameDataUri: { type: "string" },
        markedDataUri: { type: "string" },
        markedRevision: { type: "number" },
        frameCapturedAt: { type: "string" },
        device: { type: "string" },
        payload: { type: "object" },
        entityType: { type: "string" },
        recipeId: { type: "string" },
        trayGrid: { type: "object" },
        csv: { type: "string" },
        json: { type: "string" },
        mode: { type: "string", enum: ["merge", "replace"] },
        op: { type: "string", enum: ["start", "mark_previewed", "mark_done", "complete", "skip", "reset"] },
        slotId: { type: "string" },
        planHash: { type: "string" },
        scopeUri: { type: "string" },
        domain: { type: "string", enum: ["factory", "datacenter"] },
        reason: { type: "string" },
        taskId: { type: "string" },
        gateUrl: { type: "string" },
        limit: { type: "number" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_preview_joints",
    description: "App-only: deterministic 3D FK/IK + 5-stage Envelope 0.2 clearance and joint-limit preview (never actuates hardware).",
    inputSchema: {
      type: "object",
      properties: {
        joints_deg: { type: "object" },
        joint_deltas_deg: { type: "object" },
        target_m: XYZ_PROP,
        gripper_pct: { type: "number", minimum: 0, maximum: 100 },
        preferredPitchDeg: { type: "number" },
        velocity_mps: { type: "number" },
        force_n: { type: "number" },
        goal: { type: "string" },
        live_propose: { type: "boolean" },
        workspaceDir: WS_PROP,
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_export_sim_handoff",
    description: "App-only: export Real-to-Sim handoff JSON (.robot-gate/sim_handoff.json) for MuJoCo Studio rehearsal (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: WS_PROP,
        includeSceneMarks: { type: "boolean", default: true },
        includeWorldModelSweep: { type: "boolean", default: true },
        includeSimRehearsal: { type: "boolean", default: true },
        runMujocoPhysics: { type: "boolean", default: true },
        targetWorkspace: { type: "string" },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "workbench_memory_state",
    description: "App-only: read signed Cell Swap Memory (graft.cell_memory/0.1), swappable packs, adjustable LoRA/ONNX adapters, and 4-tier Latency Cascade telemetry for Workbench UI (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: WS_PROP,
        includeEntries: { type: "boolean", default: true },
        includePacks: { type: "boolean", default: true },
        includeAdapters: { type: "boolean", default: true },
        verify: { type: "boolean", default: true },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "workbench_memory_action",
    description: "App-only: inspect/swap .graftmem packs, promote scene marks to T1 memory, pin/activate LoRA or ONNX adapters, configure T2 local VLM backend (ollama|vllm|llama_cpp), verify pqc-hybrid-v1 signatures, or export Colab consolidation JSONL (0 PL/SIL).",
    inputSchema: {
      type: "object",
      required: ["action"],
      properties: {
        action: {
          type: "string",
          enum: [
            "init",
            "remember",
            "promote_mark",
            "forget",
            "recall",
            "swap_pack",
            "create_pack",
            "register_adapter",
            "activate_adapter",
            "deactivate_adapter",
            "verify",
            "set_cascade",
            "export_dataset",
          ],
        },
        workspaceDir: WS_PROP,
        packId: { type: "string" },
        createIfMissing: { type: "boolean" },
        markId: { type: "string" },
        entryId: { type: "string" },
        label: { type: "string" },
        role: { type: "string" },
        policy: { type: "string", enum: ["allow", "escalate_l1", "veto_hazard"] },
        hazardTags: { type: "array", items: { type: "string" } },
        sizeMm: { type: "array", items: { type: "number" } },
        xyz_m: XYZ_PROP,
        graspPrior: { type: "object", additionalProperties: true },
        note: { type: "string" },
        confidence: { type: "number" },
        servoLoadPct: { type: "number" },
        threshold: { type: "number" },
        adapterId: { type: "string" },
        kind: { type: "string", enum: ["lora_vlm", "onnx_grasp_head", "onnx_embedder", "micro_vla", "jepa_world_model", "jepa_360_encoder"] },
        baseModel: { type: "string" },
        backend: { type: "string", enum: ["ollama", "vllm", "llama_cpp", "onnxruntime", "jepa_sidecar"] },
        pathOrRef: { type: "string" },
        sha256: { type: "string" },
        sizeMb: { type: "number" },
        evalMetrics: { type: "object", additionalProperties: true },
        active: { type: "boolean" },
        t1Enabled: { type: "boolean" },
        t1ConfidenceThreshold: { type: "number" },
        autoRatchet: { type: "boolean" },
        useLocalVlm: { type: "boolean" },
        localVlmBackend: { type: "string", enum: ["ollama", "vllm", "llama_cpp"] },
        localVlmEndpoint: { type: "string" },
        localVlmModel: { type: "string" },
        localVlmAdapter: { type: "string" },
        t3EscalationEnabled: { type: "boolean" },
        requirePq: { type: "boolean" },
        format: { type: "string", enum: ["all", "jsonl", "vlm_sft", "micro_head"] },
        outPath: { type: "string" },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_demo_stage_action",
    description: "App-only: drive the focused DuckOps Multi-Robot Demo Stage (configure, run_episode, hallucination_guard, toggle_human, sync_mujoco, reset). 0 PL/SIL.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: WS_PROP,
        action: { type: "string", enum: ["state", "configure", "run_episode", "toggle_human", "hallucination_guard", "sync_mujoco", "reset"] },
        envPreset: { type: "string", enum: [...DEMO_ENV_PRESETS] },
        armProfile: { type: "string", enum: [...DEMO_ARM_PROFILES] },
        setup: { type: "string", enum: [...DEMO_SETUPS] },
        ticketSpec: { type: "string", enum: [...DEMO_TICKET_SPECS] },
        faultMode: { type: "string", enum: [...DEMO_FAULT_MODES] },
        perturbationTier: { type: "string", enum: [...DEMO_TIERS] },
        provider: { type: "string", enum: [...DEMO_PROVIDERS] },
        seed: { type: "number" },
        occluderEnabled: { type: "boolean" },
        cmdbDrift: { type: "boolean" },
        humanIntrusion: { type: "boolean" },
        incidentPrompt: { type: "string" },
      },
      additionalProperties: false,
    },
    _meta: DEMO_STAGE_APP_ONLY_META,
  },
];

const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false };
const RO_BRIDGE = { ...RO, openWorldHint: true };
const WRITE = { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false };
const OVERWRITE = { ...WRITE, destructiveHint: true };
const HOLD = { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true };
const LIMITS = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false };
const LIMITS_BRIDGE = { ...LIMITS, openWorldHint: true };
const MOTION = { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true };

const TOOL_ANNOTATIONS = Object.freeze({
  open_workbench: { title: "Open the Workbench", ...RO_BRIDGE },
  open_demo_stage: { title: "Open the DuckOps Multi-Robot Demo Stage", ...RO_BRIDGE },
  propose_motion: { title: "Check a proposed move", ...WRITE },
  execute_verified_motion: { title: "Run a checked move on the robot", ...MOTION },
  scaffold_robot_cell: { title: "Set up a robot cell", ...OVERWRITE },
  software_hold: { title: "Engage software hold", ...HOLD },
  get_cell_status: { title: "Read cell status", ...RO_BRIDGE },
  open_charter_viewer: { title: "Open the ROBOT.md viewer", ...RO_BRIDGE },
  run_compliance_check: { title: "Run offline checks", ...RO },
  check_annex_m_contact: { title: "Check contact force limits (Annex M)", ...RO },
  export_compliance_bundle: { title: "Export an evidence bundle", ...WRITE },
  app_get_state: { title: "Read cell state", ...WRITE, openWorldHint: true },
  app_probe_hardware: { title: "Probe local and LAN hardware", ...WRITE, openWorldHint: true },
  app_scaffold_cell: { title: "Write a signed robot cell", ...OVERWRITE },
  app_preview_motion: { title: "Preview a move", ...WRITE },
  app_execute_motion: { title: "Run a checked move", ...MOTION },
  app_run_demo_sequence: { title: "Run the demo sequence", ...MOTION },
  app_update_bounds: { title: "Change workspace bounds", ...LIMITS },
  app_set_trust_tier: { title: "Change trust tier", ...LIMITS_BRIDGE },
  app_software_hold: { title: "Engage software hold", ...HOLD },
  app_clear_software_hold: { title: "Follow a person's HOLD release", ...LIMITS_BRIDGE },
  app_get_camera_frame: { title: "Read a camera frame", ...RO_BRIDGE },
  app_bob_move_pose: { title: "Move the arm to a named pose", ...MOTION },
  app_command_gripper: { title: "Command the gripper", ...MOTION },
  app_arm_hardware: { title: "Arm or disarm actuators", ...MOTION },
  app_run_compliance: { title: "Run checks or export evidence", ...WRITE },
  workbench_say: { title: "Reply in the Workbench chat", ...WRITE },
  get_scene_marks: { title: "Read camera scene marks", ...RO },
  annotate_scene: { title: "Mark something on the camera image", ...WRITE },
  watch_space: { title: "Monitor space and evaluate standing orders", ...WRITE },
  cell_memory: { title: "Inspect or update signed Cell Swap Memory and adapters", ...WRITE },
  app_chat: { title: "Workbench chat log", ...WRITE },
  app_scene_marks: { title: "Edit camera scene marks", ...WRITE },
  app_preview_joints: { title: "Preview joint angles and clearances", ...RO },
  app_export_sim_handoff: { title: "Export Real-to-Sim handoff JSON", readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  workbench_memory_state: { title: "Read Cell Swap Memory, adapters, and cascade telemetry", ...RO },
  workbench_memory_action: { title: "Manage Cell Swap Memory, packs, and adapters", ...WRITE },
  app_demo_stage_action: { title: "Drive the DuckOps Multi-Robot Demo Stage", ...WRITE },
});

for (const tool of TOOL_DEFINITIONS) {
  const annotations = TOOL_ANNOTATIONS[tool.name];
  if (!annotations) throw new Error(`workbench-mcp: tool ${tool.name} has no annotations`);
  tool.title = annotations.title;
  tool.annotations = { ...annotations };
}
for (const name of Object.keys(TOOL_ANNOTATIONS)) {
  if (!TOOL_DEFINITIONS.some((tool) => tool.name === name)) throw new Error(`workbench-mcp: annotations for unknown tool ${name}`);
}

/* -------------------------------------------------------------------------- */
/*  Shared Tool Logic Implementations                                         */
/* -------------------------------------------------------------------------- */

const TAB_ALIASES = Object.freeze({
  cell: "cell", overview: "cell", motion: "cell", trust: "cell", estop: "cell", status: "cell",
  bounds: "bounds", envelope: "bounds", keepouts: "bounds", zones: "bounds", obstacles: "bounds",
  charter: "charter",
  receipts: "receipts", audit: "receipts", logs: "receipts", history: "receipts",
  bench: "bench", hardware: "bench", camera: "bench", servos: "bench", probe: "bench",
  demo: "demo", duckops: "demo", stage: "demo", hackathon: "demo", interop: "demo",
});
const normalizeTabName = (tab) => (typeof tab === "string" ? TAB_ALIASES[tab.trim().toLowerCase()] || "cell" : "cell");

const DEMO_MOVE_INDEX_BY_KEY = Object.freeze({ safe_approach: 0, over_tray: 1, tray_collision: 2, workspace_breach: 4, home: 5 });

function formatWorkspaceBoundsHint(state) {
  const ws = state?.envelope?.workspace;
  return ws && Array.isArray(ws.min_m) && Array.isArray(ws.max_m)
    ? `X [${ws.min_m[0]}..${ws.max_m[0]}] m, Y [${ws.min_m[1]}..${ws.max_m[1]}] m, Z [${ws.min_m[2]}..${ws.max_m[2]}] m`
    : "unknown";
}

function applyJointLimitCheckToProposal(proposal, armLinks3D) {
  if (!proposal || !armLinks3D || armLinks3D.allWithinSafeLimits !== false) return proposal;
  const violated = Array.isArray(armLinks3D.violatedJoints) ? armLinks3D.violatedJoints : [];
  const hr = armLinks3D.jointHeadroom || {};
  const detail = `Past the arm's joint limits: ${violated.map((jn) => (hr[jn] ? `${jn}=${hr[jn].deg} deg (limits [${hr[jn].min}..${hr[jn].max}] deg)` : jn)).join(", ")}`;
  const stages = (proposal.stages || []).map((st) =>
    st.id !== "limits"
      ? st
      : { ...st, passed: false, status: "FAIL", code: st.code && st.code !== "OK" ? st.code : "JOINT_LIMIT_VIOLATION", detail: st.passed ? detail : `${st.detail}; ${detail}` },
  );
  const denyCodes = Array.from(new Set([...(proposal.denyCodes || []), "JOINT_LIMIT_VIOLATION"]));
  return { ...proposal, approved: false, denyCodes, stages, receiptPreview: { ...(proposal.receiptPreview || {}), verdict: "DENY", denyCodes } };
}

const normalizeMarkKey = (str) => String(str || "").trim().toLowerCase().replace(/[\s_-]+/g, "_");

function findSceneMarkByQuery(marks, query) {
  const list = Array.isArray(marks) ? marks : [];
  const qRaw = String(query || "").trim().toLowerCase();
  if (!qRaw || !list.length) return null;
  const qNorm = normalizeMarkKey(qRaw);
  const exact = list.find((m) => String(m.id || "").toLowerCase() === qRaw || String(m.label || "").trim().toLowerCase() === qRaw);
  if (exact) return exact;
  const normHit = list.find((m) => normalizeMarkKey(m.label) === qNorm);
  if (normHit) return normHit;
  const partial = list.filter((m) => normalizeMarkKey(m.label).includes(qNorm));
  return partial.length === 1 ? partial[0] : null;
}

function resolveSceneMarkTargetM(mark, state) {
  const ws = state?.envelope?.workspace || { min_m: [-0.2, -0.2, 0.0], max_m: [0.3, 0.2, 0.25] };
  const wsMin = ws.min_m || ws.min || [-0.2, -0.2, 0.0];
  const wsMax = ws.max_m || ws.max || [0.3, 0.2, 0.25];
  const clampAxis = (v, lo, hi, margin) => {
    const safeLo = Math.min(hi, lo + margin);
    return round4(Math.max(safeLo, Math.min(Math.max(safeLo, hi - margin), v)));
  };

  const explicit = mark?.world_xyz_m || mark?.xyz_m || mark?.target_m;
  if (Array.isArray(explicit) && explicit.length === 3 && explicit.every((n) => Number.isFinite(Number(n)))) {
    return { xyz_m: explicit.map((n) => round4(Number(n))), method: "mark_world_xyz", estimated: false };
  }

  const cx = mark.kind === "box" ? Number(mark.x) + Number(mark.w || 0) * 0.5 : Number(mark.x);
  const cy = mark.kind === "box" ? Number(mark.y) + Number(mark.h || 0) * 0.5 : Number(mark.y);
  const calSurfaceZ = state?.roboticsEcosystem?.workspaceCalibration?.surfaceZ;
  const defaultSurfaceZ = Number.isFinite(Number(calSurfaceZ)) ? Number(calSurfaceZ) + 0.025 : Math.max(Number(wsMin[2]) + 0.035, 0.04);
  const mz = clampAxis(defaultSurfaceZ, Number(wsMin[2]), Number(wsMax[2]), 0.02);

  const spanX = Math.max(0.05, Number(wsMax[0]) - Number(wsMin[0]));
  const spanY = Math.max(0.05, Number(wsMax[1]) - Number(wsMin[1]));
  const xLow = Number(wsMin[0]) < 0 && Number(wsMax[0]) > 0.2 ? Math.max(Number(wsMin[0]) + spanX * 0.15, 0.06) : Number(wsMin[0]) + spanX * 0.15;
  const xHigh = Math.max(xLow + 0.02, Number(wsMax[0]) - spanX * 0.12);
  const yLow = Number(wsMin[1]) + spanY * 0.15;
  const yHigh = Number(wsMax[1]) - spanY * 0.15;

  return {
    xyz_m: [
      round4(xLow + (1 - Math.max(0, Math.min(1, cy))) * (xHigh - xLow)),
      round4(yHigh - Math.max(0, Math.min(1, cx)) * (yHigh - yLow)),
      mz,
    ],
    method:
      mark?.depth?.median_m !== undefined && mark?.depth?.median_m !== null
        ? "depth_assisted_table_projection"
        : Number.isFinite(Number(calSurfaceZ))
          ? "calibrated_table_projection"
          : "workspace_table_projection",
    estimated: true,
  };
}

function applyJointEdits(baseJoints, startGripperPct, args, errPrefix = "") {
  const mergedJoints = { ...baseJoints };
  let targetGripperPct = startGripperPct;
  const hasExplicitGrip = args?.gripper_pct !== undefined && args?.gripper_pct !== null && Number.isFinite(Number(args.gripper_pct));
  if (hasExplicitGrip) targetGripperPct = clampPct(args.gripper_pct, targetGripperPct);

  const applyMap = (obj, label, additive) => {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
    for (const [jk, jv] of Object.entries(obj)) {
      const n = Number(jv);
      if (!Number.isFinite(n)) return `${errPrefix}${label}.${jk} must be a finite number.`;
      if (jk === "gripper") {
        if (!hasExplicitGrip) targetGripperPct = clampPct(additive ? targetGripperPct + n : n, targetGripperPct);
      } else {
        mergedJoints[jk] = Number((additive ? Number(mergedJoints[jk] ?? 0) + n : n).toFixed(2));
      }
    }
    return null;
  };

  const err1 = applyMap(args?.joints_deg, "joints_deg", false);
  if (err1) return { error: err1 };
  const err2 = applyMap(args?.joint_deltas_deg, "joint_deltas_deg", true);
  if (err2) return { error: err2 };
  return { mergedJoints, targetGripperPct };
}

function resolveMotionPlanInput(args, state, workspaceDir = null) {
  const velDefault = Math.min(0.15, Number(state.limits?.maxVelocityMps || 0.3));
  const forceDefault = Math.min(5.0, Number(state.limits?.maxForceN || 10.0));

  if (Array.isArray(args?.steps) && args.steps.length > 0) {
    const normalizedInputSteps = args.steps.map((s, idx) => {
      const rawTarget = s?.target_m || s?.target || s?.tcp_m || s?.xyz_m;
      return {
        ...s,
        label: s?.label || s?.name || `Leg ${idx + 1}`,
        tool: s?.tool || "arm.move_bounded",
        target_m: Array.isArray(rawTarget) ? rawTarget.map(Number) : rawTarget,
        velocity_mps: s?.velocity_mps ?? s?.speed_m_s ?? args?.velocity_mps ?? velDefault,
        force_n: s?.force_n ?? args?.force_n ?? forceDefault,
      };
    });
    return {
      motionKind: "steps",
      steps: normalizedInputSteps,
      goal:
        args?.goal ||
        (normalizedInputSteps.length === 1 && Array.isArray(normalizedInputSteps[0]?.target_m)
          ? `Move to [${normalizedInputSteps[0].target_m.map((n) => Number(n).toFixed(3)).join(", ")}] m`
          : `Multi-step plan (${normalizedInputSteps.length} legs)`),
    };
  }

  const rawDemoMove = args?.demoMove ?? args?.demo_move;
  if (typeof rawDemoMove === "string" && rawDemoMove.trim()) {
    const key = rawDemoMove.trim().toLowerCase();
    if (!(key in DEMO_MOVE_INDEX_BY_KEY)) {
      return { code: "INVALID_DEMO_MOVE", error: `Unknown demoMove '${rawDemoMove}'. Choose one of: ${Object.keys(DEMO_MOVE_INDEX_BY_KEY).join(", ")}.` };
    }
    const presetObj = getPreset(state.preset);
    const demoMoves = buildDemoMovesForEnvelope({ presetId: state.preset, envelope: state.envelope, limits: state.limits, home_m: presetObj.home_m });
    const picked = demoMoves[DEMO_MOVE_INDEX_BY_KEY[key]] || demoMoves[0];
    return { motionKind: "demoMove", steps: picked.steps.map((s) => ({ ...s, target_m: [...s.target_m] })), goal: args?.goal || picked.goal || picked.label };
  }

  const rawMark = args?.target_mark ?? args?.targetMark;
  if (typeof rawMark === "string" && rawMark.trim()) {
    const effectiveWsDir = workspaceDir || state?.workspaceDir;
    const doc = effectiveWsDir ? readSceneMarks(effectiveWsDir) : { marks: [] };
    const mark = findSceneMarkByQuery(doc.marks, rawMark);
    if (!mark) {
      const avail = doc.marks.map((m) => `"${m.label}" (${m.id})`).join(", ");
      return {
        code: "UNKNOWN_SCENE_MARK",
        error: avail ? `Scene mark '${rawMark}' not found. Available: ${avail}.` : `Scene mark '${rawMark}' not found; annotate or mark an object first.`,
      };
    }
    const actionRaw = String(args?.action || "hover").trim().toLowerCase();
    const action = ["hover", "pick", "place", "inspect"].includes(actionRaw) ? actionRaw : "hover";
    const ws = state?.envelope?.workspace || { min_m: [-0.2, -0.2, 0.0], max_m: [0.3, 0.2, 0.25] };
    const wsMaxZ = Number((ws.max_m || ws.max || [0, 0, 0.25])[2]);
    const approachM = Number.isFinite(Number(args?.approach_m ?? args?.approachM)) ? Math.max(0.02, Math.min(0.25, Number(args?.approach_m ?? args?.approachM))) : 0.06;
    const resolvedMark = resolveSceneMarkTargetM(mark, state);
    const [mx, my, mz] = resolvedMark.xyz_m;
    const hoverPt = [mx, my, round4(Math.min(wsMaxZ - 0.015, Math.max(mz + 0.02, mz + approachM)))];
    const workPt = [mx, my, mz];
    const vel = Number(args?.velocity_mps ?? args?.speed_m_s ?? velDefault);
    const slowVel = Math.min(vel, 0.1);
    const force = Number(args?.force_n ?? forceDefault);
    const explicitGrip = args?.gripper_pct !== undefined && args?.gripper_pct !== null && Number.isFinite(Number(args.gripper_pct)) ? clampPct(args.gripper_pct, 50) : null;

    let steps = [];
    let targetGripperPct = explicitGrip ?? (state.gripperPct ?? 50);
    if (action === "pick") {
      const closePct = explicitGrip ?? 15;
      targetGripperPct = closePct;
      steps = [
        { label: `Hover above ${mark.label} (open jaws)`, tool: "arm.move_bounded", target_m: hoverPt, velocity_mps: vel, force_n: force, gripper_open: true, gripper_pct: 90 },
        { label: `Descend to ${mark.label}`, tool: "arm.pick", target_m: workPt, velocity_mps: slowVel, force_n: force, gripper_open: true, gripper_pct: 90 },
        { label: `Close gripper on ${mark.label}`, tool: "gripper.close", target_m: workPt, velocity_mps: slowVel, force_n: force, gripper_close: true, gripper_pct: closePct },
        { label: `Lift ${mark.label} clear`, tool: "arm.move_bounded", target_m: hoverPt, velocity_mps: vel, force_n: force, gripper_close: true, gripper_pct: closePct },
      ];
    } else if (action === "place") {
      const openPct = explicitGrip ?? 90;
      targetGripperPct = openPct;
      steps = [
        { label: `Hover above ${mark.label}`, tool: "arm.move_bounded", target_m: hoverPt, velocity_mps: vel, force_n: force },
        { label: `Lower to ${mark.label}`, tool: "arm.place", target_m: workPt, velocity_mps: slowVel, force_n: force },
        { label: `Open gripper to release at ${mark.label}`, tool: "gripper.open", target_m: workPt, velocity_mps: slowVel, force_n: force, gripper_open: true, gripper_pct: openPct },
        { label: `Retract clear above ${mark.label}`, tool: "arm.move_bounded", target_m: hoverPt, velocity_mps: vel, force_n: force, gripper_open: true, gripper_pct: openPct },
      ];
    } else {
      steps = [
        {
          label: args?.label || (action === "inspect" ? `Inspect ${mark.label}` : `Hover above ${mark.label}`),
          tool: action === "inspect" ? "vision.inspect" : "arm.move_bounded",
          target_m: hoverPt,
          velocity_mps: vel,
          force_n: force,
          ...(explicitGrip !== null ? { gripper_pct: explicitGrip } : {}),
        },
      ];
    }
    return {
      motionKind: "target_mark",
      steps,
      goal: args?.goal || `${action[0].toUpperCase()}${action.slice(1)} scene mark '${mark.label}'`,
      targetGripperPct,
      targetMark: { id: mark.id, label: mark.label, role: mark.role, action, approach_m: approachM, resolved_xyz_m: workPt, hover_xyz_m: hoverPt, method: resolvedMark.method, estimated: resolvedMark.estimated },
    };
  }

  const rel = args?.relative_m ?? args?.relativeM;
  if (Array.isArray(rel) && rel.length === 3) {
    const deltas = rel.map(Number);
    if (!deltas.every(Number.isFinite)) return { code: "NON_FINITE_COMMAND", error: "relative_m must contain 3 finite numbers [dx, dy, dz] in metres." };
    const baseTcp = Array.isArray(state.tcp_m) && state.tcp_m.length === 3 ? state.tcp_m.map(Number) : [0, 0, 0.15];
    const coords = [round4(baseTcp[0] + deltas[0]), round4(baseTcp[1] + deltas[1]), round4(baseTcp[2] + deltas[2])];
    const hasGrip = args?.gripper_pct !== undefined && args?.gripper_pct !== null && Number.isFinite(Number(args.gripper_pct));
    const targetGripperPct = hasGrip ? clampPct(args.gripper_pct, state.gripperPct ?? 50) : (state.gripperPct ?? 50);
    return {
      motionKind: "relative_m",
      targetGripperPct,
      steps: [{
        label: args?.label || `Relative nudge [${deltas.map((d) => `${d >= 0 ? "+" : ""}${Math.round(d * 1000)}mm`).join(", ")}]`,
        tool: args?.tool || "arm.move_bounded",
        target_m: coords,
        velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? velDefault,
        force_n: args?.force_n ?? forceDefault,
        ...(hasGrip ? { gripper_pct: targetGripperPct } : {}),
      }],
      goal: args?.goal || `Nudge TCP by [${deltas.map((d) => `${d >= 0 ? "+" : ""}${(d * 1000).toFixed(0)}mm`).join(", ")}] to [${coords.map((n) => n.toFixed(3)).join(", ")}] m`,
    };
  }

  const hasJointsDeg = args?.joints_deg && typeof args.joints_deg === "object" && !Array.isArray(args.joints_deg) && Object.keys(args.joints_deg).length > 0;
  const hasJointDeltas = args?.joint_deltas_deg && typeof args.joint_deltas_deg === "object" && !Array.isArray(args.joint_deltas_deg) && Object.keys(args.joint_deltas_deg).length > 0;
  const hasGripperOnly = args?.gripper_pct !== undefined && args?.gripper_pct !== null && Number.isFinite(Number(args.gripper_pct));

  if (hasJointsDeg || hasJointDeltas || (hasGripperOnly && !args?.pose && !args?.target_m && !args?.target && !args?.target_xyz)) {
    const currentFk = state?.kinematics?.armLinks3D || computeArmLinks3D(state.preset, state.joints, { gripperPct: state.gripperPct ?? 50 });
    const edited = applyJointEdits(currentFk.jointsDeg, state.gripperPct ?? 50, args);
    if (edited.error) return { code: "NON_FINITE_COMMAND", error: edited.error };

    const targetArmLinks3D = computeArmLinks3D(state.preset, edited.mergedJoints, { gripperPct: edited.targetGripperPct });
    const gripperOnlyMove = !hasJointsDeg && !hasJointDeltas;
    const jd = targetArmLinks3D.jointsDeg;
    return {
      motionKind: gripperOnlyMove ? "gripper" : "joints",
      targetJointsDeg: jd,
      targetGripperPct: edited.targetGripperPct,
      targetArmLinks3D,
      jointLimitCheck: { allWithinSafeLimits: targetArmLinks3D.allWithinSafeLimits, violatedJoints: targetArmLinks3D.violatedJoints, jointHeadroom: targetArmLinks3D.jointHeadroom },
      steps: [{
        label: args?.label || (gripperOnlyMove ? `Set gripper to ${edited.targetGripperPct}%` : "Joint-space target move"),
        tool: gripperOnlyMove ? (edited.targetGripperPct >= 50 ? "gripper.open" : "gripper.close") : (args?.tool || "arm.move_j"),
        target_m: gripperOnlyMove ? [...state.tcp_m] : [...targetArmLinks3D.tcp_m],
        velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? velDefault,
        force_n: args?.force_n ?? forceDefault,
        gripper_pct: edited.targetGripperPct,
        ...(gripperOnlyMove ? (edited.targetGripperPct >= 50 ? { gripper_open: true } : { gripper_close: true }) : { joints_deg: jd }),
      }],
      goal:
        args?.goal ||
        (gripperOnlyMove
          ? `Set gripper jaw opening to ${edited.targetGripperPct}%`
          : `Move joints to pan ${jd.shoulder_pan}, lift ${jd.shoulder_lift}, elbow ${jd.elbow_flex}, wrist ${jd.wrist_flex} deg`),
    };
  }

  if (typeof args?.pose === "string" && args.pose.trim()) {
    const poseKey = args.pose.trim().toLowerCase();
    const poseSpec = BOB_NAMED_POSES[poseKey];
    if (!poseSpec) {
      return { code: "INVALID_POSE", error: `Unknown pose '${args.pose}'. Available: ${Object.keys(BOB_NAMED_POSES).join(", ")}. Bounds: ${formatWorkspaceBoundsHint(state)}.` };
    }
    const presetObj = getPreset(state.preset);
    const target_m = poseKey === "home" && Array.isArray(presetObj.home_m) && presetObj.home_m.length === 3 ? [...presetObj.home_m] : [...poseSpec.tcp_xyz_m];
    const targetGripperPct = hasGripperOnly ? clampPct(args.gripper_pct, poseSpec.gripper_pct) : poseSpec.gripper_pct;
    return {
      motionKind: "pose",
      targetPose: poseKey,
      targetJointsDeg: state.preset === "so-arm101" ? { ...poseSpec.joints_deg } : null,
      targetGripperPct,
      steps: [{
        label: args?.label || poseSpec.label,
        tool: poseKey === "home" ? "arm.home" : args?.tool || "arm.move_bounded",
        target_m,
        velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? velDefault,
        force_n: args?.force_n ?? forceDefault,
        ...(hasGripperOnly ? { gripper_pct: targetGripperPct } : {}),
      }],
      goal: args?.goal || `Move to ${poseKey} pose (${poseSpec.label})`,
    };
  }

  const target = args?.target_m || args?.target || args?.target_xyz;
  if (Array.isArray(target) && target.length === 3) {
    const coords = target.map(Number);
    const targetGripperPct = hasGripperOnly ? clampPct(args.gripper_pct, state.gripperPct ?? 50) : (state.gripperPct ?? 50);
    return {
      motionKind: "target_m",
      targetGripperPct,
      steps: [{
        label: args?.label || "Target waypoint",
        tool: args?.tool || "arm.move_bounded",
        target_m: coords,
        velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? 0.15,
        force_n: args?.force_n ?? 5.0,
        ...(hasGripperOnly ? { gripper_pct: targetGripperPct } : {}),
      }],
      goal: args?.goal || `Move to [${coords.map((n) => (Number.isFinite(n) ? n.toFixed(3) : String(n))).join(", ")}] m`,
    };
  }

  return {
    code: "MISSING_MOTION_TARGET",
    error: `Provide pose, target_mark, relative_m, joints_deg, joint_deltas_deg, gripper_pct, target_m, steps, or demoMove. Poses: ${Object.keys(BOB_NAMED_POSES).join(", ")}. Bounds: ${formatWorkspaceBoundsHint(state)}.`,
  };
}

async function runPreviewInternal(workspaceDir, args, isWorkbenchPointPreview = false) {
  await refreshGate(workspaceDir);
  const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const resolved = resolveMotionPlanInput(args, state, workspaceDir);
  if (resolved.error) {
    return {
      isError: true,
      content: [{ type: "text", text: resolved.error }],
      structuredContent: {
        ...state,
        mode: state.mode,
        armed: state.armed,
        softwareHold: Boolean(state.estop?.softwareHold),
        approved: false,
        verdict: "DENY",
        denyCodes: [resolved.code || "MISSING_MOTION_TARGET"],
        collidingLink: null,
        collisionType: null,
        linkClearancesMm: null,
        legVerdicts: [],
        reason: resolved.error,
      },
    };
  }

  const { steps, goal } = resolved;
  const startTcp =
    Array.isArray(args?.startTcp_m) && args.startTcp_m.length === 3
      ? args.startTcp_m.map(Number)
      : Array.isArray(args?.start) && args.start.length === 3
        ? args.start.map(Number)
        : state.tcp_m;

  let proposal = evaluateSweptPlan({
    goal,
    steps,
    startTcp_m: startTcp,
    envelope: state.envelope,
    limits: state.limits,
    trustLevel: state.trust.level,
    signatureValid: state.initialized ? state.charter.signed : true,
    signatureProfile: state.initialized ? state.charter.signatureProfile : null,
    softwareHold: holdBlocks(state),
    mode: "preview",
    initialized: state.initialized,
    presetId: state.preset,
  });
  proposal = refuseUnreadableBounds(proposal, state);
  if (resolved.targetArmLinks3D && resolved.jointLimitCheck) proposal = applyJointLimitCheckToProposal(proposal, resolved.targetArmLinks3D);

  const lastStep = proposal.normalizedSteps[proposal.normalizedSteps.length - 1] || null;
  const targetTcp = lastStep?.target_m || startTcp;
  const targetGripperPct = Number.isFinite(Number(resolved.targetGripperPct)) ? clampPct(resolved.targetGripperPct, state.gripperPct ?? 50) : (state.gripperPct ?? 50);
  const startArmLinks3D = state.kinematics?.armLinks3D || computeArmLinks3D(state.preset, state.joints, { gripperPct: state.gripperPct ?? 50 });
  const targetArmLinks3D =
    resolved.targetArmLinks3D ||
    (resolved.targetJointsDeg
      ? computeArmLinks3D(state.preset, resolved.targetJointsDeg, { gripperPct: targetGripperPct })
      : solveArmIK3D(state.preset, targetTcp, { gripperPct: targetGripperPct, wristRollDeg: startArmLinks3D.jointsDeg?.wrist_roll ?? 0 }).armLinks3D);

  let cascadeProvenance = null;
  if (args?.cascadeProvenance && typeof args.cascadeProvenance === "object" && !Array.isArray(args.cascadeProvenance)) {
    cascadeProvenance = {
      gatedBy: "graft-core Envelope 0.2 (0 PL/SIL)",
      ...args.cascadeProvenance,
    };
  } else if (resolved.targetMark && state.cellMemory?.initialized) {
    try {
      const mkSize = Array.isArray(resolved.targetMark?.depth?.size_m) && resolved.targetMark.depth.size_m.length >= 2
        ? [
            Math.round(Number(resolved.targetMark.depth.size_m[0]) * 1000),
            Math.round(Number(resolved.targetMark.depth.size_m[1]) * 1000),
            Math.round(Number(resolved.targetMark.depth.size_m[2] || 0.02) * 1000),
          ]
        : undefined;
      const t1 = recallEntry(
        workspaceDir,
        { label: resolved.targetMark.label, role: resolved.targetMark.role, sizeMm: mkSize },
        { recordStats: false },
      );
      if (t1.hit && t1.matchedEntry) {
        cascadeProvenance = {
          tierUsed: "T1_MEMORY",
          latencyMs: t1.latencyMs,
          confidence: t1.confidence,
          packId: t1.packId,
          packSha256: t1.packSha256,
          adapterId: state.cellMemory?.activeAdapterId || null,
          adapterSha256: state.cellMemory?.activeAdapterSha256 || null,
          backend: null,
          model: null,
          matchedLabel: t1.matchedEntry.label,
          gatedBy: "graft-core Envelope 0.2 (0 PL/SIL)",
        };
      }
    } catch {
      // non-fatal
    }
  } else if (
    state.watchSpace?.lastPlan?.cascadeProvenance &&
    typeof goal === "string" &&
    (goal === state.watchSpace.lastPlan.goal || goal.includes(state.watchSpace.lastPlan.label || "\u0000"))
  ) {
    cascadeProvenance = { ...state.watchSpace.lastPlan.cascadeProvenance };
  }

  const storedProposal = {
    ...proposal,
    motionKind: resolved.motionKind || "steps",
    ...(resolved.targetPose ? { targetPose: resolved.targetPose } : {}),
    ...(resolved.targetJointsDeg ? { targetJointsDeg: resolved.targetJointsDeg } : {}),
    targetGripperPct,
    ...(resolved.targetMark ? { targetMark: resolved.targetMark } : {}),
    ...(cascadeProvenance ? { cascadeProvenance } : {}),
  };

  patchRuntimeState(workspaceDir, STATE_DIR, { lastProposal: storedProposal });
  try {
    const rgDir = path.join(workspaceDir, ".robot-gate");
    if (fs.existsSync(rgDir)) {
      fs.writeFileSync(
        path.join(workspaceDir, PENDING_PROPOSAL_REL),
        `${JSON.stringify({
          planHash: proposal.planHash,
          approved: Boolean(proposal.approved),
          goal: proposal.goal,
          minMarginMm: proposal.minMarginMm,
          tsUtc: proposal.tsUtc,
        }, null, 2)}\n`,
        "utf8",
      );
    }
  } catch {
    // non-fatal on read-only workspaces
  }
  pushRuntimeReceipt(workspaceDir, {
    ...proposal.receiptPreview,
    receiptId: `rcpt-${sha256Hex(proposal.planHash + proposal.tsUtc).slice(0, 12)}`,
    kind: "PREFLIGHT",
  });

  const updatedState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  // A real cell's move counts as checked only while its gate answers.
  const noAnswer = updatedState.mode === "no_answer";
  const allowed = proposal.approved && !noAnswer;
  const verdict = noAnswer ? "NO_ANSWER" : allowed ? "ALLOW" : "DENY";
  const sceneDoc = readSceneMarks(workspaceDir);
  const firstSeg = proposal.segments[0] || null;
  const hitSeg = proposal.segments.find((s) => s.hitBox || s.collidingLink) || firstSeg;
  const firstHitBox = hitSeg?.hitBox || null;
  const firstBreach = hitSeg?.breaches?.[0] || firstSeg?.breaches?.[0] || null;
  const failedStage = proposal.stages.find((s) => !s.passed);
  const legVerdicts = (proposal.segments || []).map((seg, idx) => ({
    index: seg.index ?? idx,
    label: seg.label || `Leg ${idx + 1}`,
    from_m: seg.from_m,
    to_m: seg.to_m,
    approved: Boolean(seg.approved),
    verdict: seg.approved ? "ALLOW" : "DENY",
    minMarginMm: seg.minMarginMm,
    workspaceMarginMm: seg.workspaceMarginMm,
    keepOutClearanceMm: seg.keepOutClearanceMm,
    denyCodes: seg.denyCodes || [],
    hitBox: seg.hitBox || null,
    collidingLink: seg.collidingLink ?? null,
    collisionType: seg.collisionType ?? null,
    linkClearancesMm: seg.linkClearancesMm ?? null,
    breaches: seg.breaches || [],
    ...(seg.gripper_open === true ? { gripper_open: true } : {}),
    ...(seg.gripper_close === true ? { gripper_close: true } : {}),
    ...(seg.gripper_pct !== undefined ? { gripper_pct: seg.gripper_pct } : {}),
  }));

  return {
    content: [{ type: "text", text: formatProposalSummary(proposal, updatedState) }],
    structuredContent: {
      ...updatedState,
      mode: updatedState.mode,
      armed: updatedState.armed,
      softwareHold: Boolean(updatedState.estop?.softwareHold),
      proposal: storedProposal,
      cascadeProvenance: cascadeProvenance || null,
      planHash: proposal.planHash,
      goal: proposal.goal,
      motionKind: resolved.motionKind || "steps",
      targetMark: resolved.targetMark || null,
      sceneMarks: sceneDoc.marks || [],
      startArmLinks3D,
      targetArmLinks3D,
      targetJointsDeg: targetArmLinks3D.jointsDeg,
      targetGripperPct,
      jointHeadroom: targetArmLinks3D.jointHeadroom,
      allWithinSafeLimits: targetArmLinks3D.allWithinSafeLimits,
      approved: allowed,
      verdict,
      recovery: proposal.approved
        ? null
        : resolveDenyRecovery([...(proposal.denyCodes || []), proposal.reason].filter(Boolean), {
            planHash: proposal.planHash,
            targetMm: targetTcp ? targetTcp.map((v) => Math.round(Number(v) * 1000)) : null,
          }),
      trustTier: updatedState.trust.level,
      kid: updatedState.charter.kid || "unsigned-demo",
      denyCodes: noAnswer ? [...proposal.denyCodes, "GATE_NO_ANSWER"] : proposal.denyCodes,
      minMarginMm: proposal.minMarginMm,
      clearanceMm: proposal.minMarginMm,
      breachMm: proposal.approved ? 0 : Math.abs(proposal.minMarginMm),
      breachedBox: firstBreach?.boxId || firstHitBox?.id || null,
      hitBox: firstHitBox,
      collidingLink: proposal.collidingLink ?? hitSeg?.collidingLink ?? null,
      collisionType: proposal.collisionType ?? hitSeg?.collisionType ?? null,
      linkClearancesMm: proposal.linkClearancesMm ?? hitSeg?.linkClearancesMm ?? firstSeg?.linkClearancesMm ?? null,
      wholeArmChecked: Boolean(proposal.wholeArmChecked),
      safeZLiftM: firstHitBox?.safeZLiftM ?? null,
      entryPoint: firstBreach?.entryPoint || null,
      exitPoint: firstBreach?.exitPoint || null,
      reason: noAnswer ? "No answer from the gate." : failedStage ? failedStage.detail : `Pre-flight cleared (${proposal.minMarginMm} mm margin)`,
      start: startTcp,
      target: targetTcp,
      checkLatencyUs: proposal.checkLatencyUs,
      stages: isWorkbenchPointPreview ? toStageMap(proposal.stages) : proposal.stages,
      stageList: proposal.stages,
      stageMap: toStageMap(proposal.stages),
      segments: proposal.segments,
      legVerdicts,
      stepCount: legVerdicts.length,
      allLegsAllowed: Boolean(allowed && legVerdicts.every((l) => l.approved)),
      receiptPreview: proposal.receiptPreview,
      tsUtc: proposal.tsUtc,
    },
  };
}

function persistDenyReceipt(workspaceDir, initialized, receipt) {
  pushRuntimeReceipt(workspaceDir, receipt);
  if (initialized) recordSignedReceiptOnDisk({ workspaceDir, receipt });
}

function extractBridgeError(res, fallback) {
  const raw =
    res?.error ||
    (typeof res?.data?.detail === "string"
      ? res.data.detail
      : res?.data?.detail?.message || res?.data?.error || res?.data?.reason) ||
    fallback;
  return typeof raw === "string" ? raw : JSON.stringify(raw);
}

/** Robots outside a work cell: walking robots, rovers, farm machines. They stay in the list, further down. */
const OTHER_ROBOTS = /^(ag-|unitree-|boston-|asimov|microduck|bittle|turtlebot|clearpath)/;

/** Every arm the setup card can offer, with the limits set-up signs. `more: true` belongs under "More robots". */
const PRESET_LIST = Object.freeze(
  KERNEL_PRESETS
    .map((p) => {
      const { workspace, keepOuts, limits } = plannedBounds({ preset: p.id });
      return { ...p, workspace, keepOuts, v_max: limits.maxVelocityMps, f_max: limits.maxForceN, more: OTHER_ROBOTS.test(p.id) };
    })
    .sort((a, b) => Number(a.more) - Number(b.more)),
);

const orderOf = (level) => TRUST_ORDER.indexOf(level);

/** Why the gate said no, for a person, and the gate's own next step. The raw answer stays in the data. */
function gateRefusalWords(state, res, fallback) {
  const raw = extractBridgeError(res, fallback);
  const why = res && res.reachable === false ? "No answer from the gate."
    : /HITL_AUTHORIZATION_REQUIRED/.test(`${res?.data?.code} ${raw}`) ? "The gate needs a person's OK on the phone for this."
      : `The gate refused: ${raw.replace(/\.?$/, ".")}`;
  return `${why} ${glanceNextLine(state.glance)}`;
}

/** Said when the gate did not confirm that a cell stood down. "Locked" is the gate's word to say. */
function notConfirmed(state, what) {
  const now = stopNowOf(state);
  return `NOT CONFIRMED. ${what} Press HOLD. In an emergency: ${now[0].toLowerCase()}${now.slice(1)}`;
}

/**
 * Lower the trust level, lock the motors, or both. On a real cell only the gate's answer counts:
 * `confirmed` is true when it said so in its reply or in the status read right after.
 */
async function standDown(workspaceDir, state, { level = null, disarm = false, reason = "operator_change", operator = "graft-workbench" }) {
  const real = state.glanceCell.kind === "real";
  const otherCell = Boolean(state.bridge?.reachable && state.bridge.matchesWorkspace === false);
  let demoted = null, disarmed = null, tier = level, levelOk = true, locked = true;
  if (real) {
    const bridge = createBridgeForState(workspaceDir, state);
    if (!otherCell) {
      [demoted, disarmed] = await Promise.all([
        level ? bridge.demoteTrust({ target_level: level, reason, operator }) : null,
        disarm ? bridge.disarm() : null,
      ]);
      await refreshGate(workspaceDir);
    }
    const g = readRuntimeState(workspaceDir, STATE_DIR).gate || {};
    const now = !otherCell && g.live && g.good ? g : {};
    tier = normalizeTrustLevel(now.tier || (demoted?.ok ? demoted.data?.to : null) || null);
    levelOk = !level || Boolean(tier && orderOf(tier) <= orderOf(level));
    locked = !disarm || (typeof now.armed === "boolean" ? !now.armed : Boolean(disarmed?.ok && disarmed.data?.armed === false));
  }
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  if (!real || (levelOk && locked)) {
    patchRuntimeState(workspaceDir, STATE_DIR, {
      ...(disarm || level === "L0_OBSERVE" ? { armed: false } : {}),
      ...(level ? { trust: { ...(rt.trust || {}), level, leaseExpiresAt: null, ...(level === "L0_OBSERVE" ? { cleanRuns: 0 } : {}) } } : {}),
    });
  }
  // The gate takes a lower level from its own file, so that one is written also when it did not answer.
  if (level && state.initialized && (levelOk || isGateTrustAuthoritative(workspaceDir))) {
    setTrustTierOnDisk({ workspaceDir, level, reason, leaseExpiresAt: null });
  }
  return {
    real, confirmed: levelOk && locked, levelOk, locked, tier,
    response: demoted || disarmed, demoted, disarmed,
    words: !real ? null : levelOk && locked
      ? [level ? `The gate says the trust level is ${getTrustTier(tier).level}.` : null, disarm ? "The gate says the motors are locked." : null].filter(Boolean).join(" ")
      : notConfirmed(state, [levelOk ? null : "The gate did not say that the trust level dropped.", "The motors may still be on."].filter(Boolean).join(" ")),
  };
}

const isBridgeMotionRejected = (res) =>
  !res || !res.ok || res.data?.ok === false || res.data?.allowed === false || res.data?.decision === "DENY";

async function dispatchSegmentsViaBobMove(bridge, segs, state, proposal, resolveStepGripperPct, authorization = null, estopConfirmed = false) {
  let res = null;
  // An AUTHORIZE is single use and names one move, so it rides on the first segment only.
  let pendingAuthorization = authorization && typeof authorization === "object" ? authorization : null;
  for (const seg of segs) {
    const speedPct = clampPct(((seg?.velocity_mps ?? 0.15) / Math.max(0.01, state.limits.maxVelocityMps)) * 100, 30);
    const segJoints = seg?.joints_deg || (segs.length === 1 && proposal.motionKind === "joints" ? proposal.targetJointsDeg : undefined);
    res = await bridge.moveBob({
      ...(segJoints ? { joints_deg: segJoints } : { xyz_m: seg.to_m }),
      gripper_pct: resolveStepGripperPct(seg),
      speed_pct: speedPct,
      force_n: seg?.force_n ?? 5.0,
      live_hardware: true,
      confirm_hardware_estop: estopConfirmed,
      ...(pendingAuthorization ? { authorization: pendingAuthorization } : {}),
    });
    pendingAuthorization = null;
    if (isBridgeMotionRejected(res)) break;
  }
  return res;
}

/* ---------- A move on a real robot: the gate checks it, a person approves it on the phone ---------- */

const CARD_WORDS = "A move is waiting for your OK. On the phone: read the card, hold it, then Face ID. The card lasts 30 seconds.";
const stripEmpty = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null));

/** Each leg of a checked plan as the one request the gate can approve: one move, or one jaw command. */
function gateRequestsFor(state, proposal, segments) {
  return (segments || []).map((seg) => {
    const force_n = seg?.force_n ?? 5.0;
    const jaw = Number.isFinite(Number(seg?.gripper_pct)) && seg.gripper_pct !== null ? clampPct(seg.gripper_pct, 50)
      : seg?.gripper_open === true ? 100 : seg?.gripper_close === true ? 0 : undefined;
    const label = seg?.label || "Move";
    if (jaw !== undefined && (proposal.motionKind === "gripper" || /^gripper[._]/.test(String(seg?.tool || "")))) {
      return { label, kind: "gripper.command", args: { action: "set", position_pct: jaw, force_n } };
    }
    const where = proposal.motionKind === "pose" && proposal.targetPose
      ? { pose: proposal.targetPose }
      : seg?.joints_deg || (proposal.motionKind === "joints" && proposal.targetJointsDeg)
        ? { joints_deg: Object.fromEntries(Object.entries(seg?.joints_deg || proposal.targetJointsDeg).filter(([k]) => k !== "gripper")) }
        : { xyz_m: seg.to_m };
    const speed_pct = Math.max(1, clampPct(((seg?.velocity_mps ?? 0.15) / Math.max(0.01, state.limits.maxVelocityMps)) * 100, 30));
    return { label, kind: "bob.move", args: stripEmpty({ ...where, gripper_pct: jaw, speed_pct, force_n }) };
  });
}

const gateSaid = (res, fallback) => res?.data?.failures?.[0] || res?.data?.reason || extractBridgeError(res, fallback);

/**
 * Take a checked plan one step further on a real cell, and say only what the gate said.
 *
 * The first call asks for the first move: the gate checks it and a card waits on the phone. Call it
 * again with the same `key` to read what became of the card; when the robot made the move, the next
 * one is asked for. `state`: "waiting", "moved" (all of them), "refused_by_gate",
 * "refused_on_phone", "expired", "hold", "locked", "busy", "no_answer", "not_confirmed", "cannot".
 */
async function stepGateMove(workspaceDir, state, { key, requests }) {
  const save = (moveRequest) => patchRuntimeState(workspaceDir, STATE_DIR, { moveRequest });
  const bridge = createBridgeForState(workspaceDir, state);
  const old = readRuntimeState(workspaceDir, STATE_DIR).moveRequest;
  let req = old?.key === key && !old.over ? old : { key, step: 0, card: null, moves: [] };
  const total = requests.length;
  const nth = () => (total > 1 ? `Move ${Math.min(req.step + 1, total)} of ${total} (${requests[Math.min(req.step, total - 1)].label}): ` : "");
  const done = (s, words, extra = {}) => ({
    state: s, words, step: Math.min(req.step + 1, total), steps: total, moved: req.moves.length, moves: req.moves,
    card: req.card ? { message_id: req.card.messageId, expires_at_ms: req.card.expiresAtMs } : null, ...extra,
  });
  const soFar = () => (req.moves.length ? ` ${req.moves.length} of ${total} moves were made before this.` : "");
  const end = (s, words, extra) => {
    const out = done(s, words + soFar(), extra);
    save({ ...req, card: null });
    return out;
  };

  if (state.mode === "no_answer") {
    return done("no_answer", req.card ? "No answer from the gate. Nothing was confirmed. The approved move may still run." : NO_ANSWER_NOTHING_MOVED);
  }

  if (req.card) {
    const jaw = requests[req.step].kind === "gripper.command";
    const [last, card] = await Promise.all([jaw ? bridge.readLastGripper() : bridge.readLastMove(), bridge.readCard(req.card.messageId)]);
    const l = last.last;
    const ran = Boolean(l && l.executed_on_hardware === true && l.audit_hash && l.audit_hash !== req.card.before && (jaw || l.plan_hash === req.card.planHash));
    if (ran) {
      const words = l.arrived === false ? l.arrival_plain || "The arm did not reach the point." : l.arrived === true ? "The arm got there." : l.arrival_plain || "";
      const move = { label: requests[req.step].label, kind: requests[req.step].kind, plan_hash: req.card.planHash, audit_hash: l.audit_hash, target_xyz_m: l.target_xyz_m ?? null, position_pct: l.position_pct ?? null, arrived: l.arrived ?? null, words };
      req = { ...req, step: req.step + 1, card: null, moves: [...req.moves, move] };
      save(req);
      if (l.arrived === false) return end("not_confirmed", `The robot moved, but it did not arrive. ${words} Look at the arm before the next move.`);
      if (req.step >= total) {
        const out = done("moved", `The robot moved. ${words}`.trim());
        save({ ...req, over: true });
        return out;
      }
    } else if (!last.ok || !card.ok) {
      return done("no_answer", "No answer from the gate. Nothing was confirmed. The approved move may still run.");
    } else if (card.rejected) {
      return end("refused_on_phone", `${nth()}Refused on the phone. This move was not made.`);
    } else if (card.approved) {
      if (Date.now() < req.card.expiresAtMs + 30_000) {
        return done("not_confirmed", `${nth()}Approved on the phone. The gate has not said yet that the robot moved. Ask again in a few seconds.`);
      }
      return end("not_confirmed", `${nth()}Approved on the phone, but the gate never said that the robot moved. Look at the arm, then ask for the move again.`);
    } else if (card.waiting) {
      if (!holdBlocks(state)) {
        const left = Math.max(0, Math.round((req.card.expiresAtMs - Date.now()) / 1000));
        return done("waiting", `${nth()}${CARD_WORDS} ${left} seconds are left.`);
      }
    } else if (Date.now() < req.card.expiresAtMs) {
      return end("expired", `${nth()}The card is gone, and the gate has no approval for it. This move was not made.`);
    } else {
      return end("expired", `${nth()}Nobody approved the card in 30 seconds. This move was not made. Ask again when the person has the phone in hand.`);
    }
  }

  // Asking for a card. A HOLD, locked motors and L0 come first: a card for them could never move the arm.
  if (holdBlocks(state)) return end("hold", `The gate refuses this move. ${holdNextStep(state)}`);
  if (!state.armed || state.trust.level === "L0_OBSERVE") {
    return end("locked", `The gate takes no moves now: ${state.glance.trust.line}. ${glanceNextLine(state.glance)}`);
  }
  if (state.preset !== "so-arm101") {
    return end("cannot", `This gate can move only an SO-ARM101 arm, one move at a time. It cannot run this plan on a ${state.preset}. Nothing moved.`);
  }
  if (readRuntimeState(workspaceDir, STATE_DIR).gate?.card?.waiting) {
    return end("busy", "Another card is waiting on the phone. A new one would replace it. Ask again after that card is approved, refused, or gone.");
  }
  const ask = requests[req.step];
  const jaw = ask.kind === "gripper.command";
  const before = await (jaw ? bridge.readLastGripper() : bridge.readLastMove());
  if (!before.ok) return end("no_answer", NO_ANSWER_NOTHING_MOVED);
  const res = await bridge.requestMove(ask);
  if (!res.reachable) return end("no_answer", `${nth()}No answer from the gate. Nothing was confirmed.`);
  const card = res.data?.pending_auth;
  if (!res.ok || res.data?.approved !== true) {
    return end("refused_by_gate", `${nth()}The gate refused this move: ${gateSaid(res, "no reason given")}`, { code: res.data?.code || null, bridgeResponse: res });
  }
  if (!card?.message_id) {
    return end("refused_by_gate", `${nth()}The gate checked the move but could not make a card for the phone${res.data.pending_auth_error ? `: ${typeof res.data.pending_auth_error === "string" ? res.data.pending_auth_error : JSON.stringify(res.data.pending_auth_error)}` : "."}`, { bridgeResponse: res });
  }
  req = { ...req, card: { messageId: card.message_id, planHash: res.data.plan_hash, expiresAtMs: res.data.expires_at_ms ?? card.expires_at_ms, before: before.last?.audit_hash ?? null } };
  save(req);
  const already = req.moves.length ? `${req.moves.length === 1 ? "The robot made move 1" : `The robot made ${req.moves.length} moves`}. ` : "";
  return done("waiting", `${already}${nth()}${CARD_WORDS}`, { bridgeResponse: res });
}

/** The reply of a page button that asks for one real move. */
function cardButtonReply(r, extra) {
  const { approval, bridgeResponse } = r;
  return {
    ...(r.ok ? {} : { isError: true }),
    content: [{ type: "text", text: r.text }],
    structuredContent: {
      ...extra, approval, liveDispatched: approval.state === "moved", simulated: false, denyCodes: r.ok ? [] : [MOVE_DENY_CODES[approval.state]],
      reason: approval.words, ...(bridgeResponse ? { bridgeResponse } : {}), state: r.state,
    },
  };
}

/** The reply for one step of a real move. "Waiting" is not a denial, and only the gate says "moved". */
async function gateMoveReply(workspaceDir, state, args, extra = {}) {
  const approval = await stepGateMove(workspaceDir, state, args);
  const { bridgeResponse = null, ...view } = approval;
  if (!hasRecentRead(workspaceDir)) await refreshGate(workspaceDir);
  const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const ok = approval.state === "waiting" || approval.state === "moved";
  const next = { waiting: "Next: tell the person now. Then call this again with the same plan to read the result.", moved: null }[approval.state];
  if (nextState.initialized && approval.state !== "waiting") {
    appendAuditEntry(workspaceDir, "GATE_MOVE_RESULT", { state: approval.state, planHash: args.key, moves: approval.moved, steps: approval.steps, gatePlanHashes: approval.moves.map((m) => m.plan_hash) }, "graft-workbench");
  }
  return {
    ok, approval: view, state: nextState, bridgeResponse,
    text: [approval.words, next, ...glanceText(nextState).split("\n")].filter(Boolean).join("\n"),
    ...extra,
  };
}

/** A gate that says its trust level and can hold a card for the phone (robot-gate 0.9.0 and later). */
const gateTakesCards = (workspaceDir) => {
  const g = readRuntimeState(workspaceDir, STATE_DIR).gate;
  return Boolean(g?.good && g.tier);
};

const MOVE_DENY_CODES = {
  refused_by_gate: "BRIDGE_EXECUTION_DENIED", refused_on_phone: "REFUSED_ON_PHONE", expired: "CARD_EXPIRED", hold: "SOFTWARE_ESTOP_LATCHED",
  locked: "HARDWARE_DISARMED", busy: "CARD_WAITING", no_answer: "GATE_NO_ANSWER", not_confirmed: "NOT_CONFIRMED", cannot: "GATE_CANNOT_RUN_THIS",
};

/** `execute_verified_motion` on a real cell, from what the gate said about the card and the move. */
function moveReply(workspaceDir, proposal, r) {
  const { approval, bridgeResponse } = r;
  const moved = approval.state === "moved";
  const verdict = { moved: "ALLOW", waiting: "WAITING", no_answer: "NO_ANSWER", not_confirmed: "NOT_CONFIRMED" }[approval.state] || "DENY";
  // A plan can stop halfway, or the arm can miss its point: the robot has moved then too.
  const onHardware = approval.moved > 0;
  const denyCodes = r.ok ? [] : [approval.state === "locked" && r.state.trust.level === "L0_OBSERVE" ? "L0_OBSERVE_SHADOW_DENY" : MOVE_DENY_CODES[approval.state]];
  if (approval.state !== "waiting") {
    const last = approval.moves[approval.moves.length - 1];
    pushRuntimeReceipt(workspaceDir, {
      ...proposal.receiptPreview,
      receiptId: `rcpt-${sha256Hex(proposal.planHash + Date.now()).slice(0, 12)}`,
      verdict, denyCodes, executed: moved, executedOnHardware: onHardware, simulated: false,
      gateAuditHash: last?.audit_hash || null, reason: approval.words,
    });
    if (last?.target_xyz_m) patchRuntimeState(workspaceDir, STATE_DIR, { tcp_m: last.target_xyz_m });
  }
  const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  return {
    ...(r.ok ? {} : { isError: true }),
    content: [{ type: "text", text: r.text }],
    structuredContent: {
      ...state,
      executed: moved,
      executedOnHardware: onHardware,
      simulated: false,
      verdict,
      denyCodes,
      reason: approval.words,
      planHash: proposal.planHash,
      approval,
      execution: { executed: moved, executedOnHardware: onHardware, simulated: false, verdict, denyCodes, forwardedToBridge: onHardware, bridgeResponse, forwardedToGateway: false },
    },
  };
}

async function runExecuteInternal(workspaceDir, args, allowUiDryRun = false) {
  const state = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
  const planHash = String(args?.planHash || args?.plan_hash || "").trim();
  const dryRunRequested = Boolean(allowUiDryRun && args?.dry_run);
  const holdMs = Number(args?.hold_ms || 0);
  const humanConfirmed = Boolean(args?.humanConfirmed ?? args?.human_confirmed ?? (allowUiDryRun && holdMs >= 500));
  const estopVerified = Boolean(args?.estopVerified ?? args?.estop_verified ?? (allowUiDryRun && (dryRunRequested || state.estop.hardwareStatus === "VERIFIED_OPERATOR")));
  // What a person ticked in this call, and nothing else, may be passed on or written down.
  const estopTicked = Boolean(args?.estopVerified ?? args?.estop_verified);
  // Forwarded unchanged to robot-gate, which verifies it. Never built or edited here.
  const forwardedAuthorization = args?.authorization && typeof args.authorization === "object" && !Array.isArray(args.authorization) ? args.authorization : null;

  const proposal = state.lastProposal;
  if (!planHash || !proposal || proposal.planHash !== planHash) {
    const denyReceipt = {
      schema: "graft.gate_receipt/0.2",
      receiptId: `rcpt-${sha256Hex("mismatch" + planHash + Date.now()).slice(0, 12)}`,
      verdict: "DENY",
      denyCodes: ["PLAN_HASH_MISMATCH"],
      planHash: planHash || "missing",
      goal: "Unverified execution attempt",
      trustLevel: state.trust.level,
      minMarginMm: 0,
      checkLatencyUs: 0.1,
      tsUtc: new Date().toISOString(),
      safetyBoundary: SAFETY_NOTICE,
    };
    persistDenyReceipt(workspaceDir, state.initialized, denyReceipt);
    const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
    return {
      isError: true,
      content: [{ type: "text", text: `DENY (PLAN_HASH_MISMATCH): planHash '${planHash || "(empty)"}' does not match last proposal. Call propose_motion first.` }],
      structuredContent: {
        ...nextState,
        executed: false,
        verdict: "DENY",
        denyCodes: ["PLAN_HASH_MISMATCH"],
        execution: { executed: false, verdict: "DENY", denyCodes: ["PLAN_HASH_MISMATCH"], receipt: denyReceipt, forwardedToBridge: false, forwardedToGateway: false },
      },
    };
  }

  const real = state.glanceCell.kind === "real";
  if (!dryRunRequested && state.mode === "no_answer") {
    return moveReply(workspaceDir, proposal, await gateMoveReply(workspaceDir, state, { key: planHash, requests: gateRequestsFor(state, proposal, proposal.segments) }));
  }
  // A card asked for with this plan is out: read what became of it before anything is checked again.
  const byCard = Boolean(!dryRunRequested && real && !forwardedAuthorization && gateTakesCards(workspaceDir));
  const out = readRuntimeState(workspaceDir, STATE_DIR).moveRequest;
  const following = Boolean(byCard && out?.key === planHash && (out.card || out.moves?.length) && !out.over);

  let recheck = evaluateSweptPlan({
    goal: proposal.goal,
    steps:
      proposal.normalizedSteps ||
      proposal.segments.map((s) => ({
        label: s.label,
        tool: s.tool,
        target_m: s.to_m,
        velocity_mps: s.velocity_mps,
        force_n: s.force_n,
        ...(s.gripper_open === true ? { gripper_open: true } : {}),
        ...(s.gripper_close === true ? { gripper_close: true } : {}),
        ...(s.gripper_pct !== undefined ? { gripper_pct: s.gripper_pct } : {}),
        ...(s.joints_deg ? { joints_deg: s.joints_deg } : {}),
      })),
    startTcp_m: state.tcp_m,
    envelope: state.envelope,
    limits: state.limits,
    trustLevel: state.trust.level,
    signatureValid: state.initialized ? state.charter.signed : true,
    signatureProfile: state.initialized ? state.charter.signatureProfile : null,
    softwareHold: holdBlocks(state),
    mode: dryRunRequested ? "preview" : "execute",
    initialized: state.initialized,
    presetId: state.preset,
  });
  recheck = refuseUnreadableBounds(recheck, state);

  if (proposal.targetJointsDeg && typeof proposal.targetJointsDeg === "object") {
    recheck = applyJointLimitCheckToProposal(recheck, computeArmLinks3D(state.preset, proposal.targetJointsDeg, { gripperPct: proposal.targetGripperPct ?? state.gripperPct ?? 50 }));
  }

  if (byCard) {
    // HOLD, L0 and locked motors are the gate's to say, in its own words. The rest is checked here first.
    const own = recheck.denyCodes.filter((c) => !["L0_OBSERVE_SHADOW_DENY", "SOFTWARE_ESTOP_LATCHED"].includes(c));
    if (following || own.length === 0) {
      return moveReply(workspaceDir, proposal, await gateMoveReply(workspaceDir, state, { key: planHash, requests: gateRequestsFor(state, proposal, proposal.segments) }));
    }
  }

  const denyCodes = [...recheck.denyCodes];
  let activeL3Lease = null;
  if (!dryRunRequested && state.trust.level === "L3_FROZEN") {
    const l3Check = verifyAutonomyLease(workspaceDir, {
      requireTrustTier3: state.initialized,
      checkWatchdogs: true,
      softwareHoldOverride: holdBlocks(state),
    });
    if (!l3Check.valid) {
      revokeAutonomyLease(workspaceDir, `execute_denied:${l3Check.code}`);
      const rtDem = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        armed: false,
        trust: { ...(rtDem.trust || {}), level: "L0_OBSERVE", leaseExpiresAt: null },
      });
      if (state.initialized) {
        setTrustTierOnDisk({ workspaceDir, level: "L0_OBSERVE", reason: `auto_demote_${l3Check.code}`, leaseExpiresAt: null });
      }
      if (!denyCodes.includes(l3Check.code)) denyCodes.push(l3Check.code);
    } else {
      activeL3Lease = l3Check;
    }
  }
  const effectiveHumanConfirmed = Boolean(humanConfirmed || (activeL3Lease && estopVerified));
  if (!dryRunRequested && !byCard) {
    if (!effectiveHumanConfirmed && !denyCodes.includes("HITL_CONFIRMATION_REQUIRED")) denyCodes.push("HITL_CONFIRMATION_REQUIRED");
    if (!estopVerified && !denyCodes.includes("ESTOP_VERIFICATION_REQUIRED")) denyCodes.push("ESTOP_VERIFICATION_REQUIRED");
    if (state.mode === "live_bridge" && !state.armed && !denyCodes.includes("HARDWARE_DISARMED")) denyCodes.push("HARDWARE_DISARMED");
  }

  if (!recheck.approved || denyCodes.length > 0) {
    const denyReceipt = { ...recheck.receiptPreview, receiptId: `rcpt-${sha256Hex(recheck.planHash + Date.now()).slice(0, 12)}`, verdict: "DENY", denyCodes, executed: false };
    persistDenyReceipt(workspaceDir, state.initialized, denyReceipt);
    const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
    const failed = recheck.stages.filter((st) => !st.passed).map((st) => `  ${st.name}: ${st.detail}`);
    const nextStep = denyCodes.includes("SOFTWARE_ESTOP_LATCHED")
      ? holdNextStep(state)
      : denyCodes.includes("L0_OBSERVE_SHADOW_DENY")
        ? real
          ? glanceNextLine(state.glance)
          : "This practice cell is at L0, so it runs no moves. A person can raise its practice trust level to L1 in the Workbench, Cell tab."
        : denyCodes.includes("HARDWARE_DISARMED")
          ? glanceNextLine(state.glance)
          : denyCodes.some((c) => ["HITL_CONFIRMATION_REQUIRED", "ESTOP_VERIFICATION_REQUIRED"].includes(c))
            ? "Ask the person first. Send humanConfirmed and estopVerified only when the person has said so."
            : buildDenyRemediation(recheck, state) || "Fix what the check found, then propose the move again.";
    return {
      isError: true,
      content: [{
        type: "text",
        text: [`DENY (${denyCodes.join(", ")}): ${recheck.goal}. Nothing moved.`, ...failed, `Next: ${nextStep.replace(/^Next, /, "")}`, ...glanceText(nextState).split("\n")].join("\n"),
      }],
      structuredContent: {
        ...nextState,
        executed: false,
        verdict: "DENY",
        denyCodes,
        execution: { executed: false, verdict: "DENY", denyCodes, receipt: denyReceipt, forwardedToBridge: false, forwardedToGateway: false },
      },
    };
  }

  const finalSeg = recheck.segments[recheck.segments.length - 1];
  const nextTcp = finalSeg ? finalSeg.to_m : state.tcp_m;
  const bridge = createBridgeForState(workspaceDir, state);
  let forwardedToBridge = false;
  let bridgeResponse = null;
  let forwardedToGateway = false;
  let gatewayResponse = null;

  const bridgeMatched = isBridgeBoundToWorkspace(workspaceDir, state);
  if (!dryRunRequested && real && bridgeMatched && state.armed === true) {
    const planPayload = {
      goal: proposal.goal,
      plan_hash: proposal.planHash,
      planHash: proposal.planHash,
      steps: (recheck.normalizedSteps || []).map((s, idx) => ({
        name: s.label || `step_${idx + 1}`,
        label: s.label || `Leg ${idx + 1}`,
        tool: s.tool || "arm.move_to",
        target_xyz_m: s.target_m,
        target_m: s.target_m,
        velocity_mps: s.velocity_mps ?? 0.15,
        force_n: s.force_n ?? 5.0,
      })),
      trust_level: state.trust.level,
      human_confirmed: humanConfirmed,
      confirm_hardware_estop: estopTicked,
      live_hardware: true,
      ...(forwardedAuthorization ? { authorization: forwardedAuthorization } : {}),
    };
    const segs = recheck.segments.length > 0 ? recheck.segments : [{ to_m: nextTcp, velocity_mps: 0.15, force_n: 5.0 }];
    const resolveStepGripperPct = (seg) => {
      if (seg?.gripper_pct !== undefined && seg?.gripper_pct !== null && Number.isFinite(Number(seg.gripper_pct))) return clampPct(seg.gripper_pct, state.gripperPct);
      if (seg?.tool === "gripper.open" || seg?.tool === "gripper_open" || seg?.gripper_open === true) return 100;
      if (seg?.tool === "gripper.close" || seg?.tool === "gripper_close" || seg?.gripper_close === true) return 0;
      return Number.isFinite(Number(proposal.targetGripperPct)) ? clampPct(proposal.targetGripperPct, state.gripperPct) : state.gripperPct;
    };

    let res;
    if (state.preset === "so-arm101") {
      res = await dispatchSegmentsViaBobMove(bridge, segs, state, proposal, resolveStepGripperPct, forwardedAuthorization, estopTicked);
    } else {
      res = await bridge.executePlan(planPayload);
      if (!res.ok && (res.status === 404 || res.status === 422)) {
        res = await dispatchSegmentsViaBobMove(bridge, segs, state, proposal, resolveStepGripperPct, forwardedAuthorization, estopTicked);
      }
    }

    bridgeResponse = res;
    if (isBridgeMotionRejected(res)) {
      const bridgeReason = res?.data?.reason || res?.data?.detail || res?.error || "bridge rejected motion";
      const bridgeDenyCodes = ["BRIDGE_EXECUTION_DENIED"];
      const denyReceipt = {
        ...recheck.receiptPreview,
        receiptId: `rcpt-${sha256Hex(proposal.planHash + "bridge-deny" + Date.now()).slice(0, 12)}`,
        verdict: "DENY",
        denyCodes: bridgeDenyCodes,
        executed: false,
        bridgeError: bridgeReason,
      };
      persistDenyReceipt(workspaceDir, state.initialized, denyReceipt);
      if (/HARD_RECEIPT_LATCH_DISARMED|HARD_RECEIPT_LATCH_INVALID/i.test(bridgeReason)) patchRuntimeState(workspaceDir, STATE_DIR, { armed: false });
      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        isError: true,
        content: [{ type: "text", text: [`The gate refused this move: ${typeof bridgeReason === "string" ? bridgeReason : JSON.stringify(bridgeReason)}`, "Nothing moved.", ...glanceText(nextState).split("\n")].join("\n") }],
        structuredContent: {
          ...nextState,
          executed: false,
          verdict: "DENY",
          denyCodes: bridgeDenyCodes,
          bridgeError: bridgeReason,
          reason: bridgeReason,
          execution: { executed: false, verdict: "DENY", denyCodes: bridgeDenyCodes, bridgeError: bridgeReason, receipt: denyReceipt, forwardedToBridge: false, bridgeResponse, forwardedToGateway: false },
        },
      };
    }
    forwardedToBridge = true;
  }

  // A simulated run is a check run only while the motors are locked.
  if (dryRunRequested && bridgeMatched && !state.armed && typeof bridge.recordTrustRun === "function") {
    await bridge.recordTrustRun({ skill_name: "workbench_verified_dry_run" }).catch(() => {});
  }
  if (!dryRunRequested && state.bridge?.gatewayReachable) {
    gatewayResponse = await bridge.dispatchGateway({
      planHash: proposal.planHash,
      plan_hash: proposal.planHash,
      goal: proposal.goal,
      steps: recheck.normalizedSteps,
      trustLevel: state.trust.level,
      trust_level: state.trust.level,
      humanConfirmed,
      estopVerified: estopTicked,
    });
    forwardedToGateway = gatewayResponse.ok;
  }

  // Only the gate says that the robot moved. Everything else is a simulation, and says so.
  const onHardware = forwardedToBridge && bridgeResponse?.data?.executed_on_hardware === true;
  const simulated = !forwardedToBridge && !forwardedToGateway;
  const liveServos = forwardedToBridge ? await bridge.readLiveServos() : null;
  const nextGripperPct = Number.isFinite(Number(finalSeg?.gripper_pct))
    ? clampPct(finalSeg.gripper_pct, state.gripperPct ?? 50)
    : Number.isFinite(Number(proposal.targetGripperPct))
      ? clampPct(proposal.targetGripperPct, state.gripperPct ?? 50)
      : (state.gripperPct ?? 50);
  const nextJoints = proposal.targetJointsDeg
    ? mergeJointsWithLiveAndGripper(state.joints, { poseJointsDeg: proposal.targetJointsDeg, gripperPct: nextGripperPct })
    : mergeJointsWithLiveAndGripper(computeAnalyticalJoints(state.preset, nextTcp, state.joints), { gripperPct: nextGripperPct });
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  const arrivedHere = !real || onHardware;
  patchRuntimeState(workspaceDir, STATE_DIR, {
    ...(arrivedHere ? { tcp_m: nextTcp, joints: nextJoints, gripperPct: nextGripperPct, poseJointsDeg: proposal.targetJointsDeg || null } : {}),
    ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}),
    ...(estopTicked && !dryRunRequested ? { estop: { ...(rt.estop || {}), hardwareStatus: "VERIFIED_OPERATOR" } } : {}),
    trust: { ...(rt.trust || {}), level: state.trust.level, cleanRuns: (state.trust.cleanRuns || 0) + (dryRunRequested || !arrivedHere ? 0 : 1) },
  });
  if (state.initialized && !dryRunRequested && arrivedHere) incrementCleanRunsOnDisk(workspaceDir);

  let receipt = {
    ...recheck.receiptPreview,
    receiptId: `rcpt-${sha256Hex(proposal.planHash + Date.now()).slice(0, 12)}`,
    verdict: "ALLOW",
    denyCodes: [],
    executed: arrivedHere,
    executedOnHardware: onHardware,
    simulated,
    dryRun: dryRunRequested,
    forwardedToBridge,
    forwardedToGateway,
    finalTcp_m: nextTcp,
    humanConfirmed,
    estopVerified: estopTicked,
  };
  if (state.initialized) receipt = recordSignedReceiptOnDisk({ workspaceDir, receipt });
  pushRuntimeReceipt(workspaceDir, receipt);

  if (state.initialized) {
    try {
      const pFile = path.join(workspaceDir, PENDING_PROPOSAL_REL);
      if (fs.existsSync(pFile)) fs.unlinkSync(pFile);
    } catch {
      // non-fatal
    }
  }
  const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
  const headline = onHardware ? "The robot moved."
    : forwardedToBridge ? "The plan passed its checks. The gate did not say that the robot moved."
      : forwardedToGateway ? "Sent to the gateway (:8080). It did not say that anything moved."
        : SIMULATION_ONLY;

  return {
    content: [{
      type: "text",
      text: [
        headline,
        `${simulated ? "Simulated" : "Plan"}: ${proposal.goal}. Smallest gap: ${recheck.minMarginMm} mm.`,
        `Record: ${receipt.receiptId}${simulated ? " (marked as simulated)" : ""}${receipt.signature ? `, signed with key ${receipt.signature.kid}` : ""}.`,
        ...glanceText(nextState).split("\n"),
      ].join("\n"),
    }],
    structuredContent: {
      ...nextState,
      executed: arrivedHere,
      executedOnHardware: onHardware,
      simulated,
      dry_run: dryRunRequested,
      verdict: "ALLOW",
      final_tcp: nextTcp,
      planHash: proposal.planHash,
      clearanceMm: recheck.minMarginMm,
      checkLatencyUs: recheck.checkLatencyUs,
      execution: { executed: arrivedHere, executedOnHardware: onHardware, simulated, dryRun: dryRunRequested, verdict: "ALLOW", denyCodes: [], finalTcp_m: nextTcp, receipt, forwardedToBridge, bridgeResponse, forwardedToGateway, gatewayResponse },
    },
  };
}

function resolveSwarmBridge(workspaceDir, stateLike = null, gateUrlOverride = null) {
  const rawOverride = typeof gateUrlOverride === "string" ? gateUrlOverride.trim() : "";
  if (rawOverride) {
    const chk = normalizeGateUrl(rawOverride);
    if (!chk.ok) return { ok: false, error: chk.error, bridge: null };
    return {
      ok: true,
      bridge: createLiveBridge({
        cellUrl: chk.url,
        gatewayUrl: stateLike?.gatewayUrl || process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080",
        bearerToken: readGatewayBearerToken(workspaceDir),
      }),
    };
  }
  return { ok: true, bridge: createBridgeForState(workspaceDir, stateLike) };
}

function latchWorkspaceRuntimeHold(targetWs, holdReason, { auditEvent = "SOFTWARE_HOLD_ENGAGED", auditDetails = {} } = {}) {
  try {
    if (!targetWs || !fs.existsSync(targetWs)) return { latched: false, auditLogged: false, error: "workspace directory does not exist" };
    const st = loadCellState(targetWs, STATE_DIR);
    const rt = readRuntimeState(targetWs, STATE_DIR);
    const wasL3 = st.trust?.level === "L3_FROZEN";
    holdPresses.set(path.resolve(targetWs), performance.now());
    revokeAutonomyLease(targetWs, `software_hold:${holdReason}`);
    patchRuntimeState(targetWs, STATE_DIR, {
      armed: false,
      ...(wasL3 ? { trust: { ...(rt.trust || {}), level: "L0_OBSERVE", leaseExpiresAt: null } } : {}),
      estop: { ...(rt.estop || {}), hardwareStatus: st.estop?.hardwareStatus || "unknown", softwareHold: true, holdReason, heldAt: new Date().toISOString() },
    });
    if (wasL3 && st.initialized) {
      setTrustTierOnDisk({ workspaceDir: targetWs, level: "L0_OBSERVE", reason: `software_hold_demote:${holdReason}`, leaseExpiresAt: null });
    }
    let auditLogged = false;
    if (st.initialized) {
      appendAuditEntry(
        targetWs,
        auditEvent,
        { reason: holdReason, safety_credit: "0 PL/SIL", is_hardware_estop: false, ...auditDetails },
        "graft-workbench",
      );
      auditLogged = true;
    }
    return { latched: true, auditLogged, error: null };
  } catch (err) {
    return { latched: false, auditLogged: false, error: err?.message || String(err) };
  }
}

async function engageScopedSegmentHold(
  workspaceDir,
  { scopeUri, reason, source = "software_hold", includeSwarmHold = true, gateUrl = null } = {},
) {
  const holdReason = (reason && String(reason).trim()) || "Operator segment software HOLD engaged";
  const now = new Date().toISOString();
  const receiptId = `seg-hold-${crypto.randomBytes(6).toString("hex")}`;
  const parsed = parseScopeUri(String(scopeUri || ""));
  const swarmHold = (uri, why, latchLocalCell) => {
    const { bridge } = resolveSwarmBridge(workspaceDir, null, gateUrl);
    return bridge ? bridge.engageSwarmHold({ scopeUri: uri, reason: why, source, latchLocalCell }) : null;
  };

  // Fail-closed: a malformed scopeUri on an emergency software HOLD still holds the cell on this
  // computer and asks for a global "*" HOLD on the swarm board, rather than silently doing nothing.
  if (!parsed.ok) {
    const failReason = `${holdReason} [fail-closed malformed scopeUri: ${parsed.error}]`;
    const sending = sendHold(workspaceDir, failReason, {
      source,
      gateUrl,
      auditEvent: "SEGMENT_SOFTWARE_HOLD_FAIL_CLOSED",
      auditDetails: { receipt_id: receiptId, raw_scope_uri: String(scopeUri || ""), scope_error: parsed.error, source },
    });
    const [sent, swarmHoldResponse] = await Promise.all([sending, includeSwarmHold ? swarmHold("*", failReason, true) : null]);
    const reply = holdReply(workspaceDir, failReason, sent, { scopeUri: "*", escalatedFailClosed: true });
    reply.content[0].text += `\nThe scope could not be read (${parsed.error}), so the HOLD was sent for the cell on this computer.`;
    reply.structuredContent.segmentHoldReceipt = {
      receiptId,
      schema: "graft.segment_hold_receipt/0.1",
      scopeUri: "*",
      requestedScopeUri: String(scopeUri || ""),
      escalatedFailClosed: true,
      scopeError: parsed.error,
      reason: failReason,
      source,
      safetyCredit: "0 PL/SIL",
      isHardwareEstop: false,
      estopRequired: true,
      notice: "Software HOLD (0 PL/SIL). The scope could not be read, so the cell on this computer was held and a HOLD for every cell was requested. It never replaces a hardwired ISO 13850 E-stop.",
      timestamp: now,
      matchedCount: 0,
      latchedCount: sent.local.latched ? 1 : 0,
      httpForwardedCount: sent.held ? 1 : 0,
      failedCount: sent.state === "failed" ? 1 : 0,
      allDelivered: sent.state !== "failed",
      cells: [],
      swarmHoldForwarded: Boolean(swarmHoldResponse?.ok),
      ...(swarmHoldResponse ? { swarmHoldResponse } : {}),
      auditLogged: sent.local.auditLogged,
    };
    return reply;
  }

  const scopeListing = listCellsByScope(workspaceDir, parsed.uri);
  const matchedCells = scopeListing.ok ? scopeListing.cells : [];
  const absControlWs = path.resolve(workspaceDir);
  const localCellMatchesScope = matchedCells.some((c) => c.workspaceDir && path.resolve(c.workspaceDir) === absControlWs);
  const rtBefore = readRuntimeState(workspaceDir, STATE_DIR);
  const servesOther = Boolean(rtBefore.bridge?.liveCellDir && path.resolve(rtBefore.bridge.liveCellDir) !== absControlWs);
  const swarming = includeSwarmHold ? swarmHold(parsed.uri, holdReason, localCellMatchesScope) : null;

  const cellReceipts = await Promise.all(
    matchedCells.map(async (cell) => {
      const cellWs = cell.workspaceDir ? path.resolve(cell.workspaceDir) : null;
      const cellHasLocalDir = Boolean(
        cellWs &&
        fs.existsSync(cellWs) &&
        (cellWs === absControlWs || fs.existsSync(path.join(cellWs, ".robot-gate")) || fs.existsSync(path.join(cellWs, "ROBOT.md"))),
      );

      // The gate of this cell first; this server's own latch while the gate answers.
      let targetGateUrl = cell.gateUrl || null;
      let answer = null;
      if (targetGateUrl) {
        answer = postHoldToGate(targetGateUrl, { reason: holdReason, scopeUri: parsed.uri, source });
      } else if (cellWs === absControlWs && !servesOther) {
        const boundBridge = createBridgeForState(workspaceDir);
        targetGateUrl = boundBridge.cellUrl;
        answer = boundBridge.engageHold(holdReason, { scopeUri: parsed.uri, source });
      }
      const real = Boolean(cell.gateUrl) || Boolean(cellWs && isRealCell(cellWs));

      const local = cellHasLocalDir
        ? latchWorkspaceRuntimeHold(cellWs, holdReason, {
            auditEvent: "SEGMENT_SOFTWARE_HOLD_ENGAGED",
            auditDetails: {
              receipt_id: receiptId,
              scope_uri: parsed.uri,
              cell_id: cell.id,
              cell_name: cell.cellName,
              cell_scope_uri: cell.scopeUri || null,
              source,
            },
          })
        : { latched: false, auditLogged: false, error: null };

      const res = answer ? await answer : null;
      const state = res && !(res.refused && !real) ? readHoldReply(res) : local.latched && !real ? "practice" : "failed";
      if (cellHasLocalDir) {
        patchRuntimeState(cellWs, STATE_DIR, {
          holdFailed: state === "failed" ? { at: now, reason: res?.error || "no gate confirmed the HOLD" } : null,
        });
      }
      const httpForwarded = state === "on" || state === "incomplete";
      const ok = state !== "failed";
      return {
        cellId: cell.id,
        cellName: cell.cellName,
        domain: cell.domain || "factory",
        scopeUri: cell.scopeUri || null,
        gateUrl: targetGateUrl,
        state,
        localLatched: local.latched,
        auditLogged: local.auditLogged,
        httpForwarded,
        httpStatus: res?.status ?? null,
        httpLatencyMs: res?.latencyMs ?? null,
        ok,
        error: ok ? null : res?.error || (res ? "The gate did not confirm the HOLD" : local.error || "No gate is known for this cell"),
        ...(res?.data ? { response: res.data } : {}),
        safetyCredit: "0 PL/SIL",
        isHardwareEstop: false,
        timestamp: now,
      };
    }),
  );

  const notReached = cellReceipts.filter((r) => !r.ok);
  const latchedCount = cellReceipts.filter((r) => r.localLatched).length;
  const httpForwardedCount = cellReceipts.filter((r) => r.httpForwarded).length;
  const failedCount = notReached.length;
  const allDelivered = matchedCells.length > 0 && failedCount === 0;
  const reachedNone = cellReceipts.every((r) => !r.ok);

  // The person pressed HOLD and it reached nothing: hold at least the cell on this computer.
  const fallback = reachedNone && !localCellMatchesScope ? await sendHold(workspaceDir, holdReason, { source }) : null;
  const swarmHoldResponse = swarming ? await swarming : null;
  const swarmHoldForwarded = Boolean(swarmHoldResponse?.ok);

  let auditLogged = cellReceipts.some((r) => r.auditLogged);
  if (hasCellCharterOnDisk(workspaceDir)) {
    try {
      appendAuditEntry(
        workspaceDir,
        "SEGMENT_SOFTWARE_HOLD_ENGAGED",
        {
          receipt_id: receiptId,
          scope_uri: parsed.uri,
          reason: holdReason,
          source,
          matched_cell_ids: matchedCells.map((c) => c.id),
          latched_count: latchedCount,
          http_forwarded_count: httpForwardedCount,
          failed_count: failedCount,
          safety_credit: "0 PL/SIL",
          is_hardware_estop: false,
        },
        "graft-workbench",
      );
      auditLogged = true;
    } catch {
      // non-fatal
    }
  }

  const segmentHoldReceipt = {
    receiptId,
    schema: "graft.segment_hold_receipt/0.1",
    scopeUri: parsed.uri,
    reason: holdReason,
    source,
    safetyCredit: "0 PL/SIL",
    isHardwareEstop: false,
    estopRequired: true,
    notice: "Software Segment HOLD (0 PL/SIL). Propagates POST /v1/hold to cells matching scopeUri only; never replaces hardwired ISO 13850 E-stops or ISO 13849-1 safety relays.",
    timestamp: now,
    matchedCount: matchedCells.length,
    latchedCount,
    httpForwardedCount,
    failedCount,
    allDelivered,
    cells: cellReceipts,
    swarmHoldForwarded,
    ...(swarmHoldResponse ? { swarmHoldResponse } : {}),
    auditLogged,
  };

  if (!hasRecentRead(workspaceDir)) await refreshGate(workspaceDir);
  const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const state = reachedNone
    ? "failed"
    : failedCount > 0 || cellReceipts.some((r) => r.state === "incomplete")
      ? "incomplete"
      : cellReceipts.every((r) => r.state === "practice") ? "practice" : "on";
  const doNow = failedCount > 0 || reachedNone ? "Use that robot's own stop now: its red E-stop (ISO 13850), or cut its power." : state === "incomplete" ? stopNowOf(nextState) : null;
  const lines = [];
  if (matchedCells.length === 0) {
    lines.push("HOLD FAILED. This scope matched no robot, so nothing was held.", `Tell the person now: ${doNow}`);
  } else if (failedCount > 0) {
    lines.push(
      `HOLD FAILED for ${failedCount} of ${matchedCells.length} cells. Tell the person now: ${doNow}`,
      ...notReached.map((r) => `  Not reached: ${r.cellName} (${r.error}). The robot may still move.`),
    );
  }
  for (const r of cellReceipts.filter((c) => c.ok)) {
    lines.push(
      r.state === "practice" ? `  ${r.cellName}: practice cell, no gate was ever connected, so no robot was stopped.`
        : r.state === "incomplete" ? `  ${r.cellName}: HOLD is on, but one of its stop steps failed.`
          : `  ${r.cellName}: HOLD is on.`,
    );
  }
  if (fallback) {
    lines.push(
      fallback.held ? `The cell on this computer was held too: HOLD is on${fallback.otherDir ? ` for ${fallback.otherDir}` : ""}.`
        : fallback.state === "practice" ? "The open folder is a practice cell. It was held too. No robot is connected to it."
          : `The HOLD for the cell on this computer failed too. ${fallback.glance?.stop_now || stopNowOf(nextState)}`,
    );
  }
  lines.push(`Group: ${parsed.uri}. HOLD is software only (0 PL/SIL). It never replaces a hardwired E-stop (ISO 13850).`);

  return {
    ...(state === "failed" ? { isError: true } : {}),
    content: [{ type: "text", text: lines.join("\n") }],
    structuredContent: {
      ...nextState,
      holdAction: {
        ok: state === "on" || state === "practice",
        state,
        words: matchedCells.length === 0 ? "HOLD FAILED. This scope matched no robot, so nothing was held."
          : failedCount > 0 ? `HOLD did not reach ${notReached.map((r) => r.cellName).join(", ")}. The robot may still move.`
            : holdWords[state],
        do_now: doNow,
        softwareHold: localCellMatchesScope ? state !== "failed" : Boolean(nextState.estop?.softwareHold),
        reason: holdReason,
        scopeUri: parsed.uri,
        matchedCount: matchedCells.length,
        httpForwardedCount,
        failedCount,
        notReached: notReached.map((r) => ({ cellId: r.cellId, cellName: r.cellName, error: r.error })),
        ...(fallback ? { thisComputer: { state: fallback.state, workspaceDir: fallback.otherDir || workspaceDir } } : {}),
        bridgeForwarded: httpForwardedCount > 0,
        safetyCredit: "0 PL/SIL",
        isHardwareEstop: false,
      },
      segmentHoldReceipt,
    },
  };
}

// Agents engage a HOLD; people release it. No tool here (model or app-only: a server cannot tell
// a model's call from a click) releases a HOLD on the gate, and none clears the Workbench's own
// latch on its say-so. The Workbench latch follows the gate: it clears only when the gate serving
// this cell says no HOLD is on AND its audit holds a release (`harness.estop_clear` ALLOW, which
// the gate writes only after a release with the clear token) newer than this latch.
function holdReleaseRefusalText(workspaceDir) {
  const cell = JSON.stringify(String(workspaceDir || "<cell>"));
  return (
    "REFUSED: an AI agent cannot release a HOLD. A person at the robot releases it: " +
    `run \`robot-gate hold release --dir ${cell}\` in a terminal there, or use Release in the Cell Console with the clear token. ` +
    "After that release the Workbench follows the gate. Engaging a HOLD is always allowed."
  );
}

function toAuditSecond(iso) {
  const t = Date.parse(String(iso || ""));
  if (!Number.isFinite(t)) return null;
  return new Date(Math.floor(t / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

async function followPersonHoldRelease(workspaceDir) {
  const latch = () => readRuntimeState(workspaceDir, STATE_DIR).estop || {};
  const pressedBefore = Boolean(latch().softwareHold);
  // This read already follows a person's release (recordGateRead), as every other reply does.
  const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
  const refuse = (why, extra = {}) => ({
    isError: true,
    content: [{ type: "text", text: `${holdReleaseRefusalText(workspaceDir)}${why ? ` (${why})` : ""}` }],
    structuredContent: {
      ...stateBefore,
      holdAction: {
        ok: false,
        softwareHold: holdBlocks(stateBefore),
        error: "HOLD_RELEASE_PERSON_ONLY",
        personSteps: [`robot-gate hold release --dir ${String(workspaceDir)}`, "Cell Console: Release with the clear token"],
        ...(why ? { detail: why } : {}),
        ...extra,
      },
    },
  });
  const est = latch();
  if (stateBefore.estop?.softwareHold && stateBefore.mode === "live_bridge" && readRuntimeState(workspaceDir, STATE_DIR).gate?.good) {
    return refuse("the gate still holds");
  }
  if (!est.softwareHold) {
    if (pressedBefore && est.releasedAt) {
      return {
        content: [{ type: "text", text: `A person released the HOLD at the robot (gate release ${est.releasedAt}). The Workbench HOLD now follows it. Active trust: ${stateBefore.trust.level}.` }],
        structuredContent: { ...stateBefore, holdAction: { ok: true, softwareHold: false, followedGateRelease: true, gateReleaseAt: est.releasedAt } },
      };
    }
    if (holdBlocks(stateBefore)) return refuse("the gate does not answer now, and it held when it was last read");
    return {
      content: [{ type: "text", text: "No Workbench HOLD is on. Nothing was changed." }],
      structuredContent: { ...stateBefore, holdAction: { ok: true, softwareHold: false, changed: false } },
    };
  }
  if (stateBefore.mode !== "live_bridge" || !isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
    return refuse(`the gate of this cell does not answer now; run robot-gate status --dir ${JSON.stringify(workspaceDir)} and do its next step, then release at the robot`);
  }
  if (!readRuntimeState(workspaceDir, STATE_DIR).gate?.good) return refuse("the gate did not say whether a HOLD is on");

  // The gate is not holding, but no person released anything after this Workbench HOLD (the gate
  // was down when it latched, or the latch predates this rule). Put the HOLD on the gate too
  // (engaging is always allowed), so the person's release at the robot is what ends it.
  const reason = String(est.holdReason || "Workbench HOLD forwarded to the gate");
  const fwd = await createBridgeForState(workspaceDir, stateBefore).engageHold(reason, { source: "graft-workbench" });
  const forwarded = readHoldReply(fwd) !== "failed";
  if (stateBefore.initialized) appendAuditEntry(workspaceDir, "SOFTWARE_HOLD_FORWARDED_FOR_PERSON_RELEASE", { reason, gateHoldForwarded: forwarded }, "graft-workbench");
  return refuse(
    forwarded
      ? "the gate had no HOLD and no release after this Workbench HOLD, so the HOLD was put on the gate"
      : `the gate had no release after this Workbench HOLD, and putting the HOLD on the gate failed (${fwd?.error || "refused"})`,
    { gateHoldForwarded: forwarded },
  );
}

/** Keep the HOLD on this server's side too, so nothing starts from here whatever the gate says. */
function latchHere(workspaceDir, holdReason, opts = {}) {
  holdPresses.set(path.resolve(workspaceDir), performance.now());
  const res = latchWorkspaceRuntimeHold(workspaceDir, holdReason, opts);
  if (!res.latched) {
    const rt = readRuntimeState(workspaceDir, STATE_DIR);
    patchRuntimeState(workspaceDir, STATE_DIR, {
      armed: false,
      estop: { ...(rt.estop || {}), softwareHold: true, holdReason, heldAt: new Date().toISOString() },
    });
  }
  return res;
}

/**
 * HOLD. The request goes to the gate on this computer first, whichever folder is open, before any
 * status read, with 3 seconds to answer. Only the gate's answer (or a read right after it) makes it
 * a HOLD on a robot. `state`: "on", "incomplete", "failed", or "practice" (no gate was ever
 * connected and none listens here, so only the practice cell is held).
 */
async function sendHold(workspaceDir, holdReason, { source = "software_hold", gateUrl = null, auditEvent, auditDetails } = {}) {
  const resolved = resolveSwarmBridge(workspaceDir, null, gateUrl);
  const bridge = resolved.bridge || createBridgeForState(workspaceDir);
  const answer = bridge.engageHold(holdReason, { source });
  const before = readRuntimeState(workspaceDir, STATE_DIR);
  const gateway = before.bridge?.gatewayReachable
    ? bridge.dispatchGateway({ action: "software_hold", reason: holdReason, source: "software_hold" }).catch(() => null)
    : null;
  const local = latchHere(workspaceDir, holdReason, { ...(auditEvent ? { auditEvent } : {}), ...(auditDetails ? { auditDetails } : {}) });
  const res = await answer;
  let state = readHoldReply(res);

  // A lost answer is not a lost HOLD: one read can still show it. After a failure it gets 1.5
  // seconds, because a person waits for the words "HOLD FAILED".
  const gate = res.refused
    ? { answered: false, good: false, askedAt: performance.now() }
    : await bridge.readGate(state === "failed" ? { timeoutMs: 1500 } : {});
  const ready = gate.good ? gate.ready.data : null;
  if (ready) state = !ready.hold_latched ? "failed" : ready.hold?.complete === false ? "incomplete" : "on";
  const serves = gate.answered ? gateServes(workspaceDir, gate) : null;
  const otherDir = serves && path.resolve(serves) !== path.resolve(workspaceDir) ? serves : null;
  const real = isRealCell(workspaceDir, before);
  const held = state === "on" || state === "incomplete";
  if (!gateUrl) await recordGateRead(workspaceDir, bridge, gate, gate.answered && !otherDir);
  if (gateway) await gateway;

  const none = !held && res.refused && !real;
  // This folder's own robot: a HOLD on another cell's gate does not reach it.
  const here = none || (held && otherDir && !real) ? "practice" : held && otherDir ? "failed" : state;
  if (here === "failed") {
    patchRuntimeState(workspaceDir, STATE_DIR, { holdFailed: { at: new Date().toISOString(), reason: res.error || "the gate did not confirm the HOLD" } });
  } else {
    patchRuntimeState(workspaceDir, STATE_DIR, { holdFailed: null });
  }
  const glance = ready ? glanceOf(ready) : null;
  return { state: none ? "practice" : state, here, held, res, glance, otherDir, real, local, gate };
}

const holdWords = {
  on: "HOLD is on. The gate refuses every move.",
  incomplete: "HOLD is on, but one of its stop steps failed.",
  failed: HOLD_NOT_CONFIRMED,
  practice: "HOLD is on in this practice cell. No gate was ever connected here, so no robot was stopped.",
};

async function engageSoftwareHold(workspaceDir, reason, opts = {}) {
  const scopeUri = opts?.scopeUri ?? opts?.scope_uri;
  if (scopeUri !== undefined && scopeUri !== null && String(scopeUri).trim() !== "") {
    return await engageScopedSegmentHold(workspaceDir, {
      scopeUri: String(scopeUri),
      reason,
      source: opts.source || "software_hold",
      includeSwarmHold: opts.includeSwarmHold !== false,
      gateUrl: opts.gateUrl || opts.gate_url || null,
    });
  }

  const holdReason = (reason && String(reason).trim()) || "Operator software HOLD engaged";
  const sent = await sendHold(workspaceDir, holdReason, { source: opts.source || "software_hold", gateUrl: opts.gateUrl || opts.gate_url || null });
  return holdReply(workspaceDir, holdReason, sent);
}

/** The answer to a HOLD, written for the AI to pass on at once. */
function holdReply(workspaceDir, holdReason, sent, extra = {}) {
  const cell = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  // The open folder's own robot did not get it, though another cell's gate did.
  const missed = sent.held && sent.here === "failed";
  const state = missed ? "failed" : sent.state;
  const stopNow = sent.glance?.stop_now || stopNowOf(cell);
  const doNow = state === "failed" ? stopNow : state === "incomplete" ? stopNow : null;
  const heldOther = sent.otherDir && sent.held;
  const heldName = heldOther ? readGateEmbodiment(sent.otherDir) || path.basename(sent.otherDir) : null;
  // The robot that got the HOLD is the one to show, also when a practice folder is open.
  const shown = heldOther && !missed && sent.glance
    ? { ...cell, glance: sent.glance, glanceCell: { kind: "real", name: heldName, read_at: sent.gate?.readAt || null }, workspaceDir: sent.otherDir }
    : cell;

  const lines = [];
  if (state === "failed") {
    lines.push(`HOLD FAILED. Tell the person now: ${stopNow}`, missed ? `No gate answered for this cell. ${HOLD_NOT_CONFIRMED}` : HOLD_NOT_CONFIRMED, "Then press HOLD again.");
    if (sent.res.error) lines.push(`What the gate said: ${sent.res.error}`);
  } else if (state === "incomplete") {
    lines.push(`Tell the person now: ${stopNow}`);
  }
  if (missed) lines.push(`HOLD is on for the other cell this computer's gate serves: ${heldName} (${sent.otherDir}).`);
  lines.push(...glanceText(shown).split("\n"));
  if (state === "practice") lines.push(holdWords.practice, "If a real robot is moving, use its own stop now: press the red E-stop, or cut its power.");
  if (heldOther && !missed) lines.push(`The HOLD went to the cell this computer's gate serves: ${heldName} (${sent.otherDir}). The open folder is another cell.`);

  return {
    ...(state === "failed" ? { isError: true } : {}),
    content: [{ type: "text", text: lines.join("\n") }],
    structuredContent: {
      ...cell,
      ...(shown !== cell ? { glance: shown.glance, glanceCell: shown.glanceCell, glanceOfHeldCell: true } : {}),
      holdAction: {
        ok: state === "on" || state === "practice",
        state,
        words: missed ? HOLD_NOT_CONFIRMED : holdWords[state],
        do_now: doNow,
        softwareHold: state !== "failed",
        reason: holdReason,
        bridgeForwarded: sent.held,
        heldCell: heldOther ? { workspaceDir: sent.otherDir, name: heldName } : null,
        safetyCredit: "0 PL/SIL",
        isHardwareEstop: false,
        ...(sent.res.error ? { error: sent.res.error } : {}),
        bridgeResponse: sent.res,
        ...extra,
      },
    },
  };
}

/** What a change of bounds did, in words. The server compares with the signed limits, not the page. */
function boundsWords(diff, signed = true) {
  const list = (dir) => diff.changes.filter((c) => c.direction === dir).map((c) => c.detail || `${c.target.replace(/^workspace\./, "").replace("_", " ")} ${c.from} to ${c.to}`).join("; ");
  const wide = list("WIDENED"), tight = list("TIGHTENED");
  const done = signed ? " Signed now." : "";
  if (!wide && !tight) return `The limits are the same as before.${done}`;
  return `${wide ? `WIDER limits: ${wide}.` : ""}${wide && tight ? " " : ""}${tight ? `Tighter limits: ${tight}.` : ""}${done}`;
}

const limitsText = ({ workspace, limits }) => `x ${workspace.min_m[0]} to ${workspace.max_m[0]}, y ${workspace.min_m[1]} to ${workspace.max_m[1]}, z ${workspace.min_m[2]} to ${workspace.max_m[2]} m, at most ${limits.maxVelocityMps} m/s and ${limits.maxForceN} N`;

const boundsFromArgs = (args) => plannedBounds({
  preset: args.preset, mountHeightMm: args.mountHeightMm, addChassisKeepOut: Boolean(args.addChassisKeepOut),
  cncTendingTemplate: args.cncTendingTemplate || args.cnc_tending_template || "none",
});

/**
 * Why a new cell must not be written over the one in this folder, or null. Never while the motors
 * are on, never while a real cell's gate cannot be asked, and otherwise only when a person said so.
 */
async function scaffoldRefusal(workspaceDir, args) {
  if (!hasCellCharterOnDisk(workspaceDir) && !fs.existsSync(path.join(workspaceDir, "gate.yaml"))) return null;
  await refreshGate(workspaceDir);
  const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const real = state.glanceCell.kind === "real";
  const now = { workspace: state.envelope.workspace, keepOuts: state.envelope.keepOuts, limits: state.limits };
  const next = boundsFromArgs(args);
  const refuse = (code, words) => ({
    isError: true,
    content: [{ type: "text", text: `${words}\n${glanceText(state)}` }],
    structuredContent: { ...state, ok: false, error: words, code, scaffoldResult: { written: false, code, words, signedLimits: now, newLimits: next } },
  });
  if (real && state.mode === "no_answer") {
    return refuse("GATE_NO_ANSWER", "Nothing was written. A signed cell is in this folder, and its gate does not answer, so the motors may be on.");
  }
  if (real && state.armed) {
    return refuse("MOTORS_ON", "Nothing was written. This cell's motors are on. Lock the motors first, then set the cell up again.");
  }
  if (args.replaceExisting !== true) {
    const phones = /^\s*(?:hitl_)?approvers:/m.test(state.charter.robotMdText) ? " The new cell knows no phone, so a phone must be paired again." : "";
    return refuse("CELL_EXISTS", `Nothing was written. A signed cell is already in this folder: ${state.cellName}. Signed now: ${limitsText(now)}. The new one would sign: ${limitsText(next)}.${phones} To replace it, ask the person first, then send replaceExisting: true. The old files are kept in a dated folder.`);
  }
  return null;
}

function scaffoldWords(result, presetId) {
  return [
    `The cell is set up: ${result.cellName} (${presetId}), in ${result.workspaceDir}.`,
    `Signed limits: ${limitsText(result.signedLimits)}. Keep out of: ${result.keepOutIds.join(", ") || "none"}.`,
    `Signed files: ${result.signedFiles.filter((f) => !f.startsWith(".robot-gate/")).join(", ")}. The other files are written, not signed.`,
    ...(result.replacedDir ? [`The old files are in ${path.join(result.workspaceDir, result.replacedDir)}.`] : []),
    "It starts at L0 · OBSERVE: it looks only, and makes no moves.",
  ].join("\n");
}

function writeScaffoldedCellAndReset(workspaceDir, args) {
  const presetId = normalizePresetId(args.preset || "demo-arm");
  const presetObj = getPreset(presetId);
  const cellName = (args.cellName || args.cell_name || `${presetId}-cell-01`).trim();
  const organization = (args.organization || args.org || "Graft Robotics Lab").trim();
  const mergedOptIn = {
    ...(args.optIn && typeof args.optIn === "object" ? args.optIn : {}),
    ...(args.enableCellMemory !== undefined ? { cellMemory: Boolean(args.enableCellMemory) } : {}),
    ...(args.enableLocalVlm !== undefined ? { localVlm: Boolean(args.enableLocalVlm) } : {}),
    ...(args.enableMicroHead !== undefined ? { microHead: Boolean(args.enableMicroHead) } : {}),
  };
  const normOptIn = normalizeOptInConfig(mergedOptIn);
  const result = scaffoldCell({
    workspaceDir,
    preset: presetId,
    cellName,
    organization,
    optIn: mergedOptIn,
    mountHeightMm: args.mountHeightMm,
    addChassisKeepOut: Boolean(args.addChassisKeepOut),
    cncTendingTemplate: args.cncTendingTemplate || args.cnc_tending_template || "none",
  });
  if (normOptIn.cellMemory) {
    try {
      initCellMemory(workspaceDir, { packId: "default", cellId: result.cellName, presetId });
    } catch {
      // non-fatal
    }
  }
  if (normOptIn.localVlm) {
    try {
      const vlmPatch = {
        useLocalVlm: true,
        ...(args.localVlmBackend ? { localVlmBackend: args.localVlmBackend } : {}),
        ...(args.localVlmEndpoint ? { localVlmEndpoint: args.localVlmEndpoint } : {}),
        ...(args.localVlmModel ? { localVlmModel: args.localVlmModel } : {}),
        ...(args.localVlmAdapter ? { localVlmAdapter: args.localVlmAdapter } : {}),
      };
      configureWatchSpace(workspaceDir, vlmPatch, presetId);
      if (normOptIn.cellMemory) setCascadePolicy(workspaceDir, vlmPatch);
    } catch {
      // non-fatal
    }
  }
  patchRuntimeState(workspaceDir, STATE_DIR, {
    preset: presetId,
    envelope: null,
    limits: null,
    cellName: result.cellName,
    organization: result.organization,
    tcp_m: presetObj.home_m,
    joints: computeAnalyticalJoints(presetId, presetObj.home_m),
    poseJointsDeg: null,
    armed: false,
    gripperPct: 50,
    lastProposal: null,
    trust: { level: "L0_OBSERVE", cleanRuns: 0, leaseExpiresAt: null },
  });
  pushRuntimeReceipt(workspaceDir, result.receipt);
  const clientName = String(args.clientName || args.client_name || "").trim();
  const factoryName = String(args.factoryName || args.factory_name || "").trim();
  const lineName = String(args.lineName || args.line_name || "").trim();
  const trayRecipeId = String(args.trayRecipeId || args.tray_recipe_id || "").trim();
  const cncTpl = String(args.cncTendingTemplate || args.cnc_tending_template || "none").trim().toLowerCase();
  const domainArg = String(args.domain || "").trim().toLowerCase();
  const hasDcArgs = Boolean(
    domainArg === "datacenter" ||
    args.tenant || args.campus || args.hall || args.pod || args.row || args.aisle || args.rack || args.bay || args.subfloor,
  );
  if (hasDcArgs) {
    try {
      registerDatacenterCell(workspaceDir, {
        cellName: result.cellName,
        cellWorkspaceDir: result.workspaceDir,
        preset: presetId,
        tenant: args.tenant || clientName || organization,
        campus: args.campus,
        hall: args.hall,
        pod: args.pod,
        row: args.row,
        aisle: args.aisle,
        rack: args.rack,
        bay: args.bay,
        subfloor: args.subfloor,
        scopeUri: args.scopeUri || args.scope_uri,
        clearance: args.clearance,
        gateUrl: args.gateUrl || args.gate_url,
        robotRole: args.robotRole || args.robot_role,
      });
    } catch {
      // non-fatal
    }
  } else if (clientName || factoryName || lineName || trayRecipeId || args.scopeUri || (cncTpl && cncTpl !== "none")) {
    try {
      upsertCatalogCell(workspaceDir, {
        cellName: result.cellName,
        cellWorkspaceDir: result.workspaceDir,
        preset: presetId,
        cncTendingTemplate: cncTpl,
        clientName: clientName || organization,
        factoryName: factoryName || "Primary Shop",
        lineName: lineName || "Line 1",
        activeTrayRecipeId: trayRecipeId || null,
        scopeUri: args.scopeUri || args.scope_uri,
        clearance: args.clearance,
        gateUrl: args.gateUrl || args.gate_url,
        robotRole: args.robotRole || args.robot_role,
      });
    } catch {
      // non-fatal
    }
  }
  setActiveWorkspaceDir(result.workspaceDir, {
    cellName: result.cellName,
    preset: presetId,
    setAsDefault: Boolean(args.setAsDefault ?? args.set_as_default),
  });
  return { presetId, result, state: enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { resolvedFrom: "explicit" }) };
}

function buildHelperSensorPairing(workspaceDir) {
  try {
    const lanAddresses = getLanAddresses();
    const lanHost = pickPhoneAddress(lanAddresses);
    const httpPort = Number(process.env.GRAFT_LIDAR_PORT || 8788) || 8788;
    const httpsPort = Number(process.env.GRAFT_LIDAR_HTTPS_PORT || 8789) || 8789;
    const tokInfo = loadOrCreateSensorToken(workspaceDir);
    const httpUrl = `http://${lanHost}:${httpPort}`;
    const httpsBaseUrl = `https://${lanHost}:${httpsPort}`;
    const browserUrl = `${httpsBaseUrl}/?token=${encodeURIComponent(tokInfo.token)}`;
    const appUri = `graft-lidar://pair?url=${encodeURIComponent(httpUrl)}&token=${encodeURIComponent(tokInfo.token)}`;
    const browserQrSvg = renderQrSvg(browserUrl, { moduleSize: 4, quietZone: 4, dark: "#000000", light: "#ffffff" });
    const appQrSvg = renderQrSvg(appUri, { moduleSize: 4, quietZone: 4, dark: "#000000", light: "#ffffff" });
    return {
      ok: true,
      lanHost,
      lanAddresses,
      httpUrl,
      httpsBaseUrl,
      browserUrl,
      appUri,
      token: tokInfo.token,
      browserQrSvg,
      appQrSvg,
      modes: {
        browser: "Any iPhone, iPad, or Android browser (RGB + IMU; Safari does not expose ARKit LiDAR).",
        app: "Native Graft Eye app on iPhone Pro or iPad Pro (RGB + metric ToF LiDAR depth + 6-DoF ARKit pose).",
      },
      safetyNotice: "0 PL/SIL ephemeral helper sensor only; zero actuation or L3 unlock authority.",
    };
  } catch {
    return null;
  }
}

/* -------------------------------------------------------------------------- */
/*  Tool Dispatcher                                                           */
/* -------------------------------------------------------------------------- */

function buildBoundsSummary(state) {
  return {
    workspace: { min: state.envelope.workspace.min_m, max: state.envelope.workspace.max_m },
    keepOuts: state.envelope.keepOuts.map((k) => ({ id: k.id, label: k.id, min: k.min_m, max: k.max_m })),
  };
}

function listAvailableCameras(oakdHealth, iphoneParticipant) {
  const ip = iphoneParticipant || normalizeIphoneParticipant(null);
  const cams = [
    { id: "auto", source: "auto", device: null, label: oakdHealth?.ok ? "Auto (OAK-D Lite)" : ip.connected ? `Auto (${ip.deviceName})` : "Auto (Best Camera)" },
    {
      id: "oakd",
      source: "overhead",
      device: "oakd-lite",
      label: oakdHealth?.ok ? `Overhead / OAK-D Lite${oakdHealth.mxid ? ` (${oakdHealth.mxid.slice(-4)})` : ""} · Depth` : "Overhead / OAK-D (:8787 offline)",
      online: Boolean(oakdHealth?.ok),
    },
    { id: "wrist", source: "wrist", device: "/dev/video0", label: "Wrist Camera (:8785)", online: null },
    {
      id: "side",
      source: "side",
      device: "iphone-lidar",
      label: ip.connected
        ? `${ip.deviceName}${ip.hasLidar ? " · LiDAR" : " · RGB"} (${ip.fps}fps)`
        : "iPhone LiDAR Side Cam (:8788 offline)",
      online: ip.connected,
      hasLidar: ip.hasLidar,
      sourceTag: ip.sourceTag,
    },
  ];
  const seenCards = new Set();
  try {
    const sysDir = "/sys/class/video4linux";
    if (fs.existsSync(sysDir)) {
      const entries = fs.readdirSync(sysDir).filter((n) => /^video\d+$/.test(n)).sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)));
      for (const ent of entries) {
        const namePath = path.join(sysDir, ent, "name");
        const rawName = fs.existsSync(namePath) ? fs.readFileSync(namePath, "utf8").trim() : ent;
        if (/pispbe|rpi-hevc|bcm2835-isp|bcm2835-codec|rpivid/i.test(rawName)) continue;
        let devReal = rawName;
        try { devReal = fs.realpathSync(path.join(sysDir, ent, "device")); } catch { /* ignore */ }
        const groupKey = `${rawName}::${devReal}`;
        if (seenCards.has(groupKey)) continue;
        seenCards.add(groupKey);
        const devPath = `/dev/${ent}`;
        cams.push({ id: `usb:${devPath}`, source: "usb", device: devPath, label: `${rawName.replace(/:.*$/, "").trim() || "USB Cam"} (${devPath})`, online: true });
      }
    }
  } catch {
    // ignore non-Linux / restricted sysfs
  }
  if (!cams.some((c) => c.source === "usb")) cams.push({ id: "usb", source: "usb", device: "/dev/video0", label: "USB Webcam (:8785)", online: null });
  return cams;
}

function captureLocalV4l2Jpeg(devPath) {
  return new Promise((resolve) => {
    const chunks = [];
    const proc = spawn("ffmpeg", ["-hide_banner", "-loglevel", "error", "-f", "v4l2", "-video_size", "640x480", "-i", devPath, "-frames:v", "1", "-q:v", "6", "-f", "image2pipe", "-vcodec", "mjpeg", "-"]);
    const timer = setTimeout(() => { try { proc.kill("SIGKILL"); } catch { /* ignore */ } resolve(null); }, 2200);
    proc.stdout.on("data", (d) => chunks.push(d));
    proc.on("error", () => { clearTimeout(timer); resolve(null); });
    proc.on("close", (code) => {
      clearTimeout(timer);
      const buf = Buffer.concat(chunks);
      resolve(code === 0 && buf.length > 256 ? { dataUri: `data:image/jpeg;base64,${buf.toString("base64")}`, bytes: buf.length } : null);
    });
  });
}

/** The demo's own verdict. "READY" is a word for a real cell, so a demo that has not run says that. */
const demoVerdictWords = (demo) => (/^READY/.test(String(demo.status.verdict)) ? "not run yet" : demo.status.verdict);

async function handleToolCall(name, rawArgs) {
  const startedAt = performance.now();
  return await withFreshGlance(await runTool(name, rawArgs), startedAt);
}

async function runTool(name, rawArgs) {
  const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
  const hasExplicitWorkspace = Boolean(
    (typeof args.workspaceDir === "string" && args.workspaceDir.trim()) ||
    (typeof args.workspace_dir === "string" && args.workspace_dir.trim()) ||
    (typeof args.filePath === "string" && args.filePath.trim()),
  );
  const wsCtx = resolveWorkspaceContext(args);
  const workspaceDir = wsCtx.workspaceDir;

  switch (name) {
    /* -------------------- Model-Callable Tools -------------------- */
    case "open_workbench": {
      const tab = normalizeTabName(args.tab);
      const openTrust = typeof args.openTrust === "string" && args.openTrust.trim() ? args.openTrust.trim() : null;
      const state = await loadEnrichedCellState(workspaceDir, {
        probeLive: true,
        readServos: true,
        allowAutoBind: !hasExplicitWorkspace,
        hasExplicitWorkspace,
        resolvedFrom: wsCtx.resolvedFrom,
      });
      return {
        content: [{ type: "text", text: `${formatStateSummary(state, { compact: true })}\nThe Workbench is open (tab: ${tab}).` }],
        structuredContent: {
          ...state,
          tab,
          activeTab: tab,
          openTrust,
          trustTier: state.trust.level,
          tcp: state.tcp_m,
          bounds: buildBoundsSummary(state),
          helperSensorPair: buildHelperSensorPairing(state.workspaceDir || workspaceDir),
          presets: PRESET_LIST,
          demoMoves: DEMO_MOVES,
        },
      };
    }

    case "open_demo_stage": {
      const overrides = {};
      for (const k of ["envPreset", "armProfile", "setup", "ticketSpec", "faultMode", "perturbationTier", "provider", "seed", "incidentPrompt", "occluderEnabled", "cmdbDrift", "humanIntrusion"]) {
        if (args[k] !== undefined) overrides[k] = args[k];
      }
      const demo = args.autoRun
        ? await runDemoEpisode(workspaceDir, overrides)
        : getDemoStageState(workspaceDir, overrides);
      const interop = buildInteropSnippets({ mcpScriptPath: path.join(SCRIPT_DIR, "workbench-mcp.mjs") });
      return {
        content: [
          {
            type: "text",
            text:
              `SIMULATION ONLY. The DuckOps demo is open (${demo.config.envPreset}, ${demo.config.armProfile}). It is not about your cell, and no robot moves.\n` +
              `In the demo: ${demoVerdictWords(demo)}. Planner: ${demo.plannerTrace.actualProvider} (${demo.plannerTrace.model}).\n` +
              "For your own cell call get_cell_status. Software only (0 PL/SIL); it never replaces a hardwired ISO 13850 E-stop.",
          },
        ],
        structuredContent: {
          ...demo,
          interop,
        },
      };
    }

    case "app_demo_stage_action": {
      const action = String(args.action || "state").trim().toLowerCase();
      const overrides = {};
      for (const k of ["envPreset", "armProfile", "setup", "ticketSpec", "faultMode", "perturbationTier", "provider", "seed", "incidentPrompt", "occluderEnabled", "cmdbDrift", "humanIntrusion"]) {
        if (args[k] !== undefined) overrides[k] = args[k];
      }
      let demo;
      if (action === "run_episode") {
        demo = await runDemoEpisode(workspaceDir, overrides);
      } else if (action === "hallucination_guard") {
        demo = runHallucinationGuardDemo(workspaceDir, overrides);
      } else if (action === "toggle_human") {
        const cur = getDemoStageState(workspaceDir);
        demo = await runDemoEpisode(workspaceDir, { ...cur.config, ...overrides, humanIntrusion: !cur.config.humanIntrusion });
      } else if (action === "sync_mujoco") {
        demo = exportDemoSimHandoff(workspaceDir).session;
      } else if (action === "reset") {
        const cur = getDemoStageState(workspaceDir);
        demo = getDemoStageState(workspaceDir, { ...cur.config, ...overrides, humanIntrusion: false });
      } else {
        demo = getDemoStageState(workspaceDir, overrides);
      }
      const interop = buildInteropSnippets({ mcpScriptPath: path.join(SCRIPT_DIR, "workbench-mcp.mjs") });
      return {
        content: [
          {
            type: "text",
            text: `SIMULATION ONLY. DuckOps demo (${action}): ${demoVerdictWords(demo)}. Planner: ${demo.plannerTrace.actualProvider}. (0 PL/SIL)`,
          },
        ],
        structuredContent: {
          ...demo,
          interop,
        },
      };
    }

    case "open_charter_viewer": {
      const state = await loadEnrichedCellState(workspaceDir, {
        probeLive: true,
        readServos: true,
        allowAutoBind: !hasExplicitWorkspace,
        hasExplicitWorkspace,
        resolvedFrom: wsCtx.resolvedFrom,
      });
      return {
        content: [{ type: "text", text: `${formatStateSummary(state, { compact: true })}\nROBOT.md is open in the Workbench.` }],
        structuredContent: {
          ...state,
          tab: "charter",
          activeTab: "charter",
          trustTier: state.trust.level,
          tcp: state.tcp_m,
          bounds: buildBoundsSummary(state),
        },
      };
    }

    case "get_cell_status": {
      const [state, driverScan] = await Promise.all([
        loadEnrichedCellState(workspaceDir, {
          probeLive: true,
          readServos: true,
          allowAutoBind: !hasExplicitWorkspace,
          hasExplicitWorkspace,
          resolvedFrom: wsCtx.resolvedFrom,
        }),
        probeLocalDriverMatches(),
      ]);
      const scopeFilter = typeof (args.scopeUri ?? args.scope_uri) === "string" ? String(args.scopeUri ?? args.scope_uri).trim() : "";
      const domainFilter = typeof args.domain === "string" && args.domain.trim() ? args.domain.trim() : null;
      const segmentScope = (scopeFilter || domainFilter)
        ? listCellsByScope(workspaceDir, scopeFilter, { domain: domainFilter })
        : null;
      if (segmentScope && !segmentScope.ok) {
        return {
          isError: true,
          content: [{ type: "text", text: `get_cell_status: invalid scopeUri (${segmentScope.error}).` }],
          structuredContent: { ok: false, error: segmentScope.error, segmentScope },
        };
      }
      let swarmBoard = null;
      if (Boolean(args.includeSwarmBoard ?? args.include_swarm_board)) {
        const resolved = resolveSwarmBridge(workspaceDir, state, args.gateUrl || args.gate_url || null);
        if (!resolved.ok) {
          swarmBoard = { ok: false, reachable: false, error: resolved.error, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE };
        } else {
          const res = await resolved.bridge.getSwarmBoard({ scopeUri: scopeFilter || undefined });
          swarmBoard = {
            ok: Boolean(res.ok && res.data?.ok !== false),
            reachable: Boolean(res.reachable),
            status: res.status,
            latencyMs: res.latencyMs,
            ...(res.data && typeof res.data === "object" ? { board: res.data } : {}),
            ...(res.ok ? {} : { error: res.error || "ShopSwarmBoard unreachable" }),
            safetyCredit: "0 PL/SIL",
            notice: SWARM_BRIDGE_SAFETY_NOTICE,
          };
        }
      }
      const scopeSummary = segmentScope
        ? `\nCells in ${segmentScope.scopeUri || "every scope"} (${segmentScope.domain}): ${segmentScope.count}`
        : "";
      const swarmSummary = swarmBoard
        ? `\nShopSwarmBoard: ${swarmBoard.ok ? `${swarmBoard.board?.tasks?.length ?? 0} task(s), ${swarmBoard.board?.active_holds?.length ?? 0} active hold(s)` : `offline (${swarmBoard.error || "unreachable"})`} [0 PL/SIL]`
        : "";
      return {
        content: [{ type: "text", text: formatStateSummary(state) + scopeSummary + swarmSummary }],
        structuredContent: {
          ...state,
          recommendedDrivers: driverScan.recommendedDrivers,
          ...(segmentScope ? { segmentScope } : {}),
          ...(swarmBoard ? { swarmBoard } : {}),
        },
      };
    }

    case "propose_motion":
      return await runPreviewInternal(workspaceDir, args, false);

    case "execute_verified_motion":
      return await runExecuteInternal(workspaceDir, args, false);

    case "scaffold_robot_cell": {
      if (Boolean(args.writeNow ?? args.write_now)) {
        const refused = await scaffoldRefusal(workspaceDir, args);
        if (refused) return refused;
        const { presetId, result, state } = writeScaffoldedCellAndReset(workspaceDir, args);
        return {
          content: [{ type: "text", text: scaffoldWords(result, presetId) }],
          structuredContent: { ...state, scaffoldResult: { written: true, ...result }, presets: PRESET_LIST },
        };
      }
      const presetId = normalizePresetId(args.preset || "demo-arm");
      const presetObj = getPreset(presetId);
      const cellName = (args.cellName || args.cell_name || `${presetId}-cell-01`).trim();
      const organization = (args.organization || args.org || "Graft Robotics Lab").trim();
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const planned = boundsFromArgs({ ...args, preset: presetId });
      const existing = hasCellCharterOnDisk(workspaceDir);
      const presetSpec = { ...presetObj, workspace: planned.workspace, keepOuts: planned.keepOuts, limits: planned.limits, v_max: planned.limits.maxVelocityMps, f_max: planned.limits.maxForceN };
      return {
        content: [{
          type: "text",
          text: [
            `New cell, not written yet: ${cellName} (${presetObj.label}), for the folder ${workspaceDir}.`,
            `It would sign these limits: ${limitsText(planned)}. Keep out of: ${planned.keepOuts.map((k) => k.id).join(", ") || "none"}.`,
            existing ? `A cell is already in this folder: ${state.cellName}. Writing here replaces it, so ask the person first.` : "Nothing is written yet.",
            "To write and sign it: the button in the card, or scaffold_robot_cell with writeNow: true.",
          ].join("\n"),
        }],
        structuredContent: {
          ...state,
          scaffoldPreview: { written: false, preset: presetId, cellName, organization, workspaceDir, presetSpec, limitsToSign: planned, cellExists: existing },
          presets: PRESET_LIST,
          robotVisuals: {
            active: getRobotVisual(presetId),
            thumbs: getAllRobotThumbnails(),
            stages: getAllRobotStageVisuals(),
            cncStage: getCncStageVisual(args.cncTendingTemplate),
          },
        },
      };
    }

    case "software_hold":
      return await engageSoftwareHold(workspaceDir, args.reason, {
        scopeUri: args.scopeUri ?? args.scope_uri,
        includeSwarmHold: args.includeSwarmHold ?? args.include_swarm_hold,
        gateUrl: args.gateUrl ?? args.gate_url,
        source: "software_hold",
      });

    /* -------------------- App-Only Tools -------------------- */
    case "app_get_state": {
      if (Boolean(args.clearDefaultCell)) {
        clearDefaultProfileCell();
      }
      if (Boolean(args.setDefaultCell) && hasProfileCellCharterOnDisk(workspaceDir)) {
        const cur = loadCellState(workspaceDir, STATE_DIR);
        setDefaultProfileCell(workspaceDir, { cellName: cur.cellName, preset: cur.preset });
      }
      if (args.preset) {
        const cur = loadCellState(workspaceDir, STATE_DIR);
        if (!cur.initialized) {
          const pid = normalizePresetId(args.preset);
          const presetObj = getPreset(pid);
          const planned = plannedBounds({ preset: pid });
          patchRuntimeState(workspaceDir, STATE_DIR, {
            preset: pid,
            cellName: `${pid}-demo`,
            envelope: { workspace: planned.workspace, keepOuts: planned.keepOuts },
            limits: planned.limits,
            tcp_m: presetObj.home_m,
            joints: computeAnalyticalJoints(pid, presetObj.home_m),
            poseJointsDeg: null,
            lastProposal: null,
          });
        }
      }
      const [state, driverScan] = await Promise.all([
        loadEnrichedCellState(workspaceDir, {
          probeLive: true,
          readServos: true,
          allowAutoBind: !hasExplicitWorkspace && !args.preset && !args.setDefaultCell && !args.clearDefaultCell,
          hasExplicitWorkspace,
          resolvedFrom: args.setDefaultCell ? "profile_default" : wsCtx.resolvedFrom,
        }),
        probeLocalDriverMatches(),
      ]);
      return {
        content: [{ type: "text", text: formatStateSummary(state, { compact: true }) }],
        structuredContent: {
          ...state,
          helperSensorPair: buildHelperSensorPairing(state.workspaceDir || workspaceDir),
          recommendedDrivers: driverScan.recommendedDrivers,
          presets: PRESET_LIST,
          demoMoves: DEMO_MOVES,
        },
      };
    }

    case "app_probe_hardware": {
      const hasSaveContext = args.saveContext && typeof args.saveContext === "object" && !Array.isArray(args.saveContext);
      const hasCameraCalibration = args.cameraCalibration !== undefined;
      const runLiveCheckFlag = Boolean(args.runLiveCheck);
      const exportWorldModelSweepFlag = Boolean(args.exportWorldModelSweep);
      const saveOnly = (hasSaveContext || hasCameraCalibration) && !runLiveCheckFlag && !exportWorldModelSweepFlag && !args.includeNetwork && !args.probeSshHost && !args.openSshHost;

      if (saveOnly) {
        if (hasSaveContext) writeWorkbenchContext(workspaceDir, args.saveContext);
        if (hasCameraCalibration) writeCameraCalibration(workspaceDir, args.cameraCalibration);
        const localDev = scanLocalDevDevices();
        const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { localDev });
        return {
          content: [{
            type: "text",
            text: [
              hasSaveContext && `Saved Workbench context to ${path.join(workspaceDir, ".robot-gate", "workbench_context.json")}.`,
              hasCameraCalibration && `Updated camera calibration in ${path.join(workspaceDir, ".robot-gate", "camera_cal.json")}.`,
            ].filter(Boolean).join("\n"),
          }],
          structuredContent: {
            ...state,
            host: os.hostname(),
            serials: localDev.serialPorts.map((p) => ({ path: p, desc: "USB Serial Bus" })),
            serial_ports: localDev.serialPorts,
            cameras: localDev.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
            video_devices: localDev.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
            contextSaved: hasSaveContext,
            cameraCalibrationSaved: hasCameraCalibration,
          },
        };
      }

      let effectiveDir = workspaceDir;
      let stateBefore = loadCellState(effectiveDir, STATE_DIR);
      let bridge = createBridgeForState(effectiveDir, stateBefore);
      const [hwLocal, bridgeProbe, overheadHealth, lidarHealth] = await Promise.all([
        probeLocalHardware({ cellUrl: stateBefore.cellUrl, gatewayUrl: stateBefore.gatewayUrl, timeoutMs: 350 }),
        bridge.probe(),
        depthClientFromEnv().health().catch(() => ({ ok: false })),
        lidarClientFromEnv().health().catch(() => ({ ok: false, connected: false })),
      ]);

      const liveCellDir = resolveLiveCellDir(bridgeProbe);
      let autoBoundLiveCell = false;
      if (canAutoBindToLiveCell(effectiveDir, stateBefore, liveCellDir, !hasExplicitWorkspace, { forceOnLiveCheck: runLiveCheckFlag, hasExplicitWorkspace })) {
        effectiveDir = setActiveWorkspaceDir(liveCellDir, { connected: true });
        stateBefore = loadCellState(effectiveDir, STATE_DIR);
        bridge = createBridgeForState(effectiveDir, stateBefore);
        autoBoundLiveCell = true;
      }
      if (hasSaveContext) writeWorkbenchContext(effectiveDir, args.saveContext);
      if (hasCameraCalibration) writeCameraCalibration(effectiveDir, args.cameraCalibration);

      const bridgeMatchesEffectiveDir = !liveCellDir || path.resolve(liveCellDir) === path.resolve(effectiveDir);
      await recordGateRead(effectiveDir, bridge, bridgeProbe.gate, bridgeProbe.bridgeReachable && bridgeMatchesEffectiveDir);
      const liveServos = bridgeProbe.bridgeReachable && bridgeMatchesEffectiveDir ? await bridge.readLiveServos() : null;
      const mergedHw = { ...hwLocal, bridgeReachable: bridgeProbe.bridgeReachable, gatewayReachable: bridgeProbe.gatewayReachable, probedAt: bridgeProbe.probedAt };
      const rt = readRuntimeState(effectiveDir, STATE_DIR);
      const patch = {
        hardware: mergedHw,
        bridge: buildNextBridgePatch(stateBefore, bridgeProbe, liveCellDir, overheadHealth, lidarHealth),
        liveJoints: liveServos?.ok && liveServos.joints.length > 0 ? liveServos.joints : null,
      };
      if (bridgeProbe.bridgeReachable) {
        const probedArmed = resolveBridgeArmed(bridgeProbe, stateBefore.estop?.softwareHold);
        if (probedArmed !== undefined) patch.armed = probedArmed;
        if (Number.isFinite(Number(bridgeProbe.bobStatus?.gripper_pct))) patch.gripperPct = clampPct(bridgeProbe.bobStatus.gripper_pct, rt.gripperPct ?? 50);
        if (bridgeMatchesEffectiveDir && hasCellCharterOnDisk(effectiveDir)) {
          recordCellActivity(effectiveDir, {
            cellName: stateBefore.cellName,
            preset: stateBefore.preset,
            connected: true,
          });
        }
      }
      patchRuntimeState(effectiveDir, STATE_DIR, patch);

      const liveCheckDir = hasCellCharterOnDisk(effectiveDir) || fs.existsSync(path.join(effectiveDir, "gate.yaml")) ? effectiveDir : liveCellDir || effectiveDir;
      const [driverScan, microduckEndpoints, networkHosts, sshProbe, sshLaunch, liveCheckResult] = await Promise.all([
        probeLocalDriverMatches(mergedHw),
        probeMicroduckEndpoints(effectiveDir),
        args.includeNetwork ? discoverNetworkHosts({ optIn: args.optIn }) : Promise.resolve(null),
        args.probeSshHost ? probeRemoteSshHost(args.probeSshHost, { optIn: args.optIn }) : Promise.resolve(null),
        args.openSshHost ? launchAntigravitySshWindow(args.openSshHost) : Promise.resolve(null),
        runLiveCheckFlag ? runLiveHardwareCheck(liveCheckDir, { rebaseline: Boolean(args.rebaseline) }) : Promise.resolve(null),
      ]);

      if (microduckEndpoints.length > 0 && !driverScan.recommendedDrivers.some((d) => d.id === "microduck")) {
        const ep = microduckEndpoints[0];
        driverScan.recommendedDrivers.unshift({
          id: "microduck",
          label: "Pollen Robotics MicroDuck (14-DoF Biped)",
          category: "biped",
          matchedBy: ep.label,
          packages: ["opencastor>=3.1", "robot-gate[server]"],
          installed: true,
          installCmd: ep.pairCmd,
          presetHint: "microduck",
          notes: "RK3566 / Armbian robotd (50 Hz ONNX) + 15 Dynamixel v2 servos; pair read-only at L0_OBSERVE.",
        });
      }

      if (sshProbe && (stateBefore.initialized || hasCellCharterOnDisk(effectiveDir))) {
        const prevProbes = Array.isArray(readWorkbenchContext(effectiveDir).lastSshProbes) ? readWorkbenchContext(effectiveDir).lastSshProbes : [];
        const compactProbe = {
          target: sshProbe.target,
          reachable: Boolean(sshProbe.reachable),
          hostname: sshProbe.hostname || null,
          hasAgy: sshProbe.hasAgy ?? null,
          hasRobotGate: sshProbe.hasRobotGate ?? null,
          probedAt: new Date().toISOString(),
        };
        writeWorkbenchContext(effectiveDir, { lastSshProbes: [compactProbe, ...prevProbes.filter((p) => p && p.target !== compactProbe.target)].slice(0, 10) });
      }

      if (liveCheckResult?.passed && bridgeProbe.bridgeReachable && typeof bridge.recordTrustRun === "function") {
        const recRun = await bridge.recordTrustRun({ skill_name: "workbench_l0_live_hardware_check" });
        if (recRun.ok && recRun.data) liveCheckResult.recordedCleanRun = recRun.data;
      }

      const state = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR), {
        probeResult: bridgeProbe,
        liveServos,
        overheadHealth,
        lidarHealth,
        liveCellDir,
        autoBoundLiveCell,
      });
      if (liveCheckResult?.receiptSummary) state.gateReceiptStages = liveCheckResult.receiptSummary;

      let worldModelSweepExport = null;
      if (exportWorldModelSweepFlag) {
        try {
          worldModelSweepExport = exportWorkspaceWorldModelSweep(effectiveDir, {
            state,
            iphoneParticipant: state.iphoneParticipant,
            liveServos: liveServos?.ok ? { connected: true, joints: liveServos.joints } : null,
            trigger: "app_probe_hardware",
            createSimHandoffIfMissing: true,
          });
          state.worldModelSweep = readWorldModelSweepSummary(effectiveDir);
          state.roboticsEcosystem = detectRoboticsEcosystem(effectiveDir);
        } catch {
          // non-fatal on read-only workspace
        }
      }

      return {
        content: [{
          type: "text",
          text: [
            `Hardware Probe (${os.hostname()}, mode=${state.mode}):`,
            `  Serial: ${mergedHw.serialPorts.join(", ") || "none"} · Cameras: ${mergedHw.cameras.join(", ") || "none"}`,
            `  Bridge (:8785): ${bridgeProbe.bridgeReachable ? `REACHABLE (${bridgeProbe.bridgeLatencyMs}ms)` : "offline"} · Gateway (:8080): ${bridgeProbe.gatewayReachable ? `REACHABLE (${bridgeProbe.gatewayLatencyMs}ms)` : "offline"} · iPhone (:8788): ${formatIphoneBrief(state.iphoneParticipant)}`,
            `  Servos: ${formatServoBrief(state.servoTelemetry)} · Wrist Cam: ${state.bridge.cameraConnected ? state.bridge.cameraDevice || "connected" : "offline"}`,
            driverScan.recommendedDrivers.length && `  Drivers: ${driverScan.recommendedDrivers.map((d) => `${d.label} (${d.packages[0]}${d.installed === true ? " OK" : d.installed === false ? " MISSING" : ""})`).join("; ")}`,
            microduckEndpoints.length && `  MicroDuck: ${microduckEndpoints.map((e) => `${e.label} [${e.reachable ? "REACHABLE" : "PRESENT"}]`).join("; ")}`,
            networkHosts && `  Network Hosts: ${networkHosts.length} discovered`,
            sshProbe && `  SSH (${sshProbe.target}): ${sshProbe.reachable ? `ONLINE (agy=${sshProbe.hasAgy ? "yes" : "missing"}, robot-gate=${sshProbe.hasRobotGate ? "yes" : "missing"})` : `UNREACHABLE (${sshProbe.error})`}`,
            sshLaunch && `  SSH Launch (${sshLaunch.target}): ${sshLaunch.launched ? "opened window" : sshLaunch.reason || sshLaunch.error || "command ready"}`,
            liveCheckResult && `  Live Check (L0): ${liveCheckResult.passed ? "PASS" : "FAIL"} (hardware_drift=${state.gateReceiptStages?.hardware_drift || "NOT_MEASURED"})`,
            worldModelSweepExport && `  World-Model Sweep: exported ${worldModelSweepExport.summary.frameCount} posed frame(s), ${worldModelSweepExport.summary.relativeTransformCount} relative transform(s) to ${worldModelSweepExport.sweepPath} (0 PL/SIL; it never replaces the robot's own stop).`,
          ].filter(Boolean).join("\n"),
        }],
        structuredContent: {
          ...state,
          host: os.hostname(),
          serials: mergedHw.serialPorts.map((p) => ({ path: p, desc: "USB Serial Bus" })),
          serial_ports: mergedHw.serialPorts,
          cameras: mergedHw.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
          video_devices: mergedHw.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
          recommendedDrivers: driverScan.recommendedDrivers,
          microduckEndpoints,
          robotVisuals: {
            active: getRobotVisual(state.preset),
            thumbs: getAllRobotThumbnails(),
            stages: getAllRobotStageVisuals(),
          },
          ...(hasSaveContext ? { contextSaved: true } : {}),
          ...(hasCameraCalibration ? { cameraCalibrationSaved: true } : {}),
          ...(networkHosts ? { networkHosts } : {}),
          ...(sshProbe ? { sshProbe } : {}),
          ...(sshLaunch ? { sshLaunch } : {}),
          ...(liveCheckResult ? { liveCheckResult } : {}),
          ...(worldModelSweepExport ? { worldModelSweepExport } : {}),
        },
      };
    }

    case "app_scaffold_cell": {
      const refused = await scaffoldRefusal(workspaceDir, args);
      if (refused) return refused;
      const { presetId, result, state } = writeScaffoldedCellAndReset(workspaceDir, args);
      return {
        content: [{ type: "text", text: scaffoldWords(result, presetId) }],
        structuredContent: { ...state, ok: true, trustTier: "L0_OBSERVE", sha256: result.robotMdSha256, kid: result.kid, scaffoldResult: { written: true, ...result } },
      };
    }

    case "app_preview_motion":
      return await runPreviewInternal(workspaceDir, args, !Array.isArray(args.steps) && Boolean(args.target || args.target_xyz));

    case "app_execute_motion":
      return await runExecuteInternal(workspaceDir, args, true);

    case "app_run_demo_sequence": {
      const state0 = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const useDemoEnvelope = state0.preset === "demo-arm" || !state0.initialized;
      const activePreset = getPreset(useDemoEnvelope ? "demo-arm" : state0.preset);
      const evalEnvelope = useDemoEnvelope ? { workspace: activePreset.workspace, keepOuts: activePreset.keepOuts } : state0.envelope;
      const evalLimits = useDemoEnvelope ? activePreset.limits : state0.limits;
      const demoMoves = buildDemoMovesForEnvelope({ presetId: activePreset.id, envelope: evalEnvelope, limits: evalLimits, home_m: activePreset.home_m });

      let simTcp = activePreset.home_m.slice();
      const results = [];
      let allowedCount = 0;
      let deniedCount = 0;
      for (const move of demoMoves) {
        const ev = evaluateSweptPlan({
          goal: move.goal,
          steps: move.steps,
          startTcp_m: simTcp,
          envelope: evalEnvelope,
          limits: evalLimits,
          trustLevel: state0.trust.level,
          signatureValid: state0.initialized ? state0.charter.signed : true,
          signatureProfile: state0.initialized ? state0.charter.signatureProfile : null,
          softwareHold: holdBlocks(state0),
          mode: "preview",
          initialized: state0.initialized,
          presetId: activePreset.id,
        });
        if (ev.approved) { allowedCount += 1; simTcp = ev.segments[ev.segments.length - 1].to_m.slice(); }
        else deniedCount += 1;
        const rcpt = { ...ev.receiptPreview, receiptId: `rcpt-${sha256Hex(move.id + ev.planHash + ev.tsUtc).slice(0, 12)}`, moveId: move.id, label: move.label };
        pushRuntimeReceipt(workspaceDir, rcpt);
        results.push({ moveId: move.id, label: move.label, expectedVerdict: move.expectedVerdict, verdict: ev.approved ? "ALLOW" : "DENY", ...ev, receipt: rcpt });
      }

      patchRuntimeState(workspaceDir, STATE_DIR, {
        tcp_m: simTcp,
        joints: computeAnalyticalJoints(state0.preset, simTcp, state0.joints),
        poseJointsDeg: null,
        lastProposal: results[results.length - 1],
      });
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const lines = results.map((r, i) => `  ${i + 1}. [${r.verdict}] ${r.label} (${r.minMarginMm} mm, ${r.checkLatencyUs} µs)${r.denyCodes.length ? ` [${r.denyCodes.join(", ")}]` : ""}`);
      return {
        content: [{ type: "text", text: `Demo Sequence: ${allowedCount} ALLOW / ${deniedCount} DENY (6 moves)\n${lines.join("\n")}` }],
        structuredContent: { ...state, demoSummary: { total: results.length, allowed: allowedCount, denied: deniedCount, moves: results }, moves: results },
      };
    }

    case "app_update_bounds": {
      const stateBefore = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const rawWs = args.workspace || args.bounds?.workspace;
      const rawKeepOuts = args.keepOuts || args.keep_outs || args.bounds?.keepOuts || args.bounds?.keep_outs || [];
      const limits = args.limits || null;
      if (!rawWs || !isValidBox(rawWs)) {
        return { isError: true, content: [{ type: "text", text: "DENY (INVALID_ENVELOPE_BOX): workspace must have finite min < max on all 3 axes." }], structuredContent: { ...stateBefore, ok: false, code: "INVALID_ENVELOPE_BOX" } };
      }
      const normalizedWs = { min_m: (rawWs.min_m || rawWs.min).map(Number), max_m: (rawWs.max_m || rawWs.max).map(Number) };
      const normalizedKeepOuts = rawKeepOuts.map((k, idx) => ({ id: String(k.id || k.name || `keepout_${idx + 1}`), min_m: (k.min_m || k.min).map(Number), max_m: (k.max_m || k.max).map(Number) }));
      for (const ko of normalizedKeepOuts) {
        if (!isValidBox(ko)) {
          return { isError: true, content: [{ type: "text", text: `DENY (INVALID_ENVELOPE_BOX): keep-out '${ko.id}' has invalid bounds.` }], structuredContent: { ...stateBefore, ok: false, code: "INVALID_ENVELOPE_BOX" } };
        }
      }

      if (stateBefore.initialized) {
        // The edit was made on top of some limits. When those are not the signed ones, saving would sign the rest unseen.
        const base = args.baseSha256 ?? args.base_sha256;
        if (base !== undefined && ![stateBefore.charter.sha256, sha256Hex(stateBefore.charter.robotMdText)].includes(base)) {
          const words = "Nothing was saved. These limits were not made from the ones signed now. Load the signed limits again, then make the change.";
          return { isError: true, content: [{ type: "text", text: words }], structuredContent: { ...stateBefore, ok: false, code: "BOUNDS_BASE_NOT_SIGNED", error: words } };
        }
        const res = updateBoundsAndResign({ workspaceDir, workspace: normalizedWs, keepOuts: normalizedKeepOuts, limits });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: `Nothing was saved. ${res.error}` }], structuredContent: { ...stateBefore, ...res } };
        if (res.receipt) pushRuntimeReceipt(workspaceDir, res.receipt);
        let down = null;
        if (res.demotedToL0) {
          revokeAutonomyLease(workspaceDir, "bounds_widened_auto_demote");
          down = await standDown(workspaceDir, stateBefore, { level: "L0_OBSERVE", disarm: true, reason: "bounds_widened_auto_demote" });
        }
        const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
        const words = [
          boundsWords(res),
          !res.demotedToL0 ? `The trust level stays: ${state.trust.level}.`
            : down.real ? `Wider limits drop the cell to L0. ${down.words}`
              : "Wider limits drop the practice cell to L0.",
        ].join(" ");
        return {
          content: [{ type: "text", text: words }],
          structuredContent: { ...state, ok: true, widened: res.widened, classification: res.classification, demotedToL0: res.demotedToL0, demoteConfirmed: down ? down.confirmed : null, trustTier: state.trust.level, sha256: res.robotMdSha256, words, boundsDiff: res },
        };
      }

      const diff = computeBoundsDiff(stateBefore.envelope, { workspace: normalizedWs, keepOuts: normalizedKeepOuts }, stateBefore.limits, limits || stateBefore.limits);
      if (diff.widened) revokeAutonomyLease(workspaceDir, "bounds_widened_auto_demote");
      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        envelope: { workspace: normalizedWs, keepOuts: normalizedKeepOuts },
        ...(limits ? { limits: { ...stateBefore.limits, ...limits } } : {}),
        ...(diff.widened ? { armed: false, trust: { ...(rt.trust || {}), level: "L0_OBSERVE", leaseExpiresAt: null, cleanRuns: 0 } } : {}),
      });
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [{ type: "text", text: `${boundsWords(diff, false)} This is a practice cell with no files. Set up a cell to sign its limits.` }],
        structuredContent: { ...state, ok: true, widened: diff.widened, classification: diff.classification, demotedToL0: diff.widened, trustTier: state.trust.level, sha256: state.charter.sha256, boundsDiff: { ...diff, demotedToL0: diff.widened } },
      };
    }

    case "app_set_trust_tier": {
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: !Boolean(args.heartbeatOnly), readServos: false, allowAutoBind: true });
      const effectiveDir = stateBefore.workspaceDir || workspaceDir;

      if (args.enrollTotp === true) {
        const enrolled = enrollTotpWithQrSvg(effectiveDir, {
          accountName: stateBefore.cellName || path.basename(effectiveDir),
          forceRotate: Boolean(args.forceRotate),
        });
        const autonomyLease = readAutonomyLeaseSummary(effectiveDir, {
          softwareHoldOverride: holdBlocks(stateBefore),
        });
        if (!enrolled.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: enrolled.error || "TOTP enrollment blocked (device already registered)." }],
            structuredContent: {
              ok: false,
              alreadyEnrolled: Boolean(enrolled.alreadyEnrolled),
              code: enrolled.code || "TOTP_ALREADY_ENROLLED",
              error: enrolled.error,
              autonomyLease,
            },
          };
        }
        return {
          content: [
            {
              type: "text",
              text: `Offline RFC 6238 TOTP authenticator ${enrolled.rotated ? "rotated" : "registered"} for ${enrolled.accountName} (saved 0600 at ${enrolled.path}; scan inline SVG QR in Workbench; 0 PL/SIL).`,
            },
          ],
          structuredContent: {
            ok: true,
            totpEnrollment: {
              issuer: enrolled.issuer,
              accountName: enrolled.accountName,
              enrolledAtUtc: enrolled.enrolledAtUtc,
              rotated: Boolean(enrolled.rotated),
              otpauthUri: enrolled.otpauthUri,
              secretBase32: enrolled.secretBase32,
              qrSvg: enrolled.qrSvg,
              path: enrolled.path,
            },
            autonomyLease,
          },
        };
      }

      if (args.authQr === true) {
        const pairInfo = buildHelperSensorPairing(effectiveDir);
        const sess = createAuthQrSession(effectiveDir, {
          ttlMinutes: Number(args.leaseMinutes ?? args.ttlMinutes ?? DEFAULT_L3_LEASE_MIN) || DEFAULT_L3_LEASE_MIN,
          approveBaseUrl: pairInfo?.httpsBaseUrl || null,
        });
        const autonomyLease = readAutonomyLeaseSummary(effectiveDir, {
          softwareHoldOverride: holdBlocks(stateBefore),
        });
        if (!sess.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: sess.error || "Auth QR could not be generated." }],
            structuredContent: { ok: false, code: sess.code, error: sess.error, autonomyLease },
          };
        }
        return {
          content: [{ type: "text", text: `Single-use Auth QR ready (${sess.ttlSeconds}s TTL). Scan with your registered iPhone to approve L3 AUTO (0 PL/SIL).` }],
          structuredContent: {
            ok: true,
            authQrSession: sess,
            autonomyLease,
          },
        };
      }

      let qrSessionApproved = null;
      if (typeof args.pollAuthSession === "string" && args.pollAuthSession.trim()) {
        const poll = consumeAuthQrSession(effectiveDir, args.pollAuthSession.trim());
        const autonomyLease = readAutonomyLeaseSummary(effectiveDir, {
          softwareHoldOverride: holdBlocks(stateBefore),
        });
        if (!poll.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: poll.error || "Auth QR session invalid or expired." }],
            structuredContent: { ok: false, authSessionStatus: poll.status || "invalid", code: poll.code, error: poll.error, autonomyLease },
          };
        }
        if (poll.status === "pending") {
          return {
            content: [{ type: "text", text: "Waiting for operator approval on registered phone (0 PL/SIL)." }],
            structuredContent: { ok: true, authSessionStatus: "pending", sessionId: poll.sessionId, expiresAtUtc: poll.expiresAtUtc, autonomyLease },
          };
        }
        qrSessionApproved = poll;
      }

      if (Boolean(args.heartbeatOnly)) {
        const hb = heartbeatAutonomyLease(effectiveDir, { softwareHoldOverride: holdBlocks(stateBefore) });
        if (!hb.ok) {
          const down = await standDown(effectiveDir, stateBefore, { level: "L0_OBSERVE", disarm: true, reason: `l3_heartbeat_failed:${hb.code}` });
          const demotedState = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
          return {
            ...(down.confirmed ? {} : { isError: true }),
            content: [{ type: "text", text: `The L3 heartbeat failed (${hb.code}). ${down.words || "The practice cell is at L0 now."}` }],
            structuredContent: {
              ...demotedState,
              ok: false,
              expired: true,
              demotedToL0: down.confirmed,
              heartbeat: hb,
              trustTier: demotedState.trust.level,
            },
          };
        }
        const refreshed = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
        return {
          content: [{ type: "text", text: `L3 heartbeat OK (${Math.ceil(hb.remainingSeconds / 60)}m lease left, ${hb.heartbeatRemainingSeconds}s HB window). 0 PL/SIL.` }],
          structuredContent: { ...refreshed, ok: true, heartbeat: hb, trustTier: refreshed.trust.level },
        };
      }

      if (Boolean(args.revokeLease) && args.level === undefined && args.tier === undefined && args.targetLevel === undefined) {
        revokeAutonomyLease(effectiveDir, String(args.reason || "operator_revoked_lease"));
        const down = await standDown(effectiveDir, stateBefore, { level: "L0_OBSERVE", disarm: true, reason: "operator_revoked_l3_lease" });
        const revState = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
        return {
          ...(down.confirmed ? {} : { isError: true }),
          content: [{ type: "text", text: `The L3 lease is revoked. ${down.words || "The practice cell is at L0 now."}` }],
          structuredContent: { ...revState, ok: down.confirmed, revoked: true, trustTier: revState.trust.level },
        };
      }

      const targetLevel = qrSessionApproved ? "L3_FROZEN" : normalizeTrustLevel(args.level ?? args.tier ?? args.targetLevel);
      if (!targetLevel || !TRUST_ORDER.includes(targetLevel)) {
        return { isError: true, content: [{ type: "text", text: `Invalid trust level '${String(args.level ?? "")}'. Expected: ${TRUST_ORDER.join(", ")} (0-3).` }], structuredContent: { ...stateBefore, trustChange: { ok: false, error: "Invalid trust level" } } };
      }

      const isPromotion = TRUST_ORDER.indexOf(targetLevel) > TRUST_ORDER.indexOf(stateBefore.trust.level);
      const isDemotion = TRUST_ORDER.indexOf(targetLevel) < TRUST_ORDER.indexOf(stateBefore.trust.level);
      const humanConfirmed = Boolean(args.humanConfirmed ?? args.human_confirmed ?? args.confirmed ?? args.workspaceClear ?? args.workspace_clear);
      const estopVerified = Boolean(args.estopVerified ?? args.estop_verified ?? args.estopConfirmed);
      const reason = String(args.reason || (isPromotion ? "operator_promotion" : "operator_demotion"));
      const operator = String(args.operator || "graft-workbench");

      const denyTrust = (msg, error) => ({
        isError: true,
        content: [{ type: "text", text: msg }],
        structuredContent: { ...stateBefore, trustChange: { ok: false, from: stateBefore.trust.level, to: targetLevel, error } },
      });

      if (isPromotion) {
        if (holdBlocks(stateBefore)) return denyTrust(`DENY (SOFTWARE_ESTOP_LATCHED): the trust level stays. ${holdNextStep(stateBefore)}`, "SOFTWARE_ESTOP_LATCHED");
        if (stateBefore.initialized && !stateBefore.charter.signed) return denyTrust("DENY (ERR_INVALID_SIGNATURE): Cannot promote while charter signature is invalid.", "ERR_INVALID_SIGNATURE");
        if (!humanConfirmed || !estopVerified) {
          return denyTrust(
            `DENY: the trust level stays at ${stateBefore.trust.level}. A person must first say that the area is clear and that the stop was tested (workspaceClear and estopVerified).`,
            "Requires humanConfirmed/workspaceClear=true and estopVerified=true",
          );
        }
      }

      // robot-gate's Trust Ladder is the one authoritative store once the gate has served this
      // cell: the Workbench reads it and never raises a tier on its own. A promotion goes to
      // robot-gate, which needs a signed approval from a pinned approver (Face ID on the phone).
      const gateTrust = Boolean(stateBefore.initialized && isGateTrustAuthoritative(effectiveDir));
      if (gateTrust && targetLevel === "L3_FROZEN") {
        return denyTrust(
          "DENY (TRUST_GATE_AUTHORITATIVE): the gate of this cell does not offer L3. The cell stays at L2 or below.",
          "TRUST_GATE_AUTHORITATIVE",
        );
      }
      if (gateTrust && isPromotion && !isBridgeBoundToWorkspace(effectiveDir, stateBefore)) {
        return denyTrust(
          `DENY (TRUST_GATE_AUTHORITATIVE): the trust level stays. ${stateBefore.mode === "no_answer" ? "No answer from the gate." : "On a real cell the gate raises it, after a person's OK on the phone."} ${glanceNextLine(stateBefore.glance)}`,
          "TRUST_GATE_AUTHORITATIVE",
        );
      }

      let twoFaVerification = null;
      if (targetLevel === "L3_FROZEN") {
        if (holdBlocks(stateBefore)) return denyTrust(`DENY (SOFTWARE_ESTOP_LATCHED): the trust level stays. ${holdNextStep(stateBefore)}`, "SOFTWARE_ESTOP_LATCHED");
        if (stateBefore.initialized && !stateBefore.charter.signed) return denyTrust("DENY (ERR_INVALID_SIGNATURE): Cannot unlock Tier 3 while charter signature is invalid.", "ERR_INVALID_SIGNATURE");
        if (!humanConfirmed || !estopVerified) {
          return denyTrust(
            "DENY: Unlocking Tier 3 (L3_AUTONOMOUS) requires humanConfirmed/workspaceClear=true, estopVerified=true, and a valid out-of-band 6-digit 2FA code.",
            "Requires humanConfirmed, estopVerified, and 6-digit 2FA authCode",
          );
        }
        twoFaVerification = qrSessionApproved
          ? { ok: true, factor: qrSessionApproved.factor || "totp_rfc6238", detail: "Approved via registered iPhone Auth QR" }
          : verify2faCode(effectiveDir, args.authCode);
        if (!twoFaVerification.ok) {
          return denyTrust(
            `DENY (${twoFaVerification.code || "L3_2FA_REQUIRED"}): ${twoFaVerification.error}`,
            twoFaVerification.error || twoFaVerification.code || "L3_2FA_REQUIRED",
          );
        }
      }

      let bridgeForwarded = false;
      let bridgeResponse = null;
      if (isBridgeBoundToWorkspace(effectiveDir, stateBefore)) {
        const bridge = createBridgeForState(effectiveDir, stateBefore);
        if (isPromotion) {
          const bridgeTarget = targetLevel === "L3_FROZEN" ? "L2_SUPERVISED" : targetLevel;
          bridgeResponse = await bridge.promoteTrust({
            target_level: bridgeTarget,
            hardware_estop_verified: estopVerified,
            confirm_hardware_estop: estopVerified,
            operator_signoff: humanConfirmed,
            operator,
            sim_only: Boolean(args.simOnly ?? args.sim_only ?? false),
          });
          if (!bridgeResponse.ok || bridgeResponse.data?.ok === false) {
            const errStr = extractBridgeError(bridgeResponse, "Live bridge rejected trust promotion");
            const alreadyAtTarget = targetLevel === "L3_FROZEN" && /already at|L2_SUPERVISED|L3_AUTONOMOUS/i.test(errStr);
            if (!alreadyAtTarget) {
              return {
                isError: true,
                content: [{ type: "text", text: `The trust level stays at ${stateBefore.trust.level}. ${gateRefusalWords(stateBefore, bridgeResponse, "no reason given")}` }],
                structuredContent: { ...stateBefore, trustChange: { ok: false, from: stateBefore.trust.level, to: targetLevel, error: errStr, bridgeForwarded: false, bridgeResponse } },
              };
            }
          }
          bridgeForwarded = true;
        }
      }
      if (isDemotion) {
        const down = await standDown(effectiveDir, stateBefore, { level: targetLevel, reason, operator });
        bridgeResponse = down.response;
        bridgeForwarded = Boolean(bridgeResponse?.ok);
        if (!down.confirmed) {
          const cur = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
          return {
            isError: true,
            content: [{ type: "text", text: `${down.words}\n${glanceText(cur)}` }],
            structuredContent: { ...cur, trustTier: cur.trust.level, trustChange: { ok: false, confirmed: false, from: stateBefore.trust.level, to: targetLevel, gateTier: down.tier, error: down.words, bridgeForwarded, bridgeResponse } },
          };
        }
      }
      const real = stateBefore.glanceCell.kind === "real";
      if (real && !isDemotion) await refreshGate(effectiveDir);
      // What the gate says now. A gate that names no trust level is taken at its word that it did as asked.
      const gateTier = real ? normalizeTrustLevel(readRuntimeState(effectiveDir, STATE_DIR).gate?.tier || bridgeResponse?.data?.to || null) : null;
      if (isPromotion && gateTier && orderOf(gateTier) < orderOf(targetLevel === "L3_FROZEN" ? "L2_SUPERVISED" : targetLevel)) {
        return denyTrust(`The trust level is ${gateTier}. The gate did not say that it went up. ${glanceNextLine(stateBefore.glance)}`, "NOT_CONFIRMED");
      }

      const defaultMin = targetLevel === "L3_FROZEN" ? (qrSessionApproved?.ttlMinutes || DEFAULT_L3_LEASE_MIN) : 30;
      const leaseMinutes = Math.max(1, Math.min(MAX_L3_LEASE_MIN, Math.round(Number(args.leaseMinutes ?? args.ttlMinutes ?? defaultMin) || defaultMin)));
      const leaseExpiresAt = targetLevel === "L0_OBSERVE" ? null : new Date(Date.now() + leaseMinutes * 60_000).toISOString();
      const rt = readRuntimeState(effectiveDir, STATE_DIR);
      patchRuntimeState(effectiveDir, STATE_DIR, {
        ...(targetLevel === "L0_OBSERVE" ? { armed: false } : {}),
        trust: { ...(rt.trust || {}), level: targetLevel, leaseExpiresAt, cleanRuns: stateBefore.trust.cleanRuns },
        estop: { ...(rt.estop || {}), hardwareStatus: estopVerified ? "VERIFIED_OPERATOR" : stateBefore.estop.hardwareStatus },
      });
      if (stateBefore.initialized) setTrustTierOnDisk({ workspaceDir: effectiveDir, level: targetLevel, reason, leaseExpiresAt });

      let mintedLease = null;
      if (targetLevel === "L3_FROZEN") {
        mintedLease = mintAutonomyLease(effectiveDir, {
          authFactor: twoFaVerification?.factor || "local_challenge",
          operator,
          leaseMinutes,
          heartbeatTimeoutS: Number(args.heartbeatTimeoutS) || DEFAULT_HEARTBEAT_TIMEOUT_S,
          reason,
        });
      } else {
        revokeAutonomyLease(effectiveDir, `tier_changed_to_${targetLevel}`);
      }

      const state = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
      const tier = getTrustTier(targetLevel);
      return {
        content: [{
          type: "text",
          text: `Trust Tier: ${stateBefore.trust.level} -> ${(gateTier && targetLevel !== "L3_FROZEN" ? getTrustTier(gateTier) : tier).level} (${(gateTier && targetLevel !== "L3_FROZEN" ? getTrustTier(gateTier) : tier).label})${mintedLease ? ` · 2FA (${mintedLease.authFactor}) lease ${mintedLease.leaseId} (${leaseMinutes}m, ${mintedLease.heartbeatTimeoutS}s HB)` : leaseExpiresAt ? ` · Lease until ${leaseExpiresAt}` : ""}. ${real ? "The gate says so." : "This is a practice cell."}`,
        }],
        structuredContent: {
          ...state,
          trustTier: state.trust.level,
          ...(qrSessionApproved ? { authQrUnlocked: true, authSessionStatus: "approved" } : {}),
          trustChange: {
            ok: true,
            from: stateBefore.trust.level,
            to: targetLevel,
            confirmed: true,
            gateTier,
            reason,
            leaseExpiresAt: mintedLease?.expiresAtUtc || leaseExpiresAt,
            ...(mintedLease ? { leaseId: mintedLease.leaseId, authFactor: mintedLease.authFactor, heartbeatTimeoutS: mintedLease.heartbeatTimeoutS } : {}),
            ...(qrSessionApproved ? { authQrSessionId: qrSessionApproved.sessionId } : {}),
            bridgeForwarded,
            ...(bridgeResponse ? { bridgeResponse } : {}),
          },
        },
      };
    }

    case "app_software_hold":
      return await engageSoftwareHold(workspaceDir, args.reason, {
        scopeUri: args.scopeUri ?? args.scope_uri,
        includeSwarmHold: args.includeSwarmHold ?? args.include_swarm_hold,
        gateUrl: args.gateUrl ?? args.gate_url,
        source: "app_software_hold",
      });

    case "app_clear_software_hold":
      return await followPersonHoldRelease(workspaceDir);

    case "app_get_camera_frame": {
      const rawSrc = String(args.source || "").trim().toLowerCase();
      const want = ["oakd", "usb", "wrist", "overhead", "side"].includes(rawSrc) ? rawSrc : "auto";
      const requestedDevice = typeof args.device === "string" && /^\/dev\/video\d+$/.test(args.device.trim()) ? args.device.trim() : null;
      const wantDetect = args.detect !== false;
      const wantOverheadOnly = want === "oakd" || want === "overhead";
      const wantWristOnly = want === "usb" || want === "wrist";

      const depth = depthClientFromEnv();
      const lc = lidarClientFromEnv();
      const [h, lidarH] = await Promise.all([
        depth.health({ fresh: wantOverheadOnly }).catch(() => ({ ok: false })),
        lc.health({ fresh: want === "side" }).catch(() => ({ ok: false, connected: false })),
      ]);
      const baseIphone = normalizeIphoneParticipant(lidarH);
      const availableCameras = listAvailableCameras(h, baseIphone);

      if (want === "side") {
        const lPair = await lc.pair();
        const ip = normalizeIphoneParticipant(lPair?.ok ? lPair : lidarH);
        const camsWithSide = listAvailableCameras(h, ip);
        if (lPair?.ok && lPair.rgb_data_uri) {
          const payload = {
            connected: true,
            device: ip.deviceName || "iPhone LiDAR Side Cam (:8788)",
            dataUri: lPair.rgb_data_uri,
            depthVisUri: lPair.depth_vis_data_uri || null,
            bytes: Math.floor((lPair.rgb_data_uri.length * 3) / 4),
            source: ip.hasLidar ? "iphone-lidar" : "iphone-rgb",
            cameraSource: ip.hasLidar ? "iphone-lidar" : "iphone-rgb",
            cameraRole: "side",
            schema: ip.schema,
            hasLidar: ip.hasLidar,
            mode: ip.mode,
            sourceTag: ip.sourceTag,
            fps: ip.fps,
            snapshot: ip.snapshot,
            ageMs: ip.ageMs,
            centerDepthMm: ip.centerDepthMm,
            standMovedMm: ip.standMovedMm,
            standStable: ip.standStable,
            rgbSize: ip.rgbSize,
            depthSize: ip.depthSize,
            intrinsics: ip.intrinsics,
            cameraPose4x4: ip.cameraPose4x4,
            iphoneParticipant: ip,
            availableCameras: camsWithSide,
            safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE,
            fetchedAt: new Date().toISOString(),
          };
          return {
            content: [{ type: "text", text: `${ip.sourceTag || "[iPHONE]"} Side Cam (${payload.device}, ${ip.hasLidar ? `center=${ip.centerDepthMm ?? "?"}mm` : "RGB"}, drift=${ip.standMovedMm}mm, ${ip.fps}fps). ${LIDAR_PARTICIPANT_SAFETY_NOTICE}` }],
            structuredContent: payload,
          };
        }
        return {
          content: [{ type: "text", text: `iPhone LiDAR Side Cam (:8788) offline: ${lPair?.error || lidarH?.error || "no stream received yet"}.` }],
          structuredContent: {
            connected: false,
            cameraRole: "side",
            source: "offline",
            mode: "offline",
            sourceTag: null,
            error: lPair?.error || lidarH?.error || "iPhone LiDAR Side Cam (:8788) offline",
            dataUri: null,
            depthVisUri: null,
            iphoneParticipant: ip,
            availableCameras: camsWithSide,
            safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE,
            fetchedAt: new Date().toISOString(),
          },
        };
      }

      let depthNote = null;
      if (!wantWristOnly && !requestedDevice) {
        if (h.ok) {
          const pair = await depth.pair({ vis: true, detect: wantDetect });
          if (pair.ok && pair.color_jpeg_b64) {
            const det = pair.detection && typeof pair.detection === "object" ? pair.detection : null;
            const payload = {
              connected: true,
              device: `OAK-D Lite${h.mxid ? ` ${h.mxid}` : ""}`,
              dataUri: `data:image/jpeg;base64,${pair.color_jpeg_b64}`,
              bytes: Math.floor((pair.color_jpeg_b64.length * 3) / 4),
              source: "oakd-lite",
              cameraSource: "oakd-lite",
              cameraRole: "overhead",
              depthVisUri: pair.depth_vis_jpeg_b64 ? `data:image/jpeg;base64,${pair.depth_vis_jpeg_b64}` : null,
              snapshot: pair.snapshot,
              capturedAt: pair.captured_at,
              depthValidPct: pair.depth_valid_pct,
              rotationDeg: pair.rotation_deg,
              width: pair.width,
              height: pair.height,
              detections: Array.isArray(det?.objects) ? det.objects : [],
              sceneMetrics: det?.scene || null,
              detectMs: Number.isFinite(Number(det?.elapsed_ms)) ? Number(det.elapsed_ms) : null,
              availableCameras,
              iphoneParticipant: baseIphone,
              fetchedAt: new Date().toISOString(),
            };
            return {
              content: [{ type: "text", text: `OAK-D Lite frame ${pair.snapshot} (${payload.bytes}B, depth ${pair.depth_valid_pct}%, ${payload.detections.length} obj, rot ${pair.rotation_deg} deg). 0 PL/SIL estimates only.` }],
              structuredContent: payload,
            };
          }
          depthNote = `OAK-D /pair failed (${pair.error})`;
        } else {
          depthNote = `OAK-D sidecar unavailable (${h.error || h.state || "no answer"})`;
        }

        if (want === "overhead") {
          const direct = await depth.frameJpeg();
          if (direct.ok && direct.dataUri) {
            return {
              content: [{ type: "text", text: `Overhead camera frame captured from :8787/frame.jpg (${direct.bytes}B).` }],
              structuredContent: {
                connected: true,
                device: direct.device,
                dataUri: direct.dataUri,
                bytes: direct.bytes,
                source: "overhead_camera",
                cameraSource: "overhead-http",
                cameraRole: "overhead",
                snapshot: direct.snapshot,
                availableCameras,
                iphoneParticipant: baseIphone,
                fetchedAt: direct.fetchedAt,
              },
            };
          }
          depthNote = direct.error || depthNote;
        }
        if (wantOverheadOnly) {
          return {
            content: [{ type: "text", text: `${depthNote}. Start :8787 overhead camera, or select 'wrist', 'usb', or 'side'.` }],
            structuredContent: {
              connected: false,
              device: null,
              dataUri: null,
              bytes: 0,
              source: "offline",
              cameraSource: null,
              cameraRole: "overhead",
              depthNote,
              availableCameras,
              iphoneParticipant: baseIphone,
              fetchedAt: new Date().toISOString(),
            },
          };
        }
      }

      if (requestedDevice && requestedDevice !== "/dev/video0") {
        const direct = await captureLocalV4l2Jpeg(requestedDevice);
        if (direct) {
          return {
            content: [{ type: "text", text: `USB webcam frame from ${requestedDevice} (${direct.bytes}B).` }],
            structuredContent: {
              connected: true,
              device: requestedDevice,
              dataUri: direct.dataUri,
              bytes: direct.bytes,
              source: "v4l2-direct",
              cameraSource: "usb-webcam",
              cameraRole: want === "wrist" ? "wrist" : "usb",
              availableCameras,
              iphoneParticipant: baseIphone,
              fetchedAt: new Date().toISOString(),
            },
          };
        }
      }

      const frame = await createBridgeForState(workspaceDir).fetchCameraFrame();
      let { connected, dataUri, bytes } = frame;
      let srcUsed = frame.source;
      if (!connected && requestedDevice) {
        const direct = await captureLocalV4l2Jpeg(requestedDevice);
        if (direct) { connected = true; dataUri = direct.dataUri; bytes = direct.bytes; srcUsed = "v4l2-direct"; }
      }
      const payload = {
        connected: Boolean(connected),
        device: requestedDevice || frame.device || null,
        dataUri,
        bytes,
        source: srcUsed,
        cameraSource: connected ? "usb-webcam" : null,
        cameraRole: want === "usb" ? "usb" : "wrist",
        gateAnswers: frame.gateAnswers ?? null,
        words: connected ? null : frame.words || null,
        availableCameras,
        iphoneParticipant: baseIphone,
        depthNote,
        fetchedAt: frame.fetchedAt,
      };
      return {
        content: [{
          type: "text",
          text: (payload.connected ? `Wrist/USB frame from ${payload.device || "camera"} via :8785 (${payload.bytes}B).` : (frame.words || "No camera picture.")) + (depthNote && want === "auto" ? ` ${depthNote}.` : ""),
        }],
        structuredContent: payload,
      };
    }

    case "app_bob_move_pose": {
      const pose = String(args.pose || "").trim();
      const poseSpec = BOB_NAMED_POSES[pose];
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
      if (!poseSpec) {
        return {
          isError: true,
          content: [{ type: "text", text: `DENY (INVALID_POSE): Unknown pose '${pose}'. Expected: ${Object.keys(BOB_NAMED_POSES).join(", ")}.` }],
          structuredContent: { moved: false, pose, liveDispatched: false, proposal: null, state: stateBefore },
        };
      }

      const liveHardware = Boolean(args.liveHardware);
      const estopVerified = Boolean(args.estopVerified);
      const rawSpeed = Number(args.speedPct);
      const speedPct = Number.isFinite(rawSpeed) ? Math.max(1, Math.min(100, rawSpeed)) : Math.max(10, Math.round((stateBefore.trust.speedScale || 0.3) * 100));
      const targetGripperPct = args.gripperPct !== undefined ? clampPct(args.gripperPct, poseSpec.gripper_pct) : poseSpec.gripper_pct;
      const velocity_mps = Math.max(0.01, Number(((speedPct / 100) * stateBefore.limits.maxVelocityMps).toFixed(4)));
      const force_n = Math.min(5.0, stateBefore.limits.maxForceN);

      const proposal = evaluateSweptPlan({
        goal: `Move Bob to pose '${pose}' (${poseSpec.label})`,
        steps: [{ label: poseSpec.label, tool: pose === "home" ? "arm.home" : "arm.move_bounded", target_m: [...poseSpec.tcp_xyz_m], velocity_mps, force_n }],
        startTcp_m: stateBefore.tcp_m,
        envelope: stateBefore.envelope,
        limits: stateBefore.limits,
        trustLevel: stateBefore.trust.level,
        signatureValid: stateBefore.initialized ? stateBefore.charter.signed : true,
        signatureProfile: stateBefore.initialized ? stateBefore.charter.signatureProfile : null,
        softwareHold: holdBlocks(stateBefore),
        mode: liveHardware ? "execute" : "preview",
        initialized: stateBefore.initialized,
        presetId: stateBefore.preset,
      });

      const real = stateBefore.glanceCell.kind === "real";
      const byCard = Boolean(liveHardware && real && (stateBefore.mode === "no_answer" || gateTakesCards(workspaceDir)));
      const denyCodes = [...proposal.denyCodes];
      if (byCard) {
        // The gate says HOLD, L0 and locked motors in its own words. What this cell's bounds refuse is refused first.
        const own = denyCodes.filter((c) => !["L0_OBSERVE_SHADOW_DENY", "SOFTWARE_ESTOP_LATCHED"].includes(c));
        if (own.length === 0) {
          const r = await gateMoveReply(workspaceDir, stateBefore, {
            key: `pose:${pose}:${args.gripperPct ?? ""}:${speedPct}`,
            requests: [{ label: poseSpec.label, kind: "bob.move", args: { pose, speed_pct: speedPct, force_n, ...(args.gripperPct !== undefined ? { gripper_pct: targetGripperPct } : {}) } }],
          });
          return cardButtonReply(r, { moved: r.approval.state === "moved", pose, proposal });
        }
      }
      if (liveHardware && !byCard) {
        if (stateBefore.trust.levelNumber < 1 && !denyCodes.includes("L0_OBSERVE_SHADOW_DENY")) denyCodes.push("L0_OBSERVE_SHADOW_DENY");
        if (!estopVerified && !denyCodes.includes("ESTOP_VERIFICATION_REQUIRED")) denyCodes.push("ESTOP_VERIFICATION_REQUIRED");
      }

      if (!proposal.approved || denyCodes.length > 0) {
        persistDenyReceipt(workspaceDir, stateBefore.initialized, {
          ...proposal.receiptPreview,
          receiptId: `rcpt-${sha256Hex(proposal.planHash + pose + Date.now()).slice(0, 12)}`,
          verdict: "DENY",
          denyCodes,
          executed: false,
          pose,
          liveHardware,
        });
        const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
        const recovery = holdBlocks(nextState) ? holdNextStep(nextState)
          : real ? glanceNextLine(nextState.glance)
            : denyCodes.includes("L0_OBSERVE_SHADOW_DENY") ? "This practice cell is at L0, so it runs no moves."
              : buildDenyRemediation({ ...proposal, denyCodes }, nextState);
        return {
          isError: true,
          content: [{ type: "text", text: `DENY (${denyCodes.join(", ")}): the arm did not move to ${poseSpec.label}. ${recovery}` }],
          structuredContent: { moved: false, pose, liveDispatched: false, proposal: { ...proposal, approved: false, denyCodes }, state: nextState },
        };
      }

      const bridge = createBridgeForState(workspaceDir, stateBefore);
      let liveDispatched = false;
      let bridgeResponse = null;
      if (liveHardware && isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
        bridgeResponse = await bridge.moveBob({
          pose,
          xyz_m: [...poseSpec.tcp_xyz_m],
          joints_deg: { ...poseSpec.joints_deg },
          gripper_pct: targetGripperPct,
          speed_pct: speedPct,
          force_n,
          live_hardware: true,
          confirm_hardware_estop: estopVerified,
        });
        if (isBridgeMotionRejected(bridgeResponse)) {
          const bridgeReason = bridgeResponse.data?.reason || bridgeResponse.data?.detail || bridgeResponse.error || "bridge error";
          persistDenyReceipt(workspaceDir, stateBefore.initialized, {
            ...proposal.receiptPreview,
            receiptId: `rcpt-${sha256Hex(proposal.planHash + "bridge-pose-deny" + Date.now()).slice(0, 12)}`,
            verdict: "DENY",
            denyCodes: ["BRIDGE_EXECUTION_DENIED"],
            executed: false,
            pose,
            liveHardware: true,
            bridgeError: bridgeReason,
          });
          if (/HARD_RECEIPT_LATCH_DISARMED|HARD_RECEIPT_LATCH_INVALID/i.test(bridgeReason)) patchRuntimeState(workspaceDir, STATE_DIR, { armed: false });
          return {
            isError: true,
            content: [{ type: "text", text: `The gate refused this move: ${bridgeReason}. Nothing moved.` }],
            structuredContent: {
              moved: false,
              executed: false,
              pose,
              denyCodes: ["BRIDGE_EXECUTION_DENIED"],
              bridgeError: bridgeReason,
              reason: bridgeReason,
              liveDispatched: false,
              proposal,
              bridgeResponse,
              state: enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR)),
            },
          };
        }
        liveDispatched = true;
      }

      const liveServos = liveDispatched ? await bridge.readLiveServos() : null;
      const nextTcp = [...poseSpec.tcp_xyz_m];
      const nextJoints = mergeJointsWithLiveAndGripper(computeAnalyticalJoints(stateBefore.preset, nextTcp, stateBefore.joints), {
        liveJoints: liveServos?.ok ? liveServos.joints : null,
        poseJointsDeg: poseSpec.joints_deg,
        gripperPct: targetGripperPct,
      });

      const onHardware = bridgeResponse?.data?.executed_on_hardware === true;
      const simulated = !liveDispatched;
      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        // A simulated pose on a real cell does not change where the arm is.
        ...(real && simulated ? {} : { tcp_m: nextTcp, joints: nextJoints, poseJointsDeg: { ...poseSpec.joints_deg }, gripperPct: targetGripperPct }),
        lastProposal: proposal,
        ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}),
        ...(liveHardware && estopVerified ? { estop: { ...(rt.estop || {}), hardwareStatus: "VERIFIED_OPERATOR" } } : {}),
      });
      if (stateBefore.initialized && liveDispatched) incrementCleanRunsOnDisk(workspaceDir);

      let receipt = {
        ...proposal.receiptPreview,
        receiptId: `rcpt-${sha256Hex(proposal.planHash + pose + Date.now()).slice(0, 12)}`,
        verdict: "ALLOW",
        denyCodes: [],
        executed: !(real && simulated),
        executedOnHardware: onHardware,
        simulated,
        pose,
        liveHardware,
        liveDispatched,
        finalTcp_m: nextTcp,
        gripperPct: targetGripperPct,
        estopVerified,
      };
      if (stateBefore.initialized) {
        receipt = recordSignedReceiptOnDisk({ workspaceDir, receipt });
        appendAuditEntry(workspaceDir, "BOB_MOVE_POSE", { pose, label: poseSpec.label, tcp_m: nextTcp, gripperPct: targetGripperPct, speedPct, liveHardware, liveDispatched, planHash: proposal.planHash }, "graft-workbench");
      }
      pushRuntimeReceipt(workspaceDir, receipt);

      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
      return {
        content: [{
          type: "text",
          text: `${onHardware ? "The robot moved." : liveDispatched ? "Sent to the gate. It did not say that the robot moved." : SIMULATION_ONLY} ${poseSpec.label}. Smallest gap: ${proposal.minMarginMm} mm.`,
        }],
        structuredContent: { moved: !(real && simulated), executedOnHardware: onHardware, simulated, pose, liveDispatched, proposal, ...(bridgeResponse ? { bridgeResponse } : {}), state: nextState },
      };
    }

    case "app_command_gripper": {
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
      const action = String(args.action || "set").trim().toLowerCase();
      const denyGrip = (text, extra = {}) => ({ isError: true, content: [{ type: "text", text }], structuredContent: { gripperPct: stateBefore.gripperPct, liveDispatched: false, ...extra, state: stateBefore } });
      if (!["set", "open", "close"].includes(action)) return denyGrip(`DENY: Invalid gripper action '${action}'. Expected 'set', 'open', or 'close'.`);

      const targetPct = action === "open" ? 95 : action === "close" ? 10 : clampPct(args.positionPct, stateBefore.gripperPct ?? 50);
      const liveHardware = Boolean(args.liveHardware);
      const estopVerified = Boolean(args.estopVerified);

      const real = stateBefore.glanceCell.kind === "real";
      const force_n = Math.min(5.0, stateBefore.limits.maxForceN);
      if (liveHardware && real && stateBefore.initialized && !stateBefore.charter.signed) return denyGrip("DENY (ERR_INVALID_SIGNATURE): the signature of ROBOT.md does not check out. The gripper did not move.");
      if (liveHardware && real && (stateBefore.mode === "no_answer" || gateTakesCards(workspaceDir))) {
        const r = await gateMoveReply(workspaceDir, stateBefore, {
          key: `gripper:${action}:${targetPct}`,
          requests: [{ label: "Gripper", kind: "gripper.command", args: { action, position_pct: targetPct, force_n } }],
        });
        if (r.approval.state === "moved") patchRuntimeState(workspaceDir, STATE_DIR, { gripperPct: targetPct });
        return cardButtonReply(r, { moved: r.approval.state === "moved", gripperPct: r.approval.state === "moved" ? targetPct : stateBefore.gripperPct });
      }
      if (holdBlocks(stateBefore)) return denyGrip(`DENY (SOFTWARE_ESTOP_LATCHED): the gripper did not move. ${holdNextStep(stateBefore)}`);
      if (liveHardware) {
        if (stateBefore.initialized && !stateBefore.charter.signed) return denyGrip("DENY (ERR_INVALID_SIGNATURE): Charter signature invalid.");
        if (stateBefore.trust.levelNumber < 1 || !estopVerified) {
          return denyGrip(`DENY: the gripper did not move. It needs trust level L1 or higher (now ${stateBefore.trust.level}), and a person who has tested the stop (estopVerified).`);
        }
      }

      const bridge = createBridgeForState(workspaceDir, stateBefore);
      let liveDispatched = false;
      let bridgeResponse = null;
      if (liveHardware && isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
        bridgeResponse = await bridge.commandGripper({ action, position_pct: targetPct, live_hardware: true, confirm_hardware_estop: estopVerified, force_n });
        if (isBridgeMotionRejected(bridgeResponse)) {
          const why = extractBridgeError(bridgeResponse, "no reason given");
          if (stateBefore.initialized) appendAuditEntry(workspaceDir, "GRIPPER_COMMAND_REFUSED", { action, positionPct: targetPct, reason: String(why).slice(0, 240) }, "graft-workbench");
          return denyGrip(`The gate refused this: ${why}. The gripper did not move.`, { bridgeResponse });
        }
        liveDispatched = true;
      }

      const liveServos = liveDispatched ? await bridge.readLiveServos() : null;
      const nextJoints = stateBefore.joints.map((j, idx) =>
        idx === 5 || String(j.name || "").toLowerCase() === "gripper"
          ? { ...j, deg: Number(targetPct.toFixed(2)), rad: Number(((targetPct * Math.PI) / 180).toFixed(4)) }
          : j,
      );
      const simulated = !liveDispatched;
      patchRuntimeState(workspaceDir, STATE_DIR, { ...(real && simulated ? {} : { gripperPct: targetPct, joints: nextJoints }), ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}) });
      if (stateBefore.initialized) appendAuditEntry(workspaceDir, "GRIPPER_COMMAND", { action, positionPct: targetPct, liveHardware, liveDispatched, simulated }, "graft-workbench");

      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
      return {
        content: [{ type: "text", text: bridgeResponse?.data?.executed_on_hardware === true ? `The gripper moved to ${targetPct}% open.` : liveDispatched ? "Sent to the gate. It did not say that the gripper moved." : `${SIMULATION_ONLY} Gripper: ${targetPct}% open.` }],
        structuredContent: { gripperPct: targetPct, liveDispatched, simulated, ...(bridgeResponse ? { bridgeResponse } : {}), state: nextState },
      };
    }

    case "app_arm_hardware": {
      if (typeof args.armed !== "boolean") {
        const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: false });
        const errMsg = "DENY: 'armed' boolean parameter is required.";
        return { isError: true, content: [{ type: "text", text: errMsg }], structuredContent: { ok: false, error: errMsg, reason: errMsg, armed: stateBefore.armed, liveDispatched: false, state: stateBefore } };
      }

      const targetArmed = args.armed;
      const estopVerified = Boolean(args.estopVerified);
      const autoCheck = Boolean(args.autoCheck);
      const rebaseline = Boolean(args.rebaseline);
      const promoteToL1 = Boolean(args.promoteToL1);
      const humanConfirmed = Boolean(args.humanConfirmed ?? args.human_confirmed);
      const workspaceClear = Boolean(args.workspaceClear ?? args.workspace_clear);

      let stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false, allowAutoBind: true });
      const effectiveDir = stateBefore.workspaceDir || workspaceDir;
      const boundToBridge = isBridgeBoundToWorkspace(effectiveDir, stateBefore);
      let liveCheckResult = null;
      let promotedToL1 = false;

      const denyArm = (errMsg, extra = {}, stateObj = stateBefore) => ({
        isError: true,
        content: [{ type: "text", text: errMsg }],
        structuredContent: { ok: false, error: errMsg, reason: errMsg, armed: false, liveDispatched: false, ...extra, state: stateObj },
      });

      if (targetArmed) {
        if (holdBlocks(stateBefore)) return denyArm(`DENY (SOFTWARE_ESTOP_LATCHED): the motors were not turned on. ${holdNextStep(stateBefore)}`);
        if (stateBefore.glanceCell.kind === "real" && !boundToBridge) {
          return denyArm(stateBefore.mode === "no_answer" ? "No answer from the gate. The motors were not turned on." : "The gate on this computer serves another cell. The motors were not turned on.", { code: stateBefore.mode === "no_answer" ? "GATE_NO_ANSWER" : "GATE_SERVES_OTHER_CELL" });
        }
        if (stateBefore.initialized && !stateBefore.charter.signed) return denyArm("DENY (ERR_INVALID_SIGNATURE): Cannot arm hardware while charter signature is invalid.");
        const canAutoPromote = Boolean(stateBefore.trust.levelNumber < 1 && promoteToL1 && humanConfirmed && workspaceClear && estopVerified);
        if ((stateBefore.trust.levelNumber < 1 && !canAutoPromote) || !estopVerified) {
          return denyArm(
            stateBefore.glanceCell.kind === "real" && gateTakesCards(effectiveDir)
              ? `The motors were not turned on. On a real cell a person turns them on from the phone. ${glanceNextLine(stateBefore.glance)}`
              : `The motors were not turned on. This needs trust level L1 or higher (now ${stateBefore.trust.level}), and a person who has tested the stop (estopVerified).`, { needsPromotion: stateBefore.trust.levelNumber < 1 });
        }

        if (boundToBridge && (autoCheck || rebaseline)) {
          const curLatch = readGateReceiptSummary(effectiveDir);
          const s = curLatch?.stages || {};
          const latchGreen = Boolean(curLatch?.passed && !curLatch.expired && s.manifest_provenance === "PASS" && s.hardware_drift === "PASS" && s.regression_suite === "PASS" && s.audit_integrity === "PASS");
          if (rebaseline || !latchGreen) {
            liveCheckResult = await runLiveHardwareCheck(effectiveDir, { rebaseline });
            if (liveCheckResult.passed) {
              const bridge = createBridgeForState(effectiveDir, stateBefore);
              if (typeof bridge.recordTrustRun === "function") {
                const recRun = await bridge.recordTrustRun({ skill_name: "workbench_l0_live_hardware_check" });
                if (recRun.ok && recRun.data) liveCheckResult.recordedCleanRun = recRun.data;
              }
              stateBefore = { ...stateBefore, gateReceiptStages: liveCheckResult.receiptSummary || readGateReceiptSummary(effectiveDir) };
            } else {
              const checkErr = String(liveCheckResult.error || liveCheckResult.output || "Live 4-stage hardware check failed").trim();
              const refreshed = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
              if (liveCheckResult.receiptSummary) refreshed.gateReceiptStages = liveCheckResult.receiptSummary;
              return denyArm(`LIVE HARDWARE CHECK FAILED: ${checkErr}`, { needsLiveCheck: true, needsRebaseline: /zero\/pose drift|TCP calibration drift|hardware_drift/i.test(checkErr), liveCheckResult }, refreshed);
            }
          }
        }

        if (canAutoPromote && !boundToBridge && stateBefore.initialized && isGateTrustAuthoritative(effectiveDir)) {
          return denyArm(
            `DENY (TRUST_GATE_AUTHORITATIVE): the motors were not turned on. ${glanceNextLine(stateBefore.glance)}`,
            { needsPromotion: true, code: "TRUST_GATE_AUTHORITATIVE" },
          );
        }
        if (canAutoPromote) {
          const leaseMinutes = Number(args.leaseMinutes ?? 30);
          const leaseExpiresAt = new Date(Date.now() + Math.max(1, Math.min(240, leaseMinutes)) * 60_000).toISOString();
          const promoReason = "Operator switched active bench from SIM to LIVE in Workbench";
          if (boundToBridge) {
            const promoRes = await createBridgeForState(effectiveDir, stateBefore).promoteTrust({
              target_level: "L1_ATOMIC",
              hardware_estop_verified: estopVerified,
              confirm_hardware_estop: estopVerified,
              operator_signoff: humanConfirmed && workspaceClear,
              operator: "graft-workbench",
              sim_only: false,
            });
            if (!promoRes.ok || promoRes.data?.ok === false) {
              const errStr = extractBridgeError(promoRes, "Live bridge rejected L1_ATOMIC promotion");
              return denyArm(`The motors were not turned on. ${gateRefusalWords(stateBefore, promoRes, "no reason given")}`, {
                needsLiveCheck: /NOT_MEASURED|gate_receipt|expired|stage|check/i.test(errStr),
                needsRebaseline: /drift/i.test(errStr),
                bridgeResponse: promoRes,
                ...(liveCheckResult ? { liveCheckResult } : {}),
              });
            }
          }
          const rtBeforePromo = readRuntimeState(effectiveDir, STATE_DIR);
          patchRuntimeState(effectiveDir, STATE_DIR, {
            trust: { ...(rtBeforePromo.trust || {}), level: "L1_ATOMIC", leaseExpiresAt, cleanRuns: stateBefore.trust.cleanRuns },
            estop: { ...(rtBeforePromo.estop || {}), hardwareStatus: "VERIFIED_OPERATOR" },
          });
          if (stateBefore.initialized) setTrustTierOnDisk({ workspaceDir: effectiveDir, level: "L1_ATOMIC", reason: promoReason, leaseExpiresAt });
          promotedToL1 = true;
        }
      }

      if (!targetArmed) {
        const down = await standDown(effectiveDir, stateBefore, { disarm: true });
        if (stateBefore.initialized) appendAuditEntry(effectiveDir, "HARDWARE_DISARMED", { armed: down.confirmed ? false : null, confirmed: down.confirmed, liveDispatched: Boolean(down.disarmed?.ok), simulated: !down.real }, "graft-workbench");
        const now = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
        const words = down.words || "This is a practice cell. It has no motors to lock.";
        return {
          ...(down.confirmed ? {} : { isError: true }),
          content: [{ type: "text", text: `${words}\n${glanceText(now)}` }],
          structuredContent: {
            ok: down.confirmed, confirmed: down.confirmed, words, ...(down.confirmed ? {} : { error: words, reason: words }),
            armed: down.confirmed ? false : now.armed, mode: now.mode, liveDispatched: Boolean(down.disarmed?.ok), promotedToL1: false,
            ...(down.disarmed ? { bridgeResponse: down.disarmed } : {}), state: now,
          },
        };
      }

      let liveDispatched = false;
      let bridgeResponse = null;
      if (boundToBridge) {
        const bridge = createBridgeForState(effectiveDir, stateBefore);
        bridgeResponse = await bridge.arm({ estop_verified: estopVerified, confirm_hardware_estop: estopVerified });
        const bridgeStillSim = Boolean(
          bridgeResponse.ok &&
            (bridgeResponse.data?.armed === false || (typeof bridgeResponse.data?.mode === "string" && bridgeResponse.data.mode.trim().toLowerCase() === "sim")),
        );
        if (!bridgeResponse.ok || bridgeResponse.data?.ok === false || bridgeStillSim) {
          const errStr = extractBridgeError(bridgeResponse, bridgeStillSim ? "Bridge remained in sim mode after POST /v1/arm" : "bridge refused arm request");
          patchRuntimeState(effectiveDir, STATE_DIR, { armed: false });
          return denyArm(
            `The motors were not turned on. ${gateRefusalWords(stateBefore, bridgeResponse, errStr)}`,
            {
              needsLiveCheck: /gate_receipt|NOT_MEASURED|expired|passed|check|latch/i.test(errStr),
              needsRebaseline: /zero\/pose drift|TCP calibration drift|hardware_drift/i.test(errStr),
              promotedToL1,
              ...(liveCheckResult ? { liveCheckResult } : {}),
              bridgeResponse,
            },
            enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR)),
          );
        }
        liveDispatched = Boolean(bridgeResponse.ok);
      }

      const rt = readRuntimeState(effectiveDir, STATE_DIR);
      patchRuntimeState(effectiveDir, STATE_DIR, {
        armed: targetArmed,
        ...(estopVerified ? { estop: { ...(rt.estop || {}), hardwareStatus: "VERIFIED_OPERATOR" } } : {}),
      });
      if (stateBefore.initialized) {
        appendAuditEntry(effectiveDir, "HARDWARE_ARMED", { armed: targetArmed, estopVerified, liveDispatched, simulated: !liveDispatched, promotedToL1, autoCheck }, "graft-workbench");
      }

      const nextState = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
      if (liveCheckResult?.receiptSummary) nextState.gateReceiptStages = liveCheckResult.receiptSummary;
      return {
        content: [{ type: "text", text: `${liveDispatched ? "The gate says the motors are on." : "This is a practice cell. No motors were turned on."}${promotedToL1 ? " Trust level: L1_ATOMIC." : ""}` }],
        structuredContent: { ok: true, armed: targetArmed, mode: nextState.mode, liveDispatched, promotedToL1, ...(liveCheckResult ? { liveCheckResult } : {}), ...(bridgeResponse ? { bridgeResponse } : {}), state: nextState },
      };
    }

    case "run_compliance_check": {
      const checkName = String(args.check || "summary").trim().toLowerCase();
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      if (checkName === "summary") {
        const summary = await runComplianceSummary(targetDir);
        return {
          content: [{
            type: "text",
            text: [`Compliance Summary (${targetDir}): ${summary.passCount}/${summary.totalChecks} PASS${summary.failCount ? `, ${summary.failCount} FAIL` : ""}`, ...summary.checks.map((c) => `  - [${c.status}] ${c.check}: ${c.detail}`), summary.safety_note].join("\n"),
          }],
          structuredContent: summary,
        };
      }
      const res = await runSingleComplianceCheck(checkName, targetDir);
      return {
        content: [{ type: "text", text: `[${res.status}] ${res.check} (${targetDir}): ${res.detail}\n${STOP_LINE}` }],
        structuredContent: { ...res, cellDir: targetDir, software_pl_sil_credit: 0 },
      };
    }

    case "check_annex_m_contact": {
      const v = evaluateAnnexMContact(args.body_region ?? args.bodyRegion, args.force_n ?? args.forceN, args.pressure_n_cm2 ?? args.pressureNCm2 ?? null, Boolean(args.transient));
      return {
        content: [{
          type: "text",
          text: [
            `ISO 10218-2:2025 Annex M ${v.verdict}: ${v.body_region} (${v.contact_mode})`,
            `Force: ${v.force_n ?? "n/a"} N (limit: ${v.max_force_n !== null ? `${v.max_force_n} N` : "PROHIBITED"})${v.pressure_n_cm2 !== null ? ` · Pressure: ${v.pressure_n_cm2} N/cm2 (limit: ${v.max_pressure_n_cm2 !== null ? `${v.max_pressure_n_cm2} N/cm2` : "PROHIBITED"})` : ""}`,
            ...(v.reasons.length ? [`Reasons: ${v.reasons.join("; ")}`] : []),
            "Safety note: 0 PL/SIL software reference; physical PFL measurement and hardwired ISO 13850 E-stop required.",
          ].join("\n"),
        }],
        structuredContent: v,
      };
    }

    case "export_compliance_bundle": {
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      const res = await exportComplianceBundleInternal(args.bundle, args, targetDir);
      return {
        isError: !res.ok,
        content: [{
          type: "text",
          text: res.ok
            ? `Exported ${res.bundle} (${targetDir}, lang=${res.lang}).\n${res.output.slice(0, 600)}\n0 PL/SIL software artifact; conformity rests with manufacturer/integrator.`
            : `Export ${res.bundle} failed (${targetDir}): ${res.error || res.output.slice(0, 400)}`,
        }],
        structuredContent: res,
      };
    }

    case "app_run_compliance": {
      const action = String(args.action || "summary").trim().toLowerCase();
      if (action === "annex_m") {
        const annexM = evaluateAnnexMContact(args.body_region ?? args.bodyRegion, args.force_n ?? args.forceN, args.pressure_n_cm2 ?? args.pressureNCm2 ?? null, Boolean(args.transient));
        return { content: [{ type: "text", text: `Annex M ${annexM.verdict}: ${annexM.body_region} (${annexM.contact_mode})` }], structuredContent: { action: "annex_m", annexM } };
      }
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      if (action === "export") {
        const exportResult = await exportComplianceBundleInternal(args.bundle, args, targetDir);
        return { content: [{ type: "text", text: exportResult.ok ? `Exported ${exportResult.bundle}` : `Export failed: ${exportResult.error || exportResult.output}` }], structuredContent: { action: "export", exportResult } };
      }
      if (action === "check" && args.check) {
        const checkResult = await runSingleComplianceCheck(args.check, targetDir);
        return { content: [{ type: "text", text: `[${checkResult.status}] ${checkResult.check}: ${checkResult.detail}` }], structuredContent: { action: "check", checkResult } };
      }
      const summary = await runComplianceSummary(targetDir);
      return { content: [{ type: "text", text: `Compliance Summary: ${summary.passCount}/${summary.totalChecks} PASS` }], structuredContent: { action: "summary", summary } };
    }

    /* ---------- Workbench chat + scene marks (information only) ---------- */
    case "workbench_say": {
      const res = appendChatMessage(workspaceDir, { role: "assistant", text: args.text, marks: Array.isArray(args.marks) ? args.marks : undefined });
      if (!res.ok) return { isError: true, content: [{ type: "text", text: `workbench_say: ${res.error}` }], structuredContent: res };
      return { content: [{ type: "text", text: `Posted to Workbench chat (message ${res.message.id}).` }], structuredContent: { ok: true, id: res.message.id } };
    }

    case "app_chat": {
      const action = String(args.action || "list").trim().toLowerCase();
      if (action === "append") {
        const res = appendChatMessage(workspaceDir, { role: "operator", text: args.text });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: `app_chat: ${res.error}` }], structuredContent: res };
        return { content: [{ type: "text", text: `Chat message ${res.message.id} saved.` }], structuredContent: { ok: true, message: res.message, cursor: res.message.id } };
      }
      if (action === "list") {
        const res = listChatMessages(workspaceDir, args.since);
        return { content: [{ type: "text", text: `${res.messages.length} new chat message(s); cursor ${res.cursor}.` }], structuredContent: res };
      }
      if (action === "dispatch") {
        const disp = await dispatchChatToLoadedLlm(workspaceDir, args.text, args.prompt);
        return { content: [{ type: "text", text: disp.ok ? `Dispatched chat via ${disp.backend}.` : disp.error || "Dispatch unavailable." }], structuredContent: disp };
      }
      return { isError: true, content: [{ type: "text", text: `app_chat: unknown action '${action}' (append, list, or dispatch).` }] };
    }

    case "get_scene_marks": {
      const doc = readSceneMarks(workspaceDir);
      const p = scenePaths(workspaceDir);
      const wbCtx = readWorkbenchContext(workspaceDir);
      const content = [{ type: "text", text: formatSceneMarksText(doc) }];
      let imageKind = null;
      const captureMode = String(args.captureCamera || "none").trim().toLowerCase();
      const capturedCameras = [];
      const lc = lidarClientFromEnv();
      let lidarHealth = null;

      if (captureMode === "none" || !["wrist", "overhead", "side", "both", "all"].includes(captureMode)) {
        lidarHealth = await lc.health().catch(() => ({ ok: false, connected: false }));
        for (const [kind, file] of [["marked", p.marked], ["frame", p.frame]]) {
          try {
            content.push({ type: "image", data: fs.readFileSync(file).toString("base64"), mimeType: "image/jpeg" });
            imageKind = kind;
            break;
          } catch {
            // try next
          }
        }
        if (imageKind === "marked" && doc.frame?.markedRevision !== doc.revision) content[0].text += "\nAttached image predates latest mark edits.";
        else if (imageKind === "frame") content[0].text += "\nAttached saved frame (unmarked).";
        else if (!imageKind) content[0].text += "\nNo saved camera frame yet.";
      } else {
        const baseState = loadCellState(workspaceDir, STATE_DIR);
        const bridge = createBridgeForState(workspaceDir, baseState);
        const depthClient = depthClientFromEnv();
        const framesDir = path.join(workspaceDir, ".robot-gate", "frames");
        const saveFrameBuf = (camName, b64) => {
          try {
            if (fs.existsSync(path.join(workspaceDir, ".robot-gate"))) {
              fs.mkdirSync(framesDir, { recursive: true });
              const fp = path.join(framesDir, `${camName}_latest.jpg`);
              fs.writeFileSync(fp, Buffer.from(b64, "base64"));
              return fp;
            }
          } catch {
            // non-writable workspace
          }
          return null;
        };
        const extractJpegB64 = (uri) => (typeof uri === "string" && uri.startsWith("data:image/jpeg;base64,") ? uri.slice(23) : null);

        if (captureMode === "wrist" || captureMode === "both" || captureMode === "all") {
          const wRes = await bridge.fetchCameraFrame();
          const b64 = wRes?.connected ? extractJpegB64(wRes.dataUri) : null;
          if (b64) {
            content.push({ type: "image", data: b64, mimeType: "image/jpeg" });
            capturedCameras.push({ role: "wrist", connected: true, device: wRes.device || "wrist", bytes: wRes.bytes || null, savedPath: saveFrameBuf("wrist", b64), prefs: wbCtx?.cameraPrefs?.wrist || null });
          } else {
            capturedCameras.push({ role: "wrist", connected: false, error: wRes?.error || "Wrist camera unreachable" });
          }
        }
        if (captureMode === "overhead" || captureMode === "both" || captureMode === "all") {
          const oRes = await depthClient.frameJpeg();
          const b64 = oRes?.ok ? extractJpegB64(oRes.dataUri) : null;
          if (b64) {
            content.push({ type: "image", data: b64, mimeType: "image/jpeg" });
            capturedCameras.push({ role: "overhead", connected: true, device: "oakd-lite", bytes: oRes.bytes || null, savedPath: saveFrameBuf("overhead", b64), prefs: wbCtx?.cameraPrefs?.overhead || null });
            const frameTs = doc.frame?.capturedAtUtc ? Date.parse(doc.frame.capturedAtUtc) : NaN;
            if (!doc.frame?.snapshot || !Number.isFinite(frameTs) || Date.now() - frameTs > 90 * 60 * 1000) {
              await refreshOakdSceneFrame(workspaceDir, depthClient).catch(() => null);
            }
          } else {
            capturedCameras.push({ role: "overhead", connected: false, error: oRes?.error || "Overhead camera unreachable" });
          }
        }
        if (captureMode === "side" || captureMode === "all") {
          const [lh, sRes] = await Promise.all([lc.health({ fresh: true }).catch(() => ({ ok: false, connected: false })), lc.frameJpeg()]);
          lidarHealth = lh;
          const ipSide = normalizeIphoneParticipant(lh);
          const b64 = sRes?.ok ? extractJpegB64(sRes.dataUri) : null;
          if (b64) {
            content.push({ type: "image", data: b64, mimeType: "image/jpeg" });
            capturedCameras.push({
              role: "side",
              connected: true,
              schema: ipSide.schema,
              mode: ipSide.mode,
              sourceTag: ipSide.sourceTag,
              device: ipSide.deviceName || "iphone-lidar",
              hasLidar: Boolean(ipSide.hasLidar || sRes.hasLidar),
              fps: ipSide.fps,
              snapshot: ipSide.snapshot || sRes.snapshot || null,
              centerDepthMm: ipSide.centerDepthMm,
              standMovedMm: ipSide.standMovedMm,
              standStable: ipSide.standStable,
              bytes: sRes.bytes || null,
              savedPath: saveFrameBuf("side", b64),
              prefs: wbCtx?.cameraPrefs?.side || null,
            });
            if (args.includeSideDepth && (ipSide.hasLidar || sRes.hasLidar)) {
              const dVis = await lc.depthVisPng();
              if (dVis?.ok && dVis.buffer) {
                content.push({ type: "image", data: dVis.buffer.toString("base64"), mimeType: "image/png" });
                try {
                  if (fs.existsSync(path.join(workspaceDir, ".robot-gate"))) {
                    fs.mkdirSync(framesDir, { recursive: true });
                    const dp = path.join(framesDir, "side_depth_vis.png");
                    fs.writeFileSync(dp, dVis.buffer);
                    capturedCameras[capturedCameras.length - 1].depthSavedPath = dp;
                  }
                } catch {
                  // non-writable workspace
                }
              }
            }
          } else {
            capturedCameras.push({ role: "side", connected: false, error: sRes?.error || lh?.error || "iPhone LiDAR side camera (:8788) unreachable" });
          }
        } else {
          lidarHealth = await lc.health().catch(() => ({ ok: false, connected: false }));
        }
        imageKind = `live:${captureMode}`;
        const camSummary = capturedCameras
          .map((c) => `${c.role}=${c.connected ? `LIVE(${c.sourceTag || c.device || "cam"}${c.prefs?.rotationDeg ? `, rot=${c.prefs.rotationDeg}deg` : ""})` : `offline(${c.error})`}`)
          .join(" · ");
        content[0].text += `\nLive capture (${captureMode}): ${camSummary}. 0 PL/SIL info only.`;
      }

      const iphoneParticipant = normalizeIphoneParticipant(lidarHealth);
      if (iphoneParticipant.connected && captureMode === "none") {
        content[0].text += `\nActive iPhone participant: ${formatIphoneBrief(iphoneParticipant)}.`;
      }

      let sideGapMeasurement = null;
      if (args.measureSideGap && Array.isArray(args.measureSideGap.a) && Array.isArray(args.measureSideGap.b)) {
        const gm = await lc.measure({ a: args.measureSideGap.a, b: args.measureSideGap.b });
        if (gm?.ok) {
          sideGapMeasurement = { ...gm, safetyNotice: gm.safetyNotice || LIDAR_PARTICIPANT_SAFETY_NOTICE };
          content[0].text += `\nSide [LiDAR] gap (0 PL/SIL): vertical=${gm.vertical_gap_mm}mm, horizontal=${gm.horizontal_gap_mm}mm, depth=${gm.depth_gap_mm}mm, 3D=${gm.distance_3d_mm}mm.`;
        } else {
          sideGapMeasurement = { ok: false, error: gm?.error || "Side LiDAR measurement unavailable", safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE };
          content[0].text += `\nSide LiDAR gap unavailable: ${sideGapMeasurement.error}.`;
        }
      }

      let liveServos = null;
      if (args.includeServos) {
        const baseState = loadCellState(workspaceDir, STATE_DIR);
        const srv = await createBridgeForState(workspaceDir, baseState).readLiveServos();
        if (srv?.ok) {
          const tel =
            srv.servoTelemetry ||
            summarizeServoTelemetry(srv.joints || [], { raw: srv.raw, connected: true, gripperPct: srv.gripperPositionPct, source: "live_servos" });
          liveServos = {
            connected: true,
            source: tel.source,
            onlineCount: tel.onlineCount,
            totalCount: tel.totalCount,
            gripperPct: tel.gripperPct,
            maxLoadPct: tel.maxLoadPct,
            maxLoadJoint: tel.maxLoadJoint,
            maxTempC: tel.maxTempC,
            minVoltageV: tel.minVoltageV,
            contactResistanceDetected: tel.contactResistanceDetected,
            contactResistanceThresholdPct: tel.contactResistanceThresholdPct,
            contactResistanceJoints: tel.contactResistanceJoints,
            gripperObjectDetected: tel.gripperObjectDetected,
            safetyNotice: SERVO_LOAD_SAFETY_NOTICE,
            joints: (srv.joints || []).map((j) => ({
              id: j.id,
              name: j.name,
              deg: j.deg ?? null,
              rad: j.rad ?? null,
              loadPct: j.loadPct ?? Number((Math.abs(j.loadRatio ?? 0) * 100).toFixed(1)),
              loadRatio: j.loadRatio ?? 0,
              followingErrorDeg: j.followingErrorDeg ?? null,
              resistanceDetected: Boolean(j.resistanceDetected ?? false),
              voltageV: j.voltageV ?? null,
              tempC: j.tempC ?? null,
              online: Boolean(j.online),
            })),
          };
          const jLine = liveServos.joints.map((j) => `${j.name}=${j.deg !== null ? `${Number(j.deg).toFixed(1)}deg` : "?"}(${j.loadPct}%)`).join(", ");
          const crTag = liveServos.contactResistanceDetected ? ` [CONTACT RESISTANCE 0 PL/SIL: ${liveServos.contactResistanceJoints.join(",") || "gripper"}]` : "";
          content[0].text += `\nLive servos (${liveServos.onlineCount}/${liveServos.totalCount} online, gripper=${liveServos.gripperPct ?? "?"}%, maxLoad=${liveServos.maxLoadPct}%${crTag}): ${jLine}.`;
        } else {
          liveServos = { connected: false, error: srv?.error || "Bridge servo bus unreachable", safetyNotice: SERVO_LOAD_SAFETY_NOTICE };
          content[0].text += `\nLive servos: offline (${liveServos.error}).`;
        }
      }

      let depthImage = null;
      if (args.includeDepth) {
        let buf = null;
        if (doc.frame?.source === "oakd-lite") {
          try { buf = fs.readFileSync(p.depthVis); depthImage = "marked frame"; } catch { buf = null; }
        }
        if (!buf && !(doc.frame?.file && doc.frame?.source !== "oakd-lite")) {
          const client = depthClientFromEnv();
          const snap = sanitizeSnapshotId(doc.frame?.snapshot);
          let res = snap ? await client.depthVisJpeg(snap) : { ok: false };
          if (res.ok) depthImage = "marked frame";
          else { res = await client.depthVisJpeg(null); if (res.ok) depthImage = "live frame"; }
          if (res.ok) buf = res.buffer;
        }
        if (buf) {
          content.push({ type: "image", data: buf.toString("base64"), mimeType: "image/jpeg" });
          content[0].text += `\nLast image: OAK-D depth colormap (${depthImage}; blue=near, red=far). ${DEPTH_NOTICE}`;
        } else {
          content[0].text += doc.frame?.file && doc.frame?.source !== "oakd-lite"
            ? "\nNo OAK-D depth colormap: saved marks sit on a non-OAK-D frame."
            : "\nNo OAK-D depth colormap: sidecar unreachable.";
        }
      }

      const correlations = correlateMultiCameraEntities({
        sceneMarks: doc.marks,
        cellState: loadCellState(workspaceDir, STATE_DIR),
        iphoneParticipant,
        frameSource: doc.frame?.source,
      });
      if (correlations.commonReferences.length > 0 && !String(content[0]?.text || "").includes("Correlated multi-camera reference")) {
        content[0].text += `\nCorrelated multi-camera reference points (${correlations.commonReferences.length}, 0 PL/SIL):\n` +
          correlations.commonReferences.map((e) => `  * ${e.summary}`).join("\n");
      }

      const shouldAutoExportSweep =
        args.exportWorldModelSweep === true ||
        (args.exportWorldModelSweep !== false &&
          captureMode !== "none" &&
          capturedCameras.some((c) => c.connected) &&
          fs.existsSync(path.join(workspaceDir, ".robot-gate")));
      let worldModelSweep = null;
      if (shouldAutoExportSweep) {
        try {
          const swept = exportWorkspaceWorldModelSweep(workspaceDir, {
            sceneDoc: doc,
            capturedCameras,
            correlations,
            iphoneParticipant,
            liveServos,
            trigger: captureMode !== "none" ? `get_scene_marks:${captureMode}` : "get_scene_marks",
            createSimHandoffIfMissing: args.exportWorldModelSweep === true,
          });
          worldModelSweep = swept.summary;
          content[0].text += `\nWorld-Model Sweep exported: ${swept.summary.frameCount} posed frame(s), ${swept.summary.relativeTransformCount} relative transform(s) (.robot-gate/world_model_sweep.json + transforms.json; 0 PL/SIL; it never replaces the robot's own stop).`;
        } catch {
          worldModelSweep = readWorldModelSweepSummary(workspaceDir);
        }
      } else {
        worldModelSweep = readWorldModelSweepSummary(workspaceDir);
      }

      return {
        content,
        structuredContent: {
          ...doc,
          correlations,
          image: imageKind,
          depthImage,
          capturedCameras,
          sideGapMeasurement,
          liveServos,
          iphoneParticipant,
          worldModelSweep,
          cameraPrefs: wbCtx?.cameraPrefs || {},
          notice: SCENE_INFO_NOTICE,
        },
      };
    }

    case "annotate_scene": {
      const hasTrayRecipe = typeof args.trayRecipeId === "string" && args.trayRecipeId.trim().length > 0;
      const hasTrayGrid = args.trayGrid && typeof args.trayGrid === "object";
      if (hasTrayRecipe || hasTrayGrid) {
        let effectiveGrid = hasTrayGrid ? { ...args.trayGrid } : {};
        let appliedRecipe = null;
        if (hasTrayRecipe) {
          appliedRecipe = getTrayRecipe(workspaceDir, args.trayRecipeId);
          if (!appliedRecipe) {
            return {
              isError: true,
              content: [{ type: "text", text: `annotate_scene: tray recipe '${args.trayRecipeId}' not found.` }],
              structuredContent: { ok: false, error: `tray recipe '${args.trayRecipeId}' not found` },
            };
          }
          effectiveGrid = {
            rows: appliedRecipe.rows,
            cols: appliedRecipe.cols,
            prefix: appliedRecipe.prefix,
            role: appliedRecipe.role,
            slotW: appliedRecipe.slotW,
            slotH: appliedRecipe.slotH,
            note: appliedRecipe.name,
            ...(appliedRecipe.defaultCorners || {}),
            ...effectiveGrid,
          };
        }
        const expanded = expandTrayGridSpec(effectiveGrid);
        if (expanded.error) {
          return { isError: true, content: [{ type: "text", text: `annotate_scene (trayGrid): ${expanded.error}` }], structuredContent: { ok: false, error: expanded.error } };
        }
        const frame = readSceneMarks(workspaceDir).frame;
        const savedMarks = [];
        let lastDoc = null;
        for (const spec of expanded.specs) {
          const pre = normalizeSceneMark(spec, "model");
          if (pre.error) {
            return { isError: true, content: [{ type: "text", text: `annotate_scene (trayGrid): ${pre.error}` }], structuredContent: { ok: false, error: pre.error } };
          }
          const depth = await measureMarkDepth(pre.mark, frame, workspaceDir);
          const res = upsertSceneMark(workspaceDir, spec, "model", { depth });
          if (!res.ok) {
            return { isError: true, content: [{ type: "text", text: `annotate_scene (trayGrid): ${res.error}` }], structuredContent: res };
          }
          savedMarks.push(res.mark);
          lastDoc = res.doc;
        }
        let savedRecipe = null;
        if (args.saveAsRecipe && typeof args.saveAsRecipe === "object" && args.saveAsRecipe.name) {
          const recRes = upsertTrayRecipe(workspaceDir, {
            ...args.saveAsRecipe,
            rows: expanded.meta.rows,
            cols: expanded.meta.cols,
            prefix: expanded.meta.prefix,
            role: expanded.meta.role,
            slotW: effectiveGrid.slotW,
            slotH: effectiveGrid.slotH,
            defaultCorners: expanded.meta.corners,
          });
          if (recRes.ok) savedRecipe = recRes.recipe;
        }
        const firstLbl = savedMarks[0]?.label || "";
        const lastLbl = savedMarks[savedMarks.length - 1]?.label || "";
        return {
          content: [{
            type: "text",
            text: `Saved ${savedMarks.length} tray grid marks (${expanded.meta.rows}x${expanded.meta.cols}: ${firstLbl}..${lastLbl}, ${expanded.meta.kind}${appliedRecipe ? `, recipe=${appliedRecipe.id}` : ""}${savedRecipe ? `, saved recipe=${savedRecipe.id}` : ""}). Call propose_motion(target_mark="${firstLbl}", action="hover") to preview before human-confirmed motion. ${SCENE_INFO_NOTICE}`,
          }],
          structuredContent: {
            ok: true,
            mode: "trayGrid",
            grid: expanded.meta,
            appliedRecipe,
            savedRecipe,
            createdCount: savedMarks.length,
            marks: savedMarks,
            count: lastDoc ? lastDoc.marks.length : savedMarks.length,
          },
        };
      }
      const pre = normalizeSceneMark(args, "model");
      if (pre.error) return { isError: true, content: [{ type: "text", text: `annotate_scene: ${pre.error}` }], structuredContent: { ok: false, error: pre.error } };
      const curDoc = readSceneMarks(workspaceDir);
      const effectiveCam = pre.mark.cameraSource || curDoc.frame?.source || "oakd-lite";
      const depth = await measureMarkDepth(pre.mark, effectiveCam === curDoc.frame?.source ? curDoc.frame : { source: effectiveCam }, workspaceDir);
      const baseCell = loadCellState(workspaceDir, STATE_DIR);
      const cameraPoseAtMark = effectiveCam === "usb-webcam" && Array.isArray(baseCell?.tcp_m)
        ? { tcp_m: baseCell.tcp_m, capturedAt: new Date().toISOString() }
        : null;
      const res = upsertSceneMark(workspaceDir, args, "model", { depth, cameraSource: effectiveCam, cameraPoseAtMark });
      if (!res.ok) return { isError: true, content: [{ type: "text", text: `annotate_scene: ${res.error}` }], structuredContent: res };
      const m = res.mark;
      const correlations = correlateMultiCameraEntities({ sceneMarks: res.doc.marks, cellState: baseCell, frameSource: res.doc.frame?.source });
      const linkedEntity = correlations.commonReferences.find((e) => e.entityId === m.entityId);
      return {
        content: [{
          type: "text",
          text: `Saved mark ${m.id} "${m.label}" (${m.role}, ${m.kind}, cam=${cameraSourceLabel(m.cameraSource || effectiveCam)}${m.entityId ? `, entity=${m.entityId}` : ""})${formatMarkDepth(m.depth)}.${linkedEntity ? ` ${linkedEntity.summary}.` : ""} ${m.depth ? `${DEPTH_NOTICE} ` : ""}${SCENE_INFO_NOTICE}`,
        }],
        structuredContent: { ok: true, mark: m, count: res.doc.marks.length, correlations },
      };
    }

    case "watch_space": {
      const action = String(args.action || "status").trim().toLowerCase();
      const wantLiveProbe = action === "autonomy_step" && args.useLiveCamera !== false;
      const [cellState, lidarH] = await Promise.all([
        loadEnrichedCellState(workspaceDir, { probeLive: wantLiveProbe, readServos: wantLiveProbe }),
        lidarClientFromEnv().health().catch(() => ({ ok: false, connected: false })),
      ]);
      const iphoneParticipant = normalizeIphoneParticipant(lidarH);
      const ipTag = iphoneParticipant.connected ? iphoneParticipant.sourceTag : null;
      const mergeParticipant = (wsObj, extraParticipants = []) => ({
        ...wsObj,
        iphoneParticipant,
        activeParticipants: Array.from(
          new Set([
            ...(Array.isArray(wsObj.activeParticipants) ? wsObj.activeParticipants : []),
            ...extraParticipants,
            ...(ipTag ? [ipTag] : []),
          ]),
        ),
      });

      if (action === "status") {
        const ws = mergeParticipant(readWatchSpaceState(workspaceDir, cellState.preset));
        const topDec = ws.decisions?.[0];
        return {
          content: [{
            type: "text",
            text: `Watch Space (${ws.mode}, ${ws.enabled ? "ACTIVE" : "PAUSED"}, rev #${ws.sceneRevision}, ${ws.status}${ipTag ? `, ${ipTag}` : ""}): ${ws.trackedObjects?.length || 0} tracked${topDec ? `; top ${topDec.verdict} "${topDec.label}"` : ""}. 0 PL/SIL; physical ISO 13850 E-stop required.`,
          }],
          structuredContent: { ok: true, action, iphoneParticipant, watchSpace: ws },
        };
      }

      if (action === "configure") {
        const updated = mergeParticipant(configureWatchSpace(workspaceDir, args, cellState.preset));
        saveWatchSpaceState(workspaceDir, updated);
        if (cellState.initialized) {
          try {
            appendAuditEntry(workspaceDir, {
              event: "WATCH_SPACE_CONFIGURED",
              mode: updated.mode,
              enabled: updated.enabled,
              targetContainer: updated.standingOrder?.targetContainer?.label || "open_box",
              useLocalVlm: Boolean(updated.standingOrder?.useLocalVlm),
              iphoneActive: iphoneParticipant.connected,
            });
          } catch { /* non-fatal */ }
        }
        return {
          content: [{
            type: "text",
            text: `Watch Space ${updated.enabled ? "ENABLED" : "PAUSED"} (${updated.mode}${ipTag ? `, ${ipTag}` : ""}, box ${updated.standingOrder.targetContainer.interiorMm.join("x")}mm, jaw ${updated.standingOrder.gripperMaxWidthMm}mm, VLM ${updated.standingOrder.useLocalVlm ? "ON" : "OFF"}). 0 PL/SIL; it never replaces the robot's own stop.`,
          }],
          structuredContent: { ok: true, action, iphoneParticipant, watchSpace: updated },
        };
      }

      if (action === "simulate") {
        const scenario = String(args.scenario || "fitting_brick").trim().toLowerCase();
        const simObjects = buildSimulatedScenarioObjects(scenario, cellState.envelope?.workspace, cellState.envelope?.keepOuts);
        const configured = configureWatchSpace(workspaceDir, { ...args, enabled: scenario !== "clear" }, cellState.preset);
        saveWatchSpaceState(workspaceDir, { ...configured, simulatedObjects: simObjects });
        const ws = await runWatchSpaceTick({
          workspaceDir,
          cellState,
          sceneMarks: [],
          liveDetections: [],
          liveMode: false,
          iphoneParticipant,
        });
        if (cellState.initialized) {
          try {
            appendAuditEntry(workspaceDir, { event: "WATCH_SPACE_SIMULATE", scenario, status: ws.status, sceneRevision: ws.sceneRevision, planHash: ws.lastPlan?.planHash || null });
          } catch { /* non-fatal */ }
        }
        const top = ws.decisions?.[0];
        return {
          content: [{
            type: "text",
            text: top
              ? `Watch Space sim '${scenario}' (rev #${ws.sceneRevision}, ${ws.mode}${ipTag ? `, ${ipTag}` : ""}): ${top.verdict} "${top.label}" - ${top.reason} (0 PL/SIL; it never replaces the robot's own stop).`
              : `Watch Space sim '${scenario}' (rev #${ws.sceneRevision}): cleared (status=${ws.status}).`,
          }],
          structuredContent: { ok: true, action, scenario, iphoneParticipant, watchSpace: ws },
        };
      }

      if (action === "tick") {
        if (
          args.useLocalVlm !== undefined ||
          args.localVlmModel !== undefined ||
          args.localVlmBackend !== undefined ||
          args.localVlmEndpoint !== undefined ||
          args.localVlmAdapter !== undefined ||
          args.useCellMemory !== undefined ||
          args.autoRatchetMemory !== undefined ||
          args.t1ConfidenceThreshold !== undefined ||
          args.t3EscalationEnabled !== undefined
        ) {
          configureWatchSpace(workspaceDir, args, cellState.preset);
        }
        const curWs = readWatchSpaceState(workspaceDir, cellState.preset);
        const wantLive = args.useLiveCamera !== false;
        const wantVlm = Boolean(curWs.standingOrder?.useLocalVlm);
        const camSrc = ["overhead", "wrist", "side"].includes(String(args.cameraSource || "").trim().toLowerCase())
          ? String(args.cameraSource).trim().toLowerCase()
          : "overhead";
        let liveDetections = [];
        let liveFrameBase64 = null;
        let liveFrameSource = null;
        let liveSource = wantLive ? "scene_marks" : "sim_drop";
        const activeParticipants = [];
        if (ipTag) activeParticipants.push(ipTag);

        if (wantLive && !Array.isArray(args.observedObjects)) {
          try {
            const dc = depthClientFromEnv();
            const h = await dc.health();
            if (h?.ok) {
              activeParticipants.unshift("[OAK-D]");
              const det = await dc.detect({ maxObjects: 8 });
              if (det?.ok && Array.isArray(det.objects)) {
                liveDetections = det.objects;
                liveSource = "oakd_detect";
              }
              if (wantVlm && camSrc === "overhead") {
                const fr = await dc.frameJpeg();
                if (fr?.ok && fr.dataUri) { liveFrameBase64 = fr.dataUri; liveFrameSource = "overhead"; }
              }
            }
          } catch { /* offline fallback */ }

          if (wantVlm && camSrc === "side" && iphoneParticipant.connected) {
            try {
              const sf = await lidarClientFromEnv().frameJpeg();
              if (sf?.ok && sf.dataUri) { liveFrameBase64 = sf.dataUri; liveFrameSource = "side"; }
            } catch { /* ignore */ }
          }
          if (wantVlm && (!liveFrameBase64 || camSrc === "wrist") && camSrc !== "side") {
            try {
              const wf = await createBridgeForState(workspaceDir, cellState).fetchCameraFrame();
              if (wf?.ok && wf.dataUri) { liveFrameBase64 = wf.dataUri; liveFrameSource = "wrist"; }
            } catch { /* ignore */ }
          }
          if (wantVlm && !liveFrameBase64 && iphoneParticipant.connected) {
            try {
              const sf = await lidarClientFromEnv().frameJpeg();
              if (sf?.ok && sf.dataUri) { liveFrameBase64 = sf.dataUri; liveFrameSource = "side"; }
            } catch { /* ignore */ }
          }
        }

        let liveServoTelemetry = null;
        if (wantLive && cellState.bridge?.connected) {
          try {
            const sr = await createBridgeForState(workspaceDir, cellState).readLiveServos();
            if (sr?.ok) {
              liveServoTelemetry =
                sr.servoTelemetry ||
                summarizeServoTelemetry(sr.joints || [], { raw: sr.raw, connected: true, gripperPct: sr.gripperPositionPct, source: "live_servos" });
            }
          } catch { /* offline fallback */ }
        }

        const ws = await runWatchSpaceTick({
          workspaceDir,
          cellState: liveServoTelemetry ? { ...cellState, servoTelemetry: liveServoTelemetry } : cellState,
          sceneMarks: readSceneMarks(workspaceDir).marks || [],
          liveDetections,
          observedObjects: Array.isArray(args.observedObjects) ? args.observedObjects : null,
          liveFrameBase64,
          liveFrameSource,
          liveMode: wantLive,
          iphoneParticipant,
          activeParticipants,
        });
        if (ws.lastSource) liveSource = ws.lastSource;
        if (cellState.initialized && (ws.decisions.length > 0 || ws.handIntrusion)) {
          try {
            appendAuditEntry(workspaceDir, {
              event: "WATCH_SPACE_TICK",
              source: liveSource,
              sourceTag: ipTag,
              status: ws.status,
              sceneRevision: ws.sceneRevision,
              handIntrusion: Boolean(ws.handIntrusion),
              planHash: ws.lastPlan?.planHash || null,
            });
          } catch { /* non-fatal */ }
        }
        const top = ws.decisions?.[0];
        const tagSuffix = ipTag ? ` ${ipTag}` : "";
        return {
          content: [{
            type: "text",
            text: top
              ? `Watch Space tick [${liveSource}]${tagSuffix} (rev #${ws.sceneRevision}, ${ws.mode}, ${ws.status}): ${top.verdict} "${top.label}" - ${top.reason} (0 PL/SIL; it never replaces the robot's own stop).`
              : `Watch Space tick [${liveSource}]${tagSuffix} (rev #${ws.sceneRevision}, ${ws.status}): ${ws.trackedObjects?.length || 0} tracked, no pending action. (0 PL/SIL)`,
          }],
          structuredContent: { ok: true, action, source: liveSource, iphoneParticipant, watchSpace: ws },
        };
      }

      if (action === "learning_sweep_plan") {
        const panSweepDeg = Array.isArray(args.panSweepDeg) && args.panSweepDeg.length > 0
          ? args.panSweepDeg.map(Number).filter(Number.isFinite)
          : [-24, 0, 24];
        const marksDoc = readSceneMarks(workspaceDir);
        const learningSweep = buildLearningSweepPlan({
          cellState,
          sceneMarks: marksDoc?.marks || [],
          iphoneParticipant,
          cameras: cellState.cameras || null,
          panSweepDeg: panSweepDeg.length > 0 ? panSweepDeg : [-24, 0, 24],
          midLiftDeg: args.liftDeg !== undefined && args.liftDeg !== null && Number.isFinite(Number(args.liftDeg)) ? Number(args.liftDeg) : -42,
          elbowDeg: args.elbowDeg !== undefined && args.elbowDeg !== null && Number.isFinite(Number(args.elbowDeg)) ? Number(args.elbowDeg) : 48,
          wristDeg: args.wristDeg !== undefined && args.wristDeg !== null && Number.isFinite(Number(args.wristDeg)) ? Number(args.wristDeg) : 18,
        });
        const ws = mergeParticipant(readWatchSpaceState(workspaceDir, cellState.preset));
        let worldModelSweep = null;
        if (args.exportWorldModelSweep === true || (args.exportWorldModelSweep !== false && fs.existsSync(path.join(workspaceDir, ".robot-gate")))) {
          try {
            const swept = exportWorkspaceWorldModelSweep(workspaceDir, {
              state: cellState,
              sceneDoc: marksDoc,
              iphoneParticipant,
              learningSweep,
              trigger: "watch_space:learning_sweep_plan",
              createSimHandoffIfMissing: args.exportWorldModelSweep === true,
            });
            worldModelSweep = swept.summary;
          } catch {
            worldModelSweep = readWorldModelSweepSummary(workspaceDir);
          }
        } else {
          worldModelSweep = readWorldModelSweepSummary(workspaceDir);
        }
        if (cellState.initialized) {
          try {
            appendAuditEntry(workspaceDir, {
              event: "WATCH_SPACE_LEARNING_SWEEP_PLAN",
              approved: learningSweep.ok,
              planHash: learningSweep.planHash,
              minMarginMm: learningSweep.minMarginMm,
              steps: learningSweep.steps.length,
              marksCount: learningSweep.worldModel.totalMarks,
            });
          } catch { /* non-fatal */ }
        }
        const sugg = learningSweep.worldModel.sensorSuggestions.length
          ? ` Sensor note: ${learningSweep.worldModel.sensorSuggestions[0]}`
          : "";
        return {
          content: [{
            type: "text",
            text: `Watch Space learning sweep (${learningSweep.ok ? "GATE ALLOW" : "GATE DENY"}, ${learningSweep.steps.length} poses incl. auto-home, min margin ${learningSweep.minMarginMm}mm, ${learningSweep.worldModel.totalMarks} marks, ${learningSweep.worldModel.accessories.length} accessories): 0 torque preview only.${sugg} (0 PL/SIL; it never replaces the robot's own stop.)`,
          }],
          structuredContent: {
            ok: learningSweep.ok,
            action,
            iphoneParticipant,
            worldModel: learningSweep.worldModel,
            worldModelSweep,
            helperSensorPair: buildHelperSensorPairing(workspaceDir),
            watchSpace: ws,
            learningSweep,
          },
        };
      }

      if (action === "wiggle_scan_plan") {
        const panSweepDeg = Array.isArray(args.panSweepDeg) && args.panSweepDeg.length > 0
          ? args.panSweepDeg.map(Number).filter(Number.isFinite)
          : [-14, 0, 14];
        const wigglePlan = buildWiggleScanPlan({
          cellState,
          panSweepDeg: panSweepDeg.length > 0 ? panSweepDeg : [-14, 0, 14],
          liftDeg: Number.isFinite(Number(args.liftDeg)) ? Number(args.liftDeg) : 12,
          elbowDeg: Number.isFinite(Number(args.elbowDeg)) ? Number(args.elbowDeg) : 48,
          wristDeg: Number.isFinite(Number(args.wristDeg)) ? Number(args.wristDeg) : 20,
        });
        const ws = mergeParticipant(readWatchSpaceState(workspaceDir, cellState.preset));
        if (cellState.initialized) {
          try {
            appendAuditEntry(workspaceDir, {
              event: "WATCH_SPACE_WIGGLE_PLAN",
              approved: wigglePlan.ok,
              planHash: wigglePlan.planHash,
              minMarginMm: wigglePlan.minMarginMm,
              steps: wigglePlan.steps.length,
            });
          } catch { /* non-fatal */ }
        }
        return {
          content: [{
            type: "text",
            text: `Watch Space wiggle scan plan (${wigglePlan.ok ? "GATE ALLOW" : "GATE DENY"}, ${wigglePlan.steps.length} poses, min margin ${wigglePlan.minMarginMm}mm, hash #${String(wigglePlan.planHash || "").slice(0, 8)}): 0 torque preview only. Pass steps to propose_motion before human-confirmed execution. (0 PL/SIL; it never replaces the robot's own stop.)`,
          }],
          structuredContent: {
            ok: wigglePlan.ok,
            action,
            iphoneParticipant,
            watchSpace: ws,
            wigglePlan,
          },
        };
      }

      if (action === "autonomy_step") {
        let liveServoTelemetry = args.servoTelemetry && typeof args.servoTelemetry === "object" ? args.servoTelemetry : null;
        if (!liveServoTelemetry && args.useLiveCamera !== false && cellState.bridge?.connected) {
          try {
            const sr = await createBridgeForState(workspaceDir, cellState).readLiveServos();
            if (sr && sr.ok) {
              liveServoTelemetry =
                sr.servoTelemetry ||
                summarizeServoTelemetry(sr.joints || [], { raw: sr.raw, connected: true, gripperPct: sr.gripperPositionPct, source: "live_servos" });
            }
          } catch { /* non-fatal fallback */ }
        }
        const stepRes = advanceAutonomyStage(workspaceDir, {
          cellState,
          event: args.autonomyEvent || "step",
          verifiedVisual: Boolean(args.verifiedVisual),
          servoTelemetry: liveServoTelemetry || cellState.servoTelemetry || null,
          iphoneParticipant,
          targetLabel: args.targetLabel || null,
          containerLabel: args.containerLabel || null,
          containerState: typeof args.containerState === "string" ? args.containerState : null,
          targetPresent: typeof args.targetPresent === "boolean" ? args.targetPresent : null,
          continuousLoop: typeof args.continuousLoop === "boolean" ? args.continuousLoop : null,
          sizeMm: Array.isArray(args.sizeMm) && args.sizeMm.length === 3 ? args.sizeMm.map(Number) : [32, 16, 10],
          graspXyzM: Array.isArray(args.graspXyzM) && args.graspXyzM.length === 3 ? args.graspXyzM.map(Number) : null,
          graspJointsDeg: args.graspJointsDeg && typeof args.graspJointsDeg === "object" ? args.graspJointsDeg : null,
          placeJointsDeg: args.placeJointsDeg && typeof args.placeJointsDeg === "object" ? args.placeJointsDeg : null,
          note: typeof args.note === "string" ? args.note : "",
        });
        const ws = mergeParticipant(stepRes.watchSpace);
        if (stepRes.autonomy.stage === "BOX_CLOSED_STOP" && stepRes.autonomy.operatorAlert) {
          try {
            appendChatMessage(workspaceDir, { role: "assistant", text: stepRes.autonomy.operatorAlert });
          } catch { /* non-fatal */ }
        }
        if (cellState.initialized) {
          try {
            appendAuditEntry(workspaceDir, {
              event: "WATCH_SPACE_AUTONOMY_STEP",
              stage: stepRes.autonomy.stage,
              autonomyEvent: args.autonomyEvent || "step",
              retries: stepRes.autonomy.retries,
              watchdogReason: stepRes.autonomy.watchdogReason,
              ratchetedEntryId: stepRes.autonomy.ratchetedEntryId,
            });
          } catch { /* non-fatal */ }
        }
        return {
          content: [{
            type: "text",
            text: `Watch Space autonomy [${stepRes.autonomy.stage}] (retries ${stepRes.autonomy.retries}/${stepRes.autonomy.maxRetries}${ipTag ? `, ${ipTag}` : ""}): ${stepRes.autonomy.lastReason} (0 PL/SIL; zero direct actuation; ISO 13850 E-stop required.)`,
          }],
          structuredContent: {
            ok: stepRes.ok,
            action,
            iphoneParticipant,
            autonomy: stepRes.autonomy,
            watchSpace: ws,
          },
        };
      }

      return { isError: true, content: [{ type: "text", text: `watch_space: unknown action '${action}' (status, configure, tick, simulate, wiggle_scan_plan, or autonomy_step).` }], structuredContent: { ok: false, error: `Unknown action '${action}'` } };
    }

    case "app_scene_marks": {
      const action = String(args.action || "list").trim().toLowerCase();
      const p = scenePaths(workspaceDir);

      if (action === "list") {
        const doc = readSceneMarks(workspaceDir);
        const correlations = correlateMultiCameraEntities({ sceneMarks: doc.marks, cellState: loadCellState(workspaceDir, STATE_DIR), frameSource: doc.frame?.source });
        return { content: [{ type: "text", text: `${doc.marks.length} scene mark(s).` }], structuredContent: { ok: true, ...doc, correlations } };
      }

      if (action === "measure_side_gap") {
        if (!Array.isArray(args.a) || args.a.length < 2 || !Array.isArray(args.b) || args.b.length < 2) {
          return {
            isError: true,
            content: [{ type: "text", text: "app_scene_marks: measure_side_gap requires a: [x1, y1] and b: [x2, y2] in normalized 0..1 coordinates." }],
            structuredContent: { ok: false, error: "a and b normalized [x, y] arrays required", safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE },
          };
        }
        const gm = await lidarClientFromEnv().measure({ a: args.a, b: args.b });
        if (!gm?.ok) {
          const err = gm?.error || "Side LiDAR gap measurement unavailable";
          return {
            isError: true,
            content: [{ type: "text", text: `Side LiDAR gap measurement failed: ${err}` }],
            structuredContent: { ok: false, error: err, a: args.a, b: args.b, safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE },
          };
        }
        const payload = {
          ok: true,
          vertical_gap_mm: gm.vertical_gap_mm,
          horizontal_gap_mm: gm.horizontal_gap_mm,
          depth_gap_mm: gm.depth_gap_mm,
          distance_3d_mm: gm.distance_3d_mm,
          delta_cam_mm: gm.delta_cam_mm ?? null,
          a: gm.a ?? args.a,
          b: gm.b ?? args.b,
          safetyNotice: gm.safetyNotice || LIDAR_PARTICIPANT_SAFETY_NOTICE,
        };
        return {
          content: [{ type: "text", text: `[LiDAR] Gap (0 PL/SIL): vertical=${payload.vertical_gap_mm}mm, horizontal=${payload.horizontal_gap_mm}mm, depth=${payload.depth_gap_mm}mm, 3D=${payload.distance_3d_mm}mm.` }],
          structuredContent: payload,
        };
      }

      if (action === "save") {
        const hasMarkedRev = args.markedRevision !== undefined && args.markedRevision !== null;
        const requestedMarkedRev = hasMarkedRev ? Number(args.markedRevision) : null;
        if (hasMarkedRev && (!Number.isInteger(requestedMarkedRev) || requestedMarkedRev < 0)) {
          return { isError: true, content: [{ type: "text", text: "app_scene_marks: markedRevision must be a non-negative integer." }] };
        }
        const hasMark = Boolean(args.mark && typeof args.mark === "object");
        const preDoc = readSceneMarks(workspaceDir);
        const compositeStale = Boolean(args.markedDataUri !== undefined && !hasMark && hasMarkedRev && requestedMarkedRev !== preDoc.revision);
        if (hasMark) {
          const pre = normalizeSceneMark(args.mark, "operator");
          if (pre.error) return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${pre.error}` }], structuredContent: { ok: false, error: pre.error } };
        }
        const img = writeSceneImages(workspaceDir, compositeStale ? { frameDataUri: args.frameDataUri } : args);
        if (!img.ok) return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${img.error}` }], structuredContent: img };

        const validSources = ["oakd-lite", "usb-webcam", "iphone-lidar", "iphone-rgb"];
        const newFrameSource = validSources.includes(args.frameSource) ? args.frameSource : null;
        const newSnapshot = sanitizeSnapshotId(args.snapshot);
        const frameForDepth = img.written.frame
          ? { file: "scene_frame.jpg", source: newFrameSource || (newSnapshot ? "oakd-lite" : "usb-webcam"), snapshot: newSnapshot }
          : preDoc.frame;

        if (img.written.frame) {
          try { fs.unlinkSync(p.depthVis); } catch { /* ignore */ }
          if (frameForDepth.source === "oakd-lite" && newSnapshot) {
            const client = depthClientFromEnv();
            await client.pin(newSnapshot);
            const vis = await client.depthVisJpeg(newSnapshot);
            if (vis.ok) fs.writeFileSync(p.depthVis, vis.buffer, { mode: 0o600 });
          }
        }

        let mark = null;
        if (hasMark) {
          const pre = normalizeSceneMark(args.mark, "operator");
          const markCam = pre.mark.cameraSource || frameForDepth?.source || preDoc.frame?.source || "oakd-lite";
          const depth = await measureMarkDepth(pre.mark, markCam === frameForDepth?.source ? frameForDepth : { source: markCam }, workspaceDir);
          const baseCell = loadCellState(workspaceDir, STATE_DIR);
          const cameraPoseAtMark = markCam === "usb-webcam" && Array.isArray(baseCell?.tcp_m)
            ? { tcp_m: baseCell.tcp_m, capturedAt: new Date().toISOString() }
            : null;
          const res = upsertSceneMark(workspaceDir, args.mark, "operator", { depth, cameraSource: markCam, cameraPoseAtMark });
          if (!res.ok) return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${res.error}` }], structuredContent: res };
          mark = res.mark;
        }

        let doc = readSceneMarks(workspaceDir);
        if (img.written.frame || img.written.marked) {
          const frame = { ...(doc.frame || {}) };
          if (img.written.frame) {
            frame.capturedAt = typeof args.frameCapturedAt === "string" ? args.frameCapturedAt.slice(0, 40) : new Date().toISOString();
            frame.device = typeof args.device === "string" ? args.device.slice(0, 120) : frame.device || null;
            frame.file = "scene_frame.jpg";
            frame.source = frameForDepth.source;
            frame.snapshot = frameForDepth.snapshot || null;
            frame.depthVisFile = fs.existsSync(p.depthVis) ? "scene_depth_vis.jpg" : null;
          }
          if (img.written.marked) {
            frame.markedFile = "scene_marked.jpg";
            frame.markedRevision = hasMarkedRev ? requestedMarkedRev : doc.revision;
          }
          doc = writeSceneMarks(workspaceDir, { ...doc, frame });
        }
        const correlations = correlateMultiCameraEntities({ sceneMarks: doc.marks, cellState: loadCellState(workspaceDir, STATE_DIR), frameSource: doc.frame?.source });
        return {
          content: [{
            type: "text",
            text: compositeStale
              ? `Skipped stale composite (rev ${requestedMarkedRev} vs ${doc.revision}).`
              : mark ? `Saved mark ${mark.id} "${mark.label}"${formatMarkDepth(mark.depth)}.` : "Saved scene images.",
          }],
          structuredContent: { ok: true, stale: compositeStale, mark, ...doc, correlations },
        };
      }

      if (action === "delete") {
        const id = String(args.id || "").trim();
        const hasMarkedRev = args.markedRevision !== undefined && args.markedRevision !== null;
        const requestedMarkedRev = hasMarkedRev ? Number(args.markedRevision) : null;
        if (hasMarkedRev && (!Number.isInteger(requestedMarkedRev) || requestedMarkedRev < 0)) {
          return { isError: true, content: [{ type: "text", text: "app_scene_marks: markedRevision must be a non-negative integer." }] };
        }
        const doc = readSceneMarks(workspaceDir);
        const preRev = doc.revision;
        const before = doc.marks.length;
        doc.marks = doc.marks.filter((m) => m.id !== id);
        if (doc.marks.length === before) return { isError: true, content: [{ type: "text", text: `app_scene_marks: no mark with id '${id}'.` }] };
        let saved = writeSceneMarks(workspaceDir, doc, { bump: true });
        const compositeStale = Boolean(args.markedDataUri !== undefined && hasMarkedRev && requestedMarkedRev !== preRev);
        if (args.markedDataUri !== undefined && !compositeStale && writeSceneImages(workspaceDir, { markedDataUri: args.markedDataUri }).ok) {
          saved = writeSceneMarks(workspaceDir, { ...saved, frame: { ...(saved.frame || {}), markedFile: "scene_marked.jpg", markedRevision: saved.revision } });
        }
        const correlations = correlateMultiCameraEntities({ sceneMarks: saved.marks, cellState: loadCellState(workspaceDir, STATE_DIR), frameSource: saved.frame?.source });
        return { content: [{ type: "text", text: `Deleted mark ${id}.` }], structuredContent: { ok: true, stale: compositeStale, ...saved, correlations } };
      }

      if (action === "pin") {
        const snap = sanitizeSnapshotId(args.snapshot);
        if (!snap) return { isError: true, content: [{ type: "text", text: "app_scene_marks: pin needs a snapshot id." }] };
        const res = await depthClientFromEnv().pin(snap);
        return { content: [{ type: "text", text: res.ok ? `Pinned depth snapshot ${snap}.` : `Could not pin ${snap}: ${res.error}` }], structuredContent: res };
      }

      if (action === "clear") {
        for (const f of [p.frame, p.marked, p.depthVis]) { try { fs.unlinkSync(f); } catch { /* ignore */ } }
        const saved = writeSceneMarks(workspaceDir, { ...readSceneMarks(workspaceDir), marks: [], frame: null }, { bump: true });
        return { content: [{ type: "text", text: "Cleared all scene marks and saved frames." }], structuredContent: { ok: true, ...saved } };
      }

      if (action === "integrator_get") {
        const catalog = buildIntegratorSummary(workspaceDir);
        return { content: [{ type: "text", text: `Integrator catalog: ${catalog.counts.clients} client(s), ${catalog.counts.factories} factory(ies), ${catalog.counts.lines} line(s), ${catalog.counts.cells} cell(s), ${catalog.counts.trayRecipes} tray recipe(s).` }], structuredContent: { ok: true, catalog } };
      }

      if (action === "integrator_upsert_client") {
        const res = upsertClient(workspaceDir, args.payload || {});
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Saved client '${res.client.name}' (${res.client.id}).` }], structuredContent: { ok: true, client: res.client, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_upsert_factory") {
        const res = upsertFactory(workspaceDir, args.payload || {});
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Saved factory '${res.factory.name}' (${res.factory.id}).` }], structuredContent: { ok: true, factory: res.factory, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_upsert_line") {
        const res = upsertLine(workspaceDir, args.payload || {});
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Saved production line '${res.line.name}' (${res.line.id}).` }], structuredContent: { ok: true, line: res.line, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_upsert_cell") {
        const res = upsertCatalogCell(workspaceDir, args.payload || {});
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Linked robot cell '${res.cell.cellName}' (${res.cell.id}).` }], structuredContent: { ok: true, cell: res.cell, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_upsert_tray_recipe") {
        const res = upsertTrayRecipe(workspaceDir, args.payload || {});
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Saved tray recipe '${res.recipe.name}' (${res.recipe.rows}x${res.recipe.cols}).` }], structuredContent: { ok: true, recipe: res.recipe, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_delete") {
        const res = deleteCatalogEntity(workspaceDir, { entityType: args.entityType || args.payload?.entityType, id: args.id || args.payload?.id });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Deleted ${res.entityType} '${res.deletedId}'.` }], structuredContent: { ok: true, deletedId: res.deletedId, catalog: buildIntegratorSummary(workspaceDir) } };
      }

      if (action === "integrator_apply_tray_recipe") {
        const recipeId = String(args.recipeId || args.id || args.payload?.recipeId || "").trim();
        const recipe = getTrayRecipe(workspaceDir, recipeId);
        if (!recipe) {
          return { isError: true, content: [{ type: "text", text: `Tray recipe '${recipeId}' not found.` }], structuredContent: { ok: false, error: `Tray recipe '${recipeId}' not found` } };
        }
        const effectiveGrid = {
          rows: recipe.rows,
          cols: recipe.cols,
          prefix: recipe.prefix,
          role: recipe.role,
          slotW: recipe.slotW,
          slotH: recipe.slotH,
          note: recipe.name,
          ...(recipe.defaultCorners || {}),
          ...(args.trayGrid && typeof args.trayGrid === "object" ? args.trayGrid : {}),
        };
        const expanded = expandTrayGridSpec(effectiveGrid);
        if (expanded.error) {
          return { isError: true, content: [{ type: "text", text: expanded.error }], structuredContent: { ok: false, error: expanded.error } };
        }
        const frame = readSceneMarks(workspaceDir).frame;
        const savedMarks = [];
        let lastDoc = null;
        for (const spec of expanded.specs) {
          const pre = normalizeSceneMark(spec, "operator");
          if (pre.error) return { isError: true, content: [{ type: "text", text: pre.error }], structuredContent: { ok: false, error: pre.error } };
          const depth = await measureMarkDepth(pre.mark, frame, workspaceDir);
          const res = upsertSceneMark(workspaceDir, spec, "operator", { depth });
          if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
          savedMarks.push(res.mark);
          lastDoc = res.doc;
        }
        const queueRes = startRecipeQueue(workspaceDir, recipe, { cellName: loadCellState(workspaceDir, STATE_DIR).cellName || "" });
        return {
          content: [{ type: "text", text: `Applied tray recipe '${recipe.name}' (${savedMarks.length} marks). ${SCENE_INFO_NOTICE}` }],
          structuredContent: {
            ok: true,
            recipe,
            createdCount: savedMarks.length,
            marks: savedMarks,
            count: lastDoc ? lastDoc.marks.length : savedMarks.length,
            queue: queueRes.ok ? queueRes.queue : null,
            catalog: buildIntegratorSummary(workspaceDir),
          },
        };
      }

      if (action === "integrator_export_csv") {
        const res = exportCatalogCsv(workspaceDir);
        return { content: [{ type: "text", text: `Exported ${res.rowCount} integrator catalog row(s) to CSV (${res.filename}).` }], structuredContent: res };
      }

      if (action === "integrator_import_csv") {
        const res = importCatalogCsv(workspaceDir, args.csv ?? args.payload?.csv ?? "", { mode: args.mode || args.payload?.mode || "merge" });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Imported CSV (${res.mode}): ${res.importedCells} cell(s), ${res.importedRecipes} recipe(s).` }], structuredContent: res };
      }

      if (action === "integrator_export_json") {
        const res = exportCatalogJson(workspaceDir);
        return { content: [{ type: "text", text: `Exported integrator catalog JSON (${res.counts.cells} cell(s), ${res.counts.trayRecipes} recipe(s)).` }], structuredContent: res };
      }

      if (action === "integrator_import_json") {
        const raw = args.json !== undefined ? args.json : (args.payload?.json !== undefined ? args.payload.json : args.payload);
        const res = importCatalogJson(workspaceDir, raw, { mode: args.mode || args.payload?.mode || "merge" });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Imported JSON (${res.mode}): ${res.importedCells} cell(s), ${res.importedRecipes} recipe(s).` }], structuredContent: res };
      }

      if (action === "integrator_lidar_snap_tray") {
        const recipeId = String(args.recipeId || args.id || args.payload?.recipeId || "billet-3x3-6061").trim();
        const recipe = getTrayRecipe(workspaceDir, recipeId);
        if (!recipe) {
          return { isError: true, content: [{ type: "text", text: `Tray/part recipe '${recipeId}' not found.` }], structuredContent: { ok: false, error: `Recipe '${recipeId}' not found` } };
        }
        const cellSt = loadCellState(workspaceDir, STATE_DIR);
        const lidarState = cellSt.iphoneParticipant || null;
        const corners = (args.trayGrid && typeof args.trayGrid === "object")
          ? { ...(recipe.defaultCorners || {}), ...args.trayGrid }
          : (args.payload?.corners || recipe.defaultCorners);
        const calibration = evaluateTrayCalibration(recipe, corners, {
          lidarState,
          metricSpanM: args.payload?.metricSpanM || null,
        });
        const effectiveGrid = {
          rows: recipe.rows,
          cols: recipe.cols,
          prefix: recipe.prefix,
          role: recipe.role,
          slotW: recipe.slotW,
          slotH: recipe.slotH,
          note: `${recipe.name} (${calibration.source}, skew ${calibration.skewDeg} deg)`,
          ...calibration.corners,
        };
        const expanded = expandTrayGridSpec(effectiveGrid);
        if (expanded.error) {
          return { isError: true, content: [{ type: "text", text: expanded.error }], structuredContent: { ok: false, error: expanded.error } };
        }
        const frame = readSceneMarks(workspaceDir).frame;
        const savedMarks = [];
        for (const spec of expanded.specs) {
          const pre = normalizeSceneMark(spec, "operator");
          if (pre.error) return { isError: true, content: [{ type: "text", text: pre.error }], structuredContent: { ok: false, error: pre.error } };
          const depth = await measureMarkDepth(pre.mark, frame, workspaceDir);
          const res = upsertSceneMark(workspaceDir, spec, "operator", { depth });
          if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
          savedMarks.push(res.mark);
        }
        const qRes = startRecipeQueue(workspaceDir, recipe, { calibration, cellName: cellSt.cellName || "" });
        return {
          content: [{ type: "text", text: `3-corner LiDAR snap (${calibration.source}): ${savedMarks.length} slots expanded, skew=${calibration.skewDeg} deg, status=${calibration.status}. ${calibration.notice}` }],
          structuredContent: {
            ok: true,
            recipe,
            calibration,
            createdCount: savedMarks.length,
            marks: savedMarks,
            queue: qRes.ok ? qRes.queue : null,
            catalog: buildIntegratorSummary(workspaceDir),
          },
        };
      }

      if (action === "integrator_queue_action") {
        const op = String(args.op || args.payload?.op || "mark_done").trim();
        if (op === "start") {
          const recipeId = String(args.recipeId || args.id || args.payload?.recipeId || "billet-3x3-6061").trim();
          const res = startRecipeQueue(workspaceDir, recipeId, { cellName: loadCellState(workspaceDir, STATE_DIR).cellName || "" });
          if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
          return { content: [{ type: "text", text: `Started operator batch queue for '${res.queue.recipeName}' (${res.queue.slots.length} slots).` }], structuredContent: res };
        }
        const res = updateRecipeQueue(workspaceDir, {
          op,
          slotId: args.slotId || args.payload?.slotId || "",
          planHash: args.planHash || args.payload?.planHash || "",
        });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return { content: [{ type: "text", text: `Updated operator batch queue (${op}).` }], structuredContent: res };
      }

      if (action === "integrator_register_datacenter_cell") {
        const res = registerDatacenterCell(workspaceDir, {
          ...(args.payload && typeof args.payload === "object" ? args.payload : {}),
          ...(args.scopeUri ? { scopeUri: args.scopeUri } : {}),
          ...(args.gateUrl ? { gateUrl: args.gateUrl } : {}),
        });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return {
          content: [{ type: "text", text: `Registered datacenter cell '${res.cell.cellName}' at ${res.scopeUri} (0 PL/SIL).` }],
          structuredContent: {
            ok: true,
            cell: res.cell,
            scopeUri: res.scopeUri,
            clearance: res.clearance,
            safetyCredit: "0 PL/SIL",
            catalog: buildIntegratorSummary(workspaceDir),
          },
        };
      }

      if (action === "integrator_list_scope") {
        const scopeUri = String(args.scopeUri ?? args.payload?.scopeUri ?? "").trim();
        const domain = args.domain || args.payload?.domain || null;
        const res = listCellsByScope(workspaceDir, scopeUri, { domain });
        if (!res.ok) return { isError: true, content: [{ type: "text", text: res.error }], structuredContent: res };
        return {
          content: [{ type: "text", text: `Segment scope '${res.scopeUri || "all"}' (${res.domain}): ${res.count} cell(s) [0 PL/SIL].` }],
          structuredContent: { ...res, catalog: buildIntegratorSummary(workspaceDir) },
        };
      }

      if (action === "integrator_segment_hold") {
        const scopeUri = String(args.scopeUri ?? args.payload?.scopeUri ?? "").trim();
        const reason = String(args.reason ?? args.payload?.reason ?? "Operator segment software HOLD engaged");
        const gateUrl = args.gateUrl ?? args.payload?.gateUrl ?? null;
        return await engageSoftwareHold(workspaceDir, reason, {
          scopeUri: scopeUri || undefined,
          gateUrl,
          source: "app_segment_hold",
          includeSwarmHold: true,
        });
      }

      if (action === "swarm_board_get") {
        const state = loadCellState(workspaceDir, STATE_DIR);
        const resolved = resolveSwarmBridge(workspaceDir, state, args.gateUrl || args.payload?.gateUrl || null);
        if (!resolved.ok) return { isError: true, content: [{ type: "text", text: resolved.error }], structuredContent: { ok: false, error: resolved.error, safetyCredit: "0 PL/SIL" } };
        const scopeUri = String(args.scopeUri ?? args.payload?.scopeUri ?? "").trim() || undefined;
        const limit = args.limit ?? args.payload?.limit;
        const res = await resolved.bridge.getSwarmBoard({ scopeUri, limit });
        if (!res.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `ShopSwarmBoard GET /v1/swarm/board failed: ${res.error || `HTTP ${res.status}`} (0 PL/SIL).` }],
            structuredContent: { ok: false, reachable: res.reachable, status: res.status, error: res.error, data: res.data, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
          };
        }
        return {
          content: [{ type: "text", text: `ShopSwarmBoard (${res.data?.board_id || "board"}): ${res.data?.tasks?.length ?? 0} task(s), ${res.data?.active_holds?.length ?? 0} active hold(s) [0 PL/SIL].` }],
          structuredContent: { ok: true, reachable: true, status: res.status, latencyMs: res.latencyMs, board: res.data, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
        };
      }

      if (action === "swarm_task_create") {
        const state = loadCellState(workspaceDir, STATE_DIR);
        const resolved = resolveSwarmBridge(workspaceDir, state, args.gateUrl || args.payload?.gateUrl || null);
        if (!resolved.ok) return { isError: true, content: [{ type: "text", text: resolved.error }], structuredContent: { ok: false, error: resolved.error, safetyCredit: "0 PL/SIL" } };
        const p = args.payload && typeof args.payload === "object" ? args.payload : {};
        const res = await resolved.bridge.createSwarmTask({ ...p, ...(args.scopeUri ? { scope_uri: args.scopeUri } : {}) });
        if (!res.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `ShopSwarmBoard POST /v1/swarm/tasks refused: ${res.error || `HTTP ${res.status}`} (0 PL/SIL).` }],
            structuredContent: { ok: false, reachable: res.reachable, status: res.status, error: res.error, data: res.data, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
          };
        }
        return {
          content: [{ type: "text", text: `Created swarm task '${res.data?.task?.task_id || "task"}' (role=${res.data?.task?.role || p.role || "unknown"}) [0 PL/SIL].` }],
          structuredContent: { ok: true, reachable: true, status: res.status, latencyMs: res.latencyMs, data: res.data, task: res.data?.task || null, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
        };
      }

      if (action === "swarm_task_claim") {
        const state = loadCellState(workspaceDir, STATE_DIR);
        const resolved = resolveSwarmBridge(workspaceDir, state, args.gateUrl || args.payload?.gateUrl || null);
        if (!resolved.ok) return { isError: true, content: [{ type: "text", text: resolved.error }], structuredContent: { ok: false, error: resolved.error, safetyCredit: "0 PL/SIL" } };
        const p = args.payload && typeof args.payload === "object" ? args.payload : {};
        const tid = String(args.taskId || args.id || p.taskId || p.task_id || "").trim();
        const res = await resolved.bridge.claimSwarmTask(tid, p);
        if (!res.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `ShopSwarmBoard claim '${tid}' refused: ${res.error || `HTTP ${res.status}`} (0 PL/SIL).` }],
            structuredContent: { ok: false, reachable: res.reachable, status: res.status, error: res.error, data: res.data, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
          };
        }
        return {
          content: [{ type: "text", text: `Claimed swarm task '${tid}' [0 PL/SIL].` }],
          structuredContent: { ok: true, reachable: true, status: res.status, latencyMs: res.latencyMs, data: res.data, task: res.data?.task || null, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
        };
      }

      if (action === "swarm_task_complete") {
        const state = loadCellState(workspaceDir, STATE_DIR);
        const resolved = resolveSwarmBridge(workspaceDir, state, args.gateUrl || args.payload?.gateUrl || null);
        if (!resolved.ok) return { isError: true, content: [{ type: "text", text: resolved.error }], structuredContent: { ok: false, error: resolved.error, safetyCredit: "0 PL/SIL" } };
        const p = args.payload && typeof args.payload === "object" ? args.payload : {};
        const tid = String(args.taskId || args.id || p.taskId || p.task_id || "").trim();
        const res = await resolved.bridge.completeSwarmTask(tid, p);
        if (!res.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `ShopSwarmBoard complete '${tid}' refused: ${res.error || `HTTP ${res.status}`} (0 PL/SIL).` }],
            structuredContent: { ok: false, reachable: res.reachable, status: res.status, error: res.error, data: res.data, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
          };
        }
        return {
          content: [{ type: "text", text: `Completed swarm task '${tid}' [0 PL/SIL].` }],
          structuredContent: { ok: true, reachable: true, status: res.status, latencyMs: res.latencyMs, data: res.data, task: res.data?.task || null, safetyCredit: "0 PL/SIL", notice: SWARM_BRIDGE_SAFETY_NOTICE },
        };
      }

      if (action === "swarm_segment_hold") {
        const scopeUri = String(args.scopeUri ?? args.payload?.scopeUri ?? args.payload?.scope_uri ?? "").trim();
        const reason = String(args.reason ?? args.payload?.reason ?? "Operator swarm segment software HOLD engaged");
        const gateUrl = args.gateUrl ?? args.payload?.gateUrl ?? null;
        if (scopeUri && scopeUri !== "*") {
          return await engageSoftwareHold(workspaceDir, reason, {
            scopeUri,
            gateUrl,
            source: "swarm_segment_hold",
            includeSwarmHold: true,
          });
        }
        // Every robot: the cell on this computer, whose gate answers for itself, and the shop board's cells.
        const { bridge: board } = resolveSwarmBridge(workspaceDir, null, gateUrl);
        const [reply, swarmHoldResponse] = await Promise.all([
          engageSoftwareHold(workspaceDir, reason, { gateUrl, source: "swarm_segment_hold" }),
          board ? board.engageSwarmHold({ scopeUri: "*", reason, source: "swarm_segment_hold", latchLocalCell: true }) : null,
        ]);
        Object.assign(reply.structuredContent, { swarmHoldForwarded: Boolean(swarmHoldResponse?.ok), swarmHoldResponse, safetyCredit: "0 PL/SIL", isHardwareEstop: false });
        return reply;
      }

      return { isError: true, content: [{ type: "text", text: `app_scene_marks: unknown action '${action}'.` }] };
    }

    case "app_preview_joints": {
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const currentArmLinks3D = state.kinematics?.armLinks3D || computeArmLinks3D(state.preset, state.joints, { gripperPct: state.gripperPct ?? 50 });
      let baseGrip = state.gripperPct ?? 50;
      if (args.gripper_pct !== undefined && args.gripper_pct !== null && Number.isFinite(Number(args.gripper_pct))) baseGrip = clampPct(args.gripper_pct, baseGrip);

      let ikSolution = null;
      let startJoints = { ...currentArmLinks3D.jointsDeg };
      if (Array.isArray(args.target_m) && args.target_m.length === 3 && args.target_m.every((v) => Number.isFinite(Number(v)))) {
        ikSolution = solveArmIK3D(state.preset, args.target_m.map(Number), {
          gripperPct: baseGrip,
          wristRollDeg: currentArmLinks3D.jointsDeg?.wrist_roll ?? 0,
          preferredPitchDeg: Number.isFinite(Number(args.preferredPitchDeg)) ? Number(args.preferredPitchDeg) : undefined,
        });
        startJoints = { ...ikSolution.jointsDeg };
      }

      const edited = applyJointEdits(startJoints, baseGrip, args, "app_preview_joints: ");
      if (edited.error) return { isError: true, content: [{ type: "text", text: edited.error }] };

      const armLinks3D = computeArmLinks3D(state.preset, edited.mergedJoints, { gripperPct: edited.targetGripperPct });
      const stepVel = Number.isFinite(Number(args.velocity_mps)) ? Number(args.velocity_mps) : Math.min(0.15, Number(state.limits?.maxVelocityMps || 0.3));
      const stepForce = Number.isFinite(Number(args.force_n)) ? Number(args.force_n) : Math.min(5.0, Number(state.limits?.maxForceN || 10.0));
      const jd = armLinks3D.jointsDeg;
      const goalText =
        typeof args.goal === "string" && args.goal.trim()
          ? args.goal.trim()
          : ikSolution
            ? `Drag target [${ikSolution.target_m.map((v) => v.toFixed(3)).join(", ")}] m`
            : `Joint preview (pan ${jd.shoulder_pan}, lift ${jd.shoulder_lift}, elbow ${jd.elbow_flex}, wrist ${jd.wrist_flex} deg)`;

      let proposal = applyJointLimitCheckToProposal(
        evaluateSweptPlan({
          goal: goalText,
          steps: [{ label: ikSolution ? "3D drag target" : "Interactive joint target", tool: "arm.move_j", target_m: [...armLinks3D.tcp_m], velocity_mps: stepVel, force_n: stepForce, gripper_pct: edited.targetGripperPct, joints_deg: jd }],
          startTcp_m: state.tcp_m,
          envelope: state.envelope,
          limits: state.limits,
          trustLevel: state.trust.level,
          signatureValid: state.initialized ? state.charter.signed : true,
          signatureProfile: state.initialized ? state.charter.signatureProfile : null,
          softwareHold: holdBlocks(state),
          mode: "preview",
          initialized: state.initialized,
          presetId: state.preset,
        }),
        armLinks3D,
      );

      const livePropose = Boolean(args.live_propose);
      if (livePropose) {
        patchRuntimeState(workspaceDir, STATE_DIR, { lastProposal: { ...proposal, motionKind: "joints", targetJointsDeg: jd, targetGripperPct: edited.targetGripperPct } });
        pushRuntimeReceipt(workspaceDir, { ...proposal.receiptPreview, receiptId: `rcpt-${sha256Hex(proposal.planHash + proposal.tsUtc).slice(0, 12)}`, kind: "PREFLIGHT" });
      }

      const verdict = proposal.approved ? "ALLOW" : "DENY";
      const failedStage = proposal.stages.find((s) => !s.passed);
      return {
        content: [{
          type: "text",
          text: `Joint preview ${verdict} (0 actuation): TCP [${armLinks3D.tcp_m.map((v) => v.toFixed(3)).join(", ")}] m, margin ${proposal.minMarginMm}mm, pitch ${armLinks3D.toolPitchDeg}deg, jaw ${edited.targetGripperPct}%.${livePropose ? ` Plan ${proposal.planHash.slice(0, 12)} stored.` : ""}`,
        }],
        structuredContent: {
          ok: true,
          actuated: false,
          preset: state.preset,
          mode: state.mode,
          trustTier: state.trust.level,
          armLinks3D,
          currentArmLinks3D,
          ikSolution,
          jointsDeg: jd,
          gripperPct: edited.targetGripperPct,
          tcp_m: armLinks3D.tcp_m,
          clearance_m: Number.isFinite(proposal.minMarginMm) ? round4(proposal.minMarginMm / 1000) : -0.001,
          minMarginMm: proposal.minMarginMm,
          verdict,
          approved: proposal.approved,
          denyCodes: proposal.denyCodes,
          jointLimitsDeg: armLinks3D.jointLimitsDeg,
          jointHeadroom: armLinks3D.jointHeadroom,
          allWithinSafeLimits: armLinks3D.allWithinSafeLimits,
          minJointHeadroomDeg: armLinks3D.minJointHeadroomDeg,
          violatedJoints: armLinks3D.violatedJoints,
          toolPitchDeg: armLinks3D.toolPitchDeg,
          toolYawDeg: armLinks3D.toolYawDeg,
          stages: proposal.stages,
          stageMap: toStageMap(proposal.stages),
          segments: proposal.segments,
          planHash: proposal.planHash,
          proposed: livePropose,
          reason: failedStage ? failedStage.detail : `Preview clear (${proposal.minMarginMm} mm margin, min headroom ${armLinks3D.minJointHeadroomDeg} deg)`,
          safetyNotice: SAFETY_NOTICE,
        },
      };
    }

    case "app_export_sim_handoff": {
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const sceneDoc = args.includeSceneMarks !== false ? readSceneMarks(workspaceDir) : { marks: [], frame: null, revision: 0 };
      const exportedAt = new Date().toISOString();
      const handoffDir = path.join(workspaceDir, ".robot-gate");
      const handoffPath = path.join(handoffDir, "sim_handoff.json");

      const handoff = {
        schema: "graft.sim_handoff/0.1",
        exportedAt,
        safetyBoundary: { softwarePlSilCredit: 0, iso13850EstopRequired: true, singleBusOwner: "robot-gate (:8785)", notice: SAFETY_NOTICE },
        cell: {
          workspaceDir,
          cellName: state.cellName,
          preset: state.preset,
          embodiment: state.embodiment || state.preset,
          initialized: Boolean(state.initialized),
          trustLevel: state.trust.level,
          charterSigned: Boolean(state.charter?.signed),
          charterKid: state.charter?.kid || null,
        },
        envelope: { workspace: state.envelope.workspace, keepOuts: state.envelope.keepOuts },
        limits: state.limits,
        currentPose: {
          tcp_m: state.tcp_m,
          gripperPct: state.gripperPct ?? 50,
          joints: state.joints,
          jointsDeg: state.kinematics?.armLinks3D?.jointsDeg || null,
          armLinks3D: state.kinematics?.armLinks3D || null,
        },
        sceneMarks: { revision: sceneDoc.revision || 0, frame: sceneDoc.frame || null, marks: Array.isArray(sceneDoc.marks) ? sceneDoc.marks : [] },
        roboticsEcosystem: state.roboticsEcosystem,
        mujocoRehearsalHints: {
          sidecarUrl: "sidecar://robotics/mujoco_studio/",
          targetWorkspace: typeof args.targetWorkspace === "string" && args.targetWorkspace.trim() ? args.targetWorkspace.trim() : state.roboticsEcosystem?.mujocoStudio?.workspaceDir || workspaceDir,
          recommendedSkills: ["mujoco-studio-sidecar", "mujoco-playground", "motion-planning", "sim2real-gauntlet", "workspace-calibration"],
          launchHint: state.roboticsEcosystem?.googleRoboticsPlugin?.installed
            ? "Google robotics plugin detected: rehearse in MuJoCo Studio, then return to Graft propose_motion -> execute_verified_motion."
            : "Install optional Google robotics plugin for MuJoCo Studio, or rehearse directly in Graft SIM mode.",
          simToRealGateSteps: [
            "1. Rehearse the moves in MuJoCo Studio against the exported workspace and keep-outs.",
            "2. Keep robot-gate (:8785) as sole servo bus owner.",
            "3. Verify Envelope 0.2 via propose_motion to get planHash.",
            "4. Read the gate's next step with get_cell_status. When the motors are on, execute_verified_motion asks for a card on the phone for each move.",
          ],
        },
      };

      fs.mkdirSync(handoffDir, { recursive: true });
      const tmpPath = `${handoffPath}.tmp-${process.pid}-${Date.now()}`;
      fs.writeFileSync(tmpPath, `${JSON.stringify(handoff, null, 2)}\n`, { mode: 0o600 });
      fs.renameSync(tmpPath, handoffPath);

      let worldModelSweep = null;
      if (args.includeWorldModelSweep !== false) {
        try {
          const swept = exportWorkspaceWorldModelSweep(workspaceDir, {
            state,
            sceneDoc,
            trigger: "app_export_sim_handoff",
            createSimHandoffIfMissing: true,
          });
          worldModelSweep = swept.summary;
          const linkedDoc = safeReadJsonFile(handoffPath);
          if (linkedDoc?.worldModelSweep) handoff.worldModelSweep = linkedDoc.worldModelSweep;
        } catch {
          worldModelSweep = readWorldModelSweepSummary(workspaceDir);
        }
      }

      let simRehearsal = null;
      if (args.includeSimRehearsal !== false) {
        try {
          const simRes = exportWorldModelSimArtifacts(workspaceDir, {
            envelope: {
              workspace: state.envelope.workspace,
              keepOuts: state.envelope.keepOuts,
              signed: Boolean(state.charter?.signed),
              charter_kid: state.charter?.kid || null,
              limits: state.limits,
            },
            presetId: state.preset,
            runMujocoPhysics: args.runMujocoPhysics !== false,
            createSimHandoffIfMissing: true,
          });
          simRehearsal = simRes.simRehearsal;
          const linkedDoc = safeReadJsonFile(handoffPath);
          if (linkedDoc?.simRehearsal) handoff.simRehearsal = linkedDoc.simRehearsal;
        } catch {
          simRehearsal = readWorldModelSimSummary(workspaceDir);
        }
      }

      return {
        content: [{
          type: "text",
          text: `Exported Real-to-Sim handoff to ${handoffPath} (${state.preset}, ${handoff.envelope.keepOuts.length} keep-out(s), ${handoff.sceneMarks.marks.length} mark(s)${worldModelSweep?.present ? `, ${worldModelSweep.frameCount} posed sweep frame(s)` : ""}${simRehearsal?.scenePath ? `, MuJoCo scene + T0-T4 rehearsal (${simRehearsal.mujocoPhysicsCheck || "checked"})` : ""}). Rehearse in [MuJoCo Studio](sidecar://robotics/mujoco_studio/), then run propose_motion -> execute_verified_motion.`,
        }],
        structuredContent: { ok: true, handoffPath, schema: handoff.schema, exportedAt, handoff, worldModelSweep, simRehearsal, roboticsEcosystem: detectRoboticsEcosystem(workspaceDir), safetyNotice: SAFETY_NOTICE },
      };
    }

    case "workbench_memory_state": {
      const memState = getWorkbenchMemoryState(workspaceDir, {
        includeEntries: args.includeEntries !== false,
        includePacks: args.includePacks !== false,
        includeAdapters: args.includeAdapters !== false,
        verify: args.verify !== false,
      });
      const ws = readWatchSpaceState(workspaceDir, loadCellState(workspaceDir, STATE_DIR).preset);
      const summary = memState.summary;
      return {
        content: [{
          type: "text",
          text: summary.initialized
            ? `Cell Swap Memory pack '${summary.activePackId}' (${summary.entryCount} entries, ${summary.adapterCount} adapters, sig=${summary.signatureValid ? summary.signatureProfile : "INVALID"}, T1 hit rate ${summary.t1HitRatePct}%). ${CELL_MEMORY_SAFETY_NOTICE}`
            : `Cell Swap Memory not initialized (opt-in Layer 2). ${CELL_MEMORY_SAFETY_NOTICE}`,
        }],
        structuredContent: {
          ...memState,
          watchSpaceCascade: ws.cascade || null,
        },
      };
    }

    case "cell_memory":
    case "workbench_memory_action": {
      const isAppTool = name === "workbench_memory_action";
      const rawAction = String(args.action || (isAppTool ? "" : "status")).trim().toLowerCase();
      const presetId = loadCellState(workspaceDir, STATE_DIR).preset || "so-arm101";
      const colabCommand = buildColabConsolidateCommand();
      const wrapMemoryResult = (actionName, text, actionResult, { isError = false } = {}) => {
        const memoryState = getWorkbenchMemoryState(workspaceDir, { includeEntries: true, includePacks: true, includeAdapters: true, verify: true });
        return {
          ...(isError ? { isError: true } : {}),
          content: [{ type: "text", text }],
          structuredContent: {
            ok: !isError && actionResult?.ok !== false,
            action: actionName,
            schema: CELL_MEMORY_SCHEMA,
            result: actionResult,
            memoryState,
            summary: memoryState.summary,
            colabCommand: actionResult?.colabCommand || colabCommand,
            monotonicInvariant: MONOTONIC_INVARIANT,
            safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
          },
        };
      };

      try {
        if (rawAction === "status") {
          const memoryState = getWorkbenchMemoryState(workspaceDir, { includeEntries: true, includePacks: true, includeAdapters: true, verify: true });
          const s = memoryState.summary;
          return wrapMemoryResult(
            "status",
            s.initialized
              ? `Cell Swap Memory '${s.activePackId}': ${s.entryCount} entries, ${s.adapterCount} adapters, sig=${s.signatureValid ? s.signatureProfile : "INVALID"}, T1=${s.t1HitRatePct}% (${s.activeAdapterId ? `adapter=${s.activeAdapterId}` : "no active adapter"}). 0 PL/SIL; it never replaces the robot's own stop.`
              : "Cell Swap Memory not yet initialized (strictly opt-in). Call action='remember' or action='init' to create a pqc-hybrid-v1 signed pack. 0 PL/SIL; it never replaces the robot's own stop.",
            { ok: true, summary: s },
          );
        }

        if (rawAction === "init") {
          const pack = initCellMemory(workspaceDir, {
            packId: args.packId || args.pack_id || "default",
            cellId: args.cellId || args.cell_id || null,
            presetId,
          });
          return wrapMemoryResult(
            "init",
            `Initialized & signed Cell Swap Memory pack '${pack.pack_id}' (pqc-hybrid-v1, sha256=${pack.pack_sha256.slice(0, 12)}). 0 PL/SIL; it never replaces the robot's own stop.`,
            { ok: true, pack_id: pack.pack_id, pack_sha256: pack.pack_sha256 },
          );
        }

        if (rawAction === "promote_mark" || (rawAction === "remember" && args.markId)) {
          const marks = readSceneMarks(workspaceDir).marks || [];
          const needle = String(args.markId || args.label || "").trim().toLowerCase();
          const mark = marks.find((m) => m && (String(m.id || "").toLowerCase() === needle || String(m.label || "").toLowerCase() === needle)) || null;
          let sizeMm = args.sizeMm || args.size_mm || null;
          if (!sizeMm && Array.isArray(mark?.depth?.size_m) && mark.depth.size_m.length >= 2) {
            const sx = Math.max(8, Math.round(Number(mark.depth.size_m[0]) * 1000));
            const sy = Math.max(8, Math.round(Number(mark.depth.size_m[1]) * 1000));
            const sz = mark.depth.size_m[2] ? Math.max(8, Math.round(Number(mark.depth.size_m[2]) * 1000)) : Math.min(sx, sy, 25);
            sizeMm = [sx, sy, sz];
          }
          const label = args.label || mark?.label;
          if (!label) {
            return wrapMemoryResult(rawAction, `Cannot promote mark '${args.markId || ""}': mark not found and no label provided.`, { ok: false, error: "mark not found" }, { isError: true });
          }
          const res = rememberEntry(workspaceDir, {
            id: args.entryId || args.id || undefined,
            label,
            role: args.role || mark?.role || "object",
            policy: args.policy || (mark?.role === "keep-out" ? "veto_hazard" : "allow"),
            hazardTags: args.hazardTags || args.hazard_tags || [],
            sizeMm,
            xyz_m: args.xyz_m || mark?.depth?.robot_xyz_m || null,
            graspPrior: args.graspPrior || args.grasp_prior || null,
            note: args.note || mark?.note || "Promoted from Workbench scene mark (0 PL/SIL)",
            sourceTier: args.sourceTier || args.source_tier || "operator",
            confidence: args.confidence ?? 0.95,
          });
          return wrapMemoryResult(
            rawAction,
            `Promoted '${res.entry.label}' (${res.entry.policy}) into signed T1 Cell Swap Memory pack '${res.pack.pack_id}' (pqc-hybrid-v1). 0 PL/SIL; it never replaces the robot's own stop.`,
            { ok: true, entry: res.entry, updated: res.updated, pack_sha256: res.pack.pack_sha256 },
          );
        }

        if (rawAction === "remember") {
          const res = rememberEntry(workspaceDir, {
            id: args.entryId || args.id || undefined,
            label: args.label,
            role: args.role,
            policy: args.policy,
            hazardTags: args.hazardTags || args.hazard_tags || [],
            sizeMm: args.sizeMm || args.size_mm || null,
            xyz_m: args.xyz_m || null,
            visualEmbedding: args.visualEmbedding || args.visual_embedding || null,
            graspPrior: args.graspPrior || args.grasp_prior || null,
            note: args.note || "",
            sourceTier: args.sourceTier || args.source_tier || "operator",
            confidence: args.confidence,
          });
          return wrapMemoryResult(
            "remember",
            `${res.updated ? "Updated" : "Remembered"} '${res.entry.label}' (policy=${res.entry.policy}, id=${res.entry.id}) in signed pack '${res.pack.pack_id}'. 0 PL/SIL; it never replaces the robot's own stop.`,
            { ok: true, entry: res.entry, updated: res.updated, pack_sha256: res.pack.pack_sha256 },
          );
        }

        if (rawAction === "forget") {
          const res = forgetEntry(workspaceDir, args.entryId || args.id || args.label);
          if (!res.ok) {
            return wrapMemoryResult("forget", `cell_memory forget failed: ${res.error}`, res, { isError: true });
          }
          return wrapMemoryResult(
            "forget",
            `Removed entry '${args.entryId || args.id || args.label}' and re-signed pack '${res.pack.pack_id}' (pqc-hybrid-v1). 0 PL/SIL.`,
            { ok: true, removed: true, pack_sha256: res.pack.pack_sha256 },
          );
        }

        if (rawAction === "recall") {
          const res = recallEntry(
            workspaceDir,
            {
              label: args.label,
              role: args.role,
              sizeMm: args.sizeMm || args.size_mm || null,
              xyz_m: args.xyz_m || null,
              visualEmbedding: args.visualEmbedding || args.visual_embedding || null,
              servoLoadPct: args.servoLoadPct ?? args.servo_load_pct ?? null,
              note: args.note || "",
            },
            { threshold: args.threshold ?? null, recordStats: true },
          );
          return wrapMemoryResult(
            "recall",
            res.hit
              ? `T1 Swap Memory HIT in ${res.latencyMs}ms (conf=${res.confidence}, policy=${res.policy}, label='${res.matchedEntry.label}', pack='${res.packId}'). 0 PL/SIL.`
              : `T1 Swap Memory MISS in ${res.latencyMs}ms (best=${res.confidence} < threshold ${res.threshold}). 0 PL/SIL.`,
            res,
          );
        }

        if (rawAction === "swap" || rawAction === "swap_pack" || rawAction === "create_pack") {
          const pid = args.packId || args.pack_id;
          if (!pid) {
            return wrapMemoryResult(rawAction, `${rawAction} requires packId`, { ok: false, error: "packId required" }, { isError: true });
          }
          const res = swapMemoryPack(workspaceDir, pid, {
            createIfMissing: rawAction === "create_pack" ? true : Boolean(args.createIfMissing),
            cellId: args.cellId || args.cell_id || null,
            presetId,
            requirePq: Boolean(args.requirePq),
          });
          if (!res.ok) {
            return wrapMemoryResult(rawAction, `Pack swap failed: ${res.error}`, res, { isError: true });
          }
          return wrapMemoryResult(
            rawAction,
            `${res.created ? "Created & activated" : "Swapped to"} signed memory pack '${res.pack.pack_id}' (${res.pack.entries.length} entries, sha256=${res.pack.pack_sha256.slice(0, 12)}). 0 PL/SIL.`,
            { ok: true, created: res.created, previousPackId: res.previousPackId, pack_id: res.pack.pack_id, pack_sha256: res.pack.pack_sha256, packs: res.packs },
          );
        }

        if (rawAction === "list_packs") {
          const packs = listMemoryPacks(workspaceDir);
          return wrapMemoryResult(
            "list_packs",
            `Found ${packs.length} Cell Swap Memory pack(s): ${packs.map((p) => `${p.pack_id}${p.active ? "*" : ""}(${p.entryCount})`).join(", ") || "none"}. 0 PL/SIL.`,
            { ok: true, packs },
          );
        }

        if (rawAction === "register_adapter") {
          const src = args.adapter && typeof args.adapter === "object" ? { ...args.adapter, ...args } : args;
          const res = registerAdapter(workspaceDir, {
            id: src.adapterId || src.id,
            kind: src.kind,
            baseModel: src.baseModel || src.base_model,
            backend: src.backend,
            pathOrRef: src.pathOrRef || src.path_or_ref,
            sha256: src.sha256,
            sizeMb: src.sizeMb ?? src.size_mb,
            evalMetrics: src.evalMetrics || src.eval_metrics || {},
            active: Boolean(src.active),
          });
          if (res.adapter.active && res.adapter.kind === "lora_vlm") {
            try {
              configureWatchSpace(workspaceDir, { localVlmAdapter: res.adapter.id, ...(res.adapter.backend !== "onnxruntime" ? { localVlmBackend: res.adapter.backend } : {}) }, presetId);
            } catch { /* non-fatal */ }
          }
          return wrapMemoryResult(
            "register_adapter",
            `Pinned adapter '${res.adapter.id}' (${res.adapter.kind}/${res.adapter.backend}, sha256=${res.adapter.sha256.slice(0, 12)}, 0_PL_SIL) into signed pack '${res.pack.pack_id}'.`,
            { ok: true, adapter: res.adapter, pack_sha256: res.pack.pack_sha256 },
          );
        }

        if (rawAction === "activate_adapter" || rawAction === "deactivate_adapter") {
          const wantActive = rawAction === "deactivate_adapter" ? false : args.active !== false;
          const targetId = args.adapterId || args.id || null;
          const res = activateAdapter(workspaceDir, targetId, { active: wantActive });
          if (!res.ok) {
            return wrapMemoryResult(rawAction, `Adapter update failed: ${res.error}`, res, { isError: true });
          }
          try {
            const vlmPatch = res.adapter && wantActive && res.adapter.kind === "lora_vlm"
              ? { localVlmAdapter: res.adapter.id, ...(res.adapter.backend !== "onnxruntime" ? { localVlmBackend: res.adapter.backend } : {}) }
              : { localVlmAdapter: null };
            configureWatchSpace(workspaceDir, vlmPatch, presetId);
          } catch { /* non-fatal */ }
          return wrapMemoryResult(
            rawAction,
            `${wantActive ? "Activated" : "Deactivated"} adapter '${res.adapter?.id || targetId || "all"}' (0_PL_SIL). Signed pack '${res.pack.pack_id}' updated.`,
            { ok: true, adapter: res.adapter, active: wantActive, pack_sha256: res.pack.pack_sha256 },
          );
        }

        if (rawAction === "verify") {
          const res = verifyCellMemory(workspaceDir, {
            packId: args.packId || args.pack_id || null,
            requirePq: Boolean(args.requirePq),
            checkAdapterFiles: true,
          });
          return wrapMemoryResult(
            "verify",
            res.valid
              ? `Cell Swap Memory pack '${res.pack_id || "active"}' VERIFIED (${res.profileLabel}, kid=${res.kid}, pq_kid=${res.pq_kid}). 0 PL/SIL.`
              : `Cell Swap Memory verification FAILED: ${res.reason}. 0 PL/SIL.`,
            res,
            { isError: !res.valid },
          );
        }

        if (rawAction === "export_dataset") {
          const res = exportTrainingJsonl(workspaceDir, {
            outPath: args.outPath || args.out_path || null,
            format: args.format || "all",
          });
          return wrapMemoryResult(
            "export_dataset",
            `Exported ${res.recordCount} training sample(s) to ${res.relativePath} (sha256=${res.sha256.slice(0, 12)}). Run: ${res.colabCommand} (0 PL/SIL).`,
            res,
          );
        }

        if (rawAction === "set_cascade") {
          const res = setCascadePolicy(workspaceDir, args);
          const p = res.cascadePolicy;
          try {
            configureWatchSpace(
              workspaceDir,
              {
                useCellMemory: p.t1_enabled,
                autoRatchetMemory: p.auto_ratchet,
                t1ConfidenceThreshold: p.t1_confidence_threshold,
                useLocalVlm: p.t2_local_vlm.enabled,
                localVlmBackend: p.t2_local_vlm.backend,
                localVlmEndpoint: p.t2_local_vlm.endpoint,
                localVlmModel: p.t2_local_vlm.model,
                localVlmAdapter: p.t2_local_vlm.adapter,
                t3EscalationEnabled: p.t3_escalation_enabled,
              },
              presetId,
            );
          } catch {
            // non-fatal
          }
          return wrapMemoryResult(
            "set_cascade",
            `Updated 4-tier Latency Cascade policy: T1=${p.t1_enabled ? `ON(>=${p.t1_confidence_threshold})` : "OFF"}, T2=${p.t2_local_vlm.enabled ? `${p.t2_local_vlm.backend}@${p.t2_local_vlm.model}` : "OFF"}, T3=${p.t3_escalation_enabled ? "ON" : "OFF"}. 0 PL/SIL.`,
            { ok: true, cascadePolicy: p, pack_sha256: res.pack.pack_sha256 },
          );
        }

        return wrapMemoryResult(
          rawAction || "unknown",
          `${name}: unknown action '${rawAction}'.`,
          { ok: false, error: `Unknown action '${rawAction}'` },
          { isError: true },
        );
      } catch (err) {
        return wrapMemoryResult(
          rawAction || "error",
          `${name} (${rawAction}) error: ${err?.message || String(err)}`,
          { ok: false, error: err?.message || String(err) },
          { isError: true },
        );
      }
    }

    default:
      throw Object.assign(new Error(`Unknown tool: ${name}`), { jsonRpcCode: -32601 });
  }
}

/* -------------------------------------------------------------------------- */
/*  JSON-RPC 2.0 Stdio Protocol Engine                                        */
/* -------------------------------------------------------------------------- */

const writeMessage = (msg) => process.stdout.write(`${JSON.stringify(msg)}\n`);
const writeResult = (id, result) => writeMessage({ jsonrpc: "2.0", id, result });
const writeError = (id, code, message, data = undefined) =>
  writeMessage({ jsonrpc: "2.0", id, error: data !== undefined ? { code, message, data } : { code, message } });

const MCP_PROMPTS = Object.freeze([
  {
    name: "setup-robot-cell",
    description: "Look for arms and cameras, then open the setup card for a new cell.",
    arguments: [{ name: "preset", description: "Optional preset (demo-arm, so-arm101, ur5e, etc.).", required: false }],
  },
  {
    name: "preview-move",
    description: "Check a move to a named pose or point against the Signed Bounds. Nothing moves.",
    arguments: [{ name: "pose", description: "Optional named pose (home, ready, inspect_mat, retract).", required: false }],
  },
  {
    name: "check-cell-health",
    description: "Read the cell's status, reason and next step. Read-only.",
    arguments: [],
  },
  {
    name: "record-phone-bench",
    description: "Open Bench tab for read-only observation, iPhone LiDAR/camera stream, and signed receipts.",
    arguments: [{ name: "lan", description: "Set 'true' to include LAN bench commands.", required: false }],
  },
]);

function buildPromptMessages(name, args = {}) {
  const a = args && typeof args === "object" ? args : {};
  const wrap = (idx, text) => ({ description: MCP_PROMPTS[idx].description, messages: [{ role: "user", content: { type: "text", text } }] });
  switch (name) {
    case "setup-robot-cell": {
      const hint = typeof a.preset === "string" && a.preset.trim() ? ` using preset "${a.preset.trim()}"` : "";
      return wrap(0, `Call get_cell_status first. If uninitialized, open scaffold_robot_cell(writeNow: false)${hint} to sign a read-only L0_OBSERVE cell visually. Reply in 2-4 plain-English lines.`);
    }
    case "preview-move": {
      const pose = typeof a.pose === "string" && a.pose.trim() ? a.pose.trim() : "ready";
      return wrap(1, `Call propose_motion({ pose: "${pose}" }) . Nothing moves. Say the verdict, the smallest gap and the one next step in 2-4 lines.`);
    }
    case "check-cell-health":
      return wrap(2, 'Call get_cell_status. Say the status, the reason and the one next step, with its place, as the reply gives them. Then look in its data for faults: servo load, cameras, devices and the ROBOT.md signature. Read-only.');
    case "record-phone-bench": {
      const wantLan = String(a.lan || "").toLowerCase() === "true";
      return wrap(3, `Call get_cell_status and open_workbench(tab="bench") in read-only L0 mode, then share ${wantLan ? "LAN bench (--open --lan) and agy remote-control" : "local bench (--open)"} commands and confirm signed receipts.`);
    }
    default:
      return null;
  }
}

async function dispatchJsonRpc(req) {
  const { id, method, params } = req;
  const isNotification = id === undefined || id === null;
  const ok = (result) => (isNotification ? null : { jsonrpc: "2.0", id, result });
  const fail = (code, message, data = undefined) =>
    isNotification ? null : { jsonrpc: "2.0", id, error: data !== undefined ? { code, message, data } : { code, message } };

  try {
    switch (method) {
      case "initialize": {
        const requestedVersion = typeof params?.protocolVersion === "string" ? params.protocolVersion.trim() : "";
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion) ? requestedVersion : SUPPORTED_PROTOCOL_VERSIONS[0];
        return ok({
          protocolVersion,
          capabilities: {
            tools: {},
            resources: {},
            prompts: {},
            extensions: {
              "io.modelcontextprotocol/ui": { mimeTypes: [MCP_APP_MIME] },
              "com.google.antigravity/ui": { entrypoints: ["aux_pane", "global", "file"] },
            },
          },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          instructions:
            "Graft Robotics Workbench: see a robot cell, press HOLD, and check a move before a person approves it on the phone. Software only (0 PL/SIL); it never replaces a hardwired ISO 13850 E-stop. When the person says stop, call software_hold at once and pass on holdAction.do_now if it is not null. Every reply starts with the cell's status, reason and next step: repeat them in plain words, with the place. Never say that something moved, stopped, is on or is locked unless the reply says so. Call propose_motion before execute_verified_motion. When approval.state is 'waiting', tell the person to look at the phone now, then call it again. Only a person at the robot releases a HOLD. Keep answers to 2-4 short lines.",
        });
      }

      case "notifications/initialized":
      case "initialized":
      case "notifications/cancelled":
      case "notifications/roots/list_changed":
      case "$/cancelRequest":
        return null;

      case "ping":
        return ok({});

      case "tools/list":
        return ok({ tools: TOOL_DEFINITIONS });

      case "tools/call": {
        const toolName = params?.name;
        if (!toolName || typeof toolName !== "string") {
          return fail(-32602, "Invalid params: missing tool name");
        }
        const result = await handleToolCall(toolName, params?.arguments || {});
        return ok(result);
      }

      case "resources/list":
        return ok({
          resources: [
            ...Object.entries(UI_RESOURCES).map(([uri, meta]) => ({ uri, name: meta.name, description: meta.description, mimeType: meta.mimeType, _meta: UI_CSP_META })),
            { uri: "graft://cell/state", name: "Graft Cell State", description: "Current cell envelope, trust tier, charter verification and signature profile, servo telemetry, iPhone LiDAR participant, and receipts (JSON).", mimeType: "application/json" },
          ],
        });

      case "resources/read": {
        const uri = params?.uri;
        if (!uri || typeof uri !== "string") {
          return fail(-32602, "Invalid params: missing resource uri");
        }
        if (uri in UI_RESOURCES) {
          return ok({ contents: [{ uri, mimeType: MCP_APP_MIME, text: readUiHtml(uri), _meta: UI_CSP_META }] });
        }
        if (uri === "graft://cell/state") {
          const state = await loadEnrichedCellState(getActiveWorkspaceDir(), { probeLive: true, readServos: true, allowAutoBind: true });
          return ok({ contents: [{ uri, mimeType: "application/json", text: JSON.stringify(state, null, 2) }] });
        }
        return fail(-32002, `Resource not found: ${uri}`);
      }

      case "resources/templates/list":
        return ok({ resourceTemplates: [] });

      case "prompts/list":
        return ok({ prompts: MCP_PROMPTS });

      case "prompts/get": {
        const promptResult = typeof params?.name === "string" ? buildPromptMessages(params.name, params?.arguments) : null;
        if (!promptResult) {
          return fail(-32602, `Unknown prompt: ${String(params?.name || "")}`);
        }
        return ok(promptResult);
      }

      default:
        return fail(-32601, `Method not found: ${method}`);
    }
  } catch (err) {
    return fail(typeof err?.jsonRpcCode === "number" ? err.jsonRpcCode : -32603, err?.message || "Internal server error");
  }
}

async function handleRequest(req) {
  const response = await dispatchJsonRpc(req);
  if (response) writeMessage(response);
}

function parseTransportCli(argv) {
  const opts = { http: false, host: "127.0.0.1", port: 8790, bearerTokenEnv: null };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--http") opts.http = true;
    else if (a === "--host" && argv[i + 1]) opts.host = argv[++i];
    else if (a === "--port" && argv[i + 1] !== undefined) {
      const p = Number(argv[++i]);
      opts.port = Number.isFinite(p) && p >= 0 ? Math.floor(p) : 8790;
    }
    else if (a === "--bearer-token-env" && argv[i + 1]) opts.bearerTokenEnv = argv[++i];
  }
  return opts;
}

function startStreamableHttpServer(opts) {
  const isLoopback = ["127.0.0.1", "localhost", "::1"].includes(opts.host);
  const expectedToken = opts.bearerTokenEnv ? String(process.env[opts.bearerTokenEnv] || "").trim() : "";
  if (!isLoopback && !expectedToken) {
    process.stderr.write(`[graft-mcp] Refusing non-loopback HTTP bind (${opts.host}) without --bearer-token-env set.\n`);
    process.exit(2);
  }
  const sessions = new Set();

  const sendJson = (res, status, obj, extraHeaders = {}) => {
    const body = JSON.stringify(obj);
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
      "Access-Control-Expose-Headers": "Mcp-Session-Id",
      ...extraHeaders,
    });
    res.end(body);
  };

  const authOk = (req) => {
    if (!expectedToken) return true;
    const hdr = String(req.headers.authorization || "");
    const got = hdr.startsWith("Bearer ") ? hdr.slice(7).trim() : "";
    if (got.length !== expectedToken.length) return false;
    return crypto.timingSafeEqual(Buffer.from(got), Buffer.from(expectedToken));
  };

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const pathname = reqUrl.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization, Mcp-Session-Id, MCP-Protocol-Version",
      });
      res.end();
      return;
    }

    if (req.method === "GET" && pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        transport: "streamable-http",
        server: SERVER_NAME,
        version: SERVER_VERSION,
        tools: TOOL_DEFINITIONS.length,
        uiResources: Object.keys(UI_RESOURCES),
        safetyCredit: "0 PL/SIL",
        hardwareEstopRequired: true,
      });
      return;
    }

    if (pathname !== "/mcp") {
      sendJson(res, 404, { error: "Not found. Use POST /mcp for MCP Streamable HTTP or GET /health." });
      return;
    }

    if (!authOk(req)) {
      sendJson(res, 401, { jsonrpc: "2.0", id: null, error: { code: -32001, message: "Unauthorized: valid Bearer token required" } });
      return;
    }

    if (req.method === "DELETE") {
      const sid = String(req.headers["mcp-session-id"] || "");
      if (sid) sessions.delete(sid);
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === "GET") {
      // Streamable HTTP SSE stream for optional server-to-client keepalive/notifications
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache",
        Connection: "keep-alive",
        "Access-Control-Allow-Origin": "*",
      });
      res.write(": graft-robotics-workbench streamable-http ready\n\n");
      const ping = setInterval(() => {
        if (!res.writableEnded) res.write(": keepalive\n\n");
      }, 25000);
      req.on("close", () => clearInterval(ping));
      return;
    }

    if (req.method !== "POST") {
      sendJson(res, 405, { error: "Method not allowed" });
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    for await (const chunk of req) {
      totalBytes += chunk.length;
      if (totalBytes > 2 * 1024 * 1024) {
        sendJson(res, 413, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Request body too large" } });
        return;
      }
      chunks.push(chunk);
    }

    let parsed;
    try {
      parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    } catch (err) {
      sendJson(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: `Parse error: ${err.message}` } });
      return;
    }

    let sessionId = String(req.headers["mcp-session-id"] || "").trim();
    if (!sessionId) {
      sessionId = crypto.randomUUID();
      sessions.add(sessionId);
    }

    if (Array.isArray(parsed)) {
      const out = [];
      for (const item of parsed) {
        if (!item || typeof item !== "object" || item.jsonrpc !== "2.0" || typeof item.method !== "string") {
          out.push({ jsonrpc: "2.0", id: item?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } });
          continue;
        }
        const r = await dispatchJsonRpc(item);
        if (r) out.push(r);
      }
      if (out.length === 0) {
        res.writeHead(202, { "Mcp-Session-Id": sessionId });
        res.end();
        return;
      }
      sendJson(res, 200, out, { "Mcp-Session-Id": sessionId });
      return;
    }

    if (!parsed || typeof parsed !== "object" || parsed.jsonrpc !== "2.0" || typeof parsed.method !== "string") {
      sendJson(res, 400, { jsonrpc: "2.0", id: parsed?.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" } });
      return;
    }

    const response = await dispatchJsonRpc(parsed);
    if (!response) {
      res.writeHead(202, { "Mcp-Session-Id": sessionId });
      res.end();
      return;
    }
    sendJson(res, 200, response, { "Mcp-Session-Id": sessionId });
  });

  server.listen(opts.port, opts.host, () => {
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : opts.port;
    process.stderr.write(
      `[graft-mcp] Streamable HTTP MCP ready on http://${opts.host}:${port}/mcp (health: /health | tools: ${TOOL_DEFINITIONS.length} | 0 PL/SIL)\n`,
    );
  });
}

const transportOpts = parseTransportCli(process.argv.slice(2));
if (transportOpts.http) {
  startStreamableHttpServer(transportOpts);
} else {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  let queue = Promise.resolve();

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch (err) {
      writeError(null, -32700, `Parse error: ${err.message}`);
      return;
    }
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      if (msg && msg.id !== undefined) writeError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
      return;
    }
    const run = () => handleRequest(msg).catch((err) => {
      process.stderr.write(`[graft-mcp] unhandled error: ${err?.stack || err}\n`);
    });
    // A HOLD never waits behind another call.
    if (msg.method === "tools/call" && ["software_hold", "app_software_hold"].includes(msg.params?.name)) {
      const holding = run();
      queue = Promise.all([queue, holding]);
    } else {
      queue = queue.then(run);
    }
  });

  rl.on("close", () => {
    queue.finally(() => {
      // Drain buffered stdout writes (>64 KB JSON-RPC responses) before exiting.
      process.stdout.write("", () => process.exit(0));
    });
  });
}
