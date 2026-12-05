#!/usr/bin/env node
/**
 * Graft Robotics Workbench MCP Server - Zero-Dependency Node.js ESM (>=20)
 *
 * Newline-delimited JSON-RPC 2.0 stdio MCP server exposing:
 * - 13 model-callable tools + 17 app-only tools (_meta.ui.visibility: ["app"]) = 30 total
 * - 3 ui:// MCP App HTML resources (strict CSP, text/html;profile=mcp-app) + graft://cell/state
 * - Real live HTTP bridging to `robot-gate serve` (:8785) and `robot-md-gateway` (:8080)
 *   with automatic sim/offline fallback, live STS3215 telemetry, camera frames, and Bob poses
 * - Exact Kay-Kajiya 5-stage swept-path evaluation, Ed25519 cell scaffolding,
 *   Tighten/Widen auto-demotion, and persistent state under GRAFT_DATA_DIR.
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight check only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

import {
  DEMO_MOVES,
  PRESET_LIST,
  SAFETY_NOTICE,
  TRUST_ORDER,
  buildDemoMovesForEnvelope,
  computeAnalyticalJoints,
  evaluateSweptPlan,
  getPreset,
  getTrustTier,
  isValidBox,
  normalizePresetId,
  normalizeTrustLevel,
  probeLocalHardware,
  sha256Hex,
} from "./geometry-kernel.mjs";

import {
  appendAuditEntry,
  computeBoundsDiff,
  getDefaultStateDir,
  incrementCleanRunsOnDisk,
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
  scaffoldCell,
  setTrustTierOnDisk,
  updateBoundsAndResign,
  writeCameraCalibration,
  writeWorkbenchContext,
} from "./cell-scaffolder.mjs";

import {
  BOB_NAMED_POSES,
  DEFAULT_DEPTH_URL,
  createDepthClient,
  createLiveBridge,
} from "./live-bridge.mjs";

const SERVER_NAME = "graft-robotics-workbench";
const SERVER_VERSION = "0.6.1";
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
  return os.tmpdir();
}

const STATE_DIR = getDefaultStateDir(
  path.join(resolveDefaultDataBaseDir(), "graft-robotics-state"),
);
const ACTIVE_WORKSPACE_FILE = path.join(STATE_DIR, "active-workspace.json");

const UI_CSP_META = Object.freeze({
  ui: {
    csp: {
      connectDomains: [],
      resourceDomains: [],
      frameDomains: [],
      baseUriDomains: [],
    },
    prefersBorder: false,
  },
});

/* -------------------------------------------------------------------------- */
/*  ISO 10218-2:2025 Annex M (29 Regions) & Compliance Engine (0 PL/SIL)      */
/* -------------------------------------------------------------------------- */

const ANNEX_M_29_REGIONS = Object.freeze({
  skull_forehead: { id: "skull_forehead", area: "Skull and forehead", qsP: 130.0, qsF: 130.0, trP: null, trF: null },
  face: { id: "face", area: "Face", qsP: 110.0, qsF: 65.0, trP: null, trF: null },
  neck_muscles: { id: "neck_muscles", area: "Neck (sides and back)", qsP: 140.0, qsF: 150.0, trP: 280.0, trF: 300.0 },
  neck_larynx: { id: "neck_larynx", area: "Neck (front / larynx)", qsP: 140.0, qsF: 35.0, trP: null, trF: null },
  back_shoulders: { id: "back_shoulders", area: "Back and shoulders", qsP: 210.0, qsF: 210.0, trP: 420.0, trF: 420.0 },
  chest: { id: "chest", area: "Chest", qsP: 120.0, qsF: 140.0, trP: 240.0, trF: 280.0 },
  abdomen: { id: "abdomen", area: "Abdomen", qsP: 140.0, qsF: 110.0, trP: 280.0, trF: 220.0 },
  pelvis: { id: "pelvis", area: "Pelvis", qsP: 210.0, qsF: 180.0, trP: 420.0, trF: 360.0 },
  upper_arm_elbow: { id: "upper_arm_elbow", area: "Upper arm and elbow joint", qsP: 190.0, qsF: 150.0, trP: 380.0, trF: 300.0 },
  lower_arm_wrist: { id: "lower_arm_wrist", area: "Lower arm and wrist joint", qsP: 180.0, qsF: 160.0, trP: 360.0, trF: 320.0 },
  hand_back_dominant: { id: "hand_back_dominant", area: "Back of dominant hand", qsP: 200.0, qsF: 140.0, trP: 400.0, trF: 280.0 },
  hand_back_non_dominant: { id: "hand_back_non_dominant", area: "Back of non-dominant hand", qsP: 190.0, qsF: 140.0, trP: 380.0, trF: 280.0 },
  hand_palm_dominant: { id: "hand_palm_dominant", area: "Palm of dominant hand", qsP: 260.0, qsF: 140.0, trP: 520.0, trF: 280.0 },
  hand_palm_non_dominant: { id: "hand_palm_non_dominant", area: "Palm of non-dominant hand", qsP: 260.0, qsF: 140.0, trP: 520.0, trF: 280.0 },
  index_finger_pad_dominant: { id: "index_finger_pad_dominant", area: "Index finger pad (dominant)", qsP: 300.0, qsF: 140.0, trP: 600.0, trF: 280.0 },
  index_finger_pad_non_dominant: { id: "index_finger_pad_non_dominant", area: "Index finger pad (non-dominant)", qsP: 270.0, qsF: 140.0, trP: 540.0, trF: 280.0 },
  index_finger_end_dominant: { id: "index_finger_end_dominant", area: "Index finger end joint (dominant)", qsP: 280.0, qsF: 140.0, trP: 560.0, trF: 280.0 },
  index_finger_end_non_dominant: { id: "index_finger_end_non_dominant", area: "Index finger end joint (non-dominant)", qsP: 220.0, qsF: 140.0, trP: 440.0, trF: 280.0 },
  thenar_eminence: { id: "thenar_eminence", area: "Thenar eminence (thumb base)", qsP: 200.0, qsF: 140.0, trP: 400.0, trF: 280.0 },
  hypothenar_eminence: { id: "hypothenar_eminence", area: "Hypothenar eminence (palm edge)", qsP: 200.0, qsF: 140.0, trP: 400.0, trF: 280.0 },
  thumb_pad: { id: "thumb_pad", area: "Thumb pad", qsP: 260.0, qsF: 140.0, trP: 520.0, trF: 280.0 },
  middle_finger_pad: { id: "middle_finger_pad", area: "Middle finger pad", qsP: 280.0, qsF: 140.0, trP: 560.0, trF: 280.0 },
  ring_finger_pad: { id: "ring_finger_pad", area: "Ring finger pad", qsP: 260.0, qsF: 140.0, trP: 520.0, trF: 280.0 },
  little_finger_pad: { id: "little_finger_pad", area: "Little finger pad", qsP: 220.0, qsF: 140.0, trP: 440.0, trF: 280.0 },
  thigh_knee: { id: "thigh_knee", area: "Thigh and knee", qsP: 250.0, qsF: 220.0, trP: 500.0, trF: 440.0 },
  lower_leg: { id: "lower_leg", area: "Lower leg (shin/calf)", qsP: 220.0, qsF: 130.0, trP: 440.0, trF: 260.0 },
  ankle_joint: { id: "ankle_joint", area: "Ankle joint", qsP: 200.0, qsF: 130.0, trP: 400.0, trF: 260.0 },
  foot_dorsum: { id: "foot_dorsum", area: "Top of foot", qsP: 180.0, qsF: 130.0, trP: 360.0, trF: 260.0 },
  lumbar_spine: { id: "lumbar_spine", area: "Lumbar spine / lower back", qsP: 210.0, qsF: 210.0, trP: 420.0, trF: 420.0 },
});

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
  if (!Number.isFinite(f) || f < 0) {
    reasons.push("INVALID_FORCE: force_n must be a finite non-negative number (fail-closed)");
  }
  if (p !== null && (!Number.isFinite(p) || p < 0)) {
    reasons.push("INVALID_PRESSURE: pressure_n_cm2 must be a finite non-negative number (fail-closed)");
  }

  const maxF = mode === "quasi_static" ? spec.qsF : spec.trF;
  const maxP = mode === "quasi_static" ? spec.qsP : spec.trP;

  if (mode === "transient" && (maxF === null || maxP === null)) {
    reasons.push(
      `TRANSIENT_CONTACT_PROHIBITED: ISO 10218-2:2025 Annex M does not permit elevated transient contact for '${spec.id}' (${spec.area})`,
    );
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
  if (st.liveCellDir && fs.existsSync(st.liveCellDir)) return st.liveCellDir;
  return workspaceDir;
}

async function runRobotGateCli(subArgs, timeoutMs = 15000) {
  const rgBin = await cmdExistsLocal("robot-gate");
  const bin = rgBin || "uvx";
  const finalArgs = rgBin ? subArgs : ["--from", "robot-gate>=0.5.1", "robot-gate", ...subArgs];
  const parseJsonLoose = (text) => {
    const t = String(text || "").trim();
    if (!t) return null;
    try {
      return JSON.parse(t);
    } catch {
      const a = t.indexOf("{");
      const b = t.lastIndexOf("}");
      if (a >= 0 && b > a) {
        try { return JSON.parse(t.slice(a, b + 1)); } catch { return null; }
      }
      return null;
    }
  };
  try {
    const { stdout, stderr } = await execFileAsync(bin, finalArgs, {
      timeout: timeoutMs,
      maxBuffer: 2 * 1024 * 1024,
    });
    return { ok: true, exitCode: 0, json: parseJsonLoose(stdout), stdout: String(stdout || "").trim(), stderr: String(stderr || "").trim() };
  } catch (err) {
    const stdout = String(err?.stdout || "").trim();
    const stderr = String(err?.stderr || err?.message || "").trim();
    return {
      ok: false,
      exitCode: typeof err?.code === "number" ? err.code : 1,
      json: parseJsonLoose(stdout),
      stdout,
      stderr,
    };
  }
}

async function runSingleComplianceCheck(checkName, cellDir) {
  const name = String(checkName || "summary").trim().toLowerCase();
  const cmdMap = {
    change_status: ["change", "status", "--dir", cellDir, "--json"],
    spoc_status: ["spoc", "status", "--dir", cellDir, "--json"],
    cra_hardening: ["cra", "hardening-check", "--dir", cellDir, "--json"],
    boundary: ["boundary", "check", "--dir", cellDir, "--json"],
    verify_audit: ["verify-audit", "--dir", cellDir],
    registry_check: ["registry", "check", "--dir", cellDir, "--json"],
    passport_verify: ["passport", "verify-chain", "--dir", cellDir, "--json"],
    sensor_fabric: ["sensors", "status", "--dir", cellDir, "--json"],
    interop_lease: ["interop", "status", "--dir", cellDir, "--json"],
  };
  const args = cmdMap[name];
  if (!args) {
    return { check: name, status: "FAIL", ok: false, detail: `Unknown compliance check '${name}'`, data: null };
  }
  const res = await runRobotGateCli(args, 12000);
  const j = res.json;
  let status = res.ok ? "PASS" : "WARN";
  if (j && typeof j === "object") {
    if (j.ok === false || j.valid === false || j.passed === false || j.can_run === false || j.status === "FAIL") {
      status = "FAIL";
    } else if (j.ok === true || j.valid === true || j.passed === true || j.can_run === true || j.status === "PASS" || j.status === "OK") {
      status = "PASS";
    }
  }
  let detail = "";
  if (j && typeof j === "object") {
    if (name === "boundary" && j.present === false) {
      detail = "hardware_safety_boundary.json missing (run `robot-gate boundary init`)";
    } else if (name === "cra_hardening" && j.summary && typeof j.summary === "object") {
      detail = `CRA/ISO 5.1.16: ${j.summary.pass ?? 0} pass, ${j.summary.warn ?? 0} warn, ${j.summary.fail ?? 0} fail`;
    } else if (name === "registry_check" && typeof j.applicable_count === "number") {
      detail = `${j.covered_count ?? 0}/${j.applicable_count} advisories covered (${j.coverage_pct ?? 0}% · ${j.exposed_count ?? 0} exposed, ${j.critical_exposed_count ?? 0} critical)`;
    } else if (Array.isArray(j.errors) && j.errors.length > 0) {
      detail = String(j.errors[0]);
    } else if (typeof j.summary === "string" && j.summary.trim()) {
      detail = j.summary.trim();
    } else if (typeof j.message === "string" && j.message.trim()) {
      detail = j.message.trim();
    } else if (typeof j.reason === "string" && j.reason.trim()) {
      detail = j.reason.trim();
    } else if (typeof j.status === "string" && j.status.trim()) {
      detail = j.status.trim();
    }
  }
  if (!detail) {
    const firstNonBrace = (res.stdout || res.stderr || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l && l !== "{" && l !== "}" && l !== "[" && l !== "]");
    detail = firstNonBrace || (res.ok ? "OK" : "Not configured in cell");
  }
  return {
    check: name,
    ok: res.ok && status === "PASS",
    status,
    detail: String(detail).slice(0, 220),
    data: j || null,
  };
}

async function runComplianceSummary(cellDir) {
  const checks = [
    "boundary",
    "change_status",
    "spoc_status",
    "cra_hardening",
    "verify_audit",
    "registry_check",
    "passport_verify",
  ];
  const results = await Promise.all(checks.map((c) => runSingleComplianceCheck(c, cellDir)));
  const byCheck = {};
  for (const r of results) byCheck[r.check] = r;
  const passCount = results.filter((r) => r.status === "PASS").length;
  const failCount = results.filter((r) => r.status === "FAIL").length;
  return {
    cellDir,
    checkedAt: new Date().toISOString(),
    passCount,
    failCount,
    totalChecks: results.length,
    checks: results,
    byCheck,
    software_pl_sil_credit: 0,
    safety_note: "Software compliance artifacts provide 0 PL/SIL credit; pair with hardwired ISO 13850 E-stop and integrator risk assessment.",
  };
}

async function exportComplianceBundleInternal(bundle, opts, cellDir) {
  const kind = String(bundle || "eu_compliance_pack").trim().toLowerCase();
  const lang = ["en", "de", "fr"].includes(String(opts.lang || "").toLowerCase())
    ? String(opts.lang).toLowerCase()
    : "en";
  const redact = Boolean(opts.redactSecrets ?? opts.redact_secrets ?? true);
  let args = null;
  if (kind === "eu_compliance_pack" || kind === "compliance_pack") {
    args = ["compliance-pack", "--dir", cellDir, "--profile", "eu-2023-1230", "--lang", lang, "--json"];
  } else if (kind === "pld_evidence" || kind === "pld_evidence_export") {
    args = ["evidence-export", "--dir", cellDir, ...(redact ? ["--redact-secrets"] : []), "--json"];
  } else if (kind === "eu_shadow_report") {
    args = ["eu-shadow-report", "--dir", cellDir, "--lang", lang, "--json"];
  } else if (kind === "digital_instructions") {
    args = ["digital-instructions", "--dir", cellDir, "--lang", lang, "--json"];
  } else if (kind === "cra_sbom") {
    args = ["cra", "sbom", "--dir", cellDir, "--json"];
  } else {
    return { ok: false, bundle: kind, error: `Unknown bundle '${kind}'. Expected eu_compliance_pack, pld_evidence, eu_shadow_report, digital_instructions, or cra_sbom.` };
  }
  const res = await runRobotGateCli(args, 25000);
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

const DRIVER_SIGNATURES = Object.freeze([
  {
    id: "so-arm101",
    label: "SO-ARM101 / Feetech STS3215 Bus",
    category: "arm",
    presetHint: "so-arm101",
    patterns: [/1a86:55d3/i, /1a86:7523/i, /1a86_usb_single_serial/i, /feetech/i, /sts3215/i, /ch343/i],
    packages: ["robot-gate[server,so-arm101]", "so-arm101-actuator", "castor-hal"],
    installCmd: 'uv tool install --force "robot-gate[server,so-arm101]"',
    checkKey: "soArm101",
    notes: "6-DoF serial bus servos; pair with L0_OBSERVE read-only telemetry before arming.",
  },
  {
    id: "microduck",
    label: "Pollen Robotics MicroDuck (14-DoF Biped)",
    category: "biped",
    presetHint: "microduck",
    patterns: [/microduck/i, /pollen[-_ ]?robotics/i, /duckbench/i, /duck-studio/i, /robotd/i],
    packages: ["opencastor>=3.1", "robot-gate[server]"],
    installCmd: 'uv tool install "robot-gate[server]" && robot-gate microduck pair --host microduck.local --port 7788',
    checkKey: "microduck",
    notes: "RK3566 / Armbian robotd (50 Hz ONNX) + 15 Dynamixel v2 servos; pair via castor.microduck_bridge (:7788) or /run/robotd.sock.",
  },
  {
    id: "asimov-1",
    label: "Menlo.ai Asimov 1 (25-DoF Humanoid)",
    category: "humanoid",
    presetHint: "asimov-1",
    patterns: [/asimov[-_ ]?1?/i, /menlo\.?ai/i, /robstride/i, /ethercat/i],
    packages: ["castor-hal", "mujoco", "robot-gate[server]"],
    installCmd: 'uv pip install castor-hal mujoco && uv tool install "robot-gate[server]"',
    checkKey: "asimov",
    notes: "25-DoF humanoid (48V bus / castor_hal.drivers.asimov1_mujoco + ROS 2 / SocketCAN bridge).",
  },
  {
    id: "bittle-x",
    label: "Petoi Bittle X (Quadruped Robot Dog · BiBoard)",
    category: "quadruped",
    presetHint: "bittle-x",
    patterns: [/bittle/i, /petoi/i, /biboard/i, /opencat/i, /303a:1001/i, /esp32.*bittle/i],
    packages: ["pyserial", "bleak", "castor-hal", "robot-gate[server]"],
    installCmd: 'uv pip install pyserial bleak castor-hal && uv tool install "robot-gate[server]"',
    checkKey: "bittleX",
    notes: "OpenCat serial (115200 baud USB-C BiBoard) or BLE quadruped controller; starts in L0_OBSERVE.",
  },
  {
    id: "dynamixel",
    label: "Dynamixel / U2D2 / FTDI Servo Bus",
    category: "arm",
    presetHint: "so-arm101",
    patterns: [/0403:6014/i, /0403:6001/i, /robotis/i, /u2d2/i, /ftdi_usb/i, /dynamixel/i],
    packages: ["dynamixel-sdk", "castor-hal", "robot-gate[server]"],
    installCmd: 'uv pip install dynamixel-sdk castor-hal && uv tool install "robot-gate[server]"',
    checkKey: "dynamixel",
    notes: "Robotis/FTDI TTL/RS-485 bus.",
  },
  {
    id: "oak-d",
    label: "Luxonis OAK-D / DepthAI (MyriadX)",
    category: "depth-camera",
    presetHint: null,
    patterns: [/03e7:2485/i, /03e7:f63b/i, /movidius/i, /luxonis/i, /myriad/i],
    packages: ["depthai", "opencv-python-headless"],
    installCmd: "uv pip install depthai opencv-python-headless",
    checkKey: "depthai",
    notes: "Stereo depth + RGB camera.",
  },
  {
    id: "realsense",
    label: "Intel RealSense Depth Camera",
    category: "depth-camera",
    presetHint: null,
    patterns: [/8086:0b[0-9a-f]{2}/i, /realsense/i],
    packages: ["pyrealsense2"],
    installCmd: "uv pip install pyrealsense2",
    checkKey: "realsense",
    notes: "Intel D4xx/L515 RGB-D sensor.",
  },
  {
    id: "v4l2-camera",
    label: "USB V4L2 Bench / Wrist Camera",
    category: "camera",
    presetHint: null,
    patterns: [/\/dev\/video0\b/i, /usb2\.0_cam/i, /arc international camera/i, /webcam/i, /uvc/i],
    packages: ["ffmpeg", "v4l-utils"],
    installCmd: "sudo apt-get install -y ffmpeg v4l-utils",
    checkKey: "ffmpeg",
    notes: "Streams MJPEG frames into Workbench Live Feed & Overhead Underlay.",
  },
  {
    id: "socketcan",
    label: "CAN / J1939 Mobile Base / Actuator Bus",
    category: "can-bus",
    presetHint: null,
    patterns: [/\bcan\d+\b/i, /1d50:606f/i, /0c72:000c/i, /gs_usb/i, /pcan/i, /canable/i],
    packages: ["python-can", "castor-hal", "can-utils"],
    installCmd: "uv pip install python-can castor-hal && sudo apt-get install -y can-utils",
    checkKey: "canUtils",
    notes: "SocketCAN / J1939 motor & chassis interface.",
  },
  {
    id: "lidar",
    label: "2D Serial LiDAR (RPLIDAR / YDLIDAR / CP210x)",
    category: "lidar",
    presetHint: null,
    patterns: [/10c4:ea60/i, /slab_usb_to_uart/i, /rplidar/i, /ydlidar/i, /slamtec/i],
    packages: ["rplidar-roboticia", "pyserial"],
    installCmd: "uv pip install rplidar-roboticia pyserial",
    checkKey: "pyserial",
    notes: "2D planar LiDAR for keep-out / obstacle feeds.",
  },
  {
    id: "esp32-mcu",
    label: "ESP32 / Arduino Robot Controller",
    category: "mcu",
    presetHint: null,
    patterns: [/303a:[0-9a-f]{4}/i, /2341:[0-9a-f]{4}/i, /espressif/i, /arduino/i],
    packages: ["pyserial", "esptool", "castor-hal"],
    installCmd: "uv pip install pyserial esptool castor-hal",
    checkKey: "pyserial",
    notes: "Microcontroller bridge (Pup/Carbot/custom GPIO).",
  },
  {
    id: "usb-audio",
    label: "USB Audio / Voice Speaker & Mic",
    category: "audio",
    presetHint: null,
    patterns: [/1908:2070/i, /usb speaker/i, /usb audio/i, /microphone/i],
    packages: ["alsa-utils"],
    installCmd: "sudo apt-get install -y alsa-utils",
    checkKey: "aplay",
    notes: "Local voice prompts and bench audio alerts.",
  },
  {
    id: "ur-rtde",
    label: "Universal Robots UR5e / UR10e (RTDE)",
    category: "cobot",
    presetHint: "ur5e",
    patterns: [/universal[-_ ]?robots/i, /\bur(?:3|5|10|16|20)e?\b/i, /ur[-_ ]?rtde/i],
    packages: ["ur-rtde", "robot-gate[server]"],
    installCmd: 'uv pip install ur-rtde && uv tool install "robot-gate[server]"',
    checkKey: "urRtde",
    notes: "Real-Time Data Exchange (TCP :30004) + ROS 2 Universal_Robots_ROS2_Driver.",
  },
  {
    id: "franka-fci",
    label: "Franka Robotics FR3 / Panda (FCI)",
    category: "cobot",
    presetHint: "franka-fr3",
    patterns: [/franka/i, /panda[-_ ]?arm/i, /libfranka/i],
    packages: ["franky-control", "robot-gate[server]"],
    installCmd: 'uv pip install franky-control && uv tool install "robot-gate[server]"',
    checkKey: "franka",
    notes: "1 kHz Franka Control Interface (FCI) over real-time Ethernet.",
  },
  {
    id: "kinova-kortex",
    label: "Kinova Gen3 / Gen3 Lite (Kortex)",
    category: "cobot",
    presetHint: "kinova-gen3",
    patterns: [/kinova/i, /kortex/i],
    packages: ["kortex-api", "robot-gate[server]"],
    installCmd: 'uv pip install kortex-api && uv tool install "robot-gate[server]"',
    checkKey: "kinova",
    notes: "Kinova Kortex gRPC/UDP interface + ros2_kortex.",
  },
  {
    id: "industrial-cobot-opcua",
    label: "Industrial Cobot (FANUC CRX / ABB GoFa / KUKA iiwa / Doosan)",
    category: "cobot",
    presetHint: "fanuc-crx10",
    patterns: [/fanuc/i, /\bcrx\b/i, /abb[-_ ]?gofa/i, /iiwa/i, /kuka/i, /doosan/i],
    packages: ["asyncua", "pymodbus", "robot-gate[server]"],
    installCmd: 'uv pip install asyncua pymodbus && uv tool install "robot-gate[server]"',
    checkKey: "asyncua",
    notes: "OPC-UA / Modbus TCP / ROS 2 industrial cobot bridge.",
  },
  {
    id: "unitree-dds",
    label: "Unitree Go2 / G1 (CycloneDDS SDK2)",
    category: "robot",
    presetHint: "unitree-go2",
    patterns: [/unitree/i, /\bgo2\b/i, /\bg1[-_ ]?humanoid\b/i, /cyclonedds/i],
    packages: ["unitree-sdk2py", "cyclonedds", "robot-gate[server]"],
    installCmd: 'uv pip install cyclonedds && uv tool install "robot-gate[server]"',
    checkKey: "unitree",
    notes: "Unitree DDS telemetry and locomotion interface over wired/Wi-Fi LAN.",
  },
  {
    id: "bosdyn-spot",
    label: "Boston Dynamics Spot (gRPC SDK)",
    category: "robot",
    presetHint: "boston-spot",
    patterns: [/bosdyn/i, /boston[-_ ]?dynamics/i, /\bspot[-_ ]?robot\b/i],
    packages: ["bosdyn-client", "bosdyn-mission", "robot-gate[server]"],
    installCmd: 'uv pip install bosdyn-client bosdyn-mission && uv tool install "robot-gate[server]"',
    checkKey: "bosdyn",
    notes: "Spot gRPC E-stop + lease client (software lease gives 0 PL/SIL).",
  },
  {
    id: "cnc-grbl-fluidnc",
    label: "CNC Controller (GRBL / FluidNC / Shapeoko / Smoothie)",
    category: "cnc",
    presetHint: "cnc-grbl-mill",
    patterns: [/grbl/i, /fluidnc/i, /shapeoko/i, /smoothie/i, /carbide/i, /cnc[-_ ]?mill/i],
    packages: ["pyserial", "robot-gate[server]"],
    installCmd: 'uv pip install pyserial && uv tool install "robot-gate[server]"',
    checkKey: "pyserial",
    notes: "USB serial G-code streaming with spindle & clamp keep-out gating.",
  },
  {
    id: "cnc-mtconnect-linuxcnc",
    label: "Industrial CNC (Haas / Tormach PathPilot / LinuxCNC / FANUC FOCAS)",
    category: "cnc",
    presetHint: "cnc-haas-vf2",
    patterns: [/haas/i, /tormach/i, /pathpilot/i, /linuxcnc/i, /mtconnect/i, /robodrill/i, /focas/i],
    packages: ["asyncua", "pymodbus", "httpx", "robot-gate[server]"],
    installCmd: 'uv pip install asyncua pymodbus httpx && uv tool install "robot-gate[server]"',
    checkKey: "cncIndustrial",
    notes: "MTConnect / OPC-UA / PathPilot / Modbus spindle & work-envelope bridge.",
  },
  {
    id: "ag-isobus-j1939",
    label: "Agriculture ISOBUS (ISO 11783) / SAE J1939 CAN Bus",
    category: "agriculture",
    presetHint: "ag-isobus-tractor",
    patterns: [/isobus/i, /j1939/i, /iso[-_ ]?11783/i, /kvaser/i, /0bfd:/i, /tractor/i, /orchard/i, /farmbot/i],
    packages: ["python-can", "cantools", "castor-hal", "can-utils"],
    installCmd: "uv pip install python-can cantools castor-hal && sudo apt-get install -y can-utils",
    checkKey: "canUtils",
    notes: "ISOBUS / J1939 tractor, implement & autonomous ag-rover CAN bridge (ISO 18497).",
  },
  {
    id: "ag-rtk-gnss",
    label: "RTK-GNSS Precision Receiver (u-blox ZED-F9P / Septentrio / Trimble)",
    category: "agriculture",
    presetHint: "ag-isobus-tractor",
    patterns: [/1546:01a[789]/i, /u-?blox/i, /zed-?f9p/i, /septentrio/i, /trimble/i, /rtk[-_ ]?gnss/i],
    packages: ["pyubx2", "pynmea2", "pyserial"],
    installCmd: "uv pip install pyubx2 pynmea2 pyserial",
    checkKey: "pyserial",
    notes: "Centimeter-level RTK positioning for outdoor field bounds & headland keep-outs.",
  },
]);

function matchHardwareDrivers({ usbLines = [], serialPorts = [], cameras = [], canIfaces = [], services = [], installed = {} } = {}) {
  const haystack = [
    ...usbLines,
    ...serialPorts,
    ...cameras,
    ...canIfaces,
    ...services,
  ].filter(Boolean);

  const matches = [];
  for (const sig of DRIVER_SIGNATURES) {
    let matchedLine = null;
    for (const line of haystack) {
      if (sig.patterns.some((re) => re.test(line))) {
        matchedLine = line.trim();
        break;
      }
    }
    if (!matchedLine) continue;
    const isInstalled = typeof installed[sig.checkKey] === "boolean" ? installed[sig.checkKey] : null;
    matches.push({
      id: sig.id,
      label: sig.label,
      category: sig.category,
      matchedBy: matchedLine,
      packages: sig.packages,
      installed: isInstalled,
      installCmd: sig.installCmd,
      presetHint: sig.presetHint,
      notes: sig.notes,
    });
  }
  return matches;
}

async function probeLocalDriverMatches(hwLocal = null) {
  const [usbRes, canRes, svcRes, ffmpegBin, aplayBin, rgBin, canBin] = await Promise.all([
    execFileAsync("lsusb", [], { timeout: 1000, maxBuffer: 256 * 1024 }).catch(() => ({ stdout: "" })),
    execFileAsync("ip", ["-o", "link", "show", "type", "can"], { timeout: 800 }).catch(() => ({ stdout: "" })),
    execFileAsync("systemctl", ["--user", "list-units", "--type=service", "--state=active", "--no-legend"], { timeout: 800 }).catch(() => ({ stdout: "" })),
    cmdExistsLocal("ffmpeg"),
    cmdExistsLocal("aplay"),
    cmdExistsLocal("robot-gate"),
    cmdExistsLocal("candump"),
  ]);

  const usbLines = String(usbRes.stdout || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const canIfaces = String(canRes.stdout || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const services = [
    os.hostname(),
    ...String(svcRes.stdout || "")
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean),
  ];

  // Check if so-arm101-actuator is installed alongside robot-gate uv tool or python3
  let hasSoArm101 = false;
  if (rgBin) {
    const toolSite = path.join(os.homedir(), ".local/share/uv/tools/robot-gate");
    try {
      const { stdout } = await execFileAsync(
        path.join(toolSite, "bin/python"),
        ["-c", "import so_arm101_actuator; print('OK')"],
        { timeout: 1200 },
      );
      hasSoArm101 = stdout.trim() === "OK";
    } catch {
      hasSoArm101 = false;
    }
  }

  let serialPorts = Array.isArray(hwLocal?.serialPorts) ? hwLocal.serialPorts.slice() : [];
  try {
    if (fs.existsSync("/dev/serial/by-id")) {
      for (const f of fs.readdirSync("/dev/serial/by-id")) {
        serialPorts.push(`/dev/serial/by-id/${f}`);
      }
    }
  } catch {
    // ignore
  }

  const cameras = Array.isArray(hwLocal?.cameras) ? hwLocal.cameras.slice() : [];
  for (let i = 0; i < 2; i += 1) {
    try {
      const namePath = `/sys/class/video4linux/video${i}/name`;
      if (fs.existsSync(namePath)) {
        cameras.push(`/dev/video${i} ${fs.readFileSync(namePath, "utf8").trim()}`);
      }
    } catch {
      // ignore
    }
  }

  const recommendedDrivers = matchHardwareDrivers({
    usbLines,
    serialPorts,
    cameras,
    canIfaces,
    services,
    installed: {
      soArm101: hasSoArm101,
      ffmpeg: Boolean(ffmpegBin),
      aplay: Boolean(aplayBin),
      canUtils: Boolean(canBin),
    },
  });

  return { usbLines, canIfaces, recommendedDrivers };
}

/* -------------------------------------------------------------------------- */
/*  Network Robot & SSH Host Discovery (Read-Only)                            */
/* -------------------------------------------------------------------------- */

const SAFE_SSH_TARGET_RE = /^[a-zA-Z0-9][a-zA-Z0-9._@:-]{0,127}$/;

function sanitizeSshTarget(raw) {
  const s = String(raw || "").trim();
  if (!s || s.startsWith("-") || !SAFE_SSH_TARGET_RE.test(s)) return null;
  if (s.includes("..") || /\s/.test(s)) return null;
  return s;
}

function splitSshTargetPort(target) {
  const idx = target.lastIndexOf(":");
  if (idx > 0 && /^\d{1,5}$/.test(target.slice(idx + 1))) {
    const portNum = Number(target.slice(idx + 1));
    if (portNum >= 1 && portNum <= 65535) {
      return { hostSpec: target.slice(0, idx), port: portNum };
    }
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

function inferDeviceRole({ name = "", osName = "", mac = "", devices = [], isLaptop = false, hasCamera = false, hasActuatorBus = false } = {}) {
  const n = String(name || "").toLowerCase();
  const o = String(osName || "").toLowerCase();
  const m = String(mac || "").toLowerCase();
  if (hasActuatorBus) return isLaptop ? "Laptop + Robot Bus" : "Actuated Robot Cell";
  if (hasCamera && isLaptop) return "Laptop + Webcam (Agentic Robot)";
  if (hasCamera) return "Vision / Webcam Robot Node";
  for (const entry of KNOWN_MAC_OUI_ROLES) {
    if (m.startsWith(entry.prefix)) return entry.role;
  }
  if (/\b(pi|raspi|jetson|orin|rover|bob|arm|bot|duck|bittle|spot|cobot)\b/.test(n)) {
    return "Robot / Edge Node";
  }
  if (isLaptop || o === "darwin" || o === "macos" || o === "windows") {
    return o === "darwin" || o === "macos"
      ? "Mac / Laptop (Agentic Host)"
      : o === "windows"
        ? "Windows PC / Laptop (Agentic Host)"
        : "Laptop (Agentic Robot Node)";
  }
  if (o === "linux") return "Linux Host / Agentic Robot";
  return "Agentic Device Candidate";
}

function buildHostCommands(target, displayName, { osName = null, optIn = {} } = {}) {
  const { hostSpec, port } = splitSshTargetPort(target);
  const pFlag = port ? ` -p ${port}` : "";
  const safeName = String(displayName || hostSpec.replace(/^.*@/, "")).replace(/[^a-zA-Z0-9._-]/g, "-") || "robot";
  const isWin = String(osName || "").toLowerCase() === "windows";
  const normOptIn = normalizeOptInConfig(optIn);

  // Core offline L0_OBSERVE install uses ONLY robot-gate[server] + Antigravity plugin.
  // Opt-in extras (gateway, robot-md, rcan, rrf, hal) are NEVER included unless explicitly requested.
  const extras = ["server"];
  if (normOptIn.robotMd) {
    extras.push("robot-md");
  } else if (normOptIn.robotMdGateway) {
    extras.push("gateway");
  }
  if (normOptIn.rcan) extras.push("rcan");
  if (normOptIn.castorHal) extras.push("hal");
  const pkgSpec = `robot-gate[${extras.join(",")}]`;

  const safeRrfUrl = normOptIn.rrfUrl
    ? normOptIn.rrfUrl.replace(/[^a-zA-Z0-9:/._?=&%-]/g, "")
    : null;
  const initFlags = [];
  if (normOptIn.robotMd) {
    initFlags.push("--with-gateway", "--with-robot-md");
  } else if (normOptIn.robotMdGateway) {
    initFlags.push("--with-gateway");
  }
  if (normOptIn.rcan) initFlags.push("--with-rcan");
  if (normOptIn.rrf) {
    initFlags.push(safeRrfUrl ? `--rrf-url ${safeRrfUrl}` : "--rrf-url https://robotregistryfoundation.org");
  }
  if (normOptIn.castorHal) initFlags.push("--with-hal");
  const initSuffixPosix = initFlags.length ? `; robot-gate init --preset so-arm101 ${initFlags.join(" ")}` : "";
  const initSuffixWin = initFlags.length ? `; robot-gate init --preset so-arm101 ${initFlags.join(" ")}` : "";

  const bootstrapCmd = isWin
    ? `ssh${pFlag} -t ${hostSpec} "powershell -NoProfile -Command \\"uv tool install '${pkgSpec}'${initSuffixWin}; agy plugin install https://github.com/craigm26/robot-gate; agy remote-control start --name '${safeName}'\\""`
    : `ssh${pFlag} -t ${hostSpec} 'command -v uv >/dev/null 2>&1 || curl -LsSf https://astral.sh/uv/install.sh | sh; export PATH="$HOME/.local/bin:$PATH"; uv tool install "${pkgSpec}"${initSuffixPosix}; command -v agy >/dev/null 2>&1 && agy plugin install https://github.com/craigm26/robot-gate && agy remote-control start --name "${safeName}" || echo "Install Antigravity CLI (agy) then run: agy plugin install https://github.com/craigm26/robot-gate"'`;

  const tunnelPorts = normOptIn.robotMdGateway || normOptIn.robotMd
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
    if (!line) continue;
    const m = line.match(/^(\S+)\s+(.+)$/);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim().replace(/^["']|["']$/g, "");
    if (key === "include") {
      for (const inc of val.split(/\s+/)) {
        const incPath = inc.startsWith("/") || inc.startsWith("~")
          ? inc
          : path.join(os.homedir(), ".ssh", inc);
        hosts.push(...parseSshConfigFile(incPath, seen));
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
    {
      id: "robot-md-gateway",
      package: "robot-md-gateway",
      extra: "gateway",
      installed: Boolean(hasRobotMdGateway),
      optIn: true,
      installCmd: 'uv tool install "robot-gate[gateway]"',
    },
    {
      id: "robot-md",
      package: "robot-md",
      extra: "robot-md",
      installed: Boolean(hasRobotMd),
      optIn: true,
      installCmd: 'uv tool install "robot-gate[robot-md]"',
    },
    {
      id: "rcan",
      package: "rcan",
      extra: "rcan",
      installed: Boolean(hasRcan),
      optIn: true,
      installCmd: 'uv tool install "robot-gate[rcan]"',
    },
    {
      id: "castor-hal",
      package: "castor-hal",
      extra: "hal",
      installed: Boolean(hasCastorHal),
      optIn: true,
      installCmd: 'uv tool install "robot-gate[hal]"',
    },
  ];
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
      if (entry.deviceRole && existing.deviceRole === "Agentic Device Candidate") {
        existing.deviceRole = entry.deviceRole;
      }
      if (existing.source === "LAN" && entry.source !== "LAN") {
        existing.source = entry.source;
        existing.name = entry.name || existing.name;
        existing.target = entry.target || existing.target;
      }
      return;
    }
    const cmds = buildHostCommands(entry.target, entry.name, { osName: entry.os, optIn: normOptIn });
    const deviceRole = entry.deviceRole || inferDeviceRole({
      name: entry.name,
      osName: entry.os,
      mac: entry.mac,
      devices: entry.devices || [],
      isLaptop: Boolean(entry.isLaptop),
      hasCamera: Boolean(entry.hasCamera),
      hasActuatorBus: Boolean(entry.hasActuatorBus),
    });
    byKey.set(key, {
      id: key,
      name: entry.name,
      target: entry.target,
      ip: entry.ip || null,
      source: entry.source,
      online: Boolean(entry.online),
      os: entry.os || null,
      deviceRole,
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

  // 1. Local host
  const localHostname = os.hostname();
  const localUser = os.userInfo().username || "robot";
  let localIp = "127.0.0.1";
  try {
    const ifaces = os.networkInterfaces();
    for (const list of Object.values(ifaces)) {
      for (const addr of list || []) {
        if (addr && addr.family === "IPv4" && !addr.internal) {
          localIp = addr.address;
          break;
        }
      }
      if (localIp !== "127.0.0.1") break;
    }
  } catch {
    // ignore
  }
  const [localAgy, localRg, localUv, localRmdGw, localRmdCli, localRcan, localCastor] = await Promise.all([
    cmdExistsLocal("agy"),
    cmdExistsLocal("robot-gate"),
    cmdExistsLocal("uv"),
    cmdExistsLocal("robot-md-gateway"),
    cmdExistsLocal("robot-md"),
    cmdExistsLocal("rcan"),
    cmdExistsLocal("castor-hal"),
  ]);
  const localPluginInstalled = fs.existsSync(
    path.join(os.homedir(), ".gemini", "config", "plugins", "graft-robotics", "plugin.json"),
  );
  const localMissingCore = [];
  if (!localUv) localMissingCore.push("uv");
  if (!localRg) localMissingCore.push("robot-gate[server]");
  if (!localAgy) localMissingCore.push("agy");
  if (!localPluginInstalled) localMissingCore.push("graft-robotics");
  const localOptInPackages = buildOptInPackageList({
    hasRobotMdGateway: Boolean(localRmdGw),
    hasRobotMd: Boolean(localRmdCli),
    hasRcan: Boolean(localRcan),
    hasCastorHal: Boolean(localCastor),
  });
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
    optInPackages: localOptInPackages,
    hasCamera: localDev.cameras.length > 0,
    hasActuatorBus: localDev.serialPorts.length > 0,
    devices: [...localDev.serialPorts.slice(0, 2), ...localDev.cameras.slice(0, 2)],
  });

  // 2. ~/.ssh/config (+ includes)
  for (const cfg of parseSshConfigFile(path.join(os.homedir(), ".ssh", "config"))) {
    for (const alias of cfg.aliases) {
      const target = cfg.port ? `${alias}:${cfg.port}` : alias;
      addHost({
        name: alias,
        target,
        ip: cfg.hostname && /^\d+\.\d+\.\d+\.\d+$/.test(cfg.hostname) ? cfg.hostname : null,
        source: "SSH CONFIG",
        online: true,
        os: null,
      });
    }
  }

  // 3. Parallel fast probes: Tailscale peers (any OS capable of agentic commands),
  //    Avahi mDNS (SSH + workstations + VNC/Macs + robot-md), and LAN ARP neighbors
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
        if (!shortName) continue;
        const osName = String(peer.OS || "").toLowerCase();
        // Skip mobile phones from SSH target list (they pair via Phone Remote Control QR),
        // but include ALL laptops, desktops, MacBooks, Windows PCs, Linux SBCs, and robots!
        if (osName === "ios" || osName === "android") continue;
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
      if (parts.length < 9) continue;
      const svcName = (parts[3] || "").replace(/\s*\[[0-9a-f:]+\]\s*$/i, "").trim();
      const hostFqdn = parts[6] || "";
      const ip = parts[7] || "";
      const port = Number(parts[8] || 22);
      if (!ip || ip.includes(":")) continue;
      const hostTarget = hostFqdn || ip;
      const target =
        sourceLabel === "mDNS SSH" && port && port !== 22
          ? `${localUser}@${hostTarget}:${port}`
          : `${localUser}@${hostTarget}`;
      addHost({
        name: svcName || hostFqdn.replace(/\.local$/, "") || ip,
        target,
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
      const ip = m[1];
      const mac = m[2].toLowerCase();
      const st = m[3].toUpperCase();
      if (st === "FAILED" || st === "INCOMPLETE" || ip.endsWith(".1")) continue;
      if (byKey.has(ip)) continue;
      if (lanCount >= 24) break;
      lanCount += 1;
      addHost({
        name: ip,
        target: `${localUser}@${ip}`,
        ip,
        mac,
        source: "LAN",
        online: st === "REACHABLE" || st === "DELAY",
        os: null,
      });
    }
  }

  return Array.from(byKey.values());
}

async function probeRemoteSshHost(rawTarget, { optIn = {} } = {}) {
  const normOptIn = normalizeOptInConfig(optIn);
  const target = sanitizeSshTarget(rawTarget);
  if (!target) {
    return {
      ok: false,
      target: String(rawTarget || ""),
      reachable: false,
      error: "Invalid SSH target. Use format user@host, alias, or IP[:port].",
    };
  }
  const { hostSpec, port } = splitSshTargetPort(target);
  const sshArgs = [
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=4",
    "-o", "StrictHostKeyChecking=accept-new",
  ];
  if (port) sshArgs.push("-p", String(port));
  const remoteCmd =
    'export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"; ' +
    'OS_NAME="$(uname -s 2>/dev/null || echo unknown)"; ' +
    'LAPTOP="no"; ' +
    'if [ "$OS_NAME" = "Darwin" ]; then system_profiler SPHardwareDataType 2>/dev/null | grep -qi "Book" && LAPTOP="yes"; ' +
    'elif [ -d /sys/class/power_supply/BAT0 ] || [ -d /sys/class/power_supply/BAT1 ]; then LAPTOP="yes"; fi; ' +
    'CAMS="$(ls /dev/video* 2>/dev/null | head -n 4 | tr \'\\n\' \',\')"; ' +
    'if [ -z "$CAMS" ] && [ "$OS_NAME" = "Darwin" ]; then ' +
    'CAMS="$(system_profiler SPCameraDataType 2>/dev/null | awk -F: \'/Model ID|Unique ID/{next} /^    [A-Za-z0-9]/{gsub(/^ +|:$/,"",$1); print "webcam:"$1}\' | head -n 2 | tr \'\\n\' \',\')"; fi; ' +
    'SERIALS="$(ls /dev/serial/by-id/* /dev/ttyACM* /dev/ttyUSB* /dev/cu.usb* 2>/dev/null | head -n 6 | tr \'\\n\' \',\')"; ' +
    'RMD_FILE="$(ls "$HOME/ROBOT.md" "$HOME/bob/ROBOT.md" "$HOME/robot/ROBOT.md" 2>/dev/null | head -n 1)"; ' +
    'printf "HOST=%s\\nOS=%s\\nARCH=%s\\nLAPTOP=%s\\nAGY=%s\\nRG=%s\\nRMD_GW=%s\\nRMD_CLI=%s\\nRCAN=%s\\nCASTOR=%s\\nUV=%s\\nPLUGIN=%s\\nRMD_FILE=%s\\nFFMPEG=%s\\nDEV=%s\\nCAMS=%s\\nCAN=%s\\nUSB_START\\n" ' +
    '"$(hostname 2>/dev/null || echo unknown)" ' +
    '"$OS_NAME" ' +
    '"$(uname -m 2>/dev/null || echo unknown)" ' +
    '"$LAPTOP" ' +
    '"$(command -v agy 2>/dev/null || echo MISSING)" ' +
    '"$(command -v robot-gate 2>/dev/null || echo MISSING)" ' +
    '"$(command -v robot-md-gateway 2>/dev/null || echo MISSING)" ' +
    '"$(command -v robot-md 2>/dev/null || echo MISSING)" ' +
    '"$(command -v rcan 2>/dev/null || echo MISSING)" ' +
    '"$(command -v castor-hal 2>/dev/null || command -v castor 2>/dev/null || echo MISSING)" ' +
    '"$(command -v uv 2>/dev/null || echo MISSING)" ' +
    '"$(test -f "$HOME/.gemini/config/plugins/graft-robotics/plugin.json" && echo INSTALLED || echo MISSING)" ' +
    '"${RMD_FILE:-NONE}" ' +
    '"$(command -v ffmpeg 2>/dev/null || echo MISSING)" ' +
    '"${SERIALS}${CAMS}" ' +
    '"$CAMS" ' +
    '"$(ip -o link show type can 2>/dev/null | awk -F: \'{print $2}\' | tr \'\\n\' \',\')"; ' +
    'lsusb 2>/dev/null || true';
  sshArgs.push(hostSpec, remoteCmd);

  const cmds = buildHostCommands(target, hostSpec.replace(/^.*@/, ""), { optIn: normOptIn });
  try {
    const { stdout } = await execFileAsync("ssh", sshArgs, { timeout: 7500, maxBuffer: 256 * 1024 });
    const kv = {};
    const usbLines = [];
    let inUsb = false;
    for (const line of stdout.split(/\r?\n/)) {
      if (line.trim() === "USB_START") {
        inUsb = true;
        continue;
      }
      if (inUsb) {
        if (line.trim()) usbLines.push(line.trim());
        continue;
      }
      const idx = line.indexOf("=");
      if (idx > 0) kv[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
    }
    const devices = (kv.DEV || "").split(",").map((s) => s.trim()).filter(Boolean);
    const cameras = (kv.CAMS || "").split(",").map((s) => s.trim()).filter(Boolean);
    const serialPorts = devices.filter((d) => d.includes("tty") || d.includes("serial") || d.includes("cu.usb"));
    const canIfaces = (kv.CAN || "").split(",").map((s) => s.trim()).filter(Boolean);
    const hasAgy = Boolean(kv.AGY && kv.AGY !== "MISSING");
    const hasRobotGate = Boolean(kv.RG && kv.RG !== "MISSING");
    const hasRobotMdGateway = Boolean(kv.RMD_GW && kv.RMD_GW !== "MISSING");
    const hasRobotMdCli = Boolean(kv.RMD_CLI && kv.RMD_CLI !== "MISSING");
    const hasRobotMd = Boolean(hasRobotMdGateway || hasRobotMdCli);
    const hasRcan = Boolean(kv.RCAN && kv.RCAN !== "MISSING");
    const hasCastorHal = Boolean(kv.CASTOR && kv.CASTOR !== "MISSING");
    const hasUv = Boolean(kv.UV && kv.UV !== "MISSING");
    const hasPlugin = kv.PLUGIN === "INSTALLED";
    const hasRobotMdFile = Boolean(kv.RMD_FILE && kv.RMD_FILE !== "NONE");
    const hasFfmpeg = Boolean(kv.FFMPEG && kv.FFMPEG !== "MISSING");
    const isLaptop = kv.LAPTOP === "yes";
    const hasCamera = cameras.length > 0 || devices.some((d) => d.includes("video") || d.startsWith("webcam:"));
    const hasActuatorBus = serialPorts.length > 0 || canIfaces.length > 0;
    const deviceRole = inferDeviceRole({
      name: kv.HOST || hostSpec,
      osName: kv.OS || "",
      devices,
      isLaptop,
      hasCamera,
      hasActuatorBus,
    });

    // Core packages ONLY (strictly offline L0_OBSERVE cell). Opt-in packages are tracked separately.
    const missingCore = [];
    if (!hasUv) missingCore.push("uv");
    if (!hasRobotGate) missingCore.push("robot-gate[server]");
    if (!hasAgy) missingCore.push("agy");
    if (!hasPlugin) missingCore.push("graft-robotics");

    const optInPackages = buildOptInPackageList({
      hasRobotMdGateway,
      hasRobotMd: hasRobotMdCli,
      hasRcan,
      hasCastorHal,
    });

    const recommendedDrivers = matchHardwareDrivers({
      usbLines,
      serialPorts,
      cameras: cameras.length ? cameras : devices.filter((d) => d.includes("video") || d.startsWith("webcam:")),
      canIfaces,
      services: [kv.HOST || hostSpec],
      installed: { ffmpeg: hasFfmpeg },
    });

    // Core offline L0_OBSERVE agent node: installs ONLY robot-gate[server] (never forces robot-md-gateway).
    if (!hasRobotGate) {
      recommendedDrivers.unshift({
        id: "graft-core-agent-node",
        label: hasCamera ? "Graft Core + Vision Agent Node" : "Graft Core Agent Node",
        category: "agent-node",
        matchedBy: `${deviceRole} (${kv.OS || "host"}${hasCamera ? ", webcam detected" : ""})`,
        packages: ["robot-gate[server]"],
        installed: hasRobotGate,
        optIn: false,
        installCmd: 'uv tool install "robot-gate[server]"',
        presetHint: "demo-arm",
        notes: "Turns any laptop, desktop, or SBC with SSH access into an offline signed L0_OBSERVE ROBOT.md cell (0 PL/SIL).",
      });
    }

    // Strictly opt-in gateway driver: only recommended when the operator explicitly opts in.
    if (normOptIn.robotMdGateway && !hasRobotMdGateway) {
      recommendedDrivers.push({
        id: "robot-md-gateway-opt-in",
        label: "robot-md-gateway (:8080, Opt-In)",
        category: "opt-in-gateway",
        matchedBy: "Operator opted in to robot-md-gateway",
        packages: ["robot-md-gateway"],
        installed: hasRobotMdGateway,
        optIn: true,
        installCmd: 'uv tool install "robot-gate[gateway]"',
        presetHint: null,
        notes: "Optional local loopback (:8080) bearer enforcement and SPOC attestation gateway (0 PL/SIL).",
      });
    }

    const osCmds = buildHostCommands(target, kv.HOST || hostSpec.replace(/^.*@/, ""), {
      osName: kv.OS,
      optIn: normOptIn,
    });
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
      robotMdPath: hasRobotMdGateway ? kv.RMD_GW : (hasRobotMdCli ? kv.RMD_CLI : null),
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
      ...osCmds,
    };
  } catch (err) {
    const stderr = String(err?.stderr || err?.message || "SSH probe failed").trim();
    const firstLine = stderr.split(/\r?\n/)[0] || "SSH probe failed";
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
  if (!target) {
    return { ok: false, launched: false, error: "Invalid SSH target." };
  }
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
    const child = spawn(ideBin, ["--new-window", "--remote", `ssh-remote+${hostSpec}`], {
      detached: true,
      stdio: "ignore",
    });
    child.unref();
    return {
      ok: true,
      launched: true,
      target,
      message: `Opened Antigravity IDE SSH window for ${hostSpec}`,
      ...cmds,
    };
  } catch (err) {
    return {
      ok: false,
      launched: false,
      target,
      error: err instanceof Error ? err.message : String(err),
      ...cmds,
    };
  }
}

/* -------------------------------------------------------------------------- */
/*  Workspace Resolution & State Persistence                                  */
/* -------------------------------------------------------------------------- */

function getActiveWorkspaceDir() {
  try {
    const raw = fs.readFileSync(ACTIVE_WORKSPACE_FILE, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.workspaceDir === "string" && parsed.workspaceDir.trim()) {
      return path.resolve(parsed.workspaceDir);
    }
  } catch {
    // fallback below
  }
  return path.resolve(process.env.GRAFT_WORKSPACE_DIR || process.cwd());
}

function setActiveWorkspaceDir(workspaceDir) {
  if (!workspaceDir || typeof workspaceDir !== "string") return getActiveWorkspaceDir();
  const abs = path.resolve(workspaceDir);
  try {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(
      ACTIVE_WORKSPACE_FILE,
      JSON.stringify({ workspaceDir: abs, updatedAt: new Date().toISOString() }, null, 2) + "\n",
      { mode: 0o600 },
    );
  } catch {
    // non-fatal
  }
  return abs;
}

function resolveWorkspaceDir(args) {
  const raw =
    args?.workspaceDir ||
    args?.workspace_dir ||
    (args?.filePath ? path.dirname(path.resolve(args.filePath)) : null);
  if (raw && typeof raw === "string" && raw.trim()) {
    return setActiveWorkspaceDir(raw.trim());
  }
  return getActiveWorkspaceDir();
}

function pushRuntimeReceipt(workspaceDir, receipt) {
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  const prev = Array.isArray(rt.receipts) ? rt.receipts : [];
  const deduped = prev.filter(
    (r) => (r.receiptId || r.planHash) !== (receipt.receiptId || receipt.planHash),
  );
  const next = [receipt, ...deduped].slice(0, 100);
  patchRuntimeState(workspaceDir, STATE_DIR, { receipts: next });
  return next;
}

/* -------------------------------------------------------------------------- */
/*  Workbench Chat Log & Scene Marks (information only, never motion)          */
/* -------------------------------------------------------------------------- */

const CHAT_LOG_MAX = 500;
const CHAT_TEXT_MAX = 8000;
const SCENE_MARKS_SCHEMA = "graft.scene_marks/0.1";
const SCENE_MARK_ROLES = Object.freeze(["object", "target", "keep-out", "tool", "landmark", "unknown"]);
const SCENE_MARKS_MAX = 64;
const SCENE_IMAGE_MAX_BYTES = 6 * 1024 * 1024;
const SCENE_INFO_NOTICE =
  "Marks and chat are information only. They never command motion and never change the trust tier; every move still goes through propose_motion and the gate.";

/** Per-workspace folder next to the runtime state file (STATE_DIR/cell-<key>/). */
function workspaceStateSubdir(workspaceDir) {
  const key = sha256Hex(path.resolve(workspaceDir || process.cwd())).slice(0, 16);
  const dir = path.join(STATE_DIR, `cell-${key}`);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function readChatLog(workspaceDir) {
  const file = path.join(workspaceStateSubdir(workspaceDir), "chat.jsonl");
  let raw = "";
  try {
    raw = fs.readFileSync(file, "utf8");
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
      // skip a torn line
    }
  }
  return out;
}

function appendChatMessage(workspaceDir, { role, text, marks }) {
  const clean = String(text ?? "").replace(/\r\n/g, "\n").trim().slice(0, CHAT_TEXT_MAX);
  if (!clean) return { ok: false, error: "text is required" };
  const file = path.join(workspaceStateSubdir(workspaceDir), "chat.jsonl");
  const log = readChatLog(workspaceDir);
  const lastId = log.length ? log[log.length - 1].id : 0;
  const msg = { id: lastId + 1, ts: new Date().toISOString(), role, text: clean };
  if (Array.isArray(marks) && marks.length) msg.marks = marks.map((m) => String(m).slice(0, 80)).slice(0, 32);
  log.push(msg);
  if (log.length > CHAT_LOG_MAX) {
    const kept = log.slice(-CHAT_LOG_MAX);
    const tmp = `${file}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, kept.map((m) => JSON.stringify(m)).join("\n") + "\n", { mode: 0o600 });
    fs.renameSync(tmp, file);
  } else {
    fs.appendFileSync(file, JSON.stringify(msg) + "\n", { mode: 0o600 });
  }
  return { ok: true, message: msg };
}

function listChatMessages(workspaceDir, since) {
  const log = readChatLog(workspaceDir);
  const cursor = Number.isFinite(Number(since)) ? Number(since) : 0;
  const messages = log.filter((m) => m.id > cursor);
  const lastId = log.length ? log[log.length - 1].id : 0;
  return { ok: true, messages, cursor: Math.max(lastId, 0), total: log.length };
}

async function dispatchChatToLoadedLlm(workspaceDir, text, fullPrompt) {
  const cleanText = String(text || "").trim();
  const state = loadCellState(workspaceDir, STATE_DIR);
  const history = readChatLog(workspaceDir).slice(-10);
  const historyText = history
    .map((m) => `${m.role === "assistant" ? "Assistant" : "Operator"}: ${m.text}`)
    .join("\n");
  const promptBody = String(fullPrompt || cleanText).trim();
  const multiTurnPrompt = history.length > 1
    ? `Recent Workbench chat history:\n${historyText}\n\nLatest operator message:\n${promptBody}`
    : promptBody;

  // Tier 1: Antigravity ConversationService (loaded Antigravity LLM with full MCP tools)
  const lsAddr = process.env.ANTIGRAVITY_LS_ADDRESS;
  const csrf = process.env.ANTIGRAVITY_CSRF_TOKEN;
  if (lsAddr && csrf) {
    try {
      const url = `http://${lsAddr.replace(/^https?:\/\//, "")}/product.v1.ConversationService/CreateConversation`;
      const body = {
        title: `Workbench: ${state.cellName || "robot-cell"}`,
        tags: ["graft-workbench"],
        prompt: [{ text: multiTurnPrompt }],
      };
      if (process.env.ANTIGRAVITY_PROJECT_ID) {
        body.projectId = process.env.ANTIGRAVITY_PROJECT_ID;
      }
      const res = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Connect-Protocol-Version": "1",
          "x-antigravity-csrf-token": csrf,
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(8000),
      });
      if (res.ok) {
        const data = await res.json().catch(() => ({}));
        const convId = data?.conversation?.id || null;
        return {
          ok: true,
          dispatched: true,
          async: true,
          backend: "antigravity_llm",
          conversationId: convId,
        };
      }
    } catch {
      // fall through to next tier
    }
  }

  // Tier 2: Direct configured LLM API (Gemini / Anthropic / OpenAI / local Ollama)
  const systemPrompt = [
    "You are the Graft Robotics Workbench assistant helping an operator inspect and plan safe robot actions.",
    `Active cell: ${state.cellName || "robot-cell"} (${state.preset || "so-arm101"}), trust=${state.trust?.level || "L0_OBSERVE"}, armed=${Boolean(state.armed)}, swHold=${Boolean(state.estop?.softwareHold)}.`,
    "Chat is information only: never claim motors moved from chat, never claim software provides PL/SIL credit (0 PL/SIL), and always remind operators that a physical ISO 13850 E-stop is required for powered motion.",
    "Be concise and actionable (2-6 short lines).",
  ].join(" ");

  const geminiKey = process.env.GEMINI_API_KEY || process.env.GOOGLE_API_KEY;
  if (geminiKey) {
    try {
      const model = process.env.GRAFT_GEMINI_MODEL || "gemini-2.5-flash";
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(geminiKey)}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: systemPrompt }] },
            contents: [{ role: "user", parts: [{ text: multiTurnPrompt }] }],
          }),
          signal: AbortSignal.timeout(18000),
        },
      );
      if (res.ok) {
        const data = await res.json();
        const reply = data?.candidates?.[0]?.content?.parts?.map((p) => p?.text || "").join("").trim();
        if (reply) {
          const saved = appendChatMessage(workspaceDir, { role: "assistant", text: reply });
          return { ok: true, dispatched: true, async: false, backend: `gemini:${model}`, message: saved.message };
        }
      }
    } catch {
      // fall through
    }
  }

  const anthropicKey = process.env.ANTHROPIC_API_KEY;
  if (anthropicKey) {
    try {
      const model = process.env.GRAFT_ANTHROPIC_MODEL || "claude-sonnet-4-20250514";
      const res = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-api-key": anthropicKey,
          "anthropic-version": "2023-06-01",
        },
        body: JSON.stringify({
          model,
          max_tokens: 600,
          system: systemPrompt,
          messages: [{ role: "user", content: multiTurnPrompt }],
        }),
        signal: AbortSignal.timeout(18000),
      });
      if (res.ok) {
        const data = await res.json();
        const reply = Array.isArray(data?.content)
          ? data.content.map((c) => (c?.type === "text" ? c.text : "")).join("").trim()
          : "";
        if (reply) {
          const saved = appendChatMessage(workspaceDir, { role: "assistant", text: reply });
          return { ok: true, dispatched: true, async: false, backend: `anthropic:${model}`, message: saved.message };
        }
      }
    } catch {
      // fall through
    }
  }

  const openaiKey = process.env.OPENAI_API_KEY;
  if (openaiKey) {
    try {
      const model = process.env.GRAFT_OPENAI_MODEL || "gpt-4o-mini";
      const res = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${openaiKey}`,
        },
        body: JSON.stringify({
          model,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: multiTurnPrompt },
          ],
        }),
        signal: AbortSignal.timeout(18000),
      });
      if (res.ok) {
        const data = await res.json();
        const reply = data?.choices?.[0]?.message?.content?.trim();
        if (reply) {
          const saved = appendChatMessage(workspaceDir, { role: "assistant", text: reply });
          return { ok: true, dispatched: true, async: false, backend: `openai:${model}`, message: saved.message };
        }
      }
    } catch {
      // fall through
    }
  }

  // Local Ollama check (fast 1.2s probe; never blocks if offline)
  const ollamaBase = (process.env.OLLAMA_HOST || "http://127.0.0.1:11434").replace(/\/+$/, "");
  try {
    const tagsRes = await fetch(`${ollamaBase}/api/tags`, { signal: AbortSignal.timeout(800) });
    if (tagsRes.ok) {
      const tags = await tagsRes.json();
      const firstModel = process.env.GRAFT_OLLAMA_MODEL || tags?.models?.[0]?.name;
      if (firstModel) {
        const genRes = await fetch(`${ollamaBase}/api/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: firstModel,
            stream: false,
            messages: [
              { role: "system", content: systemPrompt },
              { role: "user", content: multiTurnPrompt },
            ],
          }),
          signal: AbortSignal.timeout(25000),
        });
        if (genRes.ok) {
          const gen = await genRes.json();
          const reply = gen?.message?.content?.trim();
          if (reply) {
            const saved = appendChatMessage(workspaceDir, { role: "assistant", text: reply });
            return { ok: true, dispatched: true, async: false, backend: `ollama:${firstModel}`, message: saved.message };
          }
        }
      }
    }
  } catch {
    // ollama not running
  }

  // Tier 3: Live robot-gate bridge (:8785) /v1/chat/command local planner fallback
  const cellUrl = (state.cellUrl || process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785").replace(/\/+$/, "");
  try {
    const res = await fetch(`${cellUrl}/v1/chat/command`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        message: cleanText,
        provider: "auto",
        execute_if_approved: false,
        confirm_hardware_estop: false,
      }),
      signal: AbortSignal.timeout(4000),
    });
    if (res.ok) {
      const data = await res.json();
      const baseReply = String(data?.assistant_reply || data?.reason || "").trim();
      const verdict = data?.gate_verdict ? ` [Gate: ${data.gate_verdict}]` : "";
      const backend = data?.llm_backend || "bridge_planner";
      const note = backend === "deterministic_local_parser"
        ? "\n(Answered by local :8785 rule planner because this sidebar tab has no Antigravity conversation attached. For full LLM reasoning with camera/marks, open Workbench inside '+ New Conversation' via 'open workbench'.)"
        : "";
      if (baseReply) {
        const saved = appendChatMessage(workspaceDir, {
          role: "assistant",
          text: `${baseReply}${verdict}${note}`,
        });
        return {
          ok: true,
          dispatched: true,
          async: false,
          backend,
          message: saved.message,
        };
      }
    }
  } catch {
    // bridge offline
  }

  return {
    ok: false,
    dispatched: false,
    async: false,
    backend: "none",
    error: "No attached Antigravity conversation, configured LLM API, or reachable :8785 chat planner.",
  };
}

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

/* ---------- OAK-D Lite depth for scene marks (passive stereo, information only) ---------- */

const DEPTH_NOTICE =
  "Depth numbers are passive-stereo estimates from the OAK-D Lite, information only. They never become gate bounds or keep-out zones.";

function depthClientFromEnv() {
  return createDepthClient({ depthUrl: process.env.GRAFT_DEPTH_URL || DEFAULT_DEPTH_URL });
}

function sanitizeSnapshotId(v) {
  return typeof v === "string" && /^[A-Za-z0-9_-]{1,40}$/.test(v) ? v : null;
}

function round3(n) {
  return Number.isFinite(Number(n)) ? Math.round(Number(n) * 1000) / 1000 : null;
}

/**
 * Measure a normalized mark against the depth that belongs to the marked frame.
 * frame = { source, snapshot, file } (the saved frame, or the one being saved).
 * Returns undefined when depth does not apply (the marks sit on a USB webcam frame),
 * otherwise a depth record; median_m is null with a reason when it cannot be measured.
 */
async function measureMarkDepth(mark, frame) {
  const hasFrame = Boolean(frame && frame.file);
  const isOak = Boolean(frame && frame.source === "oakd-lite");
  if (hasFrame && !isOak) return undefined;
  const client = depthClientFromEnv();
  const now = new Date().toISOString();
  const snapshot = isOak ? sanitizeSnapshotId(frame.snapshot) : null;
  if (!snapshot) {
    if (isOak) {
      return { median_m: null, reason: "the saved OAK-D frame has no depth snapshot id", measured_at: now, source: "oakd-lite" };
    }
    // No saved frame yet: measure the live depth frame, if the sidecar is up.
    const h = await client.health();
    if (!h.ok) return undefined;
  }
  const body = { kind: mark.kind, x: mark.x, y: mark.y };
  if (mark.kind === "box") {
    body.w = mark.w;
    body.h = mark.h;
  }
  if (snapshot) body.snapshot = snapshot;
  const res = await client.measure(body);
  if (!res.ok) {
    const reason = res.status === 404
      ? `the depth snapshot for this frame is gone (${res.error}); unfreeze, freeze and mark again`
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
  let out = ` | depth ~${d.median_m} m (${d.valid_pct}% valid`;
  if (Array.isArray(d.spread_m)) out += `, p10-p90 ${d.spread_m[0]}-${d.spread_m[1]} m`;
  out += ")";
  if (Array.isArray(d.size_m)) out += `, size ~${Math.round(d.size_m[0] * 100)} x ${Math.round(d.size_m[1] * 100)} cm`;
  if (Array.isArray(d.center_cam_m)) out += `, centre in camera frame [${d.center_cam_m.join(", ")}] m (x right, y down, z forward)`;
  if (d.basis === "live frame") out += ", measured on the live depth frame";
  return out;
}

function readSceneMarks(workspaceDir) {
  const p = scenePaths(workspaceDir);
  let doc = null;
  try {
    doc = JSON.parse(fs.readFileSync(p.marks, "utf8"));
  } catch {
    doc = null;
  }
  const base = { schema: SCENE_MARKS_SCHEMA, revision: 0, updatedAt: null, frame: null, marks: [] };
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return base;
  return {
    ...base,
    ...doc,
    marks: Array.isArray(doc.marks) ? doc.marks : [],
  };
}

/** Write the marks doc. `bump` advances `revision` (marks changed); frame-only writes keep it. */
function writeSceneMarks(workspaceDir, doc, { bump = false } = {}) {
  const p = scenePaths(workspaceDir);
  const prevRev = Number.isFinite(Number(doc.revision)) ? Number(doc.revision) : 0;
  const next = {
    ...doc,
    schema: SCENE_MARKS_SCHEMA,
    revision: bump ? prevRev + 1 : prevRev,
    updatedAt: new Date().toISOString(),
  };
  const tmp = `${p.marks}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, p.marks);
  return next;
}

function round4(n) {
  return Math.round(Number(n) * 10000) / 10000;
}

/** Validate a mark. Coordinates are normalized 0..1 image coordinates (x right, y down). */
function normalizeSceneMark(input, source) {
  const m = input && typeof input === "object" ? input : {};
  const label = String(m.label ?? "").trim().slice(0, 80);
  if (!label) return { error: "label is required" };
  const roleRaw = String(m.role ?? "unknown").trim().toLowerCase().replace(/[_\s]+/g, "-");
  const role = roleRaw === "keepout" ? "keep-out" : roleRaw === "ask" || roleRaw === "unknown/ask" ? "unknown" : roleRaw;
  if (!SCENE_MARK_ROLES.includes(role)) {
    return { error: `role must be one of: ${SCENE_MARK_ROLES.join(", ")}` };
  }
  const kind = String(m.kind ?? (m.w !== undefined || m.h !== undefined ? "box" : "point")).trim().toLowerCase();
  if (kind !== "box" && kind !== "point") return { error: "kind must be 'box' or 'point'" };
  const inUnit = (v) => Number.isFinite(Number(v)) && Number(v) >= 0 && Number(v) <= 1;
  if (!inUnit(m.x) || !inUnit(m.y)) return { error: "x and y must be numbers in 0..1 (normalized image coordinates)" };
  const out = { label, role, kind, x: round4(m.x), y: round4(m.y) };
  if (kind === "box") {
    if (!inUnit(m.w) || !inUnit(m.h) || Number(m.w) <= 0 || Number(m.h) <= 0) {
      return { error: "a box needs w and h in (0..1]" };
    }
    if (Number(m.x) + Number(m.w) > 1.0001 || Number(m.y) + Number(m.h) > 1.0001) {
      return { error: "box must stay inside the image: x + w <= 1 and y + h <= 1" };
    }
    out.w = round4(m.w);
    out.h = round4(m.h);
  }
  const note = String(m.note ?? "").trim().slice(0, 400);
  if (note) out.note = note;
  out.source = source === "model" ? "model" : "operator";
  return { mark: out };
}

function sameMarkGeometry(a, b) {
  return Boolean(a && b) && a.kind === b.kind && a.x === b.x && a.y === b.y && (a.w ?? null) === (b.w ?? null) && (a.h ?? null) === (b.h ?? null);
}

/** extra.depth: a depth record from measureMarkDepth, or undefined when depth does not apply. */
function upsertSceneMark(workspaceDir, input, source, extra = {}) {
  const res = normalizeSceneMark(input, source);
  if (res.error) return { ok: false, error: res.error };
  const doc = readSceneMarks(workspaceDir);
  const now = new Date().toISOString();
  const wantId = typeof input?.id === "string" && input.id.trim() ? input.id.trim() : null;
  let idx = wantId ? doc.marks.findIndex((m) => m.id === wantId) : -1;
  if (wantId && idx < 0) return { ok: false, error: `no mark with id '${wantId}'` };
  if (idx < 0 && source === "model") {
    // The model updating its own mark by label keeps the list tidy.
    idx = doc.marks.findIndex((m) => m.source === "model" && String(m.label).toLowerCase() === res.mark.label.toLowerCase());
  }
  let mark;
  if (idx >= 0) {
    const prev = doc.marks[idx];
    mark = { ...res.mark, id: prev.id, source: prev.source || res.mark.source, createdAt: prev.createdAt || now, updatedAt: now, lastEditedBy: source };
    if (res.mark.kind === "point") {
      delete mark.w;
      delete mark.h;
    }
    // An update that leaves the note out keeps the earlier note.
    if (input?.note === undefined && prev.note && !mark.note) mark.note = prev.note;
    const measured = extra.depth && extra.depth.median_m !== null && extra.depth.median_m !== undefined;
    if (measured || (extra.depth && !(sameMarkGeometry(prev, mark) && prev.depth?.median_m))) {
      mark.depth = extra.depth;
    } else if (sameMarkGeometry(prev, mark) && prev.depth) {
      mark.depth = prev.depth; // same box, measurement unavailable now: keep the earlier one
    }
    doc.marks[idx] = mark;
  } else {
    if (doc.marks.length >= SCENE_MARKS_MAX) return { ok: false, error: `at most ${SCENE_MARKS_MAX} marks; delete some first` };
    mark = { ...res.mark, id: `m-${sha256Hex(`${now}:${Math.random()}:${res.mark.label}`).slice(0, 8)}`, createdAt: now, updatedAt: now };
    if (extra.depth) mark.depth = extra.depth;
    doc.marks.push(mark);
  }
  const saved = writeSceneMarks(workspaceDir, doc, { bump: true });
  return { ok: true, mark, doc: saved };
}

function decodeJpegDataUri(dataUri) {
  if (typeof dataUri !== "string") return null;
  const m = dataUri.match(/^data:image\/jpeg;base64,([A-Za-z0-9+/=\s]+)$/);
  if (!m) return null;
  const buf = Buffer.from(m[1], "base64");
  if (buf.length < 4 || buf.length > SCENE_IMAGE_MAX_BYTES) return null;
  if (buf[0] !== 0xff || buf[1] !== 0xd8) return null; // JPEG SOI marker
  return buf;
}

function writeSceneImages(workspaceDir, args) {
  const p = scenePaths(workspaceDir);
  const written = {};
  if (args.frameDataUri !== undefined) {
    const buf = decodeJpegDataUri(args.frameDataUri);
    if (!buf) return { ok: false, error: "frameDataUri must be a base64 JPEG data URI (data:image/jpeg;base64,...) under 6 MB" };
    fs.writeFileSync(p.frame, buf, { mode: 0o600 });
    written.frame = buf.length;
  }
  if (args.markedDataUri !== undefined) {
    const buf = decodeJpegDataUri(args.markedDataUri);
    if (!buf) return { ok: false, error: "markedDataUri must be a base64 JPEG data URI (data:image/jpeg;base64,...) under 6 MB" };
    fs.writeFileSync(p.marked, buf, { mode: 0o600 });
    written.marked = buf.length;
  }
  return { ok: true, written };
}

function formatSceneMarksText(doc) {
  const lines = [];
  if (!doc.marks.length) {
    lines.push("No scene marks yet. The operator can mark objects on the Workbench camera card (Cell tab), or you can add one with annotate_scene.");
  } else {
    lines.push(`${doc.marks.length} scene mark(s) on the camera image (normalized 0..1 coordinates, x right, y down):`);
    for (const m of doc.marks) {
      const geom = m.kind === "box" ? `box x=${m.x} y=${m.y} w=${m.w} h=${m.h}` : `point x=${m.x} y=${m.y}`;
      lines.push(`- [${m.id}] "${m.label}" role=${m.role} ${geom} by ${m.source}${m.note ? ` note: ${m.note}` : ""}${formatMarkDepth(m.depth)}`);
    }
  }
  if (doc.frame) {
    const src = doc.frame.source === "oakd-lite" ? "OAK-D Lite colour" : doc.frame.source === "usb-webcam" ? "USB webcam" : null;
    lines.push(`Frame: captured ${doc.frame.capturedAt || "unknown time"} from ${doc.frame.device || "unknown camera"}${src ? ` (${src})` : ""}.`);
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
  return {
    charter: pick("charter"),
    bounds: pick("workspace"),
    keep_out: pick("keepout"),
    vel_force: pick("limits"),
    trust: pick("trust"),
  };
}

function clampPct(value, fallback = 50) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(Math.max(0, Math.min(100, n)) * 10) / 10;
}

function readGatewayBearerToken(workspaceDir) {
  const envToken = process.env.GRAFT_GATEWAY_TOKEN || process.env.ROBOT_MD_GATEWAY_TOKEN;
  if (envToken && envToken.trim()) return envToken.trim();
  try {
    const bearersPath = path.join(path.resolve(workspaceDir), "gateway", "bearers.yaml");
    const raw = fs.readFileSync(bearersPath, "utf8");
    const m = /^\s*token:\s*["']?([^"'\n#]+)["']?/m.exec(raw);
    return m ? m[1].trim() : null;
  } catch {
    return null;
  }
}

function isBridgeBoundToWorkspace(workspaceDir, stateLike) {
  if (!stateLike?.bridge?.reachable) return false;
  const liveDir = stateLike.liveCellDir || stateLike.bridge?.liveCellDir || null;
  if (!liveDir || typeof liveDir !== "string" || !liveDir.trim()) {
    return true;
  }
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
        loadPct: Number((Math.abs(loadRatio) * 100).toFixed(1)),
        online: Boolean(lj.online),
        model: "STS3215",
      };
    });
  }

  return base.map((j, idx) => {
    const id = j.servoId ?? j.id ?? idx + 1;
    const nameKey = String(j.name || "").toLowerCase();
    const lj = hasLive ? (liveById.get(Number(id)) || liveByName.get(nameKey)) : null;

    if (lj) {
      const deg = Number.isFinite(lj.deg) ? Number(lj.deg) : Number(j.deg ?? 0);
      const loadRatio = Number.isFinite(lj.loadRatio)
        ? Number(lj.loadRatio)
        : Number(((j.loadPct ?? 0) / 100).toFixed(3));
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
        loadPct: Number((Math.abs(loadRatio) * 100).toFixed(1)),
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

    const loadRatio = Number.isFinite(Number(j.loadRatio))
      ? Number(j.loadRatio)
      : Number(((Number(j.loadPct ?? 0)) / 100).toFixed(3));

    return {
      ...j,
      id,
      deg: Number(deg.toFixed(2)),
      rad: Number(((deg * Math.PI) / 180).toFixed(4)),
      loadRatio,
      online: Boolean(j.online ?? false),
    };
  });
}

function scanLocalDevDevices() {
  const serialSet = new Set();
  const cameraSet = new Set();
  try {
    for (const entry of fs.readdirSync("/dev/serial/by-id")) {
      serialSet.add(path.posix.join("/dev/serial/by-id", entry));
    }
  } catch {
    // ignore missing /dev/serial/by-id
  }
  try {
    for (const entry of fs.readdirSync("/dev")) {
      if (/^tty(?:ACM|USB)\d+$/.test(entry)) {
        serialSet.add(path.posix.join("/dev", entry));
      } else if (/^video\d+$/.test(entry)) {
        cameraSet.add(path.posix.join("/dev", entry));
      }
    }
  } catch {
    // ignore non-Linux or restricted /dev
  }
  return {
    serialPorts: Array.from(serialSet).sort(),
    cameras: Array.from(cameraSet).sort(),
  };
}

function readGateEmbodiment(dirPath) {
  try {
    const gatePath = path.join(dirPath, "gate.yaml");
    if (!fs.existsSync(gatePath)) return null;
    const raw = fs.readFileSync(gatePath, "utf8");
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

function canAutoBindToLiveCell(effectiveDir, baseState, liveCellDir, allowAutoBind, { forceOnLiveCheck = false } = {}) {
  if (!liveCellDir) return false;
  if (path.resolve(liveCellDir) === path.resolve(effectiveDir)) return false;
  if (baseState?.initialized) return false;
  if (hasCellCharterOnDisk(effectiveDir) || fs.existsSync(path.join(effectiveDir, "gate.yaml"))) {
    return false;
  }
  // Never hijack isolated temp directories used by QA / automated tests unless explicitly running a live check
  if (isTempTestDir(effectiveDir) && !forceOnLiveCheck) {
    return false;
  }
  return Boolean(allowAutoBind || forceOnLiveCheck);
}

function resolveLiveCellDir(probeResult) {
  if (!probeResult?.bridgeReachable) return null;

  const reported = probeResult.activeCellDir;
  if (typeof reported === "string" && reported.trim()) {
    const abs = path.resolve(reported.trim());
    if (hasCellCharterOnDisk(abs)) return abs;
  }

  const liveEmb =
    typeof probeResult.activeEmbodiment === "string"
      ? probeResult.activeEmbodiment.trim().toLowerCase()
      : "";
  if (!liveEmb) return null;

  const candidates = [];
  if (process.env.GRAFT_LIVE_CELL_DIR) candidates.push(process.env.GRAFT_LIVE_CELL_DIR);
  candidates.push(path.join(os.homedir(), "bob"));
  candidates.push(path.join(os.homedir(), "robot"));
  candidates.push(path.join(os.homedir(), "cell"));

  const seen = new Set();
  for (const cand of candidates) {
    if (!cand) continue;
    const abs = path.resolve(cand);
    if (seen.has(abs)) continue;
    seen.add(abs);
    if (!hasCellCharterOnDisk(abs)) continue;
    const gateEmb = readGateEmbodiment(abs);
    if (gateEmb && gateEmb.toLowerCase() === liveEmb) {
      return abs;
    }
  }
  return null;
}

async function resolveRobotGateBin() {
  const fromPath = await cmdExistsLocal("robot-gate");
  if (fromPath) return fromPath;
  const localBin = path.join(os.homedir(), ".local", "bin", "robot-gate");
  if (fs.existsSync(localBin)) return localBin;
  return null;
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

  // Strictly read-only L0_OBSERVE commands via execFile (no shell, never energizes motors).
  // Capture a baseline hardware_profile.json automatically only if one does not exist yet, or when
  // the operator explicitly requests rebaseline=true after visually confirming the arm's current pose.
  const hwProfilePath = path.join(absDir, "hardware_profile.json");
  const hadBaseline = fs.existsSync(hwProfilePath);
  let snapshotOut = "";
  let snapshotOk = hadBaseline;
  let snapshotRan = false;
  if (!hadBaseline || rebaseline === true) {
    snapshotRan = true;
    try {
      const res = await execFileAsync(rgBin, ["snapshot", "--dir", absDir, "--live"], {
        timeout: 20000,
        maxBuffer: 1024 * 1024,
      });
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
    const res = await execFileAsync(rgBin, ["check", "--dir", absDir, "--live"], {
      timeout: 25000,
      maxBuffer: 1024 * 1024,
    });
    checkOk = true;
    checkOut = [res.stdout, res.stderr].filter(Boolean).join("\n").trim();
  } catch (err) {
    checkOk = false;
    checkExitCode = typeof err?.code === "number" ? err.code : 1;
    checkOut = [err?.stdout, err?.stderr, err?.message].filter(Boolean).join("\n").trim();
  }

  const receiptSummary = readGateReceiptSummary(absDir);
  const outputLines = [];
  if (snapshotRan) {
    outputLines.push(`$ robot-gate snapshot --dir ${absDir} --live (${snapshotOk ? "OK" : "ERROR"})`);
    outputLines.push(snapshotOut || "(no output)");
    outputLines.push("");
  }
  outputLines.push(`$ robot-gate check --dir ${absDir} --live (${checkOk ? "PASS" : `EXIT ${checkExitCode}`})`);
  outputLines.push(checkOut || "(no output)");
  const output = outputLines.join("\n");
  const passed = Boolean(checkOk && receiptSummary.passed && !receiptSummary.expired);
  const errorMsg = passed
    ? null
    : (checkOut || snapshotOut || `Live hardware check exited with code ${checkExitCode}`).trim();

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
    error: errorMsg,
    output,
    tsUtc,
  };
}

function enrichCellState(
  workspaceDir,
  baseState,
  {
    probeResult = null,
    liveServos = null,
    localDev = null,
    liveCellDir = undefined,
    autoBoundLiveCell = false,
  } = {},
) {
  const runtime = readRuntimeState(workspaceDir, STATE_DIR);
  const bridgeReachable = probeResult
    ? Boolean(probeResult.bridgeReachable)
    : Boolean(runtime.bridge?.reachable ?? baseState.hardware?.bridgeReachable);
  const gatewayReachable = probeResult
    ? Boolean(probeResult.gatewayReachable)
    : Boolean(runtime.bridge?.gatewayReachable ?? baseState.hardware?.gatewayReachable);

  const resolvedLiveCellDir =
    liveCellDir !== undefined
      ? liveCellDir
      : (probeResult ? resolveLiveCellDir(probeResult) : (runtime.bridge?.liveCellDir ?? null));
  // Only bind live bridge mode, arming, gripper, and joint telemetry when the local bridge
  // serves this exact workspace (or does not report a different liveCellDir). Otherwise
  // another robot on :8785 (e.g. Bob SO-ARM101) would contaminate a simulated MicroDuck cell.
  const bridgeMatchesWorkspace =
    !resolvedLiveCellDir ||
    path.resolve(resolvedLiveCellDir) === path.resolve(workspaceDir);
  const activeBridgeForCell = bridgeReachable && bridgeMatchesWorkspace;

  const mode = activeBridgeForCell ? "live_bridge" : "sim";

  let armed = Boolean(runtime.armed ?? false);
  if (activeBridgeForCell && probeResult?.bridgeReachable) {
    if (typeof probeResult.bobStatus?.armed === "boolean") {
      armed = probeResult.bobStatus.armed;
    } else if (typeof probeResult.health?.armed === "boolean") {
      armed = probeResult.health.armed;
    } else if (typeof probeResult.health?.mode === "string") {
      armed = probeResult.health.mode.trim().toLowerCase() === "armed";
    }
  } else if (!bridgeMatchesWorkspace) {
    armed = false;
  }
  if (baseState.estop?.softwareHold) {
    armed = false;
  }

  let gripperPct = Number.isFinite(Number(runtime.gripperPct))
    ? clampPct(runtime.gripperPct, 50)
    : 50;
  if (
    activeBridgeForCell &&
    probeResult?.bridgeReachable &&
    Number.isFinite(Number(probeResult.bobStatus?.gripper_pct))
  ) {
    gripperPct = clampPct(probeResult.bobStatus.gripper_pct, gripperPct);
  }

  const gatewayHints = readGatewayConfigHints(workspaceDir);
  const gatewayAttestationKid =
    probeResult?.gatewayAttestationKid ??
    runtime.bridge?.gatewayAttestationKid ??
    gatewayHints.attestationKid ??
    null;
  const gatewayBearerTier =
    probeResult?.gatewayBearerTier ??
    runtime.bridge?.gatewayBearerTier ??
    null;
  const spocStatus =
    probeResult?.spocStatus ??
    runtime.bridge?.spocStatus ??
    gatewayHints.spocStatus ??
    null;
  const gatewayEndpoint =
    probeResult?.gatewayEndpoint ??
    runtime.bridge?.gatewayEndpoint ??
    null;
  const gatewayService =
    probeResult?.gatewayService ??
    runtime.bridge?.gatewayService ??
    null;
  const gatewayVersion =
    probeResult?.gatewayVersion ??
    runtime.bridge?.gatewayVersion ??
    null;
  const activeEmbodiment =
    probeResult?.activeEmbodiment ??
    runtime.bridge?.activeEmbodiment ??
    null;

  const bridge = {
    cellUrl: baseState.cellUrl,
    gatewayUrl: baseState.gatewayUrl,
    reachable: bridgeReachable,
    matchesWorkspace: bridgeMatchesWorkspace,
    latencyMs: probeResult ? probeResult.bridgeLatencyMs : (runtime.bridge?.latencyMs ?? null),
    version:
      probeResult?.health?.version ??
      probeResult?.health?.robot_gate_version ??
      runtime.bridge?.version ??
      null,
    gatewayReachable,
    gatewayLatencyMs: probeResult ? probeResult.gatewayLatencyMs : (runtime.bridge?.gatewayLatencyMs ?? null),
    gatewayEndpoint,
    gatewayService,
    gatewayVersion,
    gatewayAttestationKid,
    gatewayBearerTier,
    spocStatus,
    activeEmbodiment,
    liveCellDir: resolvedLiveCellDir,
    cameraConnected: Boolean(
      probeResult
        ? (probeResult.cameraStatus?.connected ?? probeResult.health?.camera_connected ?? false)
        : (runtime.bridge?.cameraConnected ?? false),
    ),
    cameraDevice:
      probeResult?.cameraStatus?.device ??
      probeResult?.cameraStatus?.video_device ??
      probeResult?.health?.camera_device ??
      runtime.bridge?.cameraDevice ??
      null,
  };

  const gatewayInfo = {
    url: baseState.gatewayUrl,
    reachable: gatewayReachable,
    optIn: true,
    passive: true,
    status: gatewayReachable ? "active" : "opt_in_offline",
    latencyMs: bridge.gatewayLatencyMs,
    endpoint: gatewayEndpoint,
    service: gatewayService,
    version: gatewayVersion,
    attestationKid: gatewayAttestationKid,
    bearerTier: gatewayBearerTier,
    spocStatus,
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

  const serialPorts = localDev
    ? localDev.serialPorts
    : Array.isArray(baseState.hardware?.serialPorts)
      ? baseState.hardware.serialPorts
      : [];
  const cameras = localDev
    ? localDev.cameras
    : Array.isArray(baseState.hardware?.cameras)
      ? baseState.hardware.cameras
      : [];

  return {
    ...baseState,
    mode,
    armed,
    gripperPct,
    namedPoses: BOB_NAMED_POSES,
    bridge,
    gatewayInfo,
    ossStack,
    workbenchContext,
    cameraCalibration,
    gateReceiptStages,
    liveCellDir: resolvedLiveCellDir,
    autoBoundLiveCell: Boolean(autoBoundLiveCell),
    hardware: {
      ...baseState.hardware,
      serialPorts,
      cameras,
      bridgeReachable,
      gatewayReachable,
    },
    joints,
  };
}

async function loadEnrichedCellState(
  workspaceDir,
  { probeLive = false, readServos = false, allowAutoBind = false } = {},
) {
  let effectiveDir = workspaceDir;
  let baseState = loadCellState(effectiveDir, STATE_DIR);
  const localDev = scanLocalDevDevices();
  if (!probeLive) {
    return enrichCellState(effectiveDir, baseState, { localDev });
  }

  let bridge = createBridgeForState(effectiveDir, baseState);
  const probeResult = await bridge.probe();
  const liveCellDir = resolveLiveCellDir(probeResult);

  let autoBoundLiveCell = false;
  if (
    canAutoBindToLiveCell(effectiveDir, baseState, liveCellDir, allowAutoBind)
  ) {
    effectiveDir = setActiveWorkspaceDir(liveCellDir);
    baseState = loadCellState(effectiveDir, STATE_DIR);
    bridge = createBridgeForState(effectiveDir, baseState);
    autoBoundLiveCell = true;
  }

  const bridgeMatchesEffectiveDir =
    !liveCellDir || path.resolve(liveCellDir) === path.resolve(effectiveDir);

  let liveServos = null;
  if (probeResult.bridgeReachable && bridgeMatchesEffectiveDir && readServos) {
    liveServos = await bridge.readLiveServos();
  }

  const rt = readRuntimeState(effectiveDir, STATE_DIR);
  const nextBridge = {
    cellUrl: baseState.cellUrl,
    gatewayUrl: baseState.gatewayUrl,
    reachable: probeResult.bridgeReachable,
    latencyMs: probeResult.bridgeLatencyMs,
    version:
      probeResult.health?.version ??
      probeResult.health?.robot_gate_version ??
      null,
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
    cameraConnected: Boolean(
      probeResult.cameraStatus?.connected ?? probeResult.health?.camera_connected ?? false,
    ),
    cameraDevice:
      probeResult.cameraStatus?.device ??
      probeResult.cameraStatus?.video_device ??
      probeResult.health?.camera_device ??
      null,
  };

  const patch = {
    bridge: nextBridge,
    hardware: {
      ...(rt.hardware || baseState.hardware),
      serialPorts: localDev.serialPorts,
      cameras: localDev.cameras,
      bridgeReachable: probeResult.bridgeReachable,
      gatewayReachable: probeResult.gatewayReachable,
      probedAt: probeResult.probedAt,
    },
  };

  if (
    bridgeMatchesEffectiveDir &&
    liveServos?.ok &&
    Array.isArray(liveServos.joints) &&
    liveServos.joints.length > 0
  ) {
    patch.liveJoints = liveServos.joints;
  } else if (!probeResult.bridgeReachable || !bridgeMatchesEffectiveDir) {
    patch.liveJoints = null;
  }

  if (bridgeMatchesEffectiveDir && probeResult.bridgeReachable) {
    if (typeof probeResult.bobStatus?.armed === "boolean") {
      patch.armed = baseState.estop?.softwareHold ? false : probeResult.bobStatus.armed;
    } else if (typeof probeResult.health?.armed === "boolean") {
      patch.armed = baseState.estop?.softwareHold ? false : probeResult.health.armed;
    } else if (typeof probeResult.health?.mode === "string") {
      patch.armed = baseState.estop?.softwareHold
        ? false
        : probeResult.health.mode.trim().toLowerCase() === "armed";
    }
    if (Number.isFinite(Number(probeResult.bobStatus?.gripper_pct))) {
      patch.gripperPct = clampPct(probeResult.bobStatus.gripper_pct, rt.gripperPct ?? 50);
    }
  }

  patchRuntimeState(effectiveDir, STATE_DIR, patch);
  return enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR), {
    probeResult,
    liveServos,
    localDev,
    liveCellDir,
    autoBoundLiveCell,
  });
}

function formatTrustBrief(trust) {
  const level = trust?.level || "L0_OBSERVE";
  const descriptions = {
    L0_OBSERVE: "Read-only Observe, motors locked",
    L1_ATOMIC: "Single-move confirm, 30% speed / 50% force",
    L2_SUPERVISED: "Supervised sequence, 60% speed / 75% force",
    L3_FROZEN: "Frozen skills only, 100% within signed limits",
  };
  return `${level} · ${descriptions[level] || "Read-only Observe"}`;
}

function formatStateSummary(state, { compact = false } = {}) {
  const ws = state.envelope.workspace;
  const koNames = state.envelope.keepOuts.map((k) => k.id).join(", ") || "none";
  const tcp = state.tcp_m.map((v) => `${(v * 1000).toFixed(1)}mm`).join(", ");
  const modeLabel = state.mode === "live_bridge"
    ? `Live bridge (${state.armed ? "ARMED" : "disarmed"})`
    : "Simulation";
  const serialCount = state.hardware?.serialPorts?.length || 0;
  const camCount = state.hardware?.cameras?.length || 0;
  const holdSummary = state.estop.softwareHold
    ? `Software HOLD latched (${state.estop.holdReason || "operator"})`
    : "Software HOLD clear";

  if (compact) {
    return [
      `Cell: ${state.cellName} (${state.preset}, ${state.initialized ? "signed on disk" : "demo preview"}) · ${modeLabel}`,
      `Trust: ${formatTrustBrief(state.trust)} · ${holdSummary}`,
      `TCP: [${tcp}] · Keep-outs: ${koNames} · Local devices: ${serialCount} serial, ${camCount} camera`,
      `Safety note: software checks give 0 PL/SIL credit; keep a physical ISO 13850 E-stop within reach.`,
    ].join("\n");
  }

  const bridgeSummary = state.bridge?.reachable
    ? `LIVE (${state.bridge.latencyMs ?? "?"}ms${state.bridge.version ? `, v${state.bridge.version}` : ""})`
    : "offline";
  const gwParts = [
    state.bridge?.gatewayReachable
      ? `LIVE (${state.bridge.gatewayLatencyMs ?? "?"}ms)`
      : "offline",
  ];
  if (state.gatewayInfo?.attestationKid) gwParts.push(`kid=${state.gatewayInfo.attestationKid}`);
  if (state.gatewayInfo?.bearerTier) gwParts.push(`tier=${state.gatewayInfo.bearerTier}`);
  if (state.gatewayInfo?.spocStatus) gwParts.push(`SPOC=${state.gatewayInfo.spocStatus}`);
  const gatewaySummary = gwParts.join(", ");

  const wpCount = Array.isArray(state.workbenchContext?.teachWaypoints)
    ? state.workbenchContext.teachWaypoints.length
    : 0;
  const posed = state.workbenchContext?.posedJoints;
  const posedKeys = posed && typeof posed === "object" && !Array.isArray(posed) ? Object.keys(posed) : [];
  const camCalSummary = state.cameraCalibration?.calibrated
    ? "calibrated (4-corner)"
    : state.cameraCalibration
      ? "saved"
      : "uncalibrated";
  const hwDriftStatus = state.gateReceiptStages?.hardware_drift || "NOT_MEASURED";
  const gwCtxSummary = [
    state.gatewayInfo?.attestationKid ? `kid=${state.gatewayInfo.attestationKid}` : null,
    state.gatewayInfo?.spocStatus ? `SPOC=${state.gatewayInfo.spocStatus}` : null,
  ].filter(Boolean).join(" ") || (state.bridge?.gatewayReachable ? "live" : "offline");
  const workbenchContextLine =
    `Workbench Context: teach=${wpCount} waypoint${wpCount === 1 ? "" : "s"} · ` +
    `posedJoints=${posedKeys.length > 0 ? `modified (${posedKeys.length})` : "live/home"} · ` +
    `camCal=${camCalSummary} · Stage 2 hardware_drift=${hwDriftStatus} · gateway=${gwCtxSummary}` +
    (state.autoBoundLiveCell
      ? ` · autoBound=${state.workspaceDir}`
      : state.liveCellDir && state.liveCellDir !== state.workspaceDir
        ? ` · liveCellDir=${state.liveCellDir}`
        : "");

  const serialSummary = serialCount > 0 ? state.hardware.serialPorts.join(", ") : "none";
  const camSummary = camCount > 0 ? state.hardware.cameras.join(", ") : "none";
  return [
    `Cell: ${state.cellName} (${state.preset}, ${state.initialized ? "signed on disk" : "zero-hardware demo"}) · ${modeLabel} · ${state.workspaceDir}`,
    `Trust: ${formatTrustBrief(state.trust)} · ${holdSummary} · Gripper: ${state.gripperPct ?? 50}%`,
    `Bridge (:8785): ${bridgeSummary} · Gateway (:8080): ${gatewaySummary} · Local /dev: serial=[${serialSummary}], cameras=[${camSummary}]`,
    `Charter: ${state.charter.signed ? `Ed25519 verified (kid=${state.charter.kid})` : state.initialized ? "UNSIGNED / TAMPERED" : "preview (not yet scaffolded)"} · Audit chain: ${state.auditChainValid ? "VALID" : "BROKEN"} · Receipts: ${state.receipts.length}`,
    workbenchContextLine,
    `TCP: [${tcp}] · Workspace: [${ws.min_m.join(", ")}]..[${ws.max_m.join(", ")}] m · Keep-outs: ${koNames} · Limits: <= ${state.limits.maxVelocityMps} m/s, <= ${state.limits.maxForceN} N`,
    `Safety note: software checks provide 0 PL/SIL credit and never replace a physical ISO 13850 E-stop.`,
  ].join("\n");
}

function buildDenyRemediation(proposal, state) {
  const tips = [];
  const ws = state.envelope.workspace;
  const hitSeg = (proposal.segments || []).find((s) => s.hitBox || s.collidingLink);
  if (proposal.denyCodes.includes("KEEPOUT_VIOLATION")) {
    const linkPrefix = proposal.collidingLink && proposal.collidingLink !== "TCP"
      ? `${proposal.collisionType || "LINK_COLLISION"} on ${proposal.collidingLink}: `
      : "";
    if (hitSeg?.hitBox?.safeZLiftM !== null && hitSeg?.hitBox?.safeZLiftM !== undefined) {
      tips.push(
        `${linkPrefix}Raise target Z to at least ${hitSeg.hitBox.safeZLiftM} m to clear '${hitSeg.hitBox.id}' by 50 mm, or route around it.`,
      );
    } else if (hitSeg?.hitBox) {
      tips.push(`${linkPrefix}Route the path around keep-out '${hitSeg.hitBox.id}' outside its X/Y bounds.`);
    } else {
      tips.push(`${linkPrefix}Adjust waypoints to stay clear of all keep-out zones.`);
    }
  }
  if (proposal.denyCodes.includes("WORKSPACE_VIOLATION")) {
    tips.push(
      `Keep targets inside workspace X [${ws.min_m[0]}..${ws.max_m[0]}] m, Y [${ws.min_m[1]}..${ws.max_m[1]}] m, Z [${ws.min_m[2]}..${ws.max_m[2]}] m.`,
    );
  }
  if (
    proposal.denyCodes.includes("VELOCITY_LIMIT_EXCEEDED") ||
    proposal.denyCodes.includes("FORCE_LIMIT_EXCEEDED")
  ) {
    tips.push(
      `Stay within signed limits (<= ${state.limits.maxVelocityMps} m/s, <= ${state.limits.maxForceN} N).`,
    );
  }
  if (proposal.denyCodes.includes("ERR_INVALID_SIGNATURE")) {
    tips.push('Re-sign ROBOT.md via open_workbench(tab="bounds") or run `robot-gate sign` before moving.');
  }
  if (proposal.denyCodes.includes("SOFTWARE_ESTOP_LATCHED")) {
    tips.push("Clear Software HOLD in the Workbench after verifying physical clearance and E-stop.");
  }
  return tips.join(" ");
}

function formatProposalSummary(proposal, state) {
  const verdict = proposal.approved ? "ALLOW" : "DENY";
  const shortHash = proposal.planHash.slice(0, 12);
  const modeLabel = state.mode === "live_bridge"
    ? `Live (${state.armed ? "ARMED" : "disarmed"})`
    : "Sim";
  const stageLines = proposal.stages
    .map((s) => `  - [${s.status}] ${s.name}: ${s.detail}`)
    .join("\n");
  const collisionPart = proposal.collisionType || proposal.collidingLink
    ? ` · Collision: ${proposal.collisionType || "KEEPOUT_VIOLATION"} (${proposal.collidingLink || "TCP"})`
    : "";
  const lines = [
    `Pre-Flight ${verdict} (${shortHash}…) · ${proposal.goal}${proposal.denyCodes.length ? ` [${proposal.denyCodes.join(", ")}]` : ""}`,
    `Margin: ${proposal.minMarginMm} mm${collisionPart} · Latency: ${proposal.checkLatencyUs} µs · Mode: ${modeLabel} · Trust: ${state.trust.level}`,
    `Plan Hash: ${proposal.planHash}`,
    `Swept-Path Gate:\n${stageLines}`,
  ];
  if (!proposal.approved) {
    const fix = buildDenyRemediation(proposal, state);
    if (fix) lines.push(`Suggested fix: ${fix}`);
  } else if (state.trust.level === "L0_OBSERVE") {
    lines.push(
      'Preview passed in read-only Observe mode (L0_OBSERVE). Motors stay locked until you promote to L1_ATOMIC in the Workbench.',
    );
  }
  lines.push("Safety note: software pre-flight checks carry 0 PL/SIL credit; keep a physical ISO 13850 E-stop within reach.");
  return lines.join("\n");
}

/* -------------------------------------------------------------------------- */
/*  UI Resource Loader with Graceful Fallback                                 */
/* -------------------------------------------------------------------------- */

const UI_RESOURCES = Object.freeze({
  "ui://graft-robotics/workbench.html": {
    filename: "workbench.html",
    name: "Graft Robotics Workbench",
    description:
      "Interactive swept-path safety cockpit, bounds editor, Ed25519 charter viewer, receipt ledger, and bench toolkit.",
    mimeType: MCP_APP_MIME,
  },
  "ui://graft-robotics/motion-approval.html": {
    filename: "motion-approval.html",
    name: "Graft Motion Approval Card",
    description:
      "Inline chat card displaying 5-stage deterministic swept-path verdict and human-in-the-loop motion confirmation.",
    mimeType: MCP_APP_MIME,
  },
  "ui://graft-robotics/cell-scaffolder.html": {
    filename: "cell-scaffolder.html",
    name: "Graft Cell Scaffolder Card",
    description:
      "Inline chat card for choosing a robot preset and scaffolding an Ed25519-signed L0_OBSERVE cell workspace.",
    mimeType: MCP_APP_MIME,
  },
});

function buildFallbackHtml(title, uri, filename) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${title}</title>
  <style>
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .card { max-width: 680px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; }
    h1 { font-size: 18px; margin: 0 0 8px; }
    p { font-size: 13px; color: #94a3b8; line-height: 1.5; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
    .warn { margin-top: 12px; padding: 10px 12px; border-radius: 8px; background: #451a03; border: 1px solid #b45309; color: #fde68a; font-size: 12px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>${title}</h1>
    <p>MCP App resource <code>${uri}</code> is served by <code>${SERVER_NAME} v${SERVER_VERSION}</code>. Asset <code>ui/${filename}</code> was not present on disk when read; reload once built or inspect state via <code>get_cell_status</code>.</p>
    <div class="warn">${SAFETY_NOTICE}</div>
  </div>
</body>
</html>
`;
}

function readUiHtml(uri) {
  const meta = UI_RESOURCES[uri];
  if (!meta) return null;
  const fullPath = path.join(UI_DIR, meta.filename);
  try {
    return fs.readFileSync(fullPath, "utf8");
  } catch {
    return buildFallbackHtml(meta.name, uri, meta.filename);
  }
}

/* -------------------------------------------------------------------------- */
/*  MCP Tool Definitions (EXACTLY 13 Model-Callable + 17 App-Only = 30 Tools) */
/* -------------------------------------------------------------------------- */

const APP_ONLY_META = Object.freeze({ ui: { visibility: ["app"] } });
const WORKBENCH_APP_ONLY_META = Object.freeze({
  ui: {
    resourceUri: "ui://graft-robotics/workbench.html",
    visibility: ["app"],
  },
  "ui/resourceUri": "ui://graft-robotics/workbench.html",
});

const TOOL_DEFINITIONS = [
  /* --- 13 Model-Callable Tools --- */
  {
    name: "open_workbench",
    description:
      "Open the interactive Graft Robotics Workbench UI (swept-path cockpit, bounds editor, signed charter viewer, receipt ledger, and bench hardware tools). Works immediately in zero-hardware simulation or with a live robot cell.",
    inputSchema: {
      type: "object",
      properties: {
        tab: {
          type: "string",
          enum: ["cell", "bounds", "charter", "receipts", "bench"],
          description: "Initial tab to focus (cell, bounds, charter, receipts, bench).",
        },
        openTrust: {
          type: "string",
          description: "Optional Trust Ladder target hint (e.g. 'L1_ATOMIC') to focus promotion controls in the Workbench.",
        },
        workspaceDir: {
          type: "string",
          description: "Optional path to the robot cell workspace directory.",
        },
      },
      additionalProperties: true,
    },
    _meta: {
      ui: {
        resourceUri: "ui://graft-robotics/workbench.html",
        visibility: ["model", "app"],
      },
      "ui/resourceUri": "ui://graft-robotics/workbench.html",
      "com.google.antigravity/ui": {
        entrypoints: [
          { type: "global", title: "Graft Robotics Workbench" },
          { type: "aux_pane", title: "Graft Robotics Workbench" },
        ],
      },
    },
  },
  {
    name: "propose_motion",
    description:
      "Run the deterministic 5-stage swept-path pre-flight check on a proposed move and render an inline Motion Approval card. Accepts a named pose (home, ready, inspect_mat, retract), single target_m [x, y, z], multi-step waypoints (steps), or a 1-turn demoMove. Does NOT actuate motors; always call this before execute_verified_motion.",
    inputSchema: {
      type: "object",
      properties: {
        goal: {
          type: "string",
          description: "Short human-readable description of the motion goal (auto-filled when pose, target_m, or demoMove is provided).",
        },
        pose: {
          type: "string",
          enum: ["home", "ready", "inspect_mat", "retract"],
          description: "Named pose shorthand (resolves from Bob named poses or preset home_m).",
        },
        target_m: {
          type: "array",
          items: { type: "number" },
          minItems: 3,
          maxItems: 3,
          description: "Single-point target TCP [x, y, z] in metres.",
        },
        velocity_mps: {
          type: "number",
          default: 0.15,
          description: "Optional speed in m/s when using target_m or pose shorthand.",
        },
        force_n: {
          type: "number",
          default: 5.0,
          description: "Optional force cap in N when using target_m or pose shorthand.",
        },
        label: {
          type: "string",
          description: "Optional short step label when using target_m shorthand.",
        },
        demoMove: {
          type: "string",
          enum: ["safe_approach", "over_tray", "tray_collision", "workspace_breach", "home"],
          description: "1-turn pre-flight demo move to test an ALLOW or DENY approval card.",
        },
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
              target_m: {
                type: "array",
                items: { type: "number" },
                minItems: 3,
                maxItems: 3,
                description: "Target TCP [x, y, z] in metres.",
              },
              velocity_mps: { type: "number", default: 0.15 },
              force_n: { type: "number", default: 5.0 },
            },
          },
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: true,
    },
    _meta: {
      ui: {
        resourceUri: "ui://graft-robotics/motion-approval.html",
        visibility: ["model", "app"],
      },
      "ui/resourceUri": "ui://graft-robotics/motion-approval.html",
    },
  },
  {
    name: "execute_verified_motion",
    description:
      "Execute a previously proposed and ALLOW-verified motion plan identified by planHash. Fails closed unless humanConfirmed=true, estopVerified=true, softwareHold is clear, trust level is L1_ATOMIC or higher (L0_OBSERVE refuses actuation), and live bridge motors are armed.",
    inputSchema: {
      type: "object",
      required: ["planHash", "humanConfirmed", "estopVerified"],
      properties: {
        planHash: {
          type: "string",
          description: "Exact SHA-256 planHash returned by propose_motion.",
        },
        humanConfirmed: {
          type: "boolean",
          description: "Must be true only after explicit human operator confirmation.",
        },
        estopVerified: {
          type: "boolean",
          description: "Must be true only after confirming a hardwired ISO 13850 E-stop is present and within reach.",
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: true,
    },
  },
  {
    name: "scaffold_robot_cell",
    description:
      "Open the inline Cell Scaffolder card or immediately write an Ed25519-signed L0_OBSERVE robot cell (ROBOT.md v1.1, Envelope 0.2, gate.yaml, hardware_safety_boundary.json, loopback gateway scripts, trust ladder, and SHA-256 audit log).",
    inputSchema: {
      type: "object",
      properties: {
        preset: {
          type: "string",
          enum: [
            "demo-arm", "so-arm101", "ur5e", "ur10e", "fairino-fr5", "xarm6",
            "franka-fr3", "kinova-gen3", "fanuc-crx10", "kuka-iiwa14", "abb-gofa", "doosan-m1013", "aloha-bimanual",
            "asimov-1", "microduck", "bittle-x", "unitree-go2", "unitree-g1", "boston-spot", "turtlebot4", "clearpath-husky",
            "cnc-haas-vf2", "cnc-tormach-1100mx", "cnc-grbl-mill", "cnc-fanuc-robodrill",
            "ag-isobus-tractor", "ag-orchard-rover", "ag-greenhouse-gantry",
          ],
          description: "Robot embodiment preset.",
        },
        cellName: {
          type: "string",
          description: "Human-readable name for the robot cell.",
        },
        organization: {
          type: "string",
          description: "Organization or lab name recorded in ROBOT.md.",
        },
        workspaceDir: {
          type: "string",
          description: "Directory where cell files will be written.",
        },
        writeNow: {
          type: "boolean",
          description: "If true, writes and Ed25519-signs all cell files immediately; if false/omitted, previews in the inline scaffolder card.",
        },
        optIn: {
          type: "object",
          description: "Optional opt-in ecosystem integrations (robotMdGateway, robotMd, rcan, rrf, rrfUrl, castorHal). All default to false.",
        },
      },
      additionalProperties: true,
    },
    _meta: {
      ui: {
        resourceUri: "ui://graft-robotics/cell-scaffolder.html",
        visibility: ["model", "app"],
      },
      "ui/resourceUri": "ui://graft-robotics/cell-scaffolder.html",
    },
  },
  {
    name: "software_hold",
    description:
      "Immediately latch the software HOLD gate to block all subsequent software-dispatched motion commands and record an audit entry. Note: software HOLD claims 0 PL/SIL credit and NEVER replaces a hardwired ISO 13850 E-stop.",
    inputSchema: {
      type: "object",
      properties: {
        reason: {
          type: "string",
          description: "Reason for engaging software HOLD.",
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: true,
    },
  },
  {
    name: "get_cell_status",
    description:
      "Read the complete Graft Robotics CellState including workspace bounds, keep-out zones, trust tier, Ed25519 charter signature verification, audit chain validity, TCP/joints, local USB/camera scan, bridge status, and recent receipts.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: true,
    },
  },
  {
    name: "open_charter_viewer",
    description:
      "Open the Graft Robotics Workbench directly on the signed ROBOT.md v1.1 Charter & Envelope 0.2 viewer for inspecting or opening .robotmd / .graftfork files.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        filePath: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: {
      ui: {
        resourceUri: "ui://graft-robotics/workbench.html",
        visibility: ["model", "app"],
      },
      "ui/resourceUri": "ui://graft-robotics/workbench.html",
      "com.google.antigravity/ui": {
        entrypoints: [
          {
            type: "file",
            title: "Robot-MD Charter",
            extensions: [".robotmd", ".graftfork"],
          },
        ],
      },
    },
  },

  {
    name: "run_compliance_check",
    description:
      "Run Graft Robotics offline compliance checks (summary, boundary, change_status, spoc_status, cra_hardening, verify_audit, registry_check, passport_verify, sensor_fabric, interop_lease) via robot-gate. Strictly 0 PL/SIL software records.",
    inputSchema: {
      type: "object",
      properties: {
        check: {
          type: "string",
          enum: [
            "summary",
            "boundary",
            "change_status",
            "spoc_status",
            "cra_hardening",
            "verify_audit",
            "registry_check",
            "passport_verify",
            "sensor_fabric",
            "interop_lease",
          ],
          default: "summary",
          description: "Compliance check to run (default: summary runs all 7 core regulatory checks).",
        },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: true,
    },
  },
  {
    name: "check_annex_m_contact",
    description:
      "Check ISO 10218-2:2025 Annex M collaborative contact limits across all 29 human body regions for quasi-static or transient force (N) and pressure (N/cm2). Fails closed on unknown regions or prohibited transient regions (skull_forehead, face, neck_larynx). 0 PL/SIL software reference.",
    inputSchema: {
      type: "object",
      required: ["body_region", "force_n"],
      properties: {
        body_region: {
          type: "string",
          enum: Object.keys(ANNEX_M_29_REGIONS),
          description: "One of the 29 ISO 10218-2:2025 Annex M body region IDs (e.g. chest, skull_forehead, hand_palm_dominant).",
        },
        force_n: { type: "number", description: "Estimated or planned contact force in Newtons." },
        pressure_n_cm2: { type: "number", description: "Optional contact pressure in N/cm2." },
        transient: {
          type: "boolean",
          default: false,
          description: "False for quasi-static clamping contact; true for transient impact contact (prohibited on skull_forehead, face, neck_larynx).",
        },
      },
      additionalProperties: true,
    },
  },
  {
    name: "export_compliance_bundle",
    description:
      "Export offline-verifiable Graft Robotics regulatory evidence bundles via robot-gate: eu_compliance_pack (ISO 10218:2025 & EU 2023/1230), pld_evidence (Directive EU 2024/2853 Art. 9(4) with optional trade-secret redaction), eu_shadow_report (EU AI Act 2026/1744 L0 shadow trial), digital_instructions (EU 2023/1230 Art. 10(7) EN/DE/FR), or cra_sbom (CRA 2024/2847 SBOM/OpenVEX).",
    inputSchema: {
      type: "object",
      required: ["bundle"],
      properties: {
        bundle: {
          type: "string",
          enum: [
            "eu_compliance_pack",
            "pld_evidence",
            "eu_shadow_report",
            "digital_instructions",
            "cra_sbom",
          ],
          description: "Regulatory evidence bundle type to generate.",
        },
        lang: {
          type: "string",
          enum: ["en", "de", "fr"],
          default: "en",
          description: "Output language for EU compliance pack, shadow report, or Art. 10(7) digital instructions.",
        },
        redactSecrets: {
          type: "boolean",
          default: true,
          description: "For pld_evidence: replace sensitive fields with Art. 9(4) SHA-256 redaction tombstones.",
        },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: true,
    },
  },

  {
    name: "workbench_say",
    description:
      "Post a reply into the chat panel inside the Graft Robotics Workbench. Use this when the operator wrote to you from the Workbench chat, so the answer shows up where they are looking. Optional 'marks' lists the labels of scene marks the reply refers to. Chat is information only: it never commands motion and never changes the trust tier. Every move still goes through get_cell_status, propose_motion and the gate.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: {
        text: { type: "string", description: "The reply to show in the Workbench chat (plain text, up to 8000 characters)." },
        marks: {
          type: "array",
          items: { type: "string" },
          description: "Optional labels of scene marks this reply refers to.",
        },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ["model", "app"] } },
  },
  {
    name: "get_scene_marks",
    description:
      "Read the scene marks the operator (or you) placed on the Workbench camera image: label, role (object, target, keep-out, tool, landmark, unknown), note, and a normalized 0..1 box or point for each. When the frame came from the OAK-D Lite, each mark also carries a depth estimate: median distance (m), valid-pixel %, centre in the camera frame (m) and approximate box size (m). Returns the marks as text plus the camera frame with the marks drawn on it as an image when one has been saved; includeDepth adds the depth colormap image. Use it to identify what the marked things are and what the operator wants done with them. Marks and depth are information only: depth is a passive-stereo estimate, marks never command motion, never change the trust tier, and a keep-out mark here is not a signed keep-out zone. Every move still goes through propose_motion and the gate.",
    inputSchema: {
      type: "object",
      properties: {
        includeDepth: { type: "boolean", description: "Also return the depth visualisation (colormap, near = blue, far = red, black = no depth) for the marked frame." },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ["model", "app"] } },
  },
  {
    name: "annotate_scene",
    description:
      "Add or update a scene mark on the Workbench camera image so the operator sees what you identified (world building in both directions). Coordinates are normalized 0..1 image coordinates, x to the right and y down; a box needs w and h. Pass 'id' to update an existing mark; a mark you added before with the same label is updated in place. When the marked frame came from the OAK-D Lite, the mark is measured against that frame's depth (passive-stereo estimate, information only). The mark shows up on the camera card on the Workbench's next poll. Marks are information only: they never command motion, never change the trust tier, and never edit the signed envelope. Every move still goes through propose_motion and the gate.",
    inputSchema: {
      type: "object",
      required: ["label", "role", "kind", "x", "y"],
      properties: {
        label: { type: "string", description: "Short name of the thing, e.g. 'red cup'." },
        role: {
          type: "string",
          enum: ["object", "target", "keep-out", "tool", "landmark", "unknown"],
          description: "What the thing is for in this cell.",
        },
        kind: { type: "string", enum: ["box", "point"], description: "Box (x, y, w, h) or point (x, y)." },
        x: { type: "number", minimum: 0, maximum: 1, description: "Left edge (box) or point x, 0..1 of image width." },
        y: { type: "number", minimum: 0, maximum: 1, description: "Top edge (box) or point y, 0..1 of image height." },
        w: { type: "number", minimum: 0, maximum: 1, description: "Box width, 0..1 of image width." },
        h: { type: "number", minimum: 0, maximum: 1, description: "Box height, 0..1 of image height." },
        note: { type: "string", description: "Optional note, e.g. 'pick this up' or 'fragile, don't touch'." },
        id: { type: "string", description: "Optional id of an existing mark to update." },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: false,
    },
    _meta: { ui: { visibility: ["model", "app"] } },
  },

  /* --- 17 App-Only Tools (_meta.ui.visibility: ["app"]) --- */
  {
    name: "app_get_state",
    description: "App-only: retrieve current CellState (optionally switching uninitialized demo preset).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        preset: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_probe_hardware",
    description: "App-only: probe local serial buses, V4L2 cameras, cell bridge (:8785), enforcement gateway (:8080), LAN/Tailscale/SSH hosts, persist Workbench context/camera calibration, or run read-only L0 live hardware check.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        includeNetwork: { type: "boolean" },
        probeSshHost: { type: "string" },
        openSshHost: { type: "string" },
        saveContext: {
          type: "object",
          description: "Persist shared Workbench context (posedJoints, teachWaypoints, lastSshProbes, etc.) to .robot-gate/workbench_context.json.",
        },
        cameraCalibration: {
          type: "object",
          description: "Persist 4-corner overhead camera calibration transform/points to .robot-gate/camera_cal.json (pass { reset: true } to clear).",
        },
        runLiveCheck: {
          type: "boolean",
          description: "Run read-only L0_OBSERVE live hardware verification (robot-gate check --live; auto-snapshots only if no baseline exists) without energizing motors.",
        },
        rebaseline: {
          type: "boolean",
          description: "With runLiveCheck=true: explicit operator-approved read-only L0_OBSERVE baseline re-snapshot (robot-gate snapshot --live) after visually confirming the physical arm's current pose, followed by robot-gate check --live.",
        },
        optIn: {
          type: "object",
          description: "Optional opt-in provisioning extras (robotMdGateway, robotMd, rcan, rrf, rrfUrl, castorHal). All default to false.",
        },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_scaffold_cell",
    description: "App-only: scaffold and Ed25519-sign a complete L0_OBSERVE robot cell workspace on disk.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        preset: { type: "string" },
        cellName: { type: "string" },
        organization: { type: "string" },
        optIn: {
          type: "object",
          description: "Optional opt-in ecosystem integrations (robotMdGateway, robotMd, rcan, rrf, rrfUrl, castorHal). All default to false.",
        },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_preview_motion",
    description: "App-only: run 5-stage deterministic swept-path pre-flight preview (single target or multi-step steps array) without actuating motors.",
    inputSchema: {
      type: "object",
      properties: {
        goal: { type: "string" },
        pose: { type: "string" },
        demoMove: { type: "string" },
        steps: {
          type: "array",
          description: "Ordered multi-step waypoints ([{ target_m, label, velocity_mps?, force_n? }]) verified sequentially in one call.",
        },
        start: { type: "array" },
        startTcp_m: { type: "array" },
        target: { type: "array" },
        target_m: { type: "array" },
        target_xyz: { type: "array" },
        velocity_mps: { type: "number" },
        force_n: { type: "number" },
        label: { type: "string" },
        workspaceDir: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_execute_motion",
    description: "App-only: execute verified motion plan (or L0 dry-run simulation when dry_run=true).",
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
    description: "App-only: run the exact 6-move demo-arm sequence (4 ALLOW + 2 DENY) and emit receipts.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_update_bounds",
    description: "App-only: update workspace and keep-out boxes, compute Tighten vs Widen diff, Ed25519 re-sign, and auto-demote to L0_OBSERVE on widen.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        workspace: { type: "object" },
        keepOuts: { type: "array" },
        keep_outs: { type: "array" },
        bounds: { type: "object" },
        limits: { type: "object" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_set_trust_tier",
    description: "App-only: promote (requires humanConfirmed/workspaceClear + estopVerified) or demote the cell Trust Ladder tier.",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        level: {
          oneOf: [
            {
              type: "string",
              enum: ["L0_OBSERVE", "L1_ATOMIC", "L1_ATOMIC_ASSIST", "L2_SUPERVISED", "L2_SKILL", "L3_FROZEN"],
            },
            {
              type: "integer",
              enum: [0, 1, 2, 3],
            },
          ],
        },
        humanConfirmed: { type: "boolean" },
        workspaceClear: { type: "boolean" },
        estopVerified: { type: "boolean" },
        reason: { type: "string" },
        leaseMinutes: { type: "number" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_software_hold",
    description: "App-only: engage software HOLD latch (0 PL/SIL).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        reason: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_clear_software_hold",
    description: "App-only: clear software HOLD latch (requires humanConfirmed + estopVerified).",
    inputSchema: {
      type: "object",
      properties: {
        workspaceDir: { type: "string" },
        humanConfirmed: { type: "boolean" },
        estopVerified: { type: "boolean" },
        reason: { type: "string" },
      },
      additionalProperties: true,
    },
    _meta: APP_ONLY_META,
  },
  {
    name: "app_get_camera_frame",
    description: "App-only: fetch the latest camera frame. source 'auto' (default) uses the OAK-D Lite depth sidecar (GRAFT_DEPTH_URL, :8787) when its /health answers within 500 ms and returns colour plus a depth visualisation and a snapshot id; otherwise the USB webcam via robot-gate (:8785) or a selected /dev/videoN device; otherwise an inline offline fallback SVG data URI. Reports which source was used and lists availableCameras.",
    inputSchema: {
      type: "object",
      properties: {
        source: {
          type: "string",
          enum: ["auto", "oakd", "usb"],
          description: "auto (default): OAK-D Lite if its sidecar is healthy, else the USB webcam. oakd or usb force one.",
        },
        device: {
          type: "string",
          description: "Optional specific V4L2 camera device path (e.g. /dev/video0) when source is 'usb'.",
        },
        detect: {
          type: "boolean",
          description: "When true (default for OAK-D), include 3D depth and colour object detections plus scene telemetry (information only; 0 PL/SIL).",
        },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_bob_move_pose",
    description: "App-only: evaluate swept path and move Bob to a named pose (home, ready, inspect_mat, retract) in sim or live hardware mode.",
    inputSchema: {
      type: "object",
      required: ["pose"],
      properties: {
        pose: {
          type: "string",
          enum: ["home", "ready", "inspect_mat", "retract"],
          description: "Target Bob named pose.",
        },
        liveHardware: {
          type: "boolean",
          description: "If true, dispatch live hardware actuation to :8785 (requires L1+ and estopVerified=true).",
        },
        estopVerified: {
          type: "boolean",
          description: "Must be true when liveHardware=true to confirm hardwired ISO 13850 E-stop.",
        },
        speedPct: {
          type: "number",
          description: "Speed percentage (1-100).",
        },
        gripperPct: {
          type: "number",
          description: "Gripper opening percentage (0-100).",
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_command_gripper",
    description: "App-only: command Bob's STS3215 gripper (set, open, close) in simulation or live hardware mode.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["set", "open", "close"],
          description: "Gripper command action.",
        },
        positionPct: {
          type: "number",
          description: "Target gripper opening percentage [0..100] when action is set.",
        },
        liveHardware: {
          type: "boolean",
          description: "If true, dispatch live gripper command to :8785 (requires L1+ and estopVerified=true).",
        },
        estopVerified: {
          type: "boolean",
          description: "Must be true when liveHardware=true to confirm hardwired ISO 13850 E-stop.",
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_arm_hardware",
    description: "App-only: arm or disarm hardware actuators via robot-gate (:8785). Arming requires L1+, estopVerified=true, and clear softwareHold.",
    inputSchema: {
      type: "object",
      required: ["armed"],
      properties: {
        armed: {
          type: "boolean",
          description: "True to arm hardware actuators, false to disarm.",
        },
        estopVerified: {
          type: "boolean",
          description: "Must be true when armed=true to confirm hardwired ISO 13850 E-stop.",
        },
        workspaceDir: {
          type: "string",
          description: "Optional robot cell workspace directory.",
        },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_run_compliance",
    description: "App-only: run compliance summary, single regulatory check, ISO 10218-2:2025 Annex M 29-region contact check, or export regulatory bundle from the Workbench UI.",
    inputSchema: {
      type: "object",
      properties: {
        action: {
          type: "string",
          enum: ["summary", "check", "annex_m", "export"],
          description: "Compliance action to execute.",
        },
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
    description: "App-only: append an operator message, list messages after a cursor, or dispatch to the loaded LLM / Antigravity ConversationService / local :8785 planner when opened outside a conversation. Information only; never commands motion.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["append", "list", "dispatch"], description: "append an operator message, list messages, or dispatch to the loaded LLM." },
        text: { type: "string", description: "Message text for append or dispatch." },
        prompt: { type: "string", description: "Optional enriched prompt (with scene marks & context) for dispatch." },
        since: { type: "number", description: "For list: return messages with id greater than this cursor." },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
  {
    name: "app_scene_marks",
    description: "App-only: list, save, delete or clear operator scene marks on the camera image, store the frozen frame and the marked composite as JPEG, and pin an OAK-D depth snapshot at freeze time so marks are measured against the frozen frame. Information only; never commands motion.",
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["list", "save", "delete", "clear", "pin"], description: "Operation to run. pin keeps an OAK-D depth snapshot (snapshot) for later measuring." },
        snapshot: { type: "string", description: "OAK-D depth snapshot id of the frame (from app_get_camera_frame); for pin, or with frameDataUri on save." },
        frameSource: { type: "string", enum: ["oakd-lite", "usb-webcam"], description: "Which camera frameDataUri came from." },
        mark: { type: "object", description: "For save: the mark to add or update (id optional)." },
        id: { type: "string", description: "For delete: mark id." },
        frameDataUri: { type: "string", description: "Optional JPEG data URI of the frozen frame." },
        markedDataUri: { type: "string", description: "Optional JPEG data URI of the frame with marks drawn." },
        markedRevision: { type: "number", description: "Optional scene marks revision that markedDataUri was rendered from." },
        frameCapturedAt: { type: "string", description: "Optional ISO time the frame was captured." },
        device: { type: "string", description: "Optional camera device the frame came from." },
        workspaceDir: { type: "string", description: "Optional robot cell workspace directory." },
      },
      additionalProperties: false,
    },
    _meta: WORKBENCH_APP_ONLY_META,
  },
];

/** MCP protocol versions this server speaks, newest first. */
const SUPPORTED_PROTOCOL_VERSIONS = Object.freeze(["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]);

/*
 * MCP tool annotations (spec 2025-03-26+): a title plus behaviour hints for every tool.
 * readOnlyHint: changes nothing. destructiveHint: can move hardware, loosen limits or
 * re-enable motion. openWorldHint: reaches past this machine (a robot arm, the LAN).
 * Hints guide the client's confirmation UI; they never replace the server's own checks.
 */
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
  app_clear_software_hold: { title: "Clear software hold", ...LIMITS_BRIDGE },
  app_get_camera_frame: { title: "Read a camera frame", ...RO_BRIDGE },
  app_bob_move_pose: { title: "Move the arm to a named pose", ...MOTION },
  app_command_gripper: { title: "Command the gripper", ...MOTION },
  app_arm_hardware: { title: "Arm or disarm actuators", ...MOTION },
  app_run_compliance: { title: "Run checks or export evidence", ...WRITE },
  workbench_say: { title: "Reply in the Workbench chat", ...WRITE },
  get_scene_marks: { title: "Read camera scene marks", ...RO },
  annotate_scene: { title: "Mark something on the camera image", ...WRITE },
  app_chat: { title: "Workbench chat log", ...WRITE },
  app_scene_marks: { title: "Edit camera scene marks", ...WRITE },
});
for (const tool of TOOL_DEFINITIONS) {
  const annotations = TOOL_ANNOTATIONS[tool.name];
  if (!annotations) throw new Error(`workbench-mcp: tool ${tool.name} has no annotations`);
  tool.title = annotations.title;
  tool.annotations = { ...annotations };
}
for (const name of Object.keys(TOOL_ANNOTATIONS)) {
  if (!TOOL_DEFINITIONS.some((tool) => tool.name === name)) {
    throw new Error(`workbench-mcp: annotations for unknown tool ${name}`);
  }
}

/* -------------------------------------------------------------------------- */
/*  Shared Tool Logic Implementations                                         */
/* -------------------------------------------------------------------------- */

function normalizeTabName(tab) {
  if (!tab || typeof tab !== "string") return "cell";
  const t = tab.trim().toLowerCase();
  const map = {
    cell: "cell",
    overview: "cell",
    motion: "cell",
    trust: "cell",
    estop: "cell",
    status: "cell",
    bounds: "bounds",
    envelope: "bounds",
    keepouts: "bounds",
    zones: "bounds",
    obstacles: "bounds",
    charter: "charter",
    receipts: "receipts",
    audit: "receipts",
    logs: "receipts",
    history: "receipts",
    bench: "bench",
    hardware: "bench",
    camera: "bench",
    servos: "bench",
    probe: "bench",
  };
  return map[t] || "cell";
}

const DEMO_MOVE_INDEX_BY_KEY = Object.freeze({
  safe_approach: 0,
  over_tray: 1,
  tray_collision: 2,
  workspace_breach: 4,
  home: 5,
});

function formatWorkspaceBoundsHint(state) {
  const ws = state?.envelope?.workspace;
  if (!ws || !Array.isArray(ws.min_m) || !Array.isArray(ws.max_m)) return "unknown";
  return `X [${ws.min_m[0]}..${ws.max_m[0]}] m, Y [${ws.min_m[1]}..${ws.max_m[1]}] m, Z [${ws.min_m[2]}..${ws.max_m[2]}] m`;
}

function resolveMotionPlanInput(args, state) {
  if (Array.isArray(args?.steps) && args.steps.length > 0) {
    const velDefault = Math.min(0.15, Number(state.limits?.maxVelocityMps || 0.3));
    const forceDefault = Math.min(5.0, Number(state.limits?.maxForceN || 10.0));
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
      return {
        code: "INVALID_DEMO_MOVE",
        error: `Unknown demoMove '${rawDemoMove}'. Choose one of: ${Object.keys(DEMO_MOVE_INDEX_BY_KEY).join(", ")}.`,
      };
    }
    const presetObj = getPreset(state.preset);
    const demoMoves = buildDemoMovesForEnvelope({
      presetId: state.preset,
      envelope: state.envelope,
      limits: state.limits,
      home_m: presetObj.home_m,
    });
    const picked = demoMoves[DEMO_MOVE_INDEX_BY_KEY[key]] || demoMoves[0];
    return {
      steps: picked.steps.map((s) => ({ ...s, target_m: [...s.target_m] })),
      goal: args?.goal || picked.goal || picked.label,
    };
  }

  if (typeof args?.pose === "string" && args.pose.trim()) {
    const poseKey = args.pose.trim().toLowerCase();
    const poseSpec = BOB_NAMED_POSES[poseKey];
    if (!poseSpec) {
      return {
        code: "INVALID_POSE",
        error: `Unknown pose '${args.pose}'. Available named poses: ${Object.keys(BOB_NAMED_POSES).join(", ")}. Active workspace bounds: ${formatWorkspaceBoundsHint(state)}.`,
      };
    }
    const presetObj = getPreset(state.preset);
    const target_m =
      poseKey === "home" && Array.isArray(presetObj.home_m) && presetObj.home_m.length === 3
        ? [...presetObj.home_m]
        : [...poseSpec.tcp_xyz_m];
    const velDefault = Math.min(0.15, Number(state.limits?.maxVelocityMps || 0.3));
    return {
      steps: [
        {
          label: args?.label || poseSpec.label,
          tool: poseKey === "home" ? "arm.home" : args?.tool || "arm.move_bounded",
          target_m,
          velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? velDefault,
          force_n: args?.force_n ?? 5.0,
        },
      ],
      goal: args?.goal || `Move to ${poseKey} pose (${poseSpec.label})`,
    };
  }

  const target = args?.target_m || args?.target || args?.target_xyz;
  if (Array.isArray(target) && target.length === 3) {
    const coords = target.map(Number);
    return {
      steps: [
        {
          label: args?.label || "Target waypoint",
          tool: args?.tool || "arm.move_bounded",
          target_m: coords,
          velocity_mps: args?.velocity_mps ?? args?.speed_m_s ?? 0.15,
          force_n: args?.force_n ?? 5.0,
        },
      ],
      goal:
        args?.goal ||
        `Move to [${coords.map((n) => (Number.isFinite(n) ? n.toFixed(3) : String(n))).join(", ")}] m`,
    };
  }

  return {
    code: "MISSING_MOTION_TARGET",
    error: [
      "Provide a motion target using pose, target_m, steps, or demoMove.",
      `Named poses: ${Object.keys(BOB_NAMED_POSES).join(", ")} (example: propose_motion({ pose: "ready" })).`,
      `Demo moves: ${Object.keys(DEMO_MOVE_INDEX_BY_KEY).join(", ")} (example: propose_motion({ demoMove: "over_tray" })).`,
      `Active workspace bounds: ${formatWorkspaceBoundsHint(state)}.`,
    ].join("\n"),
  };
}

function runPreviewInternal(workspaceDir, args, isWorkbenchPointPreview = false) {
  const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const resolved = resolveMotionPlanInput(args, state);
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

  const proposal = evaluateSweptPlan({
    goal,
    steps,
    startTcp_m: startTcp,
    envelope: state.envelope,
    limits: state.limits,
    trustLevel: state.trust.level,
    signatureValid: state.initialized ? state.charter.signed : true,
    softwareHold: state.estop.softwareHold,
    mode: "preview",
    initialized: state.initialized,
    presetId: state.preset,
  });

  // Persist proposal + preview receipt
  patchRuntimeState(workspaceDir, STATE_DIR, { lastProposal: proposal });
  const receiptRecord = {
    ...proposal.receiptPreview,
    receiptId: `rcpt-${sha256Hex(proposal.planHash + proposal.tsUtc).slice(0, 12)}`,
    kind: "PREFLIGHT",
  };
  pushRuntimeReceipt(workspaceDir, receiptRecord);

  const updatedState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  const firstSeg = proposal.segments[0] || null;
  const hitSeg = proposal.segments.find((s) => s.hitBox || s.collidingLink) || firstSeg;
  const firstHitBox = hitSeg?.hitBox || null;
  const firstBreach = hitSeg?.breaches?.[0] || firstSeg?.breaches?.[0] || null;
  const lastStep = proposal.normalizedSteps[proposal.normalizedSteps.length - 1] || null;
  const verdict = proposal.approved ? "ALLOW" : "DENY";
  const failedStage = proposal.stages.find((s) => !s.passed);
  const collidingLink = proposal.collidingLink ?? hitSeg?.collidingLink ?? null;
  const collisionType = proposal.collisionType ?? hitSeg?.collisionType ?? null;
  const linkClearancesMm =
    proposal.linkClearancesMm ?? hitSeg?.linkClearancesMm ?? firstSeg?.linkClearancesMm ?? null;
  const wholeArmChecked = Boolean(proposal.wholeArmChecked);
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
  }));

  const structured = {
    ...updatedState,
    mode: updatedState.mode,
    armed: updatedState.armed,
    softwareHold: Boolean(updatedState.estop?.softwareHold),
    proposal,
    planHash: proposal.planHash,
    goal: proposal.goal,
    approved: proposal.approved,
    verdict,
    trustTier: updatedState.trust.level,
    kid: updatedState.charter.kid || "unsigned-demo",
    denyCodes: proposal.denyCodes,
    minMarginMm: proposal.minMarginMm,
    clearanceMm: proposal.minMarginMm,
    breachMm: proposal.approved ? 0 : Math.abs(proposal.minMarginMm),
    breachedBox: firstBreach?.boxId || firstHitBox?.id || null,
    hitBox: firstHitBox,
    collidingLink,
    collisionType,
    linkClearancesMm,
    wholeArmChecked,
    safeZLiftM: firstHitBox?.safeZLiftM ?? null,
    entryPoint: firstBreach?.entryPoint || null,
    exitPoint: firstBreach?.exitPoint || null,
    reason: failedStage ? failedStage.detail : `Pre-flight cleared (${proposal.minMarginMm} mm margin)`,
    start: startTcp,
    target: lastStep?.target_m || startTcp,
    checkLatencyUs: proposal.checkLatencyUs,
    stages: isWorkbenchPointPreview ? toStageMap(proposal.stages) : proposal.stages,
    stageList: proposal.stages,
    stageMap: toStageMap(proposal.stages),
    segments: proposal.segments,
    legVerdicts,
    stepCount: legVerdicts.length,
    allLegsAllowed: Boolean(proposal.approved && legVerdicts.every((l) => l.approved)),
    receiptPreview: proposal.receiptPreview,
    tsUtc: proposal.tsUtc,
  };

  return {
    content: [{ type: "text", text: formatProposalSummary(proposal, updatedState) }],
    structuredContent: structured,
  };
}

async function runExecuteInternal(workspaceDir, args, allowUiDryRun = false) {
  const state = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
  const planHash = String(args?.planHash || args?.plan_hash || "").trim();
  const dryRunRequested = Boolean(allowUiDryRun && args?.dry_run);
  const holdMs = Number(args?.hold_ms || 0);
  const humanConfirmed = Boolean(
    args?.humanConfirmed ?? args?.human_confirmed ?? (allowUiDryRun && holdMs >= 500),
  );
  const estopVerified = Boolean(
    args?.estopVerified ??
      args?.estop_verified ??
      (allowUiDryRun && (dryRunRequested || state.estop.hardwareStatus === "VERIFIED_OPERATOR")),
  );

  // Locate matching proposal (must have been pre-evaluated and non-empty planHash, fail-closed!)
  let proposal = state.lastProposal;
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
    pushRuntimeReceipt(workspaceDir, denyReceipt);
    if (state.initialized) {
      recordSignedReceiptOnDisk({ workspaceDir, receipt: denyReceipt });
    }
    const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: `DENY (PLAN_HASH_MISMATCH): planHash '${planHash || "(empty)"}' is missing or does not match the last evaluated proposal. Call propose_motion first and pass its exact planHash.`,
        },
      ],
      structuredContent: {
        ...nextState,
        executed: false,
        verdict: "DENY",
        denyCodes: ["PLAN_HASH_MISMATCH"],
        execution: {
          executed: false,
          verdict: "DENY",
          denyCodes: ["PLAN_HASH_MISMATCH"],
          receipt: denyReceipt,
          forwardedToBridge: false,
          forwardedToGateway: false,
        },
      },
    };
  }

  // Re-evaluate deterministically against current state, bounds, charter signature & execute mode
  const recheck = evaluateSweptPlan({
    goal: proposal.goal,
    steps: proposal.normalizedSteps || proposal.segments.map((s) => ({
      label: s.label,
      tool: s.tool,
      target_m: s.to_m,
      velocity_mps: s.velocity_mps,
      force_n: s.force_n,
    })),
    startTcp_m: state.tcp_m,
    envelope: state.envelope,
    limits: state.limits,
    trustLevel: state.trust.level,
    signatureValid: state.initialized ? state.charter.signed : true,
    softwareHold: state.estop.softwareHold,
    mode: dryRunRequested ? "preview" : "execute",
    initialized: state.initialized,
    presetId: state.preset,
  });

  const denyCodes = [...recheck.denyCodes];
  if (!dryRunRequested) {
    if (!humanConfirmed && !denyCodes.includes("HITL_CONFIRMATION_REQUIRED")) {
      denyCodes.push("HITL_CONFIRMATION_REQUIRED");
    }
    if (!estopVerified && !denyCodes.includes("ESTOP_VERIFICATION_REQUIRED")) {
      denyCodes.push("ESTOP_VERIFICATION_REQUIRED");
    }
    if (state.mode === "live_bridge" && !state.armed && !denyCodes.includes("HARDWARE_DISARMED")) {
      denyCodes.push("HARDWARE_DISARMED");
    }
  }

  if (!recheck.approved || denyCodes.length > 0) {
    const denyReceipt = {
      ...recheck.receiptPreview,
      receiptId: `rcpt-${sha256Hex(recheck.planHash + Date.now()).slice(0, 12)}`,
      verdict: "DENY",
      denyCodes,
      executed: false,
    };
    pushRuntimeReceipt(workspaceDir, denyReceipt);
    if (state.initialized) {
      recordSignedReceiptOnDisk({ workspaceDir, receipt: denyReceipt });
    }
    const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
    let nextStep = "Action required: Resolve all failed gate stages before retrying.";
    if (denyCodes.includes("L0_OBSERVE_SHADOW_DENY")) {
      nextStep =
        'Next step: Motors stay locked in read-only Observe mode (L0_OBSERVE). Open the Workbench Trust Ladder (open_workbench(tab="cell")), verify workspace clearance and your physical ISO 13850 E-stop, then promote to L1_ATOMIC.';
    } else if (denyCodes.includes("HARDWARE_DISARMED")) {
      nextStep =
        "Next step: Motors are disarmed. Click 'Arm Motors' in the Workbench (after confirming physical E-stop) or run a dry-run preview.";
    } else if (denyCodes.includes("SOFTWARE_ESTOP_LATCHED")) {
      nextStep =
        'Next step: Software HOLD is latched. Verify physical clearance and your ISO 13850 E-stop, then clear HOLD in open_workbench(tab="cell").';
    }
    return {
      isError: true,
      content: [
        {
          type: "text",
          text: [
            `EXECUTION DENIED (${denyCodes.join(", ")})`,
            `Goal: ${recheck.goal}`,
            `Plan Hash: ${proposal.planHash}`,
            `Mode: ${state.mode} (${state.armed ? "ARMED" : "disarmed"}) | Trust: ${state.trust.level} | Software HOLD: ${state.estop.softwareHold ? "LATCHED" : "clear"}`,
            `Human Confirmed: ${humanConfirmed} | ISO 13850 E-Stop Verified: ${estopVerified}`,
            nextStep,
          ].join("\n"),
        },
      ],
      structuredContent: {
        ...nextState,
        executed: false,
        verdict: "DENY",
        denyCodes,
        execution: {
          executed: false,
          verdict: "DENY",
          denyCodes,
          receipt: denyReceipt,
          forwardedToBridge: false,
          forwardedToGateway: false,
        },
      },
    };
  }

  const finalSeg = recheck.segments[recheck.segments.length - 1];
  const nextTcp = finalSeg ? finalSeg.to_m : state.tcp_m;

  // Verified ALLOW: forward to live robot-gate (:8785) and/or opt-in robot-md-gateway (:8080) if reachable
  const bridge = createBridgeForState(workspaceDir, state);
  let forwardedToBridge = false;
  let bridgeResponse = null;
  let forwardedToGateway = false;
  let gatewayResponse = null;

  const bridgeMatched = isBridgeBoundToWorkspace(workspaceDir, state);
  if (!dryRunRequested && bridgeMatched && state.armed === true) {
    const normalizedPlanSteps = (recheck.normalizedSteps || []).map((s, idx) => ({
      name: s.label || `step_${idx + 1}`,
      label: s.label || `Leg ${idx + 1}`,
      tool: s.tool || "arm.move_to",
      target_xyz_m: s.target_m,
      target_m: s.target_m,
      velocity_mps: s.velocity_mps ?? 0.15,
      force_n: s.force_n ?? 5.0,
    }));
    const planPayload = {
      goal: proposal.goal,
      plan_hash: proposal.planHash,
      planHash: proposal.planHash,
      steps: normalizedPlanSteps,
      trust_level: state.trust.level,
      human_confirmed: true,
      confirm_hardware_estop: true,
      live_hardware: true,
    };

    const segs =
      recheck.segments.length > 0
        ? recheck.segments
        : [{ to_m: nextTcp, velocity_mps: 0.15, force_n: 5.0 }];

    // For Bob / SO-ARM101 live bridges, /v1/bob/move is the real STS3215 servo actuation
    // endpoint (with Rust Envelope 0.2 + swept-path + 6/6 servo health). Other bridges use
    // /v1/plan/dry-run -> /v1/plan/execute with automatic fallback to /v1/bob/move on 404/422.
    const preferBobMove = state.preset === "so-arm101";
    let res = null;
    if (preferBobMove) {
      for (const seg of segs) {
        const speedPct = clampPct(
          ((seg?.velocity_mps ?? 0.15) / Math.max(0.01, state.limits.maxVelocityMps)) * 100,
          30,
        );
        res = await bridge.moveBob({
          xyz_m: seg.to_m,
          gripper_pct: state.gripperPct,
          speed_pct: speedPct,
          force_n: seg?.force_n ?? 5.0,
          live_hardware: true,
          confirm_hardware_estop: true,
        });
        const segRejected =
          !res.ok ||
          res.data?.ok === false ||
          res.data?.allowed === false ||
          res.data?.decision === "DENY";
        if (segRejected) break;
      }
    } else {
      res = await bridge.executePlan(planPayload);
      if (!res.ok && (res.status === 404 || res.status === 422)) {
        for (const seg of segs) {
          const speedPct = clampPct(
            ((seg?.velocity_mps ?? 0.15) / Math.max(0.01, state.limits.maxVelocityMps)) * 100,
            30,
          );
          res = await bridge.moveBob({
            xyz_m: seg.to_m,
            gripper_pct: state.gripperPct,
            speed_pct: speedPct,
            force_n: seg?.force_n ?? 5.0,
            live_hardware: true,
            confirm_hardware_estop: true,
          });
          const segRejected =
            !res.ok ||
            res.data?.ok === false ||
            res.data?.allowed === false ||
            res.data?.decision === "DENY";
          if (segRejected) break;
        }
      }
    }

    bridgeResponse = res;
    const bridgeRejected =
      !res ||
      !res.ok ||
      res.data?.ok === false ||
      res.data?.allowed === false ||
      res.data?.decision === "DENY";
    if (bridgeRejected) {
      const bridgeReason =
        res?.data?.reason || res?.data?.detail || res?.error || "bridge rejected motion";
      const bridgeDenyCodes = ["BRIDGE_EXECUTION_DENIED"];
      const denyReceipt = {
        ...recheck.receiptPreview,
        receiptId: `rcpt-${sha256Hex(proposal.planHash + "bridge-deny" + Date.now()).slice(0, 12)}`,
        verdict: "DENY",
        denyCodes: bridgeDenyCodes,
        executed: false,
        bridgeError: bridgeReason,
      };
      pushRuntimeReceipt(workspaceDir, denyReceipt);
      if (state.initialized) {
        recordSignedReceiptOnDisk({ workspaceDir, receipt: denyReceipt });
      }
      if (/HARD_RECEIPT_LATCH_DISARMED|HARD_RECEIPT_LATCH_INVALID/i.test(bridgeReason)) {
        patchRuntimeState(workspaceDir, STATE_DIR, { armed: false });
      }
      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        isError: true,
        content: [
          {
            type: "text",
            text: `EXECUTION DENIED BY LIVE BRIDGE (${bridgeReason}).\nPlan Hash: ${proposal.planHash}`,
          },
        ],
        structuredContent: {
          ...nextState,
          executed: false,
          verdict: "DENY",
          denyCodes: bridgeDenyCodes,
          bridgeError: bridgeReason,
          reason: bridgeReason,
          execution: {
            executed: false,
            verdict: "DENY",
            denyCodes: bridgeDenyCodes,
            bridgeError: bridgeReason,
            receipt: denyReceipt,
            forwardedToBridge: false,
            bridgeResponse,
            forwardedToGateway: false,
          },
        },
      };
    }
    forwardedToBridge = true;
  }

  if (dryRunRequested && bridgeMatched && typeof bridge.recordTrustRun === "function") {
    await bridge.recordTrustRun({ skill_name: "workbench_verified_dry_run" }).catch(() => {});
  }

  if (!dryRunRequested && state.bridge?.gatewayReachable) {
    const gwRes = await bridge.dispatchGateway({
      planHash: proposal.planHash,
      plan_hash: proposal.planHash,
      goal: proposal.goal,
      steps: recheck.normalizedSteps,
      trustLevel: state.trust.level,
      trust_level: state.trust.level,
      humanConfirmed: true,
      estopVerified: true,
    });
    forwardedToGateway = gwRes.ok;
    gatewayResponse = gwRes;
  }

  let liveServos = null;
  if (forwardedToBridge) {
    liveServos = await bridge.readLiveServos();
  }

  const nextJoints = computeAnalyticalJoints(state.preset, nextTcp, state.joints);
  const nextCleanRuns = (state.trust.cleanRuns || 0) + (dryRunRequested ? 0 : 1);
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  patchRuntimeState(workspaceDir, STATE_DIR, {
    tcp_m: nextTcp,
    joints: nextJoints,
    poseJointsDeg: null,
    ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}),
    estop: {
      ...(rt.estop || {}),
      hardwareStatus: estopVerified ? "VERIFIED_OPERATOR" : state.estop.hardwareStatus,
      softwareHold: false,
    },
    trust: {
      ...(rt.trust || {}),
      level: state.trust.level,
      cleanRuns: nextCleanRuns,
    },
  });

  if (state.initialized && !dryRunRequested) {
    incrementCleanRunsOnDisk(workspaceDir);
  }

  let receipt = {
    ...recheck.receiptPreview,
    receiptId: `rcpt-${sha256Hex(proposal.planHash + Date.now()).slice(0, 12)}`,
    verdict: "ALLOW",
    denyCodes: [],
    executed: true,
    dryRun: dryRunRequested,
    forwardedToBridge,
    forwardedToGateway,
    finalTcp_m: nextTcp,
    humanConfirmed,
    estopVerified,
  };

  if (state.initialized) {
    receipt = recordSignedReceiptOnDisk({ workspaceDir, receipt });
  }
  pushRuntimeReceipt(workspaceDir, receipt);

  const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
  const dispatchLabel = forwardedToBridge
    ? forwardedToGateway
      ? "dispatched to robot-gate :8785 + robot-md-gateway :8080"
      : "dispatched to robot-gate :8785"
    : forwardedToGateway
      ? "forwarded to robot-md-gateway :8080"
      : "simulation kinematics";
  const summary = [
    dryRunRequested
      ? `DRY-RUN PREVIEW COMPLETE (L0_OBSERVE, 0% physical actuation)`
      : `VERIFIED MOTION EXECUTED (${dispatchLabel})`,
    `Goal: ${proposal.goal} (${proposal.planHash.slice(0, 12)}…)`,
    `Plan Hash: ${proposal.planHash}`,
    `Final TCP: [${nextTcp.map((v) => `${(v * 1000).toFixed(1)}mm`).join(", ")}] · Min Margin: ${recheck.minMarginMm} mm · Latency: ${recheck.checkLatencyUs} µs`,
    `Receipt: ${receipt.receiptId}${receipt.signature ? ` (Ed25519 signed, kid=${receipt.signature.kid})` : ""} · Clean Runs: ${nextState.trust.cleanRuns}`,
    `Safety note: software checks provide 0 PL/SIL credit; keep a physical ISO 13850 E-stop within reach.`,
  ].join("\n");

  return {
    content: [{ type: "text", text: summary }],
    structuredContent: {
      ...nextState,
      executed: true,
      dry_run: dryRunRequested,
      verdict: "ALLOW",
      final_tcp: nextTcp,
      planHash: proposal.planHash,
      clearanceMm: recheck.minMarginMm,
      checkLatencyUs: recheck.checkLatencyUs,
      execution: {
        executed: true,
        dryRun: dryRunRequested,
        verdict: "ALLOW",
        denyCodes: [],
        finalTcp_m: nextTcp,
        receipt,
        forwardedToBridge,
        bridgeResponse,
        forwardedToGateway,
        gatewayResponse,
      },
    },
  };
}

async function engageSoftwareHold(workspaceDir, reason) {
  const holdReason = (reason && String(reason).trim()) || "Operator software HOLD engaged";
  const state = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
  const rt = readRuntimeState(workspaceDir, STATE_DIR);
  patchRuntimeState(workspaceDir, STATE_DIR, {
    armed: false,
    estop: {
      ...(rt.estop || {}),
      hardwareStatus: state.estop.hardwareStatus,
      softwareHold: true,
      holdReason,
    },
  });

  if (state.initialized) {
    appendAuditEntry(workspaceDir, "SOFTWARE_HOLD_ENGAGED", { reason: holdReason }, "graft-workbench");
  }

  const bridge = createBridgeForState(workspaceDir, state);
  let bridgeForwarded = false;
  let bridgeResponse = null;
  if (isBridgeBoundToWorkspace(workspaceDir, state)) {
    bridgeResponse = await bridge.engageHold(holdReason);
    bridgeForwarded = Boolean(bridgeResponse.ok);
  }

  // Best-effort loopback gateway stop notification
  if (state.bridge?.gatewayReachable) {
    await bridge.dispatchGateway({ action: "software_hold", reason: holdReason, source: "software_hold" });
  }

  const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
  return {
    content: [
      {
        type: "text",
        text: `SOFTWARE HOLD LATCHED: ${holdReason}${bridgeForwarded ? " (forwarded to robot-gate :8785)" : ""}\nAll software motion dispatch is blocked until explicitly cleared.\nIMPORTANT: Software HOLD provides 0 PL/SIL credit and NEVER replaces pressing your hardwired physical ISO 13850 E-stop button.`,
      },
    ],
    structuredContent: {
      ...nextState,
      holdAction: {
        ok: true,
        softwareHold: true,
        reason: holdReason,
        bridgeForwarded,
        ...(bridgeResponse ? { bridgeResponse } : {}),
      },
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Tool Dispatcher                                                           */
/* -------------------------------------------------------------------------- */

async function handleToolCall(name, rawArgs) {
  const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
  const hasExplicitWorkspace = Boolean(
    (typeof args.workspaceDir === "string" && args.workspaceDir.trim()) ||
    (typeof args.workspace_dir === "string" && args.workspace_dir.trim()) ||
    (typeof args.filePath === "string" && args.filePath.trim()),
  );
  const workspaceDir = resolveWorkspaceDir(args);

  switch (name) {
    /* -------------------- Model-Callable Tools -------------------- */
    case "open_workbench": {
      const tab = normalizeTabName(args.tab);
      const openTrust =
        typeof args.openTrust === "string" && args.openTrust.trim()
          ? args.openTrust.trim()
          : null;
      const state = await loadEnrichedCellState(workspaceDir, {
        probeLive: true,
        readServos: true,
        allowAutoBind: true,
      });
      return {
        content: [
          {
            type: "text",
            text: `Opened Graft Robotics Workbench (tab: ${tab}).\n${formatStateSummary(state, { compact: true })}`,
          },
        ],
        structuredContent: {
          ...state,
          tab,
          activeTab: tab,
          openTrust,
          trustTier: state.trust.level,
          tcp: state.tcp_m,
          bounds: {
            workspace: { min: state.envelope.workspace.min_m, max: state.envelope.workspace.max_m },
            keepOuts: state.envelope.keepOuts.map((k) => ({ id: k.id, label: k.id, min: k.min_m, max: k.max_m })),
          },
          presets: PRESET_LIST,
          demoMoves: DEMO_MOVES,
        },
      };
    }

    case "open_charter_viewer": {
      const state = await loadEnrichedCellState(workspaceDir, {
        probeLive: true,
        readServos: true,
        allowAutoBind: true,
      });
      return {
        content: [
          {
            type: "text",
            text: `Opened ROBOT.md Charter v1.1 viewer.\n${formatStateSummary(state, { compact: true })}`,
          },
        ],
        structuredContent: {
          ...state,
          tab: "charter",
          activeTab: "charter",
          trustTier: state.trust.level,
          tcp: state.tcp_m,
          bounds: {
            workspace: { min: state.envelope.workspace.min_m, max: state.envelope.workspace.max_m },
            keepOuts: state.envelope.keepOuts.map((k) => ({ id: k.id, label: k.id, min: k.min_m, max: k.max_m })),
          },
        },
      };
    }

    case "get_cell_status": {
      const [state, driverScan] = await Promise.all([
        loadEnrichedCellState(workspaceDir, {
          probeLive: true,
          readServos: true,
          allowAutoBind: !hasExplicitWorkspace,
        }),
        probeLocalDriverMatches(),
      ]);
      const driverSummary = driverScan.recommendedDrivers.length
        ? `\nMatched Drivers: ${driverScan.recommendedDrivers.map((d) => `${d.label} [${d.packages[0]}${d.installed === true ? " OK" : d.installed === false ? " MISSING" : ""}]`).join(" · ")}`
        : "";
      return {
        content: [{ type: "text", text: formatStateSummary(state) + driverSummary }],
        structuredContent: {
          ...state,
          recommendedDrivers: driverScan.recommendedDrivers,
        },
      };
    }

    case "propose_motion": {
      return runPreviewInternal(workspaceDir, args, false);
    }

    case "execute_verified_motion": {
      return await runExecuteInternal(workspaceDir, args, false);
    }

    case "scaffold_robot_cell": {
      const presetId = normalizePresetId(args.preset || "demo-arm");
      const presetObj = getPreset(presetId);
      const cellName = (args.cellName || args.cell_name || `${presetId}-cell-01`).trim();
      const organization = (args.organization || args.org || "Graft Robotics Lab").trim();
      const writeNow = Boolean(args.writeNow ?? args.write_now);

      if (writeNow) {
        const result = scaffoldCell({
          workspaceDir,
          preset: presetId,
          cellName,
          organization,
          optIn: args.optIn,
        });
        patchRuntimeState(workspaceDir, STATE_DIR, {
          preset: presetId,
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
        const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
        return {
          content: [
            {
              type: "text",
              text: [
                `Scaffolded & Ed25519-signed robot cell '${result.cellName}' (${presetId}) in ${result.workspaceDir}`,
                `Trust Tier: L0_OBSERVE (0% motion) | Key ID: ${result.kid}`,
                `Files written (${result.files.length}): ${result.files.join(", ")}`,
                `Safety Boundary: ${SAFETY_NOTICE}`,
              ].join("\n"),
            },
          ],
          structuredContent: {
            ...state,
            scaffoldResult: { written: true, ...result },
            presets: PRESET_LIST,
          },
        };
      }

      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [
          {
            type: "text",
            text: [
              `Cell Scaffolder ready for preset '${presetId}' (${presetObj.label}) -> ${workspaceDir}`,
              `Proposed Cell Name: ${cellName} | Organization: ${organization}`,
              `Workspace: [${presetObj.workspace.min_m.join(", ")}]..[${presetObj.workspace.max_m.join(", ")}] m`,
              `Keep-Outs: ${presetObj.keepOuts.map((k) => k.id).join(", ")} | Limits: <= ${presetObj.v_max} m/s, <= ${presetObj.f_max} N`,
              `Confirm in the inline card or call scaffold_robot_cell with writeNow=true to write & Ed25519-sign files in L0_OBSERVE.`,
            ].join("\n"),
          },
        ],
        structuredContent: {
          ...state,
          scaffoldPreview: {
            written: false,
            preset: presetId,
            cellName,
            organization,
            workspaceDir,
            presetSpec: presetObj,
          },
          presets: PRESET_LIST,
        },
      };
    }

    case "software_hold": {
      return await engageSoftwareHold(workspaceDir, args.reason);
    }

    /* -------------------- App-Only Tools -------------------- */
    case "app_get_state": {
      if (args.preset) {
        const cur = loadCellState(workspaceDir, STATE_DIR);
        if (!cur.initialized) {
          const pid = normalizePresetId(args.preset);
          const presetObj = getPreset(pid);
          patchRuntimeState(workspaceDir, STATE_DIR, {
            preset: pid,
            cellName: `${pid}-demo`,
            envelope: { workspace: presetObj.workspace, keepOuts: presetObj.keepOuts },
            limits: { maxVelocityMps: presetObj.limits.maxVelocityMps, maxForceN: presetObj.limits.maxForceN },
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
          allowAutoBind: !args.preset,
        }),
        probeLocalDriverMatches(),
      ]);
      return {
        content: [{ type: "text", text: formatStateSummary(state, { compact: true }) }],
        structuredContent: {
          ...state,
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
      const saveOnly =
        (hasSaveContext || hasCameraCalibration) &&
        !runLiveCheckFlag &&
        !args.includeNetwork &&
        !args.probeSshHost &&
        !args.openSshHost;

      if (saveOnly) {
        if (hasSaveContext) {
          writeWorkbenchContext(workspaceDir, args.saveContext);
        }
        if (hasCameraCalibration) {
          writeCameraCalibration(workspaceDir, args.cameraCalibration);
        }
        const localDev = scanLocalDevDevices();
        const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { localDev });
        return {
          content: [
            {
              type: "text",
              text: [
                hasSaveContext ? `Saved Workbench context to ${path.join(workspaceDir, ".robot-gate", "workbench_context.json")}.` : null,
                hasCameraCalibration ? `Updated camera calibration in ${path.join(workspaceDir, ".robot-gate", "camera_cal.json")}.` : null,
              ].filter(Boolean).join("\n"),
            },
          ],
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
      const [hwLocal, bridgeProbe] = await Promise.all([
        probeLocalHardware({
          cellUrl: stateBefore.cellUrl,
          gatewayUrl: stateBefore.gatewayUrl,
          timeoutMs: 350,
        }),
        bridge.probe(),
      ]);

      const liveCellDir = resolveLiveCellDir(bridgeProbe);
      let autoBoundLiveCell = false;
      if (
        canAutoBindToLiveCell(effectiveDir, stateBefore, liveCellDir, true, {
          forceOnLiveCheck: runLiveCheckFlag,
        })
      ) {
        effectiveDir = setActiveWorkspaceDir(liveCellDir);
        stateBefore = loadCellState(effectiveDir, STATE_DIR);
        bridge = createBridgeForState(effectiveDir, stateBefore);
        autoBoundLiveCell = true;
      }

      if (hasSaveContext) {
        writeWorkbenchContext(effectiveDir, args.saveContext);
      }
      if (hasCameraCalibration) {
        writeCameraCalibration(effectiveDir, args.cameraCalibration);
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
    sock.once("connect", () => {
      sock.destroy();
      finish(true);
    });
    sock.once("timeout", () => {
      sock.destroy();
      finish(false);
    });
    sock.once("error", () => {
      sock.destroy();
      finish(false);
    });
  });
}

async function probeMicroduckEndpoints(workspaceDir) {
  const found = [];
  let pairing = null;
  try {
    const p = path.join(workspaceDir, ".robot-gate", "microduck_pairing.json");
    if (fs.existsSync(p)) pairing = JSON.parse(fs.readFileSync(p, "utf8"));
  } catch {
    pairing = null;
  }

  const sockPath = process.env.GRAFT_MICRODUCK_SOCKET || pairing?.socket_path || "/run/robotd.sock";
  if (fs.existsSync(sockPath)) {
    const ok = await probeTcpOrUnix({ path: sockPath }, 250);
    found.push({
      transport: "unix",
      socketPath: sockPath,
      reachable: ok,
      label: `Local robotd (${sockPath})`,
      pairCmd: `robot-gate microduck pair --socket "${sockPath}" --dir .`,
    });
  }

  const port = Number(process.env.GRAFT_MICRODUCK_PORT || pairing?.port || 7788);
  const hosts = [];
  if (pairing?.host && !hosts.includes(pairing.host)) hosts.push(pairing.host);
  for (const h of ["127.0.0.1", "microduck.local", "duckling.local"]) {
    if (!hosts.includes(h)) hosts.push(h);
  }
  const checks = await Promise.all(
    hosts.map(async (host) => ({
      host,
      ok: await probeTcpOrUnix({ host, port }, 250),
    })),
  );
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
  return found;
}

      const bridgeMatchesEffectiveDir =
        !liveCellDir || path.resolve(liveCellDir) === path.resolve(effectiveDir);

      let liveServos = null;
      if (bridgeProbe.bridgeReachable && bridgeMatchesEffectiveDir) {
        liveServos = await bridge.readLiveServos();
      }

      const mergedHw = {
        ...hwLocal,
        bridgeReachable: bridgeProbe.bridgeReachable,
        gatewayReachable: bridgeProbe.gatewayReachable,
        probedAt: bridgeProbe.probedAt,
      };
      const nextBridge = {
        cellUrl: stateBefore.cellUrl,
        gatewayUrl: stateBefore.gatewayUrl,
        reachable: bridgeProbe.bridgeReachable,
        latencyMs: bridgeProbe.bridgeLatencyMs,
        version:
          bridgeProbe.health?.version ??
          bridgeProbe.health?.robot_gate_version ??
          null,
        gatewayReachable: bridgeProbe.gatewayReachable,
        gatewayLatencyMs: bridgeProbe.gatewayLatencyMs,
        gatewayEndpoint: bridgeProbe.gatewayEndpoint ?? null,
        gatewayService: bridgeProbe.gatewayService ?? null,
        gatewayVersion: bridgeProbe.gatewayVersion ?? null,
        gatewayAttestationKid: bridgeProbe.gatewayAttestationKid ?? null,
        gatewayBearerTier: bridgeProbe.gatewayBearerTier ?? null,
        spocStatus: bridgeProbe.spocStatus ?? null,
        activeEmbodiment: bridgeProbe.activeEmbodiment ?? null,
        liveCellDir,
        cameraConnected: Boolean(
          bridgeProbe.cameraStatus?.connected ?? bridgeProbe.health?.camera_connected ?? false,
        ),
        cameraDevice:
          bridgeProbe.cameraStatus?.device ??
          bridgeProbe.cameraStatus?.video_device ??
          bridgeProbe.health?.camera_device ??
          null,
      };

      const rt = readRuntimeState(effectiveDir, STATE_DIR);
      const patch = {
        hardware: mergedHw,
        bridge: nextBridge,
        liveJoints: liveServos?.ok && liveServos.joints.length > 0 ? liveServos.joints : null,
      };
      if (bridgeProbe.bridgeReachable) {
        if (typeof bridgeProbe.bobStatus?.armed === "boolean") {
          patch.armed = stateBefore.estop?.softwareHold ? false : bridgeProbe.bobStatus.armed;
        } else if (typeof bridgeProbe.health?.armed === "boolean") {
          patch.armed = stateBefore.estop?.softwareHold ? false : bridgeProbe.health.armed;
        } else if (typeof bridgeProbe.health?.mode === "string") {
          patch.armed = stateBefore.estop?.softwareHold
            ? false
            : bridgeProbe.health.mode.trim().toLowerCase() === "armed";
        }
        if (Number.isFinite(Number(bridgeProbe.bobStatus?.gripper_pct))) {
          patch.gripperPct = clampPct(bridgeProbe.bobStatus.gripper_pct, rt.gripperPct ?? 50);
        }
      }
      patchRuntimeState(effectiveDir, STATE_DIR, patch);

      const liveCheckDir = hasCellCharterOnDisk(effectiveDir) || fs.existsSync(path.join(effectiveDir, "gate.yaml"))
        ? effectiveDir
        : (liveCellDir || effectiveDir);

      const [driverScan, microduckEndpoints, networkHosts, sshProbe, sshLaunch, liveCheckResult] = await Promise.all([
        probeLocalDriverMatches(mergedHw),
        probeMicroduckEndpoints(effectiveDir),
        args.includeNetwork ? discoverNetworkHosts({ optIn: args.optIn }) : Promise.resolve(null),
        args.probeSshHost ? probeRemoteSshHost(args.probeSshHost, { optIn: args.optIn }) : Promise.resolve(null),
        args.openSshHost ? launchAntigravitySshWindow(args.openSshHost) : Promise.resolve(null),
        runLiveCheckFlag
          ? runLiveHardwareCheck(liveCheckDir, { rebaseline: Boolean(args.rebaseline) })
          : Promise.resolve(null),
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
        const prevCtx = readWorkbenchContext(effectiveDir);
        const prevProbes = Array.isArray(prevCtx.lastSshProbes) ? prevCtx.lastSshProbes : [];
        const compactProbe = {
          target: sshProbe.target,
          reachable: Boolean(sshProbe.reachable),
          hostname: sshProbe.hostname || null,
          hasAgy: sshProbe.hasAgy ?? null,
          hasRobotGate: sshProbe.hasRobotGate ?? null,
          probedAt: new Date().toISOString(),
        };
        const mergedProbes = [
          compactProbe,
          ...prevProbes.filter((p) => p && p.target !== compactProbe.target),
        ].slice(0, 10);
        writeWorkbenchContext(effectiveDir, { lastSshProbes: mergedProbes });
      }

      if (liveCheckResult?.passed && bridgeProbe.bridgeReachable && typeof bridge.recordTrustRun === "function") {
        const recRun = await bridge.recordTrustRun({ skill_name: "workbench_l0_live_hardware_check" });
        if (recRun.ok && recRun.data) {
          liveCheckResult.recordedCleanRun = recRun.data;
        }
      }

      const state = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR), {
        probeResult: bridgeProbe,
        liveServos,
        liveCellDir,
        autoBoundLiveCell,
      });
      if (liveCheckResult?.receiptSummary) {
        state.gateReceiptStages = liveCheckResult.receiptSummary;
      }

      return {
        content: [
          {
            type: "text",
            text: [
              `Hardware Probe (${os.hostname()}):`,
              `  Serial ports: ${mergedHw.serialPorts.length ? mergedHw.serialPorts.join(", ") : "none detected"}`,
              `  Cameras: ${mergedHw.cameras.length ? mergedHw.cameras.join(", ") : "none detected"}`,
              `  Cell Bridge (${state.cellUrl}): ${bridgeProbe.bridgeReachable ? `REACHABLE (${bridgeProbe.bridgeLatencyMs}ms)` : "offline"}`,
              `  Enforcement Gateway (${state.gatewayUrl}): ${bridgeProbe.gatewayReachable ? `REACHABLE (${bridgeProbe.gatewayLatencyMs}ms)` : "offline"}${state.gatewayInfo?.attestationKid ? ` [kid=${state.gatewayInfo.attestationKid}]` : ""}${state.gatewayInfo?.spocStatus ? ` [SPOC=${state.gatewayInfo.spocStatus}]` : ""}`,
              `  Camera Feed: ${state.bridge.cameraConnected ? (state.bridge.cameraDevice || "connected") : "offline"}`,
              `  Active Mode: ${state.mode}`,
              driverScan.recommendedDrivers.length
                ? `  Matched Drivers: ${driverScan.recommendedDrivers.map((d) => `${d.label} (${d.packages[0]}${d.installed === true ? " OK" : d.installed === false ? " MISSING" : ""})`).join("; ")}`
                : null,
              microduckEndpoints.length
                ? `  MicroDuck Endpoints: ${microduckEndpoints.map((e) => `${e.label} [${e.reachable ? "REACHABLE" : "PRESENT"}]`).join("; ")}`
                : null,
              networkHosts ? `  Network Hosts: ${networkHosts.length} discovered` : null,
              sshProbe ? `  SSH Probe (${sshProbe.target}): ${sshProbe.reachable ? `ONLINE (agy=${sshProbe.hasAgy ? "yes" : "needs install"}, robot-gate=${sshProbe.hasRobotGate ? "yes" : "needs install"}, drivers=${(sshProbe.recommendedDrivers || []).map((d) => d.id).join(",") || "none"})` : `UNREACHABLE (${sshProbe.error})`}` : null,
              sshLaunch ? `  SSH Launch (${sshLaunch.target}): ${sshLaunch.launched ? "opened Antigravity SSH window" : (sshLaunch.reason || sshLaunch.error || "command ready")}` : null,
              liveCheckResult ? `  Live Hardware Check (L0 read-only): ${liveCheckResult.passed ? "PASS" : "FAIL"} (Stage 2 hardware_drift=${state.gateReceiptStages?.hardware_drift || "NOT_MEASURED"})` : null,
            ].filter(Boolean).join("\n"),
          },
        ],
        structuredContent: {
          ...state,
          host: os.hostname(),
          serials: mergedHw.serialPorts.map((p) => ({ path: p, desc: "USB Serial Bus" })),
          serial_ports: mergedHw.serialPorts,
          cameras: mergedHw.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
          video_devices: mergedHw.cameras.map((p) => ({ path: p, desc: "V4L2 Camera" })),
          recommendedDrivers: driverScan.recommendedDrivers,
          microduckEndpoints,
          ...(hasSaveContext ? { contextSaved: true } : {}),
          ...(hasCameraCalibration ? { cameraCalibrationSaved: true } : {}),
          ...(networkHosts ? { networkHosts } : {}),
          ...(sshProbe ? { sshProbe } : {}),
          ...(sshLaunch ? { sshLaunch } : {}),
          ...(liveCheckResult ? { liveCheckResult } : {}),
        },
      };
    }

    case "app_scaffold_cell": {
      const presetId = normalizePresetId(args.preset || "demo-arm");
      const presetObj = getPreset(presetId);
      const cellName = (args.cellName || args.cell_name || `${presetId}-cell-01`).trim();
      const organization = (args.organization || args.org || "Graft Robotics Lab").trim();
      const result = scaffoldCell({
        workspaceDir,
        preset: presetId,
        cellName,
        organization,
        optIn: args.optIn,
      });
      patchRuntimeState(workspaceDir, STATE_DIR, {
        preset: presetId,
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
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [
          {
            type: "text",
            text: `Scaffolded & Ed25519-signed '${result.cellName}' (${presetId}) in ${result.workspaceDir} at L0_OBSERVE (kid=${result.kid}).`,
          },
        ],
        structuredContent: {
          ...state,
          ok: true,
          trustTier: "L0_OBSERVE",
          sha256: result.robotMdSha256,
          kid: result.kid,
          scaffoldResult: { written: true, ...result },
        },
      };
    }

    case "app_preview_motion": {
      const isPointPreview = !Array.isArray(args.steps) && Boolean(args.target || args.target_xyz);
      return runPreviewInternal(workspaceDir, args, isPointPreview);
    }

    case "app_execute_motion": {
      return await runExecuteInternal(workspaceDir, args, true);
    }

    case "app_run_demo_sequence": {
      const state0 = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const useDemoEnvelope = state0.preset === "demo-arm" || !state0.initialized;
      const activePreset = getPreset(useDemoEnvelope ? "demo-arm" : state0.preset);
      const evalEnvelope = useDemoEnvelope
        ? { workspace: activePreset.workspace, keepOuts: activePreset.keepOuts }
        : state0.envelope;
      const evalLimits = useDemoEnvelope ? activePreset.limits : state0.limits;
      const demoMoves = buildDemoMovesForEnvelope({
        presetId: activePreset.id,
        envelope: evalEnvelope,
        limits: evalLimits,
        home_m: activePreset.home_m,
      });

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
          softwareHold: state0.estop.softwareHold,
          mode: "preview",
          initialized: state0.initialized,
          presetId: activePreset.id,
        });

        if (ev.approved) {
          allowedCount += 1;
          simTcp = ev.segments[ev.segments.length - 1].to_m.slice();
        } else {
          deniedCount += 1;
        }

        const rcpt = {
          ...ev.receiptPreview,
          receiptId: `rcpt-${sha256Hex(move.id + ev.planHash + ev.tsUtc).slice(0, 12)}`,
          moveId: move.id,
          label: move.label,
        };
        pushRuntimeReceipt(workspaceDir, rcpt);
        results.push({
          moveId: move.id,
          label: move.label,
          expectedVerdict: move.expectedVerdict,
          verdict: ev.approved ? "ALLOW" : "DENY",
          ...ev,
          receipt: rcpt,
        });
      }

      const lastEv = results[results.length - 1];
      patchRuntimeState(workspaceDir, STATE_DIR, {
        tcp_m: simTcp,
        joints: computeAnalyticalJoints(state0.preset, simTcp, state0.joints),
        poseJointsDeg: null,
        lastProposal: lastEv,
      });

      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const lines = results.map(
        (r, i) =>
          `  ${i + 1}. [${r.verdict}] ${r.label} - margin ${r.minMarginMm} mm (${r.checkLatencyUs} µs)${r.denyCodes.length ? ` [${r.denyCodes.join(", ")}]` : ""}`,
      );
      return {
        content: [
          {
            type: "text",
            text: `Demo Sequence Complete: ${allowedCount} ALLOW / ${deniedCount} DENY (6 moves total)\n${lines.join("\n")}`,
          },
        ],
        structuredContent: {
          ...state,
          demoSummary: {
            total: results.length,
            allowed: allowedCount,
            denied: deniedCount,
            moves: results,
          },
          moves: results,
        },
      };
    }

    case "app_update_bounds": {
      const stateBefore = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      const rawWs = args.workspace || args.bounds?.workspace;
      const rawKeepOuts = args.keepOuts || args.keep_outs || args.bounds?.keepOuts || args.bounds?.keep_outs || [];
      const limits = args.limits || null;

      if (!rawWs || !isValidBox(rawWs)) {
        return {
          isError: true,
          content: [{ type: "text", text: "DENY (INVALID_ENVELOPE_BOX): workspace must have finite min < max on all 3 axes." }],
          structuredContent: { ...stateBefore, ok: false, code: "INVALID_ENVELOPE_BOX" },
        };
      }

      const normalizedWs = {
        min_m: (rawWs.min_m || rawWs.min).map(Number),
        max_m: (rawWs.max_m || rawWs.max).map(Number),
      };
      const normalizedKeepOuts = rawKeepOuts.map((k, idx) => ({
        id: String(k.id || k.name || `keepout_${idx + 1}`),
        min_m: (k.min_m || k.min).map(Number),
        max_m: (k.max_m || k.max).map(Number),
      }));

      for (const ko of normalizedKeepOuts) {
        if (!isValidBox(ko)) {
          return {
            isError: true,
            content: [{ type: "text", text: `DENY (INVALID_ENVELOPE_BOX): keep-out '${ko.id}' has invalid bounds.` }],
            structuredContent: { ...stateBefore, ok: false, code: "INVALID_ENVELOPE_BOX" },
          };
        }
      }

      if (stateBefore.initialized) {
        const res = updateBoundsAndResign({
          workspaceDir,
          workspace: normalizedWs,
          keepOuts: normalizedKeepOuts,
          limits,
        });
        if (!res.ok) {
          return {
            isError: true,
            content: [{ type: "text", text: `Bounds update failed (${res.code}): ${res.error}` }],
            structuredContent: { ...stateBefore, ...res },
          };
        }
        if (res.receipt) pushRuntimeReceipt(workspaceDir, res.receipt);
        if (res.demotedToL0) {
          const rt = readRuntimeState(workspaceDir, STATE_DIR);
          patchRuntimeState(workspaceDir, STATE_DIR, {
            armed: false,
            trust: { ...(rt.trust || {}), level: "L0_OBSERVE", leaseExpiresAt: null, cleanRuns: 0 },
          });
          const bridge = createBridgeForState(workspaceDir, stateBefore);
          const probe = await bridge.probe();
          if (probe.bridgeReachable) {
            await Promise.all([
              bridge.demoteTrust({ target_level: "L0_OBSERVE", reason: "bounds_widened_auto_demote", operator: "graft-workbench" }),
              bridge.disarm(),
            ]);
          }
        }
        const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
        return {
          content: [
            {
              type: "text",
              text: [
                `Bounds ${res.classification} & Ed25519 Re-Signed (kid=${res.kid})`,
                res.demotedToL0
                  ? `AUTO-DEMOTED to L0_OBSERVE because bounds were widened or a keep-out was shrunk/removed.`
                  : `Trust tier preserved (${state.trust.level}).`,
                `Changes (${res.changes.length}): ${res.changes.map((c) => `${c.target} (${c.direction})`).join(", ") || "none"}`,
              ].join("\n"),
            },
          ],
          structuredContent: {
            ...state,
            ok: true,
            widened: res.widened,
            classification: res.classification,
            demotedToL0: res.demotedToL0,
            trustTier: state.trust.level,
            sha256: res.robotMdSha256,
            boundsDiff: res,
          },
        };
      }

      // Uninitialized demo mode: compute exact Tighten vs Widen diff and auto-demote to L0 on widen
      const diff = computeBoundsDiff(
        stateBefore.envelope,
        { workspace: normalizedWs, keepOuts: normalizedKeepOuts },
        stateBefore.limits,
        limits || stateBefore.limits,
      );
      const demotedToL0 = diff.widened;
      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        envelope: { workspace: normalizedWs, keepOuts: normalizedKeepOuts },
        ...(limits ? { limits: { ...stateBefore.limits, ...limits } } : {}),
        ...(demotedToL0
          ? { armed: false, trust: { ...(rt.trust || {}), level: "L0_OBSERVE", leaseExpiresAt: null, cleanRuns: 0 } }
          : {}),
      });
      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [
          {
            type: "text",
            text: `Demo Bounds ${diff.classification}.${demotedToL0 ? " Trust auto-demoted to L0_OBSERVE." : ""} Scaffold the cell to Ed25519-sign on disk.`,
          },
        ],
        structuredContent: {
          ...state,
          ok: true,
          widened: diff.widened,
          classification: diff.classification,
          demotedToL0,
          trustTier: state.trust.level,
          sha256: state.charter.sha256,
          boundsDiff: { ...diff, demotedToL0 },
        },
      };
    }

    case "app_set_trust_tier": {
      const stateBefore = await loadEnrichedCellState(workspaceDir, {
        probeLive: true,
        readServos: false,
        allowAutoBind: true,
      });
      const effectiveDir = stateBefore.workspaceDir || workspaceDir;
      const rawTarget = args.level ?? args.tier ?? args.targetLevel;
      const targetLevel = normalizeTrustLevel(rawTarget);
      if (!targetLevel || !TRUST_ORDER.includes(targetLevel)) {
        return {
          isError: true,
          content: [{ type: "text", text: `Invalid trust level '${String(rawTarget ?? "")}'. Expected one of: ${TRUST_ORDER.join(", ")} (or 0-3).` }],
          structuredContent: { ...stateBefore, trustChange: { ok: false, error: "Invalid trust level" } },
        };
      }

      const curIdx = TRUST_ORDER.indexOf(stateBefore.trust.level);
      const nextIdx = TRUST_ORDER.indexOf(targetLevel);
      const isPromotion = nextIdx > curIdx;
      const isDemotion = nextIdx < curIdx;
      const humanConfirmed = Boolean(
        args.humanConfirmed ??
          args.human_confirmed ??
          args.confirmed ??
          args.workspaceClear ??
          args.workspace_clear,
      );
      const estopVerified = Boolean(args.estopVerified ?? args.estop_verified ?? args.estopConfirmed);
      const reason = String(args.reason || (isPromotion ? "operator_promotion" : "operator_demotion"));
      const operator = String(args.operator || "graft-workbench");

      if (isPromotion) {
        if (stateBefore.estop.softwareHold) {
          return {
            isError: true,
            content: [{ type: "text", text: "DENY (SOFTWARE_ESTOP_LATCHED): Cannot promote trust tier while software HOLD is active." }],
            structuredContent: {
              ...stateBefore,
              trustChange: { ok: false, from: stateBefore.trust.level, to: targetLevel, error: "SOFTWARE_ESTOP_LATCHED" },
            },
          };
        }
        if (stateBefore.initialized && !stateBefore.charter.signed) {
          return {
            isError: true,
            content: [{ type: "text", text: "DENY (ERR_INVALID_SIGNATURE): Cannot promote trust tier while ROBOT.md/envelope.json signature is invalid." }],
            structuredContent: {
              ...stateBefore,
              trustChange: { ok: false, from: stateBefore.trust.level, to: targetLevel, error: "ERR_INVALID_SIGNATURE" },
            },
          };
        }
        if (!humanConfirmed || !estopVerified) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `DENY: Promoting from ${stateBefore.trust.level} to ${targetLevel} requires humanConfirmed/workspaceClear=true AND estopVerified=true (physical ISO 13850 E-stop confirmed).`,
              },
            ],
            structuredContent: {
              ...stateBefore,
              trustChange: {
                ok: false,
                from: stateBefore.trust.level,
                to: targetLevel,
                error: "Requires humanConfirmed/workspaceClear=true and estopVerified=true",
              },
            },
          };
        }
      }

      // Forward to live robot-gate (:8785) only when bound to this workspace
      let bridgeForwarded = false;
      let bridgeResponse = null;
      if (isBridgeBoundToWorkspace(effectiveDir, stateBefore)) {
        const bridge = createBridgeForState(effectiveDir, stateBefore);
        if (isPromotion) {
          bridgeResponse = await bridge.promoteTrust({
            target_level: targetLevel,
            hardware_estop_verified: estopVerified,
            confirm_hardware_estop: estopVerified,
            operator_signoff: humanConfirmed,
            operator,
            sim_only: Boolean(args.simOnly ?? args.sim_only ?? false),
          });
          if (!bridgeResponse.ok || bridgeResponse.data?.ok === false) {
            const rawErr =
              bridgeResponse.error ||
              (typeof bridgeResponse.data?.detail === "string"
                ? bridgeResponse.data.detail
                : bridgeResponse.data?.detail?.message || bridgeResponse.data?.error || bridgeResponse.data?.reason) ||
              "Live bridge rejected trust promotion";
            const errStr = typeof rawErr === "string" ? rawErr : JSON.stringify(rawErr);
            return {
              isError: true,
              content: [
                {
                  type: "text",
                  text: `DENY BY LIVE BRIDGE: Trust promotion to ${targetLevel} rejected (${errStr}).`,
                },
              ],
              structuredContent: {
                ...stateBefore,
                trustChange: {
                  ok: false,
                  from: stateBefore.trust.level,
                  to: targetLevel,
                  error: errStr,
                  bridgeForwarded: false,
                  bridgeResponse,
                },
              },
            };
          }
          bridgeForwarded = true;
        } else if (isDemotion) {
          bridgeResponse = await bridge.demoteTrust({
            target_level: targetLevel,
            reason,
            operator,
          });
          bridgeForwarded = Boolean(bridgeResponse.ok);
        }
      }

      const leaseMinutes = Number(args.leaseMinutes ?? args.ttlMinutes ?? 30);
      const leaseExpiresAt =
        targetLevel === "L0_OBSERVE"
          ? null
          : new Date(Date.now() + Math.max(1, Math.min(240, leaseMinutes)) * 60_000).toISOString();

      const rt = readRuntimeState(effectiveDir, STATE_DIR);
      patchRuntimeState(effectiveDir, STATE_DIR, {
        ...(targetLevel === "L0_OBSERVE" ? { armed: false } : {}),
        trust: {
          ...(rt.trust || {}),
          level: targetLevel,
          leaseExpiresAt,
          cleanRuns: stateBefore.trust.cleanRuns,
        },
        estop: {
          ...(rt.estop || {}),
          hardwareStatus: estopVerified ? "VERIFIED_OPERATOR" : stateBefore.estop.hardwareStatus,
          softwareHold: stateBefore.estop.softwareHold,
          holdReason: stateBefore.estop.holdReason,
        },
      });

      if (stateBefore.initialized) {
        setTrustTierOnDisk({
          workspaceDir: effectiveDir,
          level: targetLevel,
          reason,
          leaseExpiresAt,
        });
      }

      const state = enrichCellState(effectiveDir, loadCellState(effectiveDir, STATE_DIR));
      const tier = getTrustTier(targetLevel);
      return {
        content: [
          {
            type: "text",
            text: `Trust Tier updated: ${stateBefore.trust.level} -> ${tier.level} (${tier.label})${leaseExpiresAt ? ` | Lease expires: ${leaseExpiresAt}` : ""}${bridgeForwarded ? " | Synced with robot-gate :8785" : ""}`,
          },
        ],
        structuredContent: {
          ...state,
          trustTier: state.trust.level,
          trustChange: {
            ok: true,
            from: stateBefore.trust.level,
            to: targetLevel,
            reason,
            leaseExpiresAt,
            bridgeForwarded,
            ...(bridgeResponse ? { bridgeResponse } : {}),
          },
        },
      };
    }

    case "app_software_hold": {
      return await engageSoftwareHold(workspaceDir, args.reason);
    }

    case "app_clear_software_hold": {
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
      const humanConfirmed = Boolean(args.humanConfirmed ?? args.human_confirmed);
      const estopVerified = Boolean(args.estopVerified ?? args.estop_verified);
      const reason = String(args.reason || "Operator cleared software HOLD after physical check");
      const operator = String(args.operator || "graft-workbench");

      if (!humanConfirmed || !estopVerified) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: "DENY: Clearing software HOLD requires humanConfirmed=true AND estopVerified=true (confirm physical cell & ISO 13850 E-stop loop first).",
            },
          ],
          structuredContent: {
            ...stateBefore,
            holdAction: {
              ok: false,
              softwareHold: stateBefore.estop.softwareHold,
              error: "Requires humanConfirmed=true and estopVerified=true",
            },
          },
        };
      }

      let bridgeForwarded = false;
      let bridgeResponse = null;
      if (isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
        const bridge = createBridgeForState(workspaceDir, stateBefore);
        bridgeResponse = await bridge.releaseHold({
          operator,
          physical_estop_verified: true,
        });
        if (!bridgeResponse.ok || bridgeResponse.data?.ok === false) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `DENY BY LIVE BRIDGE: Could not release software HOLD (${bridgeResponse.error || "bridge refused release"}).`,
              },
            ],
            structuredContent: {
              ...stateBefore,
              holdAction: {
                ok: false,
                softwareHold: stateBefore.estop.softwareHold,
                error: bridgeResponse.error || "Live bridge refused hold release",
                bridgeForwarded: false,
                bridgeResponse,
              },
            },
          };
        }
        bridgeForwarded = true;
      }

      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        estop: {
          ...(rt.estop || {}),
          hardwareStatus: "VERIFIED_OPERATOR",
          softwareHold: false,
          holdReason: null,
        },
      });

      if (stateBefore.initialized) {
        appendAuditEntry(workspaceDir, "SOFTWARE_HOLD_CLEARED", { reason, humanConfirmed, estopVerified, bridgeForwarded }, "graft-workbench");
      }

      const state = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [
          {
            type: "text",
            text: `Software HOLD cleared (${reason})${bridgeForwarded ? " | Released on robot-gate :8785" : ""}. Active trust tier: ${state.trust.level}.`,
          },
        ],
        structuredContent: {
          ...state,
          holdAction: {
            ok: true,
            softwareHold: false,
            reason,
            bridgeForwarded,
            ...(bridgeResponse ? { bridgeResponse } : {}),
          },
        },
      };
    }

    case "app_get_camera_frame": {
      const want = ["oakd", "usb"].includes(String(args.source || "").toLowerCase()) ? String(args.source).toLowerCase() : "auto";
      const requestedDevice = typeof args.device === "string" && /^\/dev\/video\d+$/.test(args.device.trim()) ? args.device.trim() : null;
      const wantDetect = args.detect !== false;

      const listRealCameras = (oakdHealth) => {
        const cams = [
          { id: "auto", source: "auto", device: null, label: oakdHealth?.ok ? "Auto (OAK-D Lite)" : "Auto (Best Camera)" },
          {
            id: "oakd",
            source: "oakd",
            device: "oakd-lite",
            label: oakdHealth?.ok ? `OAK-D Lite${oakdHealth.mxid ? ` (${oakdHealth.mxid.slice(-4)})` : ""} · Depth` : "OAK-D Lite (offline)",
            online: Boolean(oakdHealth?.ok),
          },
        ];
        const seenCards = new Set();
        try {
          const sysDir = "/sys/class/video4linux";
          if (fs.existsSync(sysDir)) {
            const entries = fs
              .readdirSync(sysDir)
              .filter((n) => /^video\d+$/.test(n))
              .sort((a, b) => Number(a.slice(5)) - Number(b.slice(5)));
            for (const ent of entries) {
              const namePath = path.join(sysDir, ent, "name");
              const rawName = fs.existsSync(namePath) ? fs.readFileSync(namePath, "utf8").trim() : ent;
              if (/pispbe|rpi-hevc|bcm2835-isp|bcm2835-codec|rpivid/i.test(rawName)) continue;
              let devReal = ent;
              try {
                devReal = fs.realpathSync(path.join(sysDir, ent, "device"));
              } catch {
                devReal = rawName;
              }
              const groupKey = `${rawName}::${devReal}`;
              if (seenCards.has(groupKey)) continue;
              seenCards.add(groupKey);
              const devPath = `/dev/${ent}`;
              cams.push({
                id: `usb:${devPath}`,
                source: "usb",
                device: devPath,
                label: `${rawName.replace(/:.*$/, "").trim() || "USB Cam"} (${devPath})`,
                online: true,
              });
            }
          }
        } catch {
          // ignore non-Linux / restricted sysfs
        }
        if (!cams.some((c) => c.source === "usb")) {
          cams.push({ id: "usb", source: "usb", device: "/dev/video0", label: "USB Webcam (:8785)", online: null });
        }
        return cams;
      };

      const captureLocalV4l2Jpeg = (devPath) =>
        new Promise((resolve) => {
          const chunks = [];
          const proc = spawn("ffmpeg", [
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "v4l2",
            "-video_size",
            "640x480",
            "-i",
            devPath,
            "-frames:v",
            "1",
            "-q:v",
            "6",
            "-f",
            "image2pipe",
            "-vcodec",
            "mjpeg",
            "-",
          ]);
          const timer = setTimeout(() => {
            try {
              proc.kill("SIGKILL");
            } catch {
              // ignore
            }
            resolve(null);
          }, 2200);
          proc.stdout.on("data", (d) => chunks.push(d));
          proc.on("error", () => {
            clearTimeout(timer);
            resolve(null);
          });
          proc.on("close", (code) => {
            clearTimeout(timer);
            const buf = Buffer.concat(chunks);
            if (code === 0 && buf.length > 256) {
              resolve({ dataUri: `data:image/jpeg;base64,${buf.toString("base64")}`, bytes: buf.length });
            } else {
              resolve(null);
            }
          });
        });

      const depth = depthClientFromEnv();
      const h = await depth.health({ fresh: want === "oakd" });
      const availableCameras = listRealCameras(h);

      let depthNote = null;
      if (want !== "usb" && !requestedDevice) {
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
              fetchedAt: new Date().toISOString(),
            };
            return {
              content: [
                {
                  type: "text",
                  text: `OAK-D Lite colour frame ${pair.snapshot} (${payload.bytes} bytes, depth valid ${pair.depth_valid_pct}%, ${payload.detections.length} detected object(s), rotation ${pair.rotation_deg} deg). Depth and vision detections are estimates, information only.`,
                },
              ],
              structuredContent: payload,
            };
          }
          depthNote = `OAK-D sidecar answered /health but /pair failed (${pair.error})`;
        } else {
          depthNote = `OAK-D sidecar not available (${h.error || h.state || "no answer"})`;
        }
        if (want === "oakd") {
          return {
            content: [{ type: "text", text: `${depthNote}. Start sidecars/oakd-depth or use source 'usb'.` }],
            structuredContent: {
              connected: false,
              device: null,
              dataUri: null,
              bytes: 0,
              source: "offline",
              cameraSource: null,
              depthNote,
              availableCameras,
              fetchedAt: new Date().toISOString(),
            },
          };
        }
      }

      if (requestedDevice && requestedDevice !== "/dev/video0") {
        const direct = await captureLocalV4l2Jpeg(requestedDevice);
        if (direct) {
          const payload = {
            connected: true,
            device: requestedDevice,
            dataUri: direct.dataUri,
            bytes: direct.bytes,
            source: "v4l2-direct",
            cameraSource: "usb-webcam",
            availableCameras,
            fetchedAt: new Date().toISOString(),
          };
          return {
            content: [{ type: "text", text: `USB webcam frame captured from ${requestedDevice} (${direct.bytes} bytes).` }],
            structuredContent: payload,
          };
        }
      }

      const bridge = createBridgeForState(workspaceDir);
      const frame = await bridge.fetchCameraFrame();
      let connected = Boolean(frame.connected);
      let dataUri = frame.dataUri;
      let bytes = frame.bytes;
      let devUsed = requestedDevice || frame.device || null;
      let srcUsed = frame.source;
      if (!connected && requestedDevice) {
        const direct = await captureLocalV4l2Jpeg(requestedDevice);
        if (direct) {
          connected = true;
          dataUri = direct.dataUri;
          bytes = direct.bytes;
          srcUsed = "v4l2-direct";
        }
      }
      const payload = {
        connected,
        device: devUsed,
        dataUri,
        bytes,
        source: srcUsed,
        cameraSource: connected ? "usb-webcam" : null,
        availableCameras,
        depthNote,
        fetchedAt: frame.fetchedAt,
      };
      return {
        content: [
          {
            type: "text",
            text: (payload.connected
              ? `USB webcam frame captured from ${payload.device || "camera"} via robot-gate :8785 (${payload.bytes} bytes).`
              : `Camera offline (${payload.source}): inline fallback SVG returned (${payload.bytes} bytes).`) +
              (depthNote && want === "auto" ? ` ${depthNote}.` : ""),
          },
        ],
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
          content: [
            {
              type: "text",
              text: `DENY (INVALID_POSE): Unknown pose '${pose}'. Expected one of: ${Object.keys(BOB_NAMED_POSES).join(", ")}.`,
            },
          ],
          structuredContent: {
            moved: false,
            pose,
            liveDispatched: false,
            proposal: null,
            state: stateBefore,
          },
        };
      }

      const liveHardware = Boolean(args.liveHardware);
      const estopVerified = Boolean(args.estopVerified);
      const rawSpeed = Number(args.speedPct);
      const speedPct = Number.isFinite(rawSpeed)
        ? Math.max(1, Math.min(100, rawSpeed))
        : Math.max(10, Math.round((stateBefore.trust.speedScale || 0.3) * 100));
      const targetGripperPct =
        args.gripperPct !== undefined ? clampPct(args.gripperPct, poseSpec.gripper_pct) : poseSpec.gripper_pct;

      const velocity_mps = Math.max(
        0.01,
        Number(((speedPct / 100) * stateBefore.limits.maxVelocityMps).toFixed(4)),
      );
      const force_n = Math.min(5.0, stateBefore.limits.maxForceN);

      // FIRST check swept path from current tcp_m to target named pose via evaluateSweptPlan (fail-closed!)
      const proposal = evaluateSweptPlan({
        goal: `Move Bob to pose '${pose}' (${poseSpec.label})`,
        steps: [
          {
            label: poseSpec.label,
            tool: pose === "home" ? "arm.home" : "arm.move_bounded",
            target_m: [...poseSpec.tcp_xyz_m],
            velocity_mps,
            force_n,
          },
        ],
        startTcp_m: stateBefore.tcp_m,
        envelope: stateBefore.envelope,
        limits: stateBefore.limits,
        trustLevel: stateBefore.trust.level,
        signatureValid: stateBefore.initialized ? stateBefore.charter.signed : true,
        softwareHold: stateBefore.estop.softwareHold,
        mode: liveHardware ? "execute" : "preview",
        initialized: stateBefore.initialized,
        presetId: stateBefore.preset,
      });

      const denyCodes = [...proposal.denyCodes];
      if (liveHardware) {
        if (stateBefore.trust.levelNumber < 1 && !denyCodes.includes("L0_OBSERVE_SHADOW_DENY")) {
          denyCodes.push("L0_OBSERVE_SHADOW_DENY");
        }
        if (!estopVerified && !denyCodes.includes("ESTOP_VERIFICATION_REQUIRED")) {
          denyCodes.push("ESTOP_VERIFICATION_REQUIRED");
        }
      }

      if (!proposal.approved || denyCodes.length > 0) {
        const denyProposal = { ...proposal, approved: false, denyCodes };
        const denyReceipt = {
          ...proposal.receiptPreview,
          receiptId: `rcpt-${sha256Hex(proposal.planHash + pose + Date.now()).slice(0, 12)}`,
          verdict: "DENY",
          denyCodes,
          executed: false,
          pose,
          liveHardware,
        };
        pushRuntimeReceipt(workspaceDir, denyReceipt);
        if (stateBefore.initialized) {
          recordSignedReceiptOnDisk({ workspaceDir, receipt: denyReceipt });
        }
        const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
        const recoveryLine = denyCodes.includes("L0_OBSERVE_SHADOW_DENY")
          ? '\nNext step: Motors stay locked in read-only Observe mode (L0_OBSERVE). Open the Workbench Trust Ladder (open_workbench(tab="cell")), verify workspace clearance and your physical ISO 13850 E-stop, then promote to L1_ATOMIC.'
          : "";
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `POSE MOVE DENIED (${denyCodes.join(", ")}): '${pose}' (${poseSpec.label}) blocked by pre-flight gate.\nTrust: ${stateBefore.trust.level} | Software HOLD: ${stateBefore.estop.softwareHold ? "LATCHED" : "clear"} | liveHardware: ${liveHardware} | estopVerified: ${estopVerified}${recoveryLine}`,
            },
          ],
          structuredContent: {
            moved: false,
            pose,
            liveDispatched: false,
            proposal: denyProposal,
            state: nextState,
          },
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
          confirm_hardware_estop: true,
        });
        const poseRejected =
          !bridgeResponse.ok ||
          bridgeResponse.data?.ok === false ||
          bridgeResponse.data?.allowed === false ||
          bridgeResponse.data?.decision === "DENY";
        if (poseRejected) {
          const bridgeReason =
            bridgeResponse.data?.reason ||
            bridgeResponse.data?.detail ||
            bridgeResponse.error ||
            "bridge error";
          const denyReceipt = {
            ...proposal.receiptPreview,
            receiptId: `rcpt-${sha256Hex(proposal.planHash + "bridge-pose-deny" + Date.now()).slice(0, 12)}`,
            verdict: "DENY",
            denyCodes: ["BRIDGE_EXECUTION_DENIED"],
            executed: false,
            pose,
            liveHardware: true,
            bridgeError: bridgeReason,
          };
          pushRuntimeReceipt(workspaceDir, denyReceipt);
          if (stateBefore.initialized) {
            recordSignedReceiptOnDisk({ workspaceDir, receipt: denyReceipt });
          }
          if (/HARD_RECEIPT_LATCH_DISARMED|HARD_RECEIPT_LATCH_INVALID/i.test(bridgeReason)) {
            patchRuntimeState(workspaceDir, STATE_DIR, { armed: false });
          }
          const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `LIVE POSE MOVE DENIED BY BRIDGE: '${pose}' rejected (${bridgeReason}).`,
              },
            ],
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
              state: nextState,
            },
          };
        }
        liveDispatched = true;
      }

      let liveServos = null;
      if (liveDispatched) {
        liveServos = await bridge.readLiveServos();
      }

      const nextTcp = [...poseSpec.tcp_xyz_m];
      const nextJoints = mergeJointsWithLiveAndGripper(
        computeAnalyticalJoints(stateBefore.preset, nextTcp, stateBefore.joints),
        {
          liveJoints: liveServos?.ok ? liveServos.joints : null,
          poseJointsDeg: poseSpec.joints_deg,
          gripperPct: targetGripperPct,
        },
      );

      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        tcp_m: nextTcp,
        joints: nextJoints,
        poseJointsDeg: { ...poseSpec.joints_deg },
        gripperPct: targetGripperPct,
        lastProposal: proposal,
        ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}),
        ...(liveHardware && estopVerified
          ? {
              estop: {
                ...(rt.estop || {}),
                hardwareStatus: "VERIFIED_OPERATOR",
                softwareHold: false,
              },
            }
          : {}),
      });

      if (stateBefore.initialized && liveDispatched) {
        incrementCleanRunsOnDisk(workspaceDir);
      }

      let receipt = {
        ...proposal.receiptPreview,
        receiptId: `rcpt-${sha256Hex(proposal.planHash + pose + Date.now()).slice(0, 12)}`,
        verdict: "ALLOW",
        denyCodes: [],
        executed: true,
        pose,
        liveHardware,
        liveDispatched,
        finalTcp_m: nextTcp,
        gripperPct: targetGripperPct,
        estopVerified,
      };
      if (stateBefore.initialized) {
        receipt = recordSignedReceiptOnDisk({ workspaceDir, receipt });
        appendAuditEntry(
          workspaceDir,
          "BOB_MOVE_POSE",
          {
            pose,
            label: poseSpec.label,
            tcp_m: nextTcp,
            gripperPct: targetGripperPct,
            speedPct,
            liveHardware,
            liveDispatched,
            planHash: proposal.planHash,
          },
          "graft-workbench",
        );
      }
      pushRuntimeReceipt(workspaceDir, receipt);

      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
      return {
        content: [
          {
            type: "text",
            text: [
              `Bob pose '${pose}' (${poseSpec.label}) ${liveDispatched ? "DISPATCHED TO LIVE HARDWARE (:8785)" : "updated in simulation"}.`,
              `TCP: [${nextTcp.map((v) => `${(v * 1000).toFixed(1)}mm`).join(", ")}] | Gripper: ${targetGripperPct}% | Margin: ${proposal.minMarginMm} mm`,
              `Receipt: ${receipt.receiptId}${receipt.signature ? ` (Ed25519 signed, kid=${receipt.signature.kid})` : ""}`,
            ].join("\n"),
          },
        ],
        structuredContent: {
          moved: true,
          pose,
          liveDispatched,
          proposal,
          ...(bridgeResponse ? { bridgeResponse } : {}),
          state: nextState,
        },
      };
    }

    case "app_command_gripper": {
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });
      const action = String(args.action || "set").trim().toLowerCase();
      if (!["set", "open", "close"].includes(action)) {
        return {
          isError: true,
          content: [{ type: "text", text: `DENY: Invalid gripper action '${action}'. Expected 'set', 'open', or 'close'.` }],
          structuredContent: {
            gripperPct: stateBefore.gripperPct,
            liveDispatched: false,
            state: stateBefore,
          },
        };
      }

      const targetPct =
        action === "open"
          ? 95
          : action === "close"
            ? 10
            : clampPct(args.positionPct, stateBefore.gripperPct ?? 50);

      const liveHardware = Boolean(args.liveHardware);
      const estopVerified = Boolean(args.estopVerified);

      if (stateBefore.estop.softwareHold) {
        return {
          isError: true,
          content: [{ type: "text", text: "DENY (SOFTWARE_ESTOP_LATCHED): Cannot command gripper while software HOLD is active." }],
          structuredContent: {
            gripperPct: stateBefore.gripperPct,
            liveDispatched: false,
            state: stateBefore,
          },
        };
      }

      if (liveHardware) {
        if (stateBefore.initialized && !stateBefore.charter.signed) {
          return {
            isError: true,
            content: [{ type: "text", text: "DENY (ERR_INVALID_SIGNATURE): Cannot actuate live gripper while charter signature is invalid." }],
            structuredContent: {
              gripperPct: stateBefore.gripperPct,
              liveDispatched: false,
              state: stateBefore,
            },
          };
        }
        if (stateBefore.trust.levelNumber < 1 || !estopVerified) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `DENY: Live gripper actuation requires trust >= L1_ATOMIC (current: ${stateBefore.trust.level}) AND estopVerified=true.`,
              },
            ],
            structuredContent: {
              gripperPct: stateBefore.gripperPct,
              liveDispatched: false,
              state: stateBefore,
            },
          };
        }
      }

      const bridge = createBridgeForState(workspaceDir, stateBefore);
      let liveDispatched = false;
      let bridgeResponse = null;

      if (liveHardware && isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
        bridgeResponse = await bridge.commandGripper({
          action,
          position_pct: targetPct,
          live_hardware: true,
          confirm_hardware_estop: true,
          force_n: Math.min(5.0, stateBefore.limits.maxForceN),
        });
        if (!bridgeResponse.ok || bridgeResponse.data?.ok === false) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `LIVE GRIPPER COMMAND DENIED BY BRIDGE: ${bridgeResponse.error || "bridge rejected gripper command"}`,
              },
            ],
            structuredContent: {
              gripperPct: stateBefore.gripperPct,
              liveDispatched: false,
              bridgeResponse,
              state: stateBefore,
            },
          };
        }
        liveDispatched = true;
      }

      let liveServos = null;
      if (liveDispatched) {
        liveServos = await bridge.readLiveServos();
      }

      const nextJoints = stateBefore.joints.map((j, idx) =>
        idx === 5 || String(j.name || "").toLowerCase() === "gripper"
          ? {
              ...j,
              deg: Number(targetPct.toFixed(2)),
              rad: Number(((targetPct * Math.PI) / 180).toFixed(4)),
            }
          : j,
      );

      patchRuntimeState(workspaceDir, STATE_DIR, {
        gripperPct: targetPct,
        joints: nextJoints,
        ...(liveServos?.ok && liveServos.joints.length > 0 ? { liveJoints: liveServos.joints } : {}),
      });

      if (stateBefore.initialized) {
        appendAuditEntry(
          workspaceDir,
          "GRIPPER_COMMAND",
          { action, positionPct: targetPct, liveHardware, liveDispatched },
          "graft-workbench",
        );
      }

      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR), { liveServos });
      return {
        content: [
          {
            type: "text",
            text: `Gripper ${action} -> ${targetPct}% (${liveDispatched ? "dispatched to robot-gate :8785" : "simulation"}).`,
          },
        ],
        structuredContent: {
          gripperPct: targetPct,
          liveDispatched,
          ...(bridgeResponse ? { bridgeResponse } : {}),
          state: nextState,
        },
      };
    }

    case "app_arm_hardware": {
      if (typeof args.armed !== "boolean") {
        const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: false });
        return {
          isError: true,
          content: [{ type: "text", text: "DENY: 'armed' boolean parameter is required." }],
          structuredContent: {
            armed: stateBefore.armed,
            liveDispatched: false,
            state: stateBefore,
          },
        };
      }

      const targetArmed = args.armed;
      const estopVerified = Boolean(args.estopVerified);
      const stateBefore = await loadEnrichedCellState(workspaceDir, { probeLive: true, readServos: false });

      if (targetArmed) {
        if (stateBefore.estop.softwareHold) {
          return {
            isError: true,
            content: [{ type: "text", text: "DENY (SOFTWARE_ESTOP_LATCHED): Cannot arm hardware while software HOLD is active." }],
            structuredContent: {
              armed: false,
              liveDispatched: false,
              state: stateBefore,
            },
          };
        }
        if (stateBefore.initialized && !stateBefore.charter.signed) {
          return {
            isError: true,
            content: [{ type: "text", text: "DENY (ERR_INVALID_SIGNATURE): Cannot arm hardware while charter signature is invalid." }],
            structuredContent: {
              armed: false,
              liveDispatched: false,
              state: stateBefore,
            },
          };
        }
        if (stateBefore.trust.levelNumber < 1 || !estopVerified) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `DENY: Arming hardware requires trust >= L1_ATOMIC (current: ${stateBefore.trust.level}) AND estopVerified=true.`,
              },
            ],
            structuredContent: {
              armed: false,
              liveDispatched: false,
              state: stateBefore,
            },
          };
        }
      }

      let liveDispatched = false;
      let bridgeResponse = null;
      if (isBridgeBoundToWorkspace(workspaceDir, stateBefore)) {
        const bridge = createBridgeForState(workspaceDir, stateBefore);
        bridgeResponse = targetArmed
          ? await bridge.arm({ estop_verified: estopVerified, confirm_hardware_estop: estopVerified })
          : await bridge.disarm();
        if (targetArmed && (!bridgeResponse.ok || bridgeResponse.data?.ok === false)) {
          return {
            isError: true,
            content: [
              {
                type: "text",
                text: `ARM DENIED BY LIVE BRIDGE: ${bridgeResponse.error || "bridge refused arm request"}`,
              },
            ],
            structuredContent: {
              armed: stateBefore.armed,
              liveDispatched: false,
              bridgeResponse,
              state: stateBefore,
            },
          };
        }
        liveDispatched = Boolean(bridgeResponse.ok);
      }

      const rt = readRuntimeState(workspaceDir, STATE_DIR);
      patchRuntimeState(workspaceDir, STATE_DIR, {
        armed: targetArmed,
        ...(targetArmed && estopVerified
          ? {
              estop: {
                ...(rt.estop || {}),
                hardwareStatus: "VERIFIED_OPERATOR",
                softwareHold: false,
              },
            }
          : {}),
      });

      if (stateBefore.initialized) {
        appendAuditEntry(
          workspaceDir,
          targetArmed ? "HARDWARE_ARMED" : "HARDWARE_DISARMED",
          { armed: targetArmed, estopVerified, liveDispatched },
          "graft-workbench",
        );
      }

      const nextState = enrichCellState(workspaceDir, loadCellState(workspaceDir, STATE_DIR));
      return {
        content: [
          {
            type: "text",
            text: `Hardware ${targetArmed ? "ARMED" : "DISARMED"}${liveDispatched ? " on robot-gate :8785" : " (local simulation state)"}.`,
          },
        ],
        structuredContent: {
          armed: targetArmed,
          liveDispatched,
          ...(bridgeResponse ? { bridgeResponse } : {}),
          state: nextState,
        },
      };
    }

    case "run_compliance_check": {
      const checkName = String(args.check || "summary").trim().toLowerCase();
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      if (checkName === "summary") {
        const summary = await runComplianceSummary(targetDir);
        const lines = [
          `Compliance Summary (${targetDir}): ${summary.passCount}/${summary.totalChecks} PASS` +
            (summary.failCount ? `, ${summary.failCount} FAIL` : ""),
          ...summary.checks.map((c) => `  - [${c.status}] ${c.check}: ${c.detail}`),
          `Safety note: ${summary.safety_note}`,
        ];
        return {
          content: [{ type: "text", text: lines.join("\n") }],
          structuredContent: summary,
        };
      }
      const res = await runSingleComplianceCheck(checkName, targetDir);
      return {
        content: [
          {
            type: "text",
            text: `[${res.status}] ${res.check} (${targetDir}): ${res.detail}\nSafety note: software compliance records carry 0 PL/SIL credit; pair with hardwired ISO 13850 E-stop.`,
          },
        ],
        structuredContent: { ...res, cellDir: targetDir, software_pl_sil_credit: 0 },
      };
    }

    case "check_annex_m_contact": {
      const verdict = evaluateAnnexMContact(
        args.body_region ?? args.bodyRegion,
        args.force_n ?? args.forceN,
        args.pressure_n_cm2 ?? args.pressureNCm2 ?? null,
        Boolean(args.transient),
      );
      const text = [
        `ISO 10218-2:2025 Annex M ${verdict.verdict}: ${verdict.body_region} (${verdict.contact_mode})`,
        `Force: ${verdict.force_n ?? "n/a"} N (limit: ${verdict.max_force_n !== null ? `${verdict.max_force_n} N` : "PROHIBITED"})` +
          (verdict.pressure_n_cm2 !== null
            ? ` · Pressure: ${verdict.pressure_n_cm2} N/cm2 (limit: ${verdict.max_pressure_n_cm2 !== null ? `${verdict.max_pressure_n_cm2} N/cm2` : "PROHIBITED"})`
            : ""),
        ...(verdict.reasons.length ? [`Reasons: ${verdict.reasons.join("; ")}`] : []),
        "Safety note: 0 PL/SIL software reference; physical PFL measurement and hardwired ISO 13850 E-stop required.",
      ].join("\n");
      return {
        content: [{ type: "text", text }],
        structuredContent: verdict,
      };
    }

    case "export_compliance_bundle": {
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      const res = await exportComplianceBundleInternal(args.bundle, args, targetDir);
      const text = res.ok
        ? `Exported ${res.bundle} (${targetDir}, lang=${res.lang}).\n${res.output.slice(0, 600)}\nSafety note: 0 PL/SIL software documentation artifact; conformity decisions rest with manufacturer/integrator.`
        : `Export ${res.bundle} failed (${targetDir}): ${res.error || res.output.slice(0, 400)}`;
      return {
        isError: !res.ok,
        content: [{ type: "text", text }],
        structuredContent: res,
      };
    }

    case "app_run_compliance": {
      const action = String(args.action || "summary").trim().toLowerCase();
      if (action === "annex_m") {
        const verdict = evaluateAnnexMContact(
          args.body_region ?? args.bodyRegion,
          args.force_n ?? args.forceN,
          args.pressure_n_cm2 ?? args.pressureNCm2 ?? null,
          Boolean(args.transient),
        );
        return {
          content: [{ type: "text", text: `Annex M ${verdict.verdict}: ${verdict.body_region} (${verdict.contact_mode})` }],
          structuredContent: { action: "annex_m", annexM: verdict },
        };
      }
      const targetDir = await resolveComplianceCellDir(workspaceDir, args.workspaceDir || args.workspace_dir);
      if (action === "export") {
        const res = await exportComplianceBundleInternal(args.bundle, args, targetDir);
        return {
          content: [{ type: "text", text: res.ok ? `Exported ${res.bundle}` : `Export failed: ${res.error || res.output}` }],
          structuredContent: { action: "export", exportResult: res },
        };
      }
      if (action === "check" && args.check) {
        const res = await runSingleComplianceCheck(args.check, targetDir);
        return {
          content: [{ type: "text", text: `[${res.status}] ${res.check}: ${res.detail}` }],
          structuredContent: { action: "check", checkResult: res },
        };
      }
      const summary = await runComplianceSummary(targetDir);
      return {
        content: [{ type: "text", text: `Compliance Summary: ${summary.passCount}/${summary.totalChecks} PASS` }],
        structuredContent: { action: "summary", summary },
      };
    }

    /* ---------- Workbench chat + scene marks (information only) ---------- */
    case "workbench_say": {
      const res = appendChatMessage(workspaceDir, {
        role: "assistant",
        text: args.text,
        marks: Array.isArray(args.marks) ? args.marks : undefined,
      });
      if (!res.ok) {
        return { isError: true, content: [{ type: "text", text: `workbench_say: ${res.error}` }], structuredContent: res };
      }
      return {
        content: [{ type: "text", text: `ok: posted to the Workbench chat (message ${res.message.id}).` }],
        structuredContent: { ok: true, id: res.message.id },
      };
    }

    case "app_chat": {
      const action = String(args.action || "list").trim().toLowerCase();
      if (action === "append") {
        const res = appendChatMessage(workspaceDir, { role: "operator", text: args.text });
        if (!res.ok) {
          return { isError: true, content: [{ type: "text", text: `app_chat: ${res.error}` }], structuredContent: res };
        }
        return {
          content: [{ type: "text", text: `Chat message ${res.message.id} saved.` }],
          structuredContent: { ok: true, message: res.message, cursor: res.message.id },
        };
      }
      if (action === "list") {
        const res = listChatMessages(workspaceDir, args.since);
        return {
          content: [{ type: "text", text: `${res.messages.length} new chat message(s); cursor ${res.cursor}.` }],
          structuredContent: res,
        };
      }
      if (action === "dispatch") {
        const disp = await dispatchChatToLoadedLlm(workspaceDir, args.text, args.prompt);
        return {
          content: [{ type: "text", text: disp.ok ? `Dispatched chat via ${disp.backend}.` : (disp.error || "Dispatch unavailable.") }],
          structuredContent: disp,
        };
      }
      return { isError: true, content: [{ type: "text", text: `app_chat: unknown action '${action}' (append, list, or dispatch).` }] };
    }

    case "get_scene_marks": {
      const doc = readSceneMarks(workspaceDir);
      const p = scenePaths(workspaceDir);
      const content = [{ type: "text", text: formatSceneMarksText(doc) }];
      let imageKind = null;
      for (const [kind, file] of [["marked", p.marked], ["frame", p.frame]]) {
        try {
          const buf = fs.readFileSync(file);
          content.push({ type: "image", data: buf.toString("base64"), mimeType: "image/jpeg" });
          imageKind = kind;
          break;
        } catch {
          // try the next image
        }
      }
      if (imageKind === "marked" && doc.frame?.markedRevision !== doc.revision) {
        content[0].text += "\nThe attached picture was drawn before the latest mark change, so it may not show every mark listed above.";
      } else if (imageKind === "frame") {
        content[0].text += "\nThe attached picture is the saved frame without marks drawn on it.";
      } else if (!imageKind) {
        content[0].text += "\nNo camera frame has been saved with the marks yet.";
      }
      let depthImage = null;
      if (args.includeDepth) {
        let buf = null;
        if (doc.frame?.source === "oakd-lite") {
          try {
            buf = fs.readFileSync(p.depthVis);
            depthImage = "marked frame";
          } catch {
            buf = null;
          }
        }
        if (!buf && !(doc.frame?.file && doc.frame?.source !== "oakd-lite")) {
          const client = depthClientFromEnv();
          const snap = sanitizeSnapshotId(doc.frame?.snapshot);
          let res = snap ? await client.depthVisJpeg(snap) : { ok: false };
          if (res.ok) depthImage = "marked frame";
          else {
            res = await client.depthVisJpeg(null);
            if (res.ok) depthImage = "live frame";
          }
          if (res.ok) buf = res.buffer;
        }
        if (buf) {
          content.push({ type: "image", data: buf.toString("base64"), mimeType: "image/jpeg" });
          content[0].text += `\nThe last picture is the OAK-D depth colormap of the ${depthImage} (blue near, red far at about 3 m, black = no stereo depth). ${DEPTH_NOTICE}`;
        } else {
          content[0].text += doc.frame?.file && doc.frame?.source !== "oakd-lite"
            ? "\nNo depth picture: the marks sit on a USB webcam frame, and depth only comes with OAK-D Lite frames."
            : "\nNo depth picture: the OAK-D depth sidecar is not reachable.";
        }
      }
      return {
        content,
        structuredContent: { ...doc, image: imageKind, depthImage, notice: SCENE_INFO_NOTICE },
      };
    }

    case "annotate_scene": {
      const pre = normalizeSceneMark(args, "model");
      if (pre.error) {
        return { isError: true, content: [{ type: "text", text: `annotate_scene: ${pre.error}` }], structuredContent: { ok: false, error: pre.error } };
      }
      const depth = await measureMarkDepth(pre.mark, readSceneMarks(workspaceDir).frame);
      const res = upsertSceneMark(workspaceDir, args, "model", { depth });
      if (!res.ok) {
        return { isError: true, content: [{ type: "text", text: `annotate_scene: ${res.error}` }], structuredContent: res };
      }
      const m = res.mark;
      return {
        content: [
          {
            type: "text",
            text: `ok: mark ${m.id} "${m.label}" (${m.role}, ${m.kind}) saved${formatMarkDepth(m.depth)}; it shows on the Workbench camera card on the next poll. ${m.depth ? `${DEPTH_NOTICE} ` : ""}${SCENE_INFO_NOTICE}`,
          },
        ],
        structuredContent: { ok: true, mark: m, count: res.doc.marks.length },
      };
    }

    case "app_scene_marks": {
      const action = String(args.action || "list").trim().toLowerCase();
      const p = scenePaths(workspaceDir);
      if (action === "list") {
        const doc = readSceneMarks(workspaceDir);
        return {
          content: [{ type: "text", text: `${doc.marks.length} scene mark(s).` }],
          structuredContent: { ok: true, ...doc },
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
        const compositeStale = Boolean(
          args.markedDataUri !== undefined && !hasMark && hasMarkedRev && requestedMarkedRev !== preDoc.revision,
        );
        if (hasMark) {
          const pre = normalizeSceneMark(args.mark, "operator");
          if (pre.error) {
            return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${pre.error}` }], structuredContent: { ok: false, error: pre.error } };
          }
        }
        const imgArgs = compositeStale ? { frameDataUri: args.frameDataUri } : args;
        const img = writeSceneImages(workspaceDir, imgArgs);
        if (!img.ok) {
          return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${img.error}` }], structuredContent: img };
        }
        // The frame this save belongs to: the one written now, else the saved one.
        const newFrameSource = args.frameSource === "oakd-lite" || args.frameSource === "usb-webcam" ? args.frameSource : null;
        const newSnapshot = sanitizeSnapshotId(args.snapshot);
        const frameForDepth = img.written.frame
          ? { file: "scene_frame.jpg", source: newFrameSource || (newSnapshot ? "oakd-lite" : "usb-webcam"), snapshot: newSnapshot }
          : preDoc.frame;
        if (img.written.frame) {
          // Keep the depth that matches the saved frame: pin the snapshot and store its colormap.
          try {
            fs.unlinkSync(p.depthVis);
          } catch {
            // none saved
          }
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
          const depth = await measureMarkDepth(pre.mark, frameForDepth);
          const res = upsertSceneMark(workspaceDir, args.mark, "operator", { depth });
          if (!res.ok) {
            return { isError: true, content: [{ type: "text", text: `app_scene_marks: ${res.error}` }], structuredContent: res };
          }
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
        return {
          content: [
            {
              type: "text",
              text: compositeStale
                ? `Skipped stale composite (rendered rev ${requestedMarkedRev}, current rev ${doc.revision}).`
                : (mark ? `Saved mark ${mark.id} "${mark.label}"${formatMarkDepth(mark.depth)}.` : "Saved scene images."),
            },
          ],
          structuredContent: { ok: true, stale: compositeStale, mark, ...doc },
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
        if (doc.marks.length === before) {
          return { isError: true, content: [{ type: "text", text: `app_scene_marks: no mark with id '${id}'.` }] };
        }
        let saved = writeSceneMarks(workspaceDir, doc, { bump: true });
        const compositeStale = Boolean(args.markedDataUri !== undefined && hasMarkedRev && requestedMarkedRev !== preRev);
        if (args.markedDataUri !== undefined && !compositeStale) {
          const img = writeSceneImages(workspaceDir, { markedDataUri: args.markedDataUri });
          if (img.ok) {
            saved = writeSceneMarks(workspaceDir, {
              ...saved,
              frame: { ...(saved.frame || {}), markedFile: "scene_marked.jpg", markedRevision: saved.revision },
            });
          }
        }
        return {
          content: [{ type: "text", text: `Deleted mark ${id}.` }],
          structuredContent: { ok: true, stale: compositeStale, ...saved },
        };
      }
      if (action === "pin") {
        const snap = sanitizeSnapshotId(args.snapshot);
        if (!snap) return { isError: true, content: [{ type: "text", text: "app_scene_marks: pin needs a snapshot id." }] };
        const res = await depthClientFromEnv().pin(snap);
        return {
          content: [{ type: "text", text: res.ok ? `Pinned depth snapshot ${snap}.` : `Could not pin ${snap}: ${res.error}` }],
          structuredContent: res,
        };
      }
      if (action === "clear") {
        for (const f of [p.frame, p.marked, p.depthVis]) {
          try {
            fs.unlinkSync(f);
          } catch {
            // already gone
          }
        }
        const saved = writeSceneMarks(workspaceDir, { ...readSceneMarks(workspaceDir), marks: [], frame: null }, { bump: true });
        return {
          content: [{ type: "text", text: "Cleared all scene marks and saved frames." }],
          structuredContent: { ok: true, ...saved },
        };
      }
      return { isError: true, content: [{ type: "text", text: `app_scene_marks: unknown action '${action}'.` }] };
    }

    default:
      throw Object.assign(new Error(`Unknown tool: ${name}`), { jsonRpcCode: -32601 });
  }
}

/* -------------------------------------------------------------------------- */
/*  JSON-RPC 2.0 Stdio Protocol Engine                                        */
/* -------------------------------------------------------------------------- */

function writeMessage(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

function writeResult(id, result) {
  writeMessage({ jsonrpc: "2.0", id, result });
}

function writeError(id, code, message, data = undefined) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  writeMessage({ jsonrpc: "2.0", id, error: err });
}

const MCP_PROMPTS = Object.freeze([
  {
    name: "setup-robot-cell",
    description:
      "Scan connected arms or cameras and open the visual Cell Scaffolder to create a signed read-only (L0_OBSERVE) robot cell.",
    arguments: [
      {
        name: "preset",
        description:
          "Optional robot preset (demo-arm, so-arm101, ur5e, fairino-fr5, xarm6, asimov-1).",
        required: false,
      },
    ],
  },
  {
    name: "preview-safe-move",
    description:
      "Run a swept-path collision preview to a named pose or target point in the inline Motion Approval card before energizing motors.",
    arguments: [
      {
        name: "pose",
        description: "Optional named pose (home, ready, inspect_mat, retract).",
        required: false,
      },
    ],
  },
  {
    name: "check-cell-health",
    description:
      "Run a read-only check of USB serial arms, cameras, bridge health, ROBOT.md signature, and active fault logs.",
    arguments: [],
  },
  {
    name: "record-phone-bench",
    description:
      "Open the Workbench Bench tab and start a read-only bench observation and signed receipt recording session (with optional LAN phone viewing).",
    arguments: [
      {
        name: "lan",
        description: "Set to 'true' to include LAN phone viewing commands on a trusted bench network.",
        required: false,
      },
    ],
  },
]);

function buildPromptMessages(name, args = {}) {
  const a = args && typeof args === "object" ? args : {};
  switch (name) {
    case "setup-robot-cell": {
      const presetHint = typeof a.preset === "string" && a.preset.trim()
        ? ` using preset "${a.preset.trim()}"`
        : "";
      return {
        description: MCP_PROMPTS[0].description,
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text:
                `Call get_cell_status first to check existing files and scan local USB arms and cameras. ` +
                `If no cell is initialized yet, immediately open scaffold_robot_cell (writeNow: false)${presetHint} ` +
                `so I can review and sign a new read-only L0_OBSERVE cell visually. Keep your reply to 2-4 plain-English lines.`,
            },
          },
        ],
      };
    }
    case "preview-safe-move": {
      const pose = typeof a.pose === "string" && a.pose.trim() ? a.pose.trim() : "ready";
      return {
        description: MCP_PROMPTS[1].description,
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text:
                `Call propose_motion({ pose: "${pose}" }) to preview a swept-path collision check to the ${pose} pose ` +
                `in the inline Motion Approval card without energizing motors. Summarize the verdict, clearance margin, and whether ` +
                `motors are locked in read-only Observe mode (L0_OBSERVE) in 2-4 plain-English lines.`,
            },
          },
        ],
      };
    }
    case "check-cell-health": {
      return {
        description: MCP_PROMPTS[2].description,
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text:
                `Run read-only diagnostics in L0_OBSERVE: call get_cell_status and open_workbench(tab="bench") to inspect ` +
                `connected USB serial devices, V4L2 cameras, local bridge (:8785) / gateway (:8080) reachability, ROBOT.md ` +
                `Ed25519 signature status, and any .robot-gate/fault.json file. Summarize actionable findings concisely without actuating motors.`,
            },
          },
        ],
      };
    }
    case "record-phone-bench": {
      const wantLan = String(a.lan || "").toLowerCase() === "true";
      return {
        description: MCP_PROMPTS[3].description,
        messages: [
          {
            role: "user",
            content: {
              type: "text",
              text:
                `Call get_cell_status and open_workbench(tab="bench") to check live camera and servo telemetry in read-only Observe mode, ` +
                `then provide the ${wantLan ? "LAN bench (--open --lan) and agy remote-control" : "local bench (--open)"} commands ` +
                `with uvx fallback and confirm receipts append to .robot-gate/gate_receipt.json and .robot-gate/audit_log.jsonl.`,
            },
          },
        ],
      };
    }
    default:
      return null;
  }
}

async function handleRequest(req) {
  const { id, method, params } = req;
  const isNotification = id === undefined || id === null;

  try {
    switch (method) {
      case "initialize": {
        // Answer with the client's version when we support it, otherwise our latest (MCP lifecycle spec).
        const requestedVersion =
          typeof params?.protocolVersion === "string" ? params.protocolVersion.trim() : "";
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(requestedVersion)
          ? requestedVersion
          : SUPPORTED_PROTOCOL_VERSIONS[0];
        const clientExtensions =
          params?.capabilities?.extensions && typeof params.capabilities.extensions === "object"
            ? params.capabilities.extensions
            : null;
        const clientMcpUi =
          clientExtensions?.["io.modelcontextprotocol/ui"] &&
          typeof clientExtensions["io.modelcontextprotocol/ui"] === "object"
            ? clientExtensions["io.modelcontextprotocol/ui"]
            : null;
        const negotiatedMimeTypes =
          Array.isArray(clientMcpUi?.mimeTypes) && clientMcpUi.mimeTypes.includes(MCP_APP_MIME)
            ? [MCP_APP_MIME]
            : [MCP_APP_MIME];
        const extensions = {
          "io.modelcontextprotocol/ui": {
            mimeTypes: negotiatedMimeTypes,
          },
          "com.google.antigravity/ui": {
            entrypoints: ["aux_pane", "global", "file"],
          },
        };
        if (!isNotification) {
          writeResult(id, {
            protocolVersion,
            capabilities: {
              tools: {},
              resources: {},
              prompts: {},
              extensions,
            },
            serverInfo: {
              name: SERVER_NAME,
              version: SERVER_VERSION,
            },
            instructions:
              "Graft Robotics Workbench MCP server (0 PL/SIL software boundary; never replaces a physical ISO 13850 E-stop). Prefer opening inline visual cards (open_workbench, scaffold_robot_cell preview, propose_motion) instead of dumping raw JSON or joint arrays into chat. When a visual card renders, keep your chat response to 2-4 concise plain-English lines. Explain L0_OBSERVE as read-only Observe mode for newcomers so they know motors stay locked until they verify workspace clearance and E-stop and promote to L1_ATOMIC. Always call propose_motion before execute_verified_motion, and never claim software_hold replaces a physical E-stop.",
          });
        }
        return;
      }

      case "notifications/initialized":
      case "initialized":
      case "notifications/cancelled":
      case "notifications/roots/list_changed":
      case "$/cancelRequest":
        return;

      case "ping": {
        if (!isNotification) writeResult(id, {});
        return;
      }

      case "tools/list": {
        if (!isNotification) {
          writeResult(id, { tools: TOOL_DEFINITIONS });
        }
        return;
      }

      case "tools/call": {
        const toolName = params?.name;
        const toolArgs = params?.arguments || {};
        if (!toolName || typeof toolName !== "string") {
          if (!isNotification) writeError(id, -32602, "Invalid params: missing tool name");
          return;
        }
        const result = await handleToolCall(toolName, toolArgs);
        if (!isNotification) writeResult(id, result);
        return;
      }

      case "resources/list": {
        if (!isNotification) {
          const resources = [
            ...Object.entries(UI_RESOURCES).map(([uri, meta]) => ({
              uri,
              name: meta.name,
              description: meta.description,
              mimeType: meta.mimeType,
              _meta: UI_CSP_META,
            })),
            {
              uri: "graft://cell/state",
              name: "Graft Cell State",
              description:
                "Current robot cell envelope, trust ladder tier, Ed25519 charter status, hardware probe, and receipts (JSON).",
              mimeType: "application/json",
            },
          ];
          writeResult(id, { resources });
        }
        return;
      }

      case "resources/read": {
        const uri = params?.uri;
        if (!uri || typeof uri !== "string") {
          if (!isNotification) writeError(id, -32602, "Invalid params: missing resource uri");
          return;
        }
        if (uri in UI_RESOURCES) {
          const html = readUiHtml(uri);
          if (!isNotification) {
            writeResult(id, {
              contents: [
                {
                  uri,
                  mimeType: MCP_APP_MIME,
                  text: html,
                  _meta: UI_CSP_META,
                },
              ],
            });
          }
          return;
        }
        if (uri === "graft://cell/state") {
          const state = await loadEnrichedCellState(getActiveWorkspaceDir(), {
            probeLive: true,
            readServos: true,
            allowAutoBind: true,
          });
          if (!isNotification) {
            writeResult(id, {
              contents: [
                {
                  uri,
                  mimeType: "application/json",
                  text: JSON.stringify(state, null, 2),
                },
              ],
            });
          }
          return;
        }
        if (!isNotification) {
          writeError(id, -32002, `Resource not found: ${uri}`);
        }
        return;
      }

      case "resources/templates/list": {
        if (!isNotification) writeResult(id, { resourceTemplates: [] });
        return;
      }

      case "prompts/list": {
        if (!isNotification) writeResult(id, { prompts: MCP_PROMPTS });
        return;
      }

      case "prompts/get": {
        const promptName = params?.name;
        const promptResult = typeof promptName === "string" ? buildPromptMessages(promptName, params?.arguments) : null;
        if (!promptResult) {
          if (!isNotification) writeError(id, -32602, `Unknown prompt: ${String(promptName || "")}`);
          return;
        }
        if (!isNotification) writeResult(id, promptResult);
        return;
      }

      default: {
        if (!isNotification) {
          writeError(id, -32601, `Method not found: ${method}`);
        }
      }
    }
  } catch (err) {
    if (!isNotification) {
      const code = typeof err?.jsonRpcCode === "number" ? err.jsonRpcCode : -32603;
      writeError(id, code, err?.message || "Internal server error");
    }
  }
}

/* -------------------------------------------------------------------------- */
/*  Main Stdio Loop                                                           */
/* -------------------------------------------------------------------------- */

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

// Serialize message handling so stateful tool calls never race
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
    if (msg && msg.id !== undefined) {
      writeError(msg.id, -32600, "Invalid JSON-RPC 2.0 request");
    }
    return;
  }

  queue = queue.then(() => handleRequest(msg)).catch((err) => {
    process.stderr.write(`[graft-mcp] unhandled error: ${err?.stack || err}\n`);
  });
});

rl.on("close", () => {
  queue.finally(() => process.exit(0));
});
