#!/usr/bin/env node
/**
 * Graft Robotics - SessionStart pre-flight hook (Antigravity & Claude Code).
 * Offline, read-only, zero network calls. Software checks give 0 PL/SIL credit;
 * never replace a hardwired ISO 13850 E-stop.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { resolveCellPublicKeys, verifyRobotMdSignature } from "./cell-scaffolder.mjs";

const KEY_ROBOTICS_SKILLS = [
  "mujoco-studio-sidecar", "mujoco-playground", "rgb-object-localization", "workspace-calibration",
  "visual-servoing", "pick-and-place", "motion-planning", "sim2real-gauntlet", "iteration", "so101-bringup",
];
const TIER_NUM_MAP = { 0: "L0_OBSERVE", 1: "L1_ATOMIC", 2: "L2_SUPERVISED", 3: "L3_FROZEN" };

function readStdinSync() {
  try {
    return fs.readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function safeJsonParse(raw) {
  if (!raw || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function readJsonFileSafe(filePath) {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function isClaudeCodeSessionStart(payload) {
  if (!payload || typeof payload !== "object") return false;
  if (payload.hook_event_name === "SessionStart") return true;
  return Boolean(
    typeof payload.session_id === "string" && payload.session_id.trim() &&
      !Array.isArray(payload.workspacePaths) && !Array.isArray(payload.workspace_paths) && typeof payload.workspacePath !== "string",
  );
}

function extractWorkspacePaths(payload) {
  const candidates = [];
  if (Array.isArray(payload.workspacePaths)) candidates.push(...payload.workspacePaths);
  if (Array.isArray(payload.workspace_paths)) candidates.push(...payload.workspace_paths);
  if (typeof payload.workspacePath === "string") candidates.push(payload.workspacePath);
  if (typeof payload.cwd === "string") candidates.push(payload.cwd);
  if (!candidates.length) {
    try {
      candidates.push(process.cwd());
    } catch {
      // ignore
    }
  }
  const seen = new Set();
  return candidates
    .filter((p) => typeof p === "string" && p.trim())
    .map((p) => path.resolve(p.trim()))
    .filter((p) => {
      if (seen.has(p)) return false;
      seen.add(p);
      try {
        return fs.statSync(p).isDirectory();
      } catch {
        return false;
      }
    });
}

function inspectRobotMd(filePath) {
  try {
    const content = fs.readFileSync(filePath, "utf8");
    const idMatch =
      content.slice(0, 2048).match(/^\s*(?:robot_id|cell_id)\s*:\s*["']?([^"'\r\n]+)["']?/m) ||
      content.slice(0, 600).match(/^\s*name\s*:\s*["']?([^"'\r\n]+)["']?/m);
    const signed = /<!--\s*ROBOT-MD-SIG\s+(?:v=\d+\s+)?kid=[^\s]+\s+(?:pq_kid=[0-9a-f]{8}\s+)?sig=[^\s]+\s*-->/.test(content);
    return { present: true, id: idMatch ? idMatch[1].trim() : null, signed: signed ? signatureWords(content, path.dirname(filePath)) : "unsigned" };
  } catch {
    return { present: false, id: null, signed: null };
  }
}

/** Check the signature of ROBOT.md with the cell's own public key. Say "signed" only when it checks out. */
function signatureWords(robotMd, wsDir) {
  try {
    const keys = resolveCellPublicKeys(wsDir).map((k) => k.pem);
    if (!keys.length) return "has a signature, not checked: no public key in this cell";
    return verifyRobotMdSignature(robotMd, keys).valid ? "signed" : "SIGNATURE DOES NOT CHECK OUT: changed after signing, or another key";
  } catch {
    return "has a signature, not checked here";
  }
}

/** A HOLD outlives a restart: the gate keeps it in hold.json until a person at the robot releases it. */
function savedHold(wsDir) {
  const file = path.join(wsDir, ".robot-gate", "hold.json");
  if (!fs.existsSync(file)) return null;
  const hold = readJsonFileSafe(file);
  if (hold?.latched === false) return null;
  const at = new Date(hold?.at ?? NaN);
  const when = Number.isNaN(at.getTime()) ? "" : ` (${at.toLocaleDateString("en-US", { month: "short", day: "numeric" })} at ${at.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" }).toLowerCase()})`;
  return `A HOLD is saved${when} in ${wsDir}. Only a person at the robot releases it.`;
}

function inspectTrustLadder(filePath) {
  const data = readJsonFileSafe(filePath);
  if (!data) return { present: false, tier: null };
  const raw = data.current_tier ?? data.currentTier ?? data.trust_level ?? data.trustLevel ?? data.tier ?? data.level ?? data.active_tier ?? data.levelNumber ?? null;
  const tier = typeof raw === "string" && raw.trim() ? raw.trim() : typeof raw === "number" && raw in TIER_NUM_MAP ? TIER_NUM_MAP[raw] : null;
  return { present: true, tier };
}

function inspectFaultFile(filePath) {
  try {
    const raw = fs.readFileSync(filePath, "utf8").trim();
    if (!raw) return { present: true, summary: "active fault recorded" };
    try {
      const d = JSON.parse(raw);
      return { present: true, summary: [d.code || d.fault_code || d.type || "", d.reason || d.message || d.detail || ""].filter(Boolean).join(": ") || "active fault recorded" };
    } catch {
      return { present: true, summary: raw.slice(0, 120) };
    }
  } catch {
    return { present: false, summary: null };
  }
}

function inspectWorkspace(wsDir) {
  const robotMdPath = path.join(wsDir, "ROBOT.md");
  const trustPath = path.join(wsDir, ".robot-gate", "trust_ladder.json");
  const faultPath = path.join(wsDir, ".robot-gate", "fault.json");
  const handoffPath = path.join(wsDir, ".robot-gate", "sim_handoff.json");

  const robotMd = fs.existsSync(robotMdPath) ? inspectRobotMd(robotMdPath) : { present: false, id: null, signed: null };
  const hasGateYaml = fs.existsSync(path.join(wsDir, "gate.yaml"));
  const hasEnvelope = fs.existsSync(path.join(wsDir, "envelope.json"));
  const trust = fs.existsSync(trustPath) ? inspectTrustLadder(trustPath) : { present: false, tier: null };
  const fault = fs.existsSync(faultPath) ? inspectFaultFile(faultPath) : { present: false, summary: null };
  const simHandoff = fs.existsSync(handoffPath) ? { present: true, exportedAt: readJsonFileSafe(handoffPath)?.exportedAt || null } : { present: false, exportedAt: null };

  let cal = { present: false, relPath: null, keys: [], ageHours: null, stale: false };
  for (const calPath of [path.join(wsDir, ".robot_calibration.json"), path.join(wsDir, ".robot-gate", ".robot_calibration.json")]) {
    try {
      if (!fs.existsSync(calPath)) continue;
      const ageHours = Math.max(0, (Date.now() - fs.statSync(calPath).mtimeMs) / 3600000);
      const data = readJsonFileSafe(calPath);
      cal = { present: true, relPath: path.relative(wsDir, calPath), keys: data ? Object.keys(data).slice(0, 8) : [], ageHours: Math.round(ageHours * 10) / 10, stale: ageHours > 168 };
      break;
    } catch {
      // ignore
    }
  }

  if (!robotMd.present && !hasGateYaml && !hasEnvelope && !trust.present && !fault.present && !cal.present && !simHandoff.present) return null;

  const parts = [];
  if (robotMd.present) parts.push(`ROBOT.md (${[robotMd.id, robotMd.signed].filter(Boolean).join(", ")})`);
  if (hasGateYaml) parts.push("gate.yaml");
  if (hasEnvelope) parts.push("envelope.json");
  if (trust.present) parts.push(`.robot-gate/trust_ladder.json (last saved: ${trust.tier || "parsed"})`);
  if (simHandoff.present) parts.push(simHandoff.exportedAt ? `.robot-gate/sim_handoff.json (${simHandoff.exportedAt})` : ".robot-gate/sim_handoff.json");
  if (cal.present) parts.push(`${cal.relPath} (present${cal.keys.length ? `, keys=${cal.keys.join("/")}` : ""}${cal.stale ? `, stale (${cal.ageHours}h)` : ""})`);
  if (fault.present) parts.push(`.robot-gate/fault.json (ACTIVE FAULT: ${fault.summary})`);

  return {
    wsDir,
    hold: savedHold(wsDir),
    summary: `${path.basename(wsDir)} [${wsDir}]: ${parts.join(", ")}`,
    faultAlert: fault.present
      ? `ALERT: Active fault at ${faultPath} (${fault.summary}). Stay in L0_OBSERVE, call software_hold. A person at the robot releases the HOLD (robot-gate hold release); agents never do.`
      : null,
  };
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

function detectGoogleRoboticsPlugin() {
  const candidates = [];
  if (process.env.GRAFT_ROBOTICS_PLUGIN_DIR) candidates.push(path.resolve(process.env.GRAFT_ROBOTICS_PLUGIN_DIR));
  try {
    candidates.push(path.join(os.homedir(), ".gemini", "config", "plugins", "robotics"));
  } catch {
    // ignore
  }
  for (const dir of candidates) {
    try {
      const manifestPath = path.join(dir, "plugin.json");
      if (!fs.existsSync(manifestPath)) continue;
      const manifest = readJsonFileSafe(manifestPath) || {};
      let skillDirs = [];
      try {
        skillDirs = fs.readdirSync(path.join(dir, "skills"), { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
      } catch {
        skillDirs = [];
      }
      const skillSet = new Set(skillDirs);
      return {
        installed: true,
        version: typeof manifest.version === "string" ? manifest.version : "unknown",
        skillCount: skillDirs.length,
        keySkills: KEY_ROBOTICS_SKILLS.filter((s) => skillSet.has(s)),
      };
    } catch {
      // continue
    }
  }
  return { installed: false, version: null, skillCount: 0, keySkills: [] };
}

function detectMujocoStudioSidecar() {
  const uid = typeof process.getuid === "function" ? String(process.getuid()) : String(process.env.USERNAME || process.env.USER || "default").toLowerCase().replace(/[^a-z0-9_.-]/g, "_");
  const tmpDirs = [os.tmpdir(), ...(process.platform !== "win32" && path.resolve(os.tmpdir()) !== "/tmp" ? ["/tmp"] : [])];
  const sessionCandidates = [
    ...(process.env.MUJOCO_STUDIO_SESSION_FILE ? [process.env.MUJOCO_STUDIO_SESSION_FILE] : []),
    ...tmpDirs.map((d) => path.join(d, `mujoco_studio_session_${uid}.json`)),
  ];

  for (const sessionPath of sessionCandidates) {
    try {
      if (!fs.existsSync(sessionPath)) continue;
      const data = readJsonFileSafe(sessionPath);
      if (!data) continue;
      if (Number.isInteger(Number(data.pid)) && Number(data.pid) > 0 && isPidAlive(Number(data.pid)) === false) continue;
      const statusData = typeof data.status_file === "string" && fs.existsSync(data.status_file) ? readJsonFileSafe(data.status_file) : null;
      return { active: true, workspaceDir: typeof data.workspace_dir === "string" ? data.workspace_dir : null, statusOk: typeof statusData?.ok === "boolean" ? statusData.ok : null };
    } catch {
      // ignore
    }
  }

  for (const baseTmp of tmpDirs) {
    try {
      for (const entry of fs.readdirSync(baseTmp).filter((n) => n.startsWith("mujoco_studio_")).slice(0, 8)) {
        const full = path.join(baseTmp, entry);
        if (!fs.statSync(full).isDirectory()) continue;
        const cands = [path.join(full, "status.json")];
        try {
          for (const sub of fs.readdirSync(full).slice(0, 6)) cands.push(path.join(full, sub, "status.json"));
        } catch {
          // ignore
        }
        for (const sp of cands) {
          try {
            if (!fs.existsSync(sp) || Date.now() - fs.statSync(sp).mtimeMs > 86400000) continue;
            const st = readJsonFileSafe(sp);
            if (st) return { active: true, workspaceDir: typeof st.workspace_dir === "string" ? st.workspace_dir : null, statusOk: typeof st.ok === "boolean" ? st.ok : null };
          } catch {
            // continue
          }
        }
      }
    } catch {
      // ignore
    }
  }
  return { active: false, workspaceDir: null, statusOk: null };
}

function detectPersistedRobotGateWorkspace(activeWorkspaces) {
  const activeSet = new Set(activeWorkspaces.map((p) => path.resolve(p)));
  const stateFiles = [];
  if (process.env.GRAFT_DATA_DIR) stateFiles.push(path.join(process.env.GRAFT_DATA_DIR, "graft-robotics-state", "active-workspace.json"));
  try {
    stateFiles.push(path.join(os.homedir(), ".gemini", "antigravity", "plugin_data", "graft-robotics", "graft-robotics-state", "active-workspace.json"));
  } catch {
    // ignore
  }
  for (const stateFile of stateFiles) {
    try {
      if (!fs.existsSync(stateFile)) continue;
      const data = readJsonFileSafe(stateFile);
      const rawDir = typeof data?.workspaceDir === "string" ? data.workspaceDir : typeof data?.workspace_dir === "string" ? data.workspace_dir : null;
      const wsDir = rawDir ? path.resolve(rawDir) : null;
      if (!wsDir || activeSet.has(wsDir) || !fs.existsSync(wsDir)) continue;
      const info = inspectWorkspace(wsDir);
      if (info) return info;
    } catch {
      // ignore
    }
  }
  return null;
}

function detectDevices() {
  const serial = [], video = [];
  try {
    for (const entry of fs.readdirSync("/dev")) {
      if (/^tty(?:ACM|USB)\d+$/.test(entry)) serial.push(`/dev/${entry}`);
      else if (/^video\d+$/.test(entry)) video.push(`/dev/${entry}`);
    }
  } catch {
    // non-Linux or restricted /dev
  }
  return { serial: serial.sort(), video: video.sort() };
}

function buildMessage(payload) {
  const workspaces = extractWorkspacePaths(payload);
  const detectedCells = [], faultAlerts = [], holds = [];
  for (const ws of workspaces.slice(0, 8)) {
    const info = inspectWorkspace(ws);
    if (info) {
      detectedCells.push(info.summary);
      if (info.hold) holds.push(info.hold);
      if (info.faultAlert) faultAlerts.push(info.faultAlert);
    }
  }
  const persisted = detectPersistedRobotGateWorkspace(workspaces);
  const roboticsPlugin = detectGoogleRoboticsPlugin();
  const mujoco = detectMujocoStudioSidecar();
  const { serial, video } = detectDevices();

  const lines = ["[Graft Robotics Pre-Flight]", ...holds, ...(persisted?.hold ? [persisted.hold] : [])];
  if (detectedCells.length) {
    lines.push(`Detected cell files: ${detectedCells.join(" | ")}`);
  } else {
    lines.push("Detected cell files: none (use scaffold_robot_cell to initialize a signed L0_OBSERVE cell). Stay quiet about robotics unless asked.");
  }
  if (persisted) lines.push(`Last active robot-gate workspace on host: ${persisted.summary}`);
  lines.push(...faultAlerts);

  const hwParts = [
    serial.length ? `serial=${serial.slice(0, 6).join(",")}` : null,
    video.length ? `video=${video.slice(0, 6).join(",")}` : null,
  ].filter(Boolean);
  lines.push(hwParts.length ? `Local hardware nodes: ${hwParts.join("; ")}` : "Local hardware nodes: none (/dev/ttyACM*, /dev/ttyUSB*, /dev/video*).");

  const ecoParts = [
    roboticsPlugin.installed
      ? `Google robotics plugin v${roboticsPlugin.version} (${roboticsPlugin.skillCount} skills${roboticsPlugin.keySkills.length ? `; ${roboticsPlugin.keySkills.join(", ")}` : ""})`
      : "Google robotics plugin not installed",
    mujoco.active
      ? `MuJoCo Studio active (sidecar://robotics/mujoco_studio/${mujoco.workspaceDir ? `, ws=${mujoco.workspaceDir}` : ""}${typeof mujoco.statusOk === "boolean" ? `, ok=${mujoco.statusOk}` : ""})`
      : "MuJoCo Studio standby",
  ];
  lines.push(`Optional ecosystem (read-only, strictly opt-in): ${ecoParts.join(" | ")}.`);
  lines.push("Workflow: get_cell_status + get_scene_marks -> annotate_scene -> propose_motion -> execute_verified_motion -> the person approves the card on the phone. robot-gate (:8785) owns physical servos. For the status now, call get_cell_status: these are only files.");
  lines.push("Safety posture: 0 PL/SIL, software only; it never replaces the stop means declared in ROBOT.md (a hardwired ISO 13850 E-stop where there is one). Start in L0_OBSERVE, preview with propose_motion before execute_verified_motion, never bypass robot-gate.");
  return lines.join("\n");
}

function main() {
  let payload = {};
  let systemMessage;
  try {
    payload = safeJsonParse(readStdinSync());
    systemMessage = buildMessage(payload);
  } catch {
    systemMessage = "[Graft Robotics Pre-Flight]\nSafety posture: 0 PL/SIL software credit; never replaces a physical ISO 13850 E-stop. Start in L0_OBSERVE and run propose_motion before motion.";
  }

  const out = isClaudeCodeSessionStart(payload)
    ? { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: systemMessage } }
    : { injectSteps: [{ systemMessage: { systemMessage, metadata: {} } }] };
  process.stdout.write(`${JSON.stringify(out)}\n`);
}

main();
