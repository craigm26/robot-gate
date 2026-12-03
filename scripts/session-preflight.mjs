#!/usr/bin/env node
/**
 * Graft Robotics - SessionStart pre-flight hook.
 *
 * Inspects active workspaces for robot cell manifests (ROBOT.md, gate.yaml,
 * envelope.json, .robot-gate/trust_ladder.json) and local serial/camera device
 * nodes (/dev/ttyACM*, /dev/video*), then injects a concise safety-posture
 * reminder into the session context. Never crashes on missing files or malformed stdin.
 *
 * Supports BOTH Antigravity (injectSteps JSON) and Anthropic Claude Code
 * (hook_event_name === "SessionStart" -> hookSpecificOutput.additionalContext).
 *
 * Notice: Software checks provide 0 PL/SIL safety credit and never replace a
 * hardwired physical ISO 13850 E-stop.
 */

import fs from 'node:fs';
import path from 'node:path';

function readStdinSync() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function safeJsonParse(raw) {
  if (!raw || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function isClaudeCodeSessionStart(payload) {
  if (!payload || typeof payload !== 'object') return false;
  if (payload.hook_event_name === 'SessionStart') return true;
  if (
    typeof payload.session_id === 'string' &&
    payload.session_id.trim().length > 0 &&
    !Array.isArray(payload.workspacePaths) &&
    !Array.isArray(payload.workspace_paths) &&
    typeof payload.workspacePath !== 'string'
  ) {
    return true;
  }
  return false;
}

function extractWorkspacePaths(payload) {
  const candidates = [];
  if (Array.isArray(payload.workspacePaths)) {
    candidates.push(...payload.workspacePaths);
  }
  if (Array.isArray(payload.workspace_paths)) {
    candidates.push(...payload.workspace_paths);
  }
  if (typeof payload.workspacePath === 'string') {
    candidates.push(payload.workspacePath);
  }
  if (typeof payload.cwd === 'string') {
    candidates.push(payload.cwd);
  }
  if (candidates.length === 0) {
    try {
      candidates.push(process.cwd());
    } catch {
      // Ignore unavailable cwd.
    }
  }
  const seen = new Set();
  return candidates
    .filter((p) => typeof p === 'string' && p.trim().length > 0)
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
    const content = fs.readFileSync(filePath, 'utf8');
    const idMatch = content.slice(0, 8192).match(/^\s*(?:robot_id|cell_id|name)\s*:\s*["']?([^"'\r\n]+)["']?/m);
    const signed = /<!--\s*ROBOT-MD-SIG\s+(?:v=\d+\s+)?kid=[^\s]+\s+(?:pq_kid=[0-9a-f]{8}\s+)?sig=[^\s]+\s*-->/.test(content);
    return {
      present: true,
      id: idMatch ? idMatch[1].trim() : null,
      signed,
    };
  } catch {
    return { present: false, id: null, signed: false };
  }
}

function inspectTrustLadder(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const data = JSON.parse(raw);
    const tier =
      data.current_tier ||
      data.currentTier ||
      data.tier ||
      data.level ||
      data.active_tier ||
      null;
    return {
      present: true,
      tier: typeof tier === 'string' ? tier : null,
    };
  } catch {
    return { present: false, tier: null };
  }
}

function inspectFaultFile(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (!raw) return { present: true, summary: 'active fault recorded' };
    try {
      const data = JSON.parse(raw);
      const code = data.code || data.fault_code || data.type || '';
      const msg = data.reason || data.message || data.detail || '';
      const detail = [code, msg].filter(Boolean).join(': ');
      return { present: true, summary: detail || 'active fault recorded' };
    } catch {
      return { present: true, summary: raw.slice(0, 120) };
    }
  } catch {
    return { present: false, summary: null };
  }
}

function inspectWorkspace(wsDir) {
  const robotMdPath = path.join(wsDir, 'ROBOT.md');
  const gateYamlPath = path.join(wsDir, 'gate.yaml');
  const envelopePath = path.join(wsDir, 'envelope.json');
  const trustPath = path.join(wsDir, '.robot-gate', 'trust_ladder.json');
  const faultPath = path.join(wsDir, '.robot-gate', 'fault.json');

  const robotMd = fs.existsSync(robotMdPath)
    ? inspectRobotMd(robotMdPath)
    : { present: false, id: null, signed: false };
  const hasGateYaml = fs.existsSync(gateYamlPath);
  const hasEnvelope = fs.existsSync(envelopePath);
  const trust = fs.existsSync(trustPath)
    ? inspectTrustLadder(trustPath)
    : { present: false, tier: null };
  const fault = fs.existsSync(faultPath)
    ? inspectFaultFile(faultPath)
    : { present: false, summary: null };

  const anyFound = robotMd.present || hasGateYaml || hasEnvelope || trust.present || fault.present;
  if (!anyFound) return null;

  const parts = [];
  if (robotMd.present) {
    const label = robotMd.id
      ? `ROBOT.md (${robotMd.id}, ${robotMd.signed ? 'signed' : 'unsigned'})`
      : `ROBOT.md (${robotMd.signed ? 'signed' : 'unsigned'})`;
    parts.push(label);
  }
  if (hasGateYaml) parts.push('gate.yaml');
  if (hasEnvelope) parts.push('envelope.json');
  if (trust.present) {
    parts.push(`.robot-gate/trust_ladder.json (${trust.tier || 'parsed'})`);
  }
  if (fault.present) {
    parts.push(`.robot-gate/fault.json (ACTIVE FAULT: ${fault.summary})`);
  }

  return {
    summary: `${path.basename(wsDir)} [${wsDir}]: ${parts.join(', ')}`,
    faultAlert: fault.present
      ? `ALERT: Active fault file detected at ${faultPath} (${fault.summary}). Stay in L0_OBSERVE, call software_hold, and inspect hardware + physical ISO 13850 E-stop before clearing.`
      : null,
  };
}

function detectDevices() {
  const serial = [];
  const video = [];
  try {
    const entries = fs.readdirSync('/dev');
    for (const entry of entries) {
      if (/^tty(?:ACM|USB)\d+$/.test(entry)) {
        serial.push(`/dev/${entry}`);
      } else if (/^video\d+$/.test(entry)) {
        video.push(`/dev/${entry}`);
      }
    }
  } catch {
    // Non-Linux or restricted /dev.
  }
  serial.sort();
  video.sort();
  return { serial, video };
}

function buildMessage(payload) {
  const workspaces = extractWorkspacePaths(payload);
  const detectedCells = [];
  const faultAlerts = [];
  for (const ws of workspaces.slice(0, 8)) {
    const info = inspectWorkspace(ws);
    if (info) {
      detectedCells.push(info.summary);
      if (info.faultAlert) faultAlerts.push(info.faultAlert);
    }
  }

  const { serial, video } = detectDevices();

  const lines = ['[Graft Robotics Pre-Flight]'];
  if (detectedCells.length > 0) {
    lines.push(`Detected cell files: ${detectedCells.join(' | ')}`);
  } else {
    lines.push(
      'Detected cell files: none in active workspace (use scaffold_robot_cell to initialize a signed L0_OBSERVE cell).'
    );
    lines.push(
      'Non-robotics workspace note: stay quiet about robotics tools and safety reminders unless the user asks about robots or hardware.'
    );
  }

  for (const alert of faultAlerts) {
    lines.push(alert);
  }

  const hwParts = [];
  if (serial.length > 0) hwParts.push(`serial=${serial.slice(0, 6).join(',')}`);
  if (video.length > 0) hwParts.push(`video=${video.slice(0, 6).join(',')}`);
  lines.push(
    hwParts.length > 0
      ? `Local hardware nodes: ${hwParts.join('; ')}`
      : 'Local hardware nodes: none detected on this host (/dev/ttyACM*, /dev/ttyUSB*, /dev/video*).'
  );

  lines.push(
    'Safety posture: all software checks provide 0 PL/SIL safety credit and never replace a physical ISO 13850 E-stop. Start in L0_OBSERVE (read-only Observe mode), run propose_motion before any execute_verified_motion, and never bypass robot-gate.'
  );

  return lines.join('\n');
}

function main() {
  let payload = {};
  let systemMessage;
  try {
    payload = safeJsonParse(readStdinSync());
    systemMessage = buildMessage(payload);
  } catch {
    systemMessage =
      '[Graft Robotics Pre-Flight]\nSafety posture: software checks provide 0 PL/SIL safety credit and never replace a physical ISO 13850 E-stop. Start in L0_OBSERVE and run propose_motion before any physical motion.';
  }

  if (isClaudeCodeSessionStart(payload)) {
    const claudeOutput = {
      hookSpecificOutput: {
        hookEventName: 'SessionStart',
        additionalContext: systemMessage,
      },
    };
    process.stdout.write(`${JSON.stringify(claudeOutput)}\n`);
    return;
  }

  const output = {
    injectSteps: [
      {
        systemMessage: {
          systemMessage,
          metadata: {},
        },
      },
    ],
  };

  process.stdout.write(`${JSON.stringify(output)}\n`);
}

main();
