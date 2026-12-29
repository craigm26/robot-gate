#!/usr/bin/env node
/**
 * Graft Robotics - PreToolUse deterministic safety gate hook (Antigravity & Claude Code).
 * Software hooks provide 0 PL/SIL safety credit and never replace a hardwired ISO 13850 E-stop.
 */

import fs from "node:fs";
import path from "node:path";

import { verifyAutonomyLease } from "./autonomy-lease.mjs";
import { normalizeTrustLevel } from "./geometry-kernel.mjs";

const ALWAYS_FORCE_ASK = new Set(["execute_verified_motion", "robot_execute_plan"]);
const CONDITIONAL_FORCE_ASK = new Set(["app_set_trust_tier", "app_bob_move_pose", "app_command_gripper", "app_arm_hardware"]);
const FORCE_ASK_TOOLS = new Set([...ALWAYS_FORCE_ASK, ...CONDITIONAL_FORCE_ASK]);
const CLAUDE_DIRECT_TOOLS = new Set(["Bash", "Write", "Edit", "MultiEdit", "Read"]);
const SHELL_TOOLS = new Set(["run_command", "bash", "execute_command", "Bash"]);
const FILE_READ_TOOLS = new Set(["Read", "read_file", "view_file", "view_file_outline", "view_code_item"]);
const FILE_EDIT_TOOLS = new Set(["Write", "Edit", "MultiEdit", "write_file", "edit_file"]);
const PROTECTED_MANIFESTS = new Set(["robot.md", "envelope.json", "foreseen_changes.yaml", "hardware_safety_boundary.json"]);
const PROTECTED_2FA_SECRETS = new Set([
  "autonomy_challenge.json",
  "autonomy_totp.key",
  "autonomy_auth_session.json",
  // robot-gate cell signing key, TLS key, per-device bearer store, clear token (RG-5).
  "robot_gate.key.json",
  "robot_gate.key.pem",
  "cell.key",
  "robot-gate-tls.key",
  "device_bearers.json",
  "graft-clear.token",
]);
// Name patterns for the same class of secrets: the per-user clear token file and
// robot-md approver key files (`<principal>.approver.json`).
const PROTECTED_2FA_SECRET_PATTERNS = [/^graft-clear-\d+\.token$/i, /\.approver\.json$/i];
const PROTECTED_SECRET_SHELL_RE =
  /(?:^|[\s"'=/<>])(?:robot_gate\.key\.(?:json|pem)|cell\.key|robot-gate-tls\.key|device_bearers\.json|graft-clear(?:-\d+)?\.token|[\w.-]+\.approver\.json)(?=$|[\s"';|&)<>])/i;

const TIER_MAP = {
  "0": "L0_OBSERVE", l0: "L0_OBSERVE", l0_observe: "L0_OBSERVE",
  "1": "L1_ATOMIC", l1: "L1_ATOMIC", l1_atomic: "L1_ATOMIC", l1_atomic_assist: "L1_ATOMIC",
  "2": "L2_SUPERVISED", l2: "L2_SUPERVISED", l2_supervised: "L2_SUPERVISED", l2_skill: "L2_SUPERVISED",
  "3": "L3_FROZEN", l3: "L3_FROZEN", l3_frozen: "L3_FROZEN", l3_auto: "L3_FROZEN", l3_autonomous: "L3_FROZEN", l3_autonomous_frozen: "L3_FROZEN",
};

const SHELL_DENY_RULES = [
  {
    re: /(?:^|[\s"'=])(--(?:skip|no|disable|bypass)-(?:safety|gate|preflight|envelope|verify(?:-signature)?)|--unsafe-direct|--ignore-envelope|--force-actuate)\b|\b(?:ROBOT_GATE_BYPASS|GRAFT_SKIP_SAFETY|SKIP_SAFETY_GATE)\s*=\s*(?:1|true|yes)\b/i,
    reason: "Paused: command attempts to bypass pre-flight safety checks. Use propose_motion or robot-gate with safety checks enabled.",
  },
  {
    skipForRobotGateCli: true,
    re: PROTECTED_SECRET_SHELL_RE,
    reason: "Paused: the cell signing key, approver keys, TLS key, device bearers and the clear token are operator secrets the agent cannot read or change (0 PL/SIL). Use robot-gate commands; approvals come from the approver's phone.",
  },
  {
    re: /\bautonomy_(?:challenge\.json|totp\.key)\b|\bautonomy-lease-cli\.mjs\b[^\n;|&]*\b(?:challenge|enroll-totp)\b/i,
    reason: "Paused: Tier 3 2FA challenge and TOTP secret operations are strictly out-of-band operator actions and cannot be executed or inspected by the LLM agent (0 PL/SIL).",
  },
  {
    re: /\b(?:ros2\s+topic\s+pub|rostopic\s+pub)\b[^\n;|&]*(?:\/joint_trajectory\b|\/cmd_vel\b|\/follow_joint_trajectory\b|\/arm_controller\b|\/gripper[^\s]*\/(?:command|cmd)|\/(?:position|velocity|effort)_controller\b|\/servo_node\/delta)/i,
    reason: "Paused: publishing directly to a ROS actuation topic bypasses swept-path checks. Preview with propose_motion, then execute_verified_motion.",
  },
  {
    re: /\bros2\s+action\s+send_goal\b[^\n;|&]*(?:follow_joint_trajectory|gripper|joint_trajectory|move_group|arm_controller)/i,
    reason: "Paused: sending a ROS 2 motion action goal directly bypasses swept-path checks. Preview with propose_motion, then execute_verified_motion.",
  },
  {
    skipForRobotGateCli: true,
    re: /(?:\b(?:feetech|sts3215|scservo|scservo_sdk|dynamixel_sdk|feetech_motors_bus)\b[^\n]*(?:\b(?:write|WritePos|WritePosEx|RegWritePos|SyncWritePos|sync_write|torque_enable|TorqueEnable|goal_position|set_goal_position|move|actuate)\b|python3?\s+-c|node\s+-e))|(?:\b(?:WritePosEx?|SyncWritePos|write_goal_position|TorqueEnable)\s*\()/i,
    reason: "Paused: writing directly to servo motors bypasses swept-path and workspace checks. Use propose_motion then execute_verified_motion.",
  },
  {
    skipForRobotGateCli: true,
    re: /(?:\b(?:echo|printf|cat|dd)\b[^\n;|&]*(?:>|of=)\s*\/dev\/tty(?:ACM|USB)\d+)|(?:open\s*\(\s*['"]\/dev\/tty(?:ACM|USB)\d+['"][^)]*['"][^'"]*[wa+])|(?:serial\.Serial\s*\([^)]*\/dev\/tty(?:ACM|USB)\d+[^)]*\)[^\n]*\.write\s*\()/i,
    reason: "Paused: writing raw bytes directly to a robot serial port bypasses pre-flight checks. Route moves via propose_motion and execute_verified_motion.",
  },
];

const MODIFIES_ROBOT_MD_RE =
  /(?:(?:>>?\s*|\btee(?:\s+-a)?\s+)["']?(?:[^\s;|&'"]*\/)?ROBOT\.md\b)|(?:\b(?:sed|perl)\s+[^\n;|&]*-i[^\n;|&]*\bROBOT\.md\b)|(?:\b(?:mv|cp|rm|truncate)\s+[^\n;|&]*\bROBOT\.md\b)|(?:python3?\s+-c\s+[^\n;|&]*ROBOT\.md[^\n;|&]*(?:write|open\s*\([^)]*['"][wa]))/i;
const INCLUDES_RESIGN_RE = /\brobot-gate\s+sign\b|\bscaffold_robot_cell\b|\bcell-scaffolder\.mjs\b/i;

function readStdinSync() {
  try {
    return fs.readFileSync(0, "utf8");
  } catch {
    return "";
  }
}

function emitDecision(claudeMode, decision, reason) {
  const out = claudeMode
    ? {
        hookSpecificOutput: {
          hookEventName: "PreToolUse",
          permissionDecision: decision === "force_ask" ? "ask" : decision,
          permissionDecisionReason:
            reason || "Allowed by Graft Robotics safety gate (read-only/non-actuating; 0 PL/SIL).",
        },
      }
    : reason
      ? { decision, reason }
      : { decision };
  process.stdout.write(`${JSON.stringify(out)}\n`);
}

// Nothing flagged. Under Claude Code, say nothing: an explicit "allow" here would
// skip the user's permission rules, the permission prompt and any PermissionRequest
// hook for every tool call. Other hosts still get an explicit allow.
function passThrough(claudeMode) {
  if (claudeMode) return;
  emitDecision(false, "allow");
}

function isClaudeCodeToolName(name) {
  if (typeof name !== "string") return false;
  const t = name.trim();
  return Boolean(t && (CLAUDE_DIRECT_TOOLS.has(t) || t.startsWith("mcp__")));
}

function isClaudeCodePayload(payload) {
  if (!payload || typeof payload !== "object") return false;
  if (payload.hook_event_name === "PreToolUse") return true;
  if (typeof payload.tool_name !== "string" || !isClaudeCodeToolName(payload.tool_name)) return false;
  return Boolean((typeof payload.session_id === "string" && payload.session_id.trim()) || (!payload.toolCall && !payload.tool_call));
}

function normalizeToolBasename(name) {
  if (typeof name !== "string") return "";
  const t = name.trim();
  if (!t || FORCE_ASK_TOOLS.has(t)) return t;
  for (const target of FORCE_ASK_TOOLS) {
    if (t.endsWith(`__${target}`) || t.endsWith(`_${target}`) || t.endsWith(`:${target}`) || t.endsWith(`/${target}`)) {
      return target;
    }
  }
  return t;
}

function normalizeTargetTier(raw) {
  if (raw === null || raw === undefined) return null;
  return TIER_MAP[String(raw).trim().toLowerCase()] || null;
}

function extractReferencedFilePaths(args) {
  const found = [];
  if (!args || typeof args !== "object") return found;
  const pushIfStr = (v) => {
    if (typeof v === "string" && v.trim()) found.push(v.trim());
  };
  for (const k of ["file_path", "filePath", "path", "Path", "target_file", "TargetFile", "AbsolutePath"]) pushIfStr(args[k]);
  if (Array.isArray(args.edits)) {
    for (const e of args.edits) if (e && typeof e === "object") pushIfStr(e.file_path || e.filePath || e.path);
  }
  if (Array.isArray(args.files)) {
    for (const f of args.files) pushIfStr(typeof f === "string" ? f : f?.file_path || f?.filePath || f?.path);
  }
  return found;
}

function checkProtected2faSecretAccess(args) {
  for (const rawPath of extractReferencedFilePaths(args)) {
    const base = path.posix.basename(rawPath.replace(/\\/g, "/")).toLowerCase();
    if (PROTECTED_2FA_SECRETS.has(base) || PROTECTED_2FA_SECRET_PATTERNS.some((re) => re.test(base))) {
      return `Paused: ${base} is an out-of-band operator 2FA credential and cannot be read or modified by the agent (0 PL/SIL).`;
    }
  }
  return null;
}

function checkProtectedManifestEdit(args) {
  for (const rawPath of extractReferencedFilePaths(args)) {
    const base = path.posix.basename(rawPath.replace(/\\/g, "/"));
    if (PROTECTED_MANIFESTS.has(base.toLowerCase())) {
      return `Confirm direct edit to ${base} (${rawPath}). Direct edits invalidate its signature (ML-DSA-65 + Ed25519) and lock out motion until re-signed via open_workbench(tab="bounds") or robot-gate sign (0 PL/SIL; physical ISO 13850 E-stop required).`;
    }
  }
  return null;
}

function extractMcpTargetTool(toolName, args) {
  const direct = normalizeToolBasename(toolName);
  if (FORCE_ASK_TOOLS.has(direct)) return { matched: direct, nestedArgs: args };
  if (toolName === "call_mcp_tool" || toolName === "mcp_tool") {
    const a = args && typeof args === "object" ? args : {};
    const inner = normalizeToolBasename(String(a.ToolName || a.toolName || a.tool_name || a.tool || a.name || ""));
    if (FORCE_ASK_TOOLS.has(inner)) return { matched: inner, nestedArgs: a.Arguments || a.arguments || a.args || a.input || a };
  }
  return { matched: null, nestedArgs: null };
}

function readJsonQuiet(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function resolveMotionWorkspaceDir(nestedArgs, payload) {
  const a = nestedArgs && typeof nestedArgs === "object" ? nestedArgs : {};
  const candidates = [
    a.workspaceDir,
    a.workspace_dir,
    payload?.cwd,
    payload?.workspaceDir,
    payload?.workspacePath,
    Array.isArray(payload?.workspacePaths) ? payload.workspacePaths[0] : null,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && c.trim()) {
      const abs = path.resolve(c.trim());
      if (fs.existsSync(path.join(abs, ".robot-gate"))) return abs;
    }
  }
  return null;
}

/**
 * Evaluate Tier 3 (L3_AUTONOMOUS / L3_FROZEN) signed lease gating for execute_verified_motion.
 * - Not in Tier 3 -> returns null (caller falls through to normal force_ask).
 * - In Tier 3 with valid pqc-hybrid-v1 lease, <= 30s heartbeat, clean watchdogs & matching pre-verified planHash -> allow.
 * - In Tier 3 with expired/revoked/stale/tampered lease or unverified planHash -> HARD deny (blocks even under --dangerously-skip-permissions).
 */
function evaluateTier3LeaseForMotion(matchedTool, nestedArgs, payload) {
  if (!ALWAYS_FORCE_ASK.has(matchedTool)) return null;
  const wsDir = resolveMotionWorkspaceDir(nestedArgs, payload);
  if (!wsDir) return null;

  const ladder = readJsonQuiet(path.join(wsDir, ".robot-gate", "trust_ladder.json"));
  const level = normalizeTrustLevel(ladder?.level);
  if (level !== "L3_FROZEN") return null;

  const a = nestedArgs && typeof nestedArgs === "object" ? nestedArgs : {};
  const planHash = String(a.planHash || a.plan_hash || a.plan_id || a.planId || "").trim();
  const check = verifyAutonomyLease(wsDir, {
    requireTrustTier3: true,
    checkWatchdogs: true,
    pendingPlanHash: planHash || "__missing_plan_hash__",
  });

  if (check.valid) {
    return {
      decision: "allow",
      reason: `Allowed under active 2FA-signed L3 autonomy lease ${check.leaseId} (${Math.ceil(check.remainingSeconds / 60)}m left, HB ${check.heartbeatRemainingSeconds}s remaining; bounded by signed ROBOT.md + Envelope 0.2; 0 PL/SIL; hardwired ISO 13850 E-stop required).`,
    };
  }
  return {
    decision: "deny",
    reason: `Blocked Tier 3 motion (${check.code}): ${check.reason} Refresh heartbeat or re-unlock Tier 3 with out-of-band 2FA in Workbench (0 PL/SIL; hardwired ISO 13850 E-stop required).`,
  };
}

function shouldForceAsk(matchedTool, nestedArgs) {
  if (!matchedTool) return false;
  if (ALWAYS_FORCE_ASK.has(matchedTool)) return true;
  const a = nestedArgs && typeof nestedArgs === "object" ? nestedArgs : {};
  if (matchedTool === "app_set_trust_tier") {
    if (a.heartbeatOnly === true || a.revokeLease === true || a.authQr === true) return false;
    const tier = normalizeTargetTier(a.level ?? a.tier ?? a.target_tier ?? a.targetTier ?? a.trust_tier ?? a.targetLevel);
    return tier !== "L0_OBSERVE";
  }
  const liveHw = a.liveHardware ?? a.live_hardware;
  if (liveHw === true || a.armed === true) return true;
  if (matchedTool === "app_bob_move_pose") return liveHw !== false;
  if (matchedTool === "app_arm_hardware") return a.armed === false ? false : liveHw !== false;
  if (matchedTool === "app_command_gripper") return false;
  return true;
}

function checkRunCommandViolation(cmd) {
  if (!cmd) return null;
  const isRobotGateCli = /^\s*(?:uvx\s+)?robot-gate\b/.test(cmd);
  for (const rule of SHELL_DENY_RULES) {
    if (rule.skipForRobotGateCli && isRobotGateCli) continue;
    if (rule.re.test(cmd)) return rule.reason;
  }
  if (MODIFIES_ROBOT_MD_RE.test(cmd) && !INCLUDES_RESIGN_RE.test(cmd)) {
    return 'Paused: editing ROBOT.md directly without re-signing breaks its signature (ML-DSA-65 + Ed25519). Update via open_workbench(tab="bounds") or run `robot-gate sign` immediately after.';
  }
  return null;
}

function formatForceAskReason(matchedTool, nestedArgs) {
  const a = nestedArgs && typeof nestedArgs === "object" ? nestedArgs : {};
  const planId = String(a.planHash || a.plan_hash || a.plan_id || a.planId || a.motion_id || a.proposal_id || "").trim();
  const shortHash = planId.length > 12 ? `${planId.slice(0, 12)}...` : planId;
  const tier = normalizeTargetTier(a.level ?? a.tier ?? a.target_tier ?? a.targetTier ?? a.trust_tier ?? a.targetLevel);
  const pose = typeof a.pose === "string" && a.pose.trim() ? a.pose.trim() : null;
  const action = typeof a.action === "string" && a.action.trim() ? a.action.trim().toLowerCase() : null;
  const pct = a.positionPct ?? a.position_pct;

  let title = "Confirm physical robot action";
  if (matchedTool === "execute_verified_motion" || matchedTool === "robot_execute_plan") {
    title = shortHash ? `Confirm physical robot motion (plan ${shortHash})` : "Confirm physical robot motion";
  } else if (matchedTool === "app_set_trust_tier") {
    title = tier ? `Confirm raising trust tier to ${tier}` : "Confirm changing robot trust tier";
  } else if (matchedTool === "app_arm_hardware") {
    title = "Confirm arming robot servo torque";
  } else if (matchedTool === "app_bob_move_pose") {
    title = pose ? `Confirm moving robot arm to '${pose}' pose` : "Confirm moving robot arm to named pose";
  } else if (matchedTool === "app_command_gripper") {
    title = action === "open" ? "Confirm opening robot gripper" : action === "close" ? "Confirm closing robot gripper" : pct != null ? `Confirm moving robot gripper to ${pct}%` : "Confirm robot gripper actuation";
  }
  return `${title}. Check that the arm is clear and the robot's own stop (an ISO 13850 E-stop, where it has one) is within reach before you approve (0 PL/SIL software credit).`;
}

function main() {
  const raw = readStdinSync();
  if (!raw || !raw.trim()) return emitDecision(false, "allow");

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    const rawLooksClaude = /"hook_event_name"\s*:\s*"PreToolUse"|mcp__(?:plugin_[A-Za-z0-9-]+_)?(?:graft-robotics|robot-gate)__/.test(raw);
    if (/\b(?:execute_verified_motion|robot_execute_plan|app_set_trust_tier|app_bob_move_pose|app_command_gripper|app_arm_hardware)\b/.test(raw)) {
      return emitDecision(rawLooksClaude, "force_ask", "Confirm physical robot action (unparseable hook payload). Verify workspace clearance and physical ISO 13850 E-stop (0 PL/SIL).");
    }
    return passThrough(rawLooksClaude);
  }

  const claudeMode = isClaudeCodePayload(payload);
  const toolCall = (payload?.toolCall && typeof payload.toolCall === "object" && payload.toolCall) || (payload?.tool_call && typeof payload.tool_call === "object" && payload.tool_call) || payload || {};
  const toolName = String(toolCall.name || payload.tool_name || payload.toolName || "").trim();
  const args = toolCall.args || toolCall.arguments || toolCall.input || payload.tool_input || payload.toolInput || {};

  if (FILE_READ_TOOLS.has(toolName) || FILE_EDIT_TOOLS.has(toolName)) {
    const secretDeny = checkProtected2faSecretAccess(args);
    if (secretDeny) return emitDecision(claudeMode, "deny", secretDeny);
  }

  const { matched, nestedArgs } = extractMcpTargetTool(toolName, args);
  if (matched) {
    const l3Decision = evaluateTier3LeaseForMotion(matched, nestedArgs, payload);
    if (l3Decision) return emitDecision(claudeMode, l3Decision.decision, l3Decision.reason);
    if (shouldForceAsk(matched, nestedArgs)) {
      return emitDecision(claudeMode, "force_ask", formatForceAskReason(matched, nestedArgs));
    }
  }
  if (FILE_EDIT_TOOLS.has(toolName)) {
    const editAsk = checkProtectedManifestEdit(args);
    if (editAsk) return emitDecision(claudeMode, "force_ask", editAsk);
  }
  if (SHELL_TOOLS.has(toolName)) {
    const cmd = [args.CommandLine, args.commandLine, args.command, args.cmd, args.script].find((c) => typeof c === "string" && c.trim()) || "";
    const denyReason = checkRunCommandViolation(cmd);
    if (denyReason) return emitDecision(claudeMode, "deny", denyReason);
  }
  return passThrough(claudeMode);
}

main();
