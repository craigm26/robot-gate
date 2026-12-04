#!/usr/bin/env node
/**
 * Graft Robotics - PreToolUse deterministic safety gate hook.
 *
 * Supports BOTH Antigravity and Anthropic Claude Code PreToolUse stdin/stdout schemas:
 *
 * 1. Antigravity mode (default):
 *    Reads { toolCall: { name, args } } and emits:
 *    - {"decision": "deny", "reason": "..."} on direct motor actuation bypassing
 *      robot-gate, unsigned ROBOT.md shell edits, or safety-flag bypasses.
 *    - {"decision": "force_ask", "reason": "..."} on physical actuation or trust-tier
 *      elevation MCP tools, requiring explicit human confirmation.
 *    - {"decision": "allow"} otherwise.
 *
 * 2. Claude Code mode (detected via hook_event_name === "PreToolUse" or Claude tool names):
 *    Reads { hook_event_name, session_id, tool_name, tool_input } and emits:
 *    - {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow" | "deny" | "ask", "permissionDecisionReason": "..."}}
 *    Enforces shell denies on Bash, edit confirmations (ask) on Write/Edit/MultiEdit
 *    targeting ROBOT.md or envelope.json, and physical actuation confirmations (ask)
 *    on mcp__graft-robotics__* / mcp__robot-gate__* tools.
 *
 * Notice: Software hooks provide 0 PL/SIL safety credit and never replace a
 * hardwired physical ISO 13850 E-stop.
 */

import fs from 'node:fs';
import path from 'node:path';

const ALWAYS_FORCE_ASK_TOOLS = new Set([
  'execute_verified_motion',
  'robot_execute_plan',
]);

const CONDITIONAL_FORCE_ASK_TOOLS = new Set([
  'app_set_trust_tier',
  'app_bob_move_pose',
  'app_command_gripper',
  'app_arm_hardware',
]);

const FORCE_ASK_TOOLS = new Set([
  ...ALWAYS_FORCE_ASK_TOOLS,
  ...CONDITIONAL_FORCE_ASK_TOOLS,
]);

const CLAUDE_CODE_DIRECT_TOOLS = new Set([
  'Bash',
  'Write',
  'Edit',
  'MultiEdit',
]);

const SHELL_TOOL_NAMES = new Set([
  'run_command',
  'bash',
  'execute_command',
  'Bash',
]);

const FILE_EDIT_TOOL_NAMES = new Set([
  'Write',
  'Edit',
  'MultiEdit',
  'write_file',
  'edit_file',
]);

const PROTECTED_MANIFEST_BASENAMES = new Set([
  'robot.md',
  'envelope.json',
  'foreseen_changes.yaml',
  'hardware_safety_boundary.json',
]);

function readStdinSync() {
  try {
    return fs.readFileSync(0, 'utf8');
  } catch {
    return '';
  }
}

function emit(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

function emitDecision(claudeMode, decision, reason) {
  if (claudeMode) {
    const permissionDecision = decision === 'force_ask' ? 'ask' : decision;
    const permissionDecisionReason =
      reason ||
      'Allowed by Graft Robotics safety gate (read-only or non-actuating operation; software checks provide 0 PL/SIL credit).';
    emit({
      hookSpecificOutput: {
        hookEventName: 'PreToolUse',
        permissionDecision,
        permissionDecisionReason,
      },
    });
    return;
  }

  if (reason) {
    emit({ decision, reason });
  } else {
    emit({ decision });
  }
}

function isClaudeCodeToolName(name) {
  if (typeof name !== 'string') return false;
  const trimmed = name.trim();
  if (!trimmed) return false;
  if (CLAUDE_CODE_DIRECT_TOOLS.has(trimmed)) return true;
  if (trimmed.startsWith('mcp__')) return true;
  return false;
}

function isClaudeCodePayload(payload) {
  if (!payload || typeof payload !== 'object') return false;
  if (payload.hook_event_name === 'PreToolUse') return true;
  if (
    typeof payload.session_id === 'string' &&
    payload.session_id.trim().length > 0 &&
    typeof payload.tool_name === 'string' &&
    isClaudeCodeToolName(payload.tool_name)
  ) {
    return true;
  }
  if (
    !payload.toolCall &&
    !payload.tool_call &&
    typeof payload.tool_name === 'string' &&
    isClaudeCodeToolName(payload.tool_name)
  ) {
    return true;
  }
  return false;
}

function normalizeToolBasename(name) {
  if (typeof name !== 'string') return '';
  const trimmed = name.trim();
  if (!trimmed) return '';
  if (FORCE_ASK_TOOLS.has(trimmed)) return trimmed;
  // Handle prefixed MCP tool names such as mcp_graft-robotics_execute_verified_motion
  // or Claude Code names such as mcp__graft-robotics__execute_verified_motion.
  for (const target of FORCE_ASK_TOOLS) {
    if (
      trimmed === target ||
      trimmed.endsWith(`__${target}`) ||
      trimmed.endsWith(`_${target}`) ||
      trimmed.endsWith(`:${target}`) ||
      trimmed.endsWith(`/${target}`)
    ) {
      return target;
    }
  }
  return trimmed;
}

function normalizeTargetTier(raw) {
  if (raw === 0 || raw === '0') return 'L0_OBSERVE';
  if (raw === 1 || raw === '1') return 'L1_ATOMIC';
  if (raw === 2 || raw === '2') return 'L2_SUPERVISED';
  if (raw === 3 || raw === '3') return 'L3_FROZEN';
  if (typeof raw === 'string') {
    const k = raw.trim().toLowerCase();
    if (k === 'l0' || k === 'l0_observe') return 'L0_OBSERVE';
    if (k === 'l1' || k === 'l1_atomic' || k === 'l1_atomic_assist') return 'L1_ATOMIC';
    if (k === 'l2' || k === 'l2_supervised' || k === 'l2_skill') return 'L2_SUPERVISED';
    if (k === 'l3' || k === 'l3_frozen') return 'L3_FROZEN';
  }
  return null;
}

function shortPlanId(planId) {
  const s = String(planId || '').trim();
  if (!s) return '';
  return s.length > 12 ? `${s.slice(0, 12)}...` : s;
}

function extractCommandString(args) {
  if (!args || typeof args !== 'object') return '';
  const candidates = [
    args.CommandLine,
    args.commandLine,
    args.command,
    args.cmd,
    args.script,
  ];
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim()) return c;
  }
  return '';
}

function extractEditedFilePaths(args) {
  const found = [];
  if (!args || typeof args !== 'object') return found;
  const directFields = [
    args.file_path,
    args.filePath,
    args.path,
    args.Path,
    args.target_file,
    args.TargetFile,
  ];
  for (const candidate of directFields) {
    if (typeof candidate === 'string' && candidate.trim()) {
      found.push(candidate.trim());
    }
  }
  if (Array.isArray(args.edits)) {
    for (const edit of args.edits) {
      if (edit && typeof edit === 'object') {
        const p = edit.file_path || edit.filePath || edit.path;
        if (typeof p === 'string' && p.trim()) found.push(p.trim());
      }
    }
  }
  if (Array.isArray(args.files)) {
    for (const entry of args.files) {
      if (typeof entry === 'string' && entry.trim()) {
        found.push(entry.trim());
      } else if (entry && typeof entry === 'object') {
        const p = entry.file_path || entry.filePath || entry.path;
        if (typeof p === 'string' && p.trim()) found.push(p.trim());
      }
    }
  }
  return found;
}

function checkProtectedManifestEdit(args) {
  const filePaths = extractEditedFilePaths(args);
  for (const rawPath of filePaths) {
    const normalized = rawPath.replace(/\\/g, '/');
    const base = path.posix.basename(normalized);
    if (PROTECTED_MANIFEST_BASENAMES.has(base.toLowerCase())) {
      return (
        `Confirm direct edit to ${base} (${rawPath}). ` +
        `Modifying ${base} directly invalidates its Ed25519 signature and locks out robot motion until re-signed. ` +
        'Prefer the Workbench Bounds editor via open_workbench(tab="bounds"), or re-sign immediately with `robot-gate sign` after saving. ' +
        'Software checks provide 0 PL/SIL safety credit and never replace a hardwired ISO 13850 E-stop.'
      );
    }
  }
  return null;
}

function extractMcpTargetTool(toolName, args) {
  const direct = normalizeToolBasename(toolName);
  if (FORCE_ASK_TOOLS.has(direct)) {
    return { matched: direct, nestedArgs: args };
  }

  if (toolName === 'call_mcp_tool' || toolName === 'mcp_tool') {
    const a = args && typeof args === 'object' ? args : {};
    const innerName =
      a.ToolName ||
      a.toolName ||
      a.tool_name ||
      a.tool ||
      a.name ||
      '';
    const normalized = normalizeToolBasename(String(innerName));
    if (FORCE_ASK_TOOLS.has(normalized)) {
      const nestedArgs = a.Arguments || a.arguments || a.args || a.input || a;
      return { matched: normalized, nestedArgs };
    }
  }

  return { matched: null, nestedArgs: null };
}

function shouldForceAsk(matchedTool, nestedArgs) {
  if (!matchedTool) return false;
  if (ALWAYS_FORCE_ASK_TOOLS.has(matchedTool)) return true;

  const a = nestedArgs && typeof nestedArgs === 'object' ? nestedArgs : {};

  if (matchedTool === 'app_set_trust_tier') {
    const rawTier =
      a.level ??
      a.tier ??
      a.target_tier ??
      a.targetTier ??
      a.trust_tier ??
      a.targetLevel;
    const normTier = normalizeTargetTier(rawTier);
    // Safe demotion to read-only L0_OBSERVE is instant; L1+ or missing/ambiguous fails closed to force_ask
    if (normTier === 'L0_OBSERVE') return false;
    return true;
  }

  const liveHw = a.liveHardware ?? a.live_hardware;
  const armed = a.armed;

  if (liveHw === true || armed === true) {
    return true;
  }

  if (matchedTool === 'app_bob_move_pose') {
    // Fail closed unless explicitly marked simulation-only (liveHardware: false)
    return liveHw !== false;
  }

  if (matchedTool === 'app_arm_hardware') {
    // Explicit disarm (armed: false) is allowed; missing/ambiguous args fail closed unless liveHardware: false
    if (armed === false) return false;
    return liveHw !== false;
  }

  if (matchedTool === 'app_command_gripper') {
    return false;
  }

  return true;
}

function checkRunCommandViolation(cmd) {
  if (!cmd) return null;

  // 1. Safety bypass flags / environment overrides
  const bypassFlagRe =
    /(?:^|[\s"'=])(--(?:skip|no|disable|bypass)-(?:safety|gate|preflight|envelope|verify(?:-signature)?)|--unsafe-direct|--ignore-envelope|--force-actuate)\b|\b(?:ROBOT_GATE_BYPASS|GRAFT_SKIP_SAFETY|SKIP_SAFETY_GATE)\s*=\s*(?:1|true|yes)\b/i;
  if (bypassFlagRe.test(cmd)) {
    return (
      'Paused: this command tries to disable or bypass pre-flight safety verification. ' +
      'Safe next step: run your check normally through propose_motion or robot-gate with safety checks enabled.'
    );
  }

  // 2. Direct ROS 2 / ROS 1 actuation bypassing robot-gate
  const rosDirectActuationRe =
    /\b(?:ros2\s+topic\s+pub|rostopic\s+pub)\b[^\n;|&]*(?:\/joint_trajectory\b|\/cmd_vel\b|\/follow_joint_trajectory\b|\/arm_controller\b|\/gripper[^\s]*\/(?:command|cmd)|\/(?:position|velocity|effort)_controller\b|\/servo_node\/delta)/i;
  if (rosDirectActuationRe.test(cmd)) {
    return (
      'Paused: publishing directly to a ROS actuation topic bypasses swept-path collision checks. ' +
      'Safe next step: preview the move with propose_motion, then confirm execution with execute_verified_motion.'
    );
  }

  const rosActionActuationRe =
    /\bros2\s+action\s+send_goal\b[^\n;|&]*(?:follow_joint_trajectory|gripper|joint_trajectory|move_group|arm_controller)/i;
  if (rosActionActuationRe.test(cmd)) {
    return (
      'Paused: sending a ROS 2 motion action goal directly bypasses pre-flight collision checks. ' +
      'Safe next step: preview the trajectory with propose_motion, then confirm execution with execute_verified_motion.'
    );
  }

  // 3. Direct Feetech / STS3215 / SCServo / Dynamixel serial motor writes bypassing robot-gate
  const isRobotGateCli = /^\s*(?:uvx\s+)?robot-gate\b/.test(cmd);
  if (!isRobotGateCli) {
    const directServoWriteRe =
      /(?:\b(?:feetech|sts3215|scservo|scservo_sdk|dynamixel_sdk|feetech_motors_bus)\b[^\n]*(?:\b(?:write|WritePos|WritePosEx|RegWritePos|SyncWritePos|sync_write|torque_enable|TorqueEnable|goal_position|set_goal_position|move|actuate)\b|python3?\s+-c|node\s+-e))|(?:\b(?:WritePosEx?|SyncWritePos|write_goal_position|TorqueEnable)\s*\()/i;
    if (directServoWriteRe.test(cmd)) {
      return (
        'Paused: writing directly to servo motors bypasses swept-path collision and workspace bounds checks. ' +
        'Safe next step: preview the move with propose_motion, then confirm execution with execute_verified_motion.'
      );
    }

    const rawTtyWriteRe =
      /(?:\b(?:echo|printf|cat|dd)\b[^\n;|&]*(?:>|of=)\s*\/dev\/tty(?:ACM|USB)\d+)|(?:open\s*\(\s*['"]\/dev\/tty(?:ACM|USB)\d+['"][^)]*['"][^'"]*[wa+])|(?:serial\.Serial\s*\([^)]*\/dev\/tty(?:ACM|USB)\d+[^)]*\)[^\n]*\.write\s*\()/i;
    if (rawTtyWriteRe.test(cmd)) {
      return (
        'Paused: writing raw bytes directly to a robot serial port bypasses pre-flight safety checks. ' +
        'Safe next step: run read-only diagnostics in L0_OBSERVE and route moves through propose_motion and execute_verified_motion.'
      );
    }
  }

  // 4. Modifying ROBOT.md in shell without re-signing
  const modifiesRobotMdRe =
    /(?:(?:>>?\s*|\btee(?:\s+-a)?\s+)["']?(?:[^\s;|&'"]*\/)?ROBOT\.md\b)|(?:\b(?:sed|perl)\s+[^\n;|&]*-i[^\n;|&]*\bROBOT\.md\b)|(?:\b(?:mv|cp|rm|truncate)\s+[^\n;|&]*\bROBOT\.md\b)|(?:python3?\s+-c\s+[^\n;|&]*ROBOT\.md[^\n;|&]*(?:write|open\s*\([^)]*['"][wa]))/i;
  const includesResignRe = /\brobot-gate\s+sign\b|\bscaffold_robot_cell\b|\bcell-scaffolder\.mjs\b/i;
  if (modifiesRobotMdRe.test(cmd) && !includesResignRe.test(cmd)) {
    return (
      'Paused: editing ROBOT.md directly without re-signing breaks its Ed25519 signature and locks out motion. ' +
      'Safe next step: update bounds in the Workbench via open_workbench(tab="bounds"), or run `robot-gate sign` right after your edit.'
    );
  }

  return null;
}

function formatForceAskReason(matchedTool, nestedArgs) {
  const a = nestedArgs && typeof nestedArgs === 'object' ? nestedArgs : {};
  const planId =
    a.planHash ||
    a.plan_hash ||
    a.plan_id ||
    a.planId ||
    a.motion_id ||
    a.proposal_id;
  const rawTier =
    a.level ??
    a.tier ??
    a.target_tier ??
    a.targetTier ??
    a.trust_tier ??
    a.targetLevel;
  const normTier = normalizeTargetTier(rawTier);
  const pose = typeof a.pose === 'string' && a.pose.trim() ? a.pose.trim() : null;
  const action = typeof a.action === 'string' && a.action.trim() ? a.action.trim().toLowerCase() : null;
  const positionPct = a.positionPct ?? a.position_pct;

  let title = 'Confirm physical robot action';
  if (matchedTool === 'execute_verified_motion' || matchedTool === 'robot_execute_plan') {
    const shortHash = shortPlanId(planId);
    title = shortHash
      ? `Confirm physical robot motion (plan ${shortHash})`
      : 'Confirm physical robot motion';
  } else if (matchedTool === 'app_set_trust_tier') {
    title = normTier
      ? `Confirm raising trust tier to ${normTier}`
      : 'Confirm changing robot trust tier';
  } else if (matchedTool === 'app_arm_hardware') {
    title = 'Confirm arming robot servo torque';
  } else if (matchedTool === 'app_bob_move_pose') {
    title = pose
      ? `Confirm moving robot arm to '${pose}' pose`
      : 'Confirm moving robot arm to named pose';
  } else if (matchedTool === 'app_command_gripper') {
    if (action === 'open') title = 'Confirm opening robot gripper';
    else if (action === 'close') title = 'Confirm closing robot gripper';
    else if (positionPct !== undefined && positionPct !== null) {
      title = `Confirm moving robot gripper to ${positionPct}%`;
    } else {
      title = 'Confirm robot gripper actuation';
    }
  }

  return (
    `${title}. ` +
    'Verify the physical workspace is clear and your hardwired ISO 13850 E-stop is within reach before approving ' +
    '(software checks provide 0 PL/SIL safety credit).'
  );
}

function main() {
  const raw = readStdinSync();
  if (!raw || !raw.trim()) {
    emitDecision(false, 'allow');
    return;
  }

  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    const rawLooksClaude =
      /"hook_event_name"\s*:\s*"PreToolUse"|mcp__(?:graft-robotics|robot-gate)__/.test(raw);
    // Fallback check on unparseable payload so actuation tools never fail open silently
    if (/\b(?:execute_verified_motion|robot_execute_plan|app_set_trust_tier|app_bob_move_pose|app_command_gripper|app_arm_hardware)\b/.test(raw)) {
      emitDecision(
        rawLooksClaude,
        'force_ask',
        'Confirm physical robot action (hook payload could not be parsed). Verify workspace clearance and immediate access to your hardwired ISO 13850 E-stop before approving (0 PL/SIL).'
      );
      return;
    }
    emitDecision(rawLooksClaude, 'allow');
    return;
  }

  const claudeMode = isClaudeCodePayload(payload);

  const toolCall =
    (payload && typeof payload.toolCall === 'object' && payload.toolCall) ||
    (payload && typeof payload.tool_call === 'object' && payload.tool_call) ||
    payload ||
    {};

  const toolName = String(
    toolCall.name || payload.tool_name || payload.toolName || ''
  ).trim();
  const args =
    toolCall.args ||
    toolCall.arguments ||
    toolCall.input ||
    payload.tool_input ||
    payload.toolInput ||
    {};

  // Always enforce force_ask / ask on physical actuation and trust-tier elevation tools
  const { matched, nestedArgs } = extractMcpTargetTool(toolName, args);
  if (matched && shouldForceAsk(matched, nestedArgs)) {
    emitDecision(claudeMode, 'force_ask', formatForceAskReason(matched, nestedArgs));
    return;
  }

  // Require confirmation when Claude Code Write/Edit/MultiEdit targets signed manifests
  if (FILE_EDIT_TOOL_NAMES.has(toolName)) {
    const editAskReason = checkProtectedManifestEdit(args);
    if (editAskReason) {
      emitDecision(claudeMode, 'force_ask', editAskReason);
      return;
    }
  }

  // Enforce hard denies on direct motor bypasses / unsigned ROBOT.md tampering / safety flag skips
  if (SHELL_TOOL_NAMES.has(toolName)) {
    const cmd = extractCommandString(args);
    const denyReason = checkRunCommandViolation(cmd);
    if (denyReason) {
      emitDecision(claudeMode, 'deny', denyReason);
      return;
    }
  }

  emitDecision(claudeMode, 'allow');
}

main();
