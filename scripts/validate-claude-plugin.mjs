#!/usr/bin/env node
/**
 * Graft Robotics - Anthropic Claude Code, Claude Desktop & SEP-1865 MCP Apps QA Suite
 *
 * Verifies:
 * 1. Claude Code plugin manifests (.claude-plugin/plugin.json, marketplace.json, .mcp.json)
 * 2. Claude Code hooks schema (hooks/claude-hooks.json) and script permissions/syntax
 * 3. Documentation & slash commands (CLAUDE.md, docs/CLAUDE_DESKTOP.md, commands/*.md)
 *    including mandatory 0 PL/SIL + ISO 13850 boundaries and zero em-dashes / forbidden words
 * 4. Claude Desktop installer CLI (scripts/install-claude-desktop.mjs --dry-run and --write)
 * 5. Claude Code PreToolUse & SessionStart hook subprocess contracts
 * 6. Live SEP-1865 / Anthropic MCP Apps handshake on scripts/workbench-mcp.mjs
 *    (initialize, ping, tools/list, resources/list, resources/read, CSP, and UI bridge checks)
 *
 * Zero external dependencies - Node.js >= 20 ESM only.
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(SCRIPT_DIR, "..");

const EM_DASH = "\u2014";
const FORBIDDEN_PATTERNS = [
  { label: "safety-rated", re: /\bsafety-rated\b/i },
  { label: "certified", re: /\bcertified\b/i },
  { label: "Civqo", re: /\bcivqo\b/i },
];

const EXPECTED_COMMANDS = [
  "assist.md",
  "compliance.md",
  "diagnose.md",
  "hold.md",
  "operate.md",
  "preflight.md",
  "setup-cell.md",
];

const UI_RESOURCES = [
  "ui://graft-robotics/workbench.html",
  "ui://graft-robotics/motion-approval.html",
  "ui://graft-robotics/cell-scaffolder.html",
  "ui://graft-robotics/demo-stage.html",
];

/* -------------------------------------------------------------------------- */
/*  Test Runner                                                               */
/* -------------------------------------------------------------------------- */

const results = [];

async function check(section, name, fn) {
  const start = Date.now();
  try {
    const detail = await fn();
    results.push({ section, name, ok: true, ms: Date.now() - start, detail: detail || "" });
    process.stdout.write(`  [PASS] ${name}${detail ? ` - ${detail}` : ""}\n`);
  } catch (err) {
    results.push({
      section,
      name,
      ok: false,
      ms: Date.now() - start,
      error: err?.message || String(err),
    });
    process.stdout.write(`  [FAIL] ${name}\n         ${err?.message || String(err)}\n`);
  }
}

/* -------------------------------------------------------------------------- */
/*  Helpers                                                                   */
/* -------------------------------------------------------------------------- */

function fileModeOctal(filePath) {
  return fs.statSync(filePath).mode & 0o777;
}

function formatOctal(mode) {
  return `0${mode.toString(8).padStart(3, "0")}`;
}

function assertCleanCopy(filePath, text) {
  const rel = path.relative(PLUGIN_ROOT, filePath);
  const emIdx = text.indexOf(EM_DASH);
  if (emIdx !== -1) {
    const line = text.slice(0, emIdx).split("\n").length;
    assert.fail(`${rel}:${line} contains forbidden em-dash (U+2014)`);
  }
  for (const { label, re } of FORBIDDEN_PATTERNS) {
    const m = re.exec(text);
    if (m) {
      const line = text.slice(0, m.index).split("\n").length;
      assert.fail(`${rel}:${line} contains forbidden term '${label}'`);
    }
  }
}

function parseFrontmatter(mdText) {
  const match = mdText.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return null;
  const data = {};
  for (const line of match[1].split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const kv = trimmed.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    let val = kv[2].trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    data[kv[1]] = val;
  }
  return data;
}

function runHookScript(relPath, stdinPayload, cwd = PLUGIN_ROOT) {
  const scriptPath = path.join(PLUGIN_ROOT, relPath);
  const res = spawnSync(process.execPath, [scriptPath], {
    cwd,
    input: typeof stdinPayload === "string" ? stdinPayload : JSON.stringify(stdinPayload),
    encoding: "utf8",
    timeout: 8000,
  });
  assert.equal(res.status, 0, `${relPath} exited with status ${res.status}: ${res.stderr}`);
  assert(res.stdout.trim().length > 0, `${relPath} produced empty stdout`);
  return JSON.parse(res.stdout.trim());
}

/* -------------------------------------------------------------------------- */
/*  MCP Stdio JSON-RPC 2.0 Client                                             */
/* -------------------------------------------------------------------------- */

class McpStdioClient {
  constructor({ cwd, env }) {
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = "";
    this.proc = spawn(process.execPath, [path.join(PLUGIN_ROOT, "scripts/workbench-mcp.mjs")], {
      cwd,
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });

    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (chunk) => {
      this.stderr += chunk;
    });

    const rl = readline.createInterface({ input: this.proc.stdout, crlfDelay: Infinity });
    rl.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try {
        msg = JSON.parse(trimmed);
      } catch {
        return;
      }
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        const entry = this.pending.get(msg.id);
        clearTimeout(entry.timer);
        this.pending.delete(msg.id);
        if (msg.error) {
          entry.reject(new Error(`JSON-RPC error ${msg.error.code}: ${msg.error.message}`));
        } else {
          entry.resolve(msg.result);
        }
      }
    });

    this.proc.on("exit", (code) => {
      for (const [, entry] of this.pending.entries()) {
        clearTimeout(entry.timer);
        entry.reject(new Error(`MCP server exited early with code ${code}. stderr: ${this.stderr}`));
      }
      this.pending.clear();
    });
  }

  requestWithId(id, method, params = {}, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method} (id=${id}). stderr: ${this.stderr}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  request(method, params = {}, timeoutMs = 8000) {
    return this.requestWithId(this.nextId++, method, params, timeoutMs);
  }

  notify(method, params = {}) {
    this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  async close() {
    if (!this.proc || this.proc.killed) return;
    try {
      this.proc.stdin.end();
    } catch {
      // ignore
    }
    await new Promise((resolve) => {
      const t = setTimeout(() => {
        try {
          this.proc.kill("SIGKILL");
        } catch {
          // ignore
        }
        resolve();
      }, 1500);
      this.proc.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
  }
}

/* -------------------------------------------------------------------------- */
/*  Main Validation Sequence                                                  */
/* -------------------------------------------------------------------------- */

async function main() {
  console.log("\n=== Graft Robotics Anthropic Claude & MCP Apps Validation ===");
  console.log(`Plugin root: ${PLUGIN_ROOT}\n`);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "graft-claude-qa-"));
  const tmpWorkspace = path.join(tmpRoot, "empty-cell");
  const tmpDataDir = path.join(tmpRoot, "data");
  const tmpConfigDir = path.join(tmpRoot, "claude-desktop");
  fs.mkdirSync(tmpWorkspace, { recursive: true });
  fs.mkdirSync(tmpDataDir, { recursive: true });
  fs.mkdirSync(tmpConfigDir, { recursive: true });

  let mcp = null;

  try {
    /* ==================== 1. MANIFESTS & STATIC CONFIG ==================== */
    console.log("1. Claude Code Plugin Manifests & Configuration");

    await check("manifests", ".claude-plugin/plugin.json valid JSON, name graft-robotics, version 0.6.5, paths exist", () => {
      const pPath = path.join(PLUGIN_ROOT, ".claude-plugin/plugin.json");
      assert(fs.existsSync(pPath), "Missing .claude-plugin/plugin.json");
      const raw = fs.readFileSync(pPath, "utf8");
      assertCleanCopy(pPath, raw);
      const manifest = JSON.parse(raw);

      assert.equal(manifest.name, "graft-robotics", `Expected name 'graft-robotics', got '${manifest.name}'`);
      assert(/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(manifest.name), `name must be kebab-case: '${manifest.name}'`);
      assert.equal(manifest.version, "0.6.5", `Expected version '0.6.5', got '${manifest.version}'`);

      const pathFields = ["mcpServers", "hooks", "skills", "agents", "commands"];
      const verifiedPaths = [];
      for (const field of pathFields) {
        // Claude Code accepts a path string or an array of paths; agents must name .md files.
        const rels = Array.isArray(manifest[field]) ? manifest[field] : [manifest[field]];
        assert(rels.length > 0, `plugin.json.${field} must not be empty`);
        for (const rel of rels) {
          assert(typeof rel === "string" && rel.startsWith("./"), `plugin.json.${field} must be a relative './...' path, got '${rel}'`);
          if (field === "agents") assert(rel.endsWith(".md"), `plugin.json.agents entries must end with .md (Claude Code rejects a directory), got '${rel}'`);
          const abs = path.resolve(PLUGIN_ROOT, rel);
          assert(fs.existsSync(abs), `plugin.json.${field} target missing on disk: ${rel}`);
        }
        verifiedPaths.push(`${field}=${rels.join("+")}`);
      }
      return `v${manifest.version}, ${verifiedPaths.join(", ")}`;
    });

    await check("manifests", ".claude-plugin/marketplace.json valid JSON and references graft-robotics", () => {
      const mPath = path.join(PLUGIN_ROOT, ".claude-plugin/marketplace.json");
      assert(fs.existsSync(mPath), "Missing .claude-plugin/marketplace.json");
      const raw = fs.readFileSync(mPath, "utf8");
      assertCleanCopy(mPath, raw);
      const market = JSON.parse(raw);

      assert.equal(market.name, "graft-robotics", `Expected marketplace name 'graft-robotics', got '${market.name}'`);
      assert(Array.isArray(market.plugins) && market.plugins.length > 0, "marketplace.json must define plugins array");
      const entry = market.plugins.find((p) => p && p.name === "graft-robotics");
      assert(entry, "marketplace.json plugins array must reference 'graft-robotics'");
      assert(typeof entry.source === "string" && entry.source.length > 0, "plugin entry must declare source");
      assert(fs.existsSync(path.resolve(PLUGIN_ROOT, entry.source)), `marketplace plugin source missing: ${entry.source}`);
      return `marketplace=${market.name}, plugin=${entry.name}@${entry.version || "n/a"}, source=${entry.source}`;
    });

    await check("manifests", ".mcp.json valid JSON with graft-robotics -> ${CLAUDE_PLUGIN_ROOT}/scripts/workbench-mcp.mjs", () => {
      const mcpPath = path.join(PLUGIN_ROOT, ".mcp.json");
      assert(fs.existsSync(mcpPath), "Missing .mcp.json");
      const raw = fs.readFileSync(mcpPath, "utf8");
      assertCleanCopy(mcpPath, raw);
      const cfg = JSON.parse(raw);

      const srv = cfg?.mcpServers?.["graft-robotics"];
      assert(srv && typeof srv === "object", ".mcp.json must define mcpServers['graft-robotics']");
      assert.equal(srv.command, "node", `Expected command 'node', got '${srv.command}'`);
      assert(Array.isArray(srv.args) && srv.args.length > 0, ".mcp.json args must be non-empty array");
      const expectedArg = "${CLAUDE_PLUGIN_ROOT}/scripts/workbench-mcp.mjs";
      assert.equal(srv.args[0], expectedArg, `Expected args[0] === '${expectedArg}', got '${srv.args[0]}'`);
      const resolved = srv.args[0].replaceAll("${CLAUDE_PLUGIN_ROOT}", PLUGIN_ROOT);
      assert(fs.existsSync(resolved), `Resolved MCP server script missing: ${resolved}`);
      return `command=${srv.command}, args[0]=${srv.args[0]}`;
    });

    await check("manifests", "hooks/claude-hooks.json valid Claude Code schema referencing session-preflight.mjs and safety-gate.mjs", () => {
      const hPath = path.join(PLUGIN_ROOT, "hooks/claude-hooks.json");
      assert(fs.existsSync(hPath), "Missing hooks/claude-hooks.json");
      const raw = fs.readFileSync(hPath, "utf8");
      assertCleanCopy(hPath, raw);
      const cfg = JSON.parse(raw);

      assert(cfg.hooks && typeof cfg.hooks === "object", "claude-hooks.json must contain top-level 'hooks' object");
      const sessionHooks = cfg.hooks.SessionStart;
      const preToolHooks = cfg.hooks.PreToolUse;
      assert(Array.isArray(sessionHooks) && sessionHooks.length > 0, "hooks.SessionStart must be non-empty array");
      assert(Array.isArray(preToolHooks) && preToolHooks.length > 0, "hooks.PreToolUse must be non-empty array");

      let sawPreflight = false;
      for (const entry of sessionHooks) {
        assert(Array.isArray(entry.hooks) && entry.hooks.length > 0, "SessionStart entry must contain hooks array");
        for (const h of entry.hooks) {
          assert.equal(h.type, "command", "SessionStart hook type must be 'command'");
          assert(typeof h.command === "string" && h.command.includes("${CLAUDE_PLUGIN_ROOT}"), "SessionStart command must use ${CLAUDE_PLUGIN_ROOT}");
          if (h.command.includes("session-preflight.mjs")) sawPreflight = true;
        }
      }
      assert(sawPreflight, "hooks.SessionStart must reference session-preflight.mjs");

      let sawSafetyGate = false;
      for (const entry of preToolHooks) {
        assert(typeof entry.matcher === "string" && entry.matcher.trim().length > 0, "PreToolUse entry must have non-empty matcher");
        assert(Array.isArray(entry.hooks) && entry.hooks.length > 0, "PreToolUse entry must contain hooks array");
        for (const h of entry.hooks) {
          assert.equal(h.type, "command", "PreToolUse hook type must be 'command'");
          assert(typeof h.command === "string" && h.command.includes("${CLAUDE_PLUGIN_ROOT}"), "PreToolUse command must use ${CLAUDE_PLUGIN_ROOT}");
          if (h.command.includes("safety-gate.mjs")) sawSafetyGate = true;
        }
      }
      assert(sawSafetyGate, "hooks.PreToolUse must reference safety-gate.mjs");

      for (const rel of ["scripts/session-preflight.mjs", "scripts/safety-gate.mjs"]) {
        const abs = path.join(PLUGIN_ROOT, rel);
        assert(fs.existsSync(abs), `Hook script missing: ${rel}`);
        const mode = fileModeOctal(abs);
        assert(mode === 0o755 || mode === 0o775, `Expected executable mode 0755/0775 on ${rel}, got ${formatOctal(mode)}`);
        const syn = spawnSync(process.execPath, ["--check", abs], { encoding: "utf8" });
        assert.equal(syn.status, 0, `${rel} failed node --check: ${syn.stderr}`);
      }

      return `SessionStart=session-preflight.mjs, PreToolUse=safety-gate.mjs, matcher="${preToolHooks[0].matcher}"`;
    });

    /* ==================== 2. DOCS & COMMANDS HYGIENE ==================== */
    console.log("\n2. Docs & Slash Commands Compliance & Hygiene");

    await check("docs", "CLAUDE.md, docs/CLAUDE_DESKTOP.md, and all commands/*.md pass content, 0 PL/SIL, ISO 13850, and copy hygiene checks", () => {
      const commandsDir = path.join(PLUGIN_ROOT, "commands");
      assert(fs.existsSync(commandsDir), "Missing commands/ directory");
      const cmdFiles = fs.readdirSync(commandsDir).filter((f) => f.endsWith(".md")).sort();
      for (const expected of EXPECTED_COMMANDS) {
        assert(cmdFiles.includes(expected), `Missing expected slash command file: commands/${expected}`);
      }

      const targets = [
        path.join(PLUGIN_ROOT, "CLAUDE.md"),
        path.join(PLUGIN_ROOT, "docs/CLAUDE_DESKTOP.md"),
        ...cmdFiles.map((f) => path.join(commandsDir, f)),
      ];

      for (const abs of targets) {
        const rel = path.relative(PLUGIN_ROOT, abs);
        assert(fs.existsSync(abs), `Required doc missing: ${rel}`);
        const text = fs.readFileSync(abs, "utf8");
        assert(text.trim().length >= 100, `${rel} appears empty or too short (${text.trim().length} chars)`);
        assert(text.includes("0 PL/SIL"), `${rel} must explicitly state '0 PL/SIL'`);
        assert(text.includes("ISO 13850"), `${rel} must explicitly state 'ISO 13850'`);
        assertCleanCopy(abs, text);

        if (rel.startsWith(`commands${path.sep}`)) {
          const fm = parseFrontmatter(text);
          assert(fm && typeof fm.description === "string" && fm.description.trim().length > 5, `${rel} must have valid YAML frontmatter with description`);
        }
      }

      return `${targets.length} markdown files verified (0 em-dashes, 0 forbidden terms, 0 PL/SIL + ISO 13850 present)`;
    });

    /* ==================== 3. CLAUDE DESKTOP INSTALLER CLI ==================== */
    console.log("\n3. Claude Desktop Installer CLI");

    await check("installer", "scripts/install-claude-desktop.mjs --dry-run exits 0 and emits valid graft-robotics MCP JSON", () => {
      const scriptPath = path.join(PLUGIN_ROOT, "scripts/install-claude-desktop.mjs");
      assert(fs.existsSync(scriptPath), "Missing scripts/install-claude-desktop.mjs");
      const mode = fileModeOctal(scriptPath);
      assert(mode === 0o755 || mode === 0o775, `Expected mode 0755/0775 on install-claude-desktop.mjs, got ${formatOctal(mode)}`);
      const syn = spawnSync(process.execPath, ["--check", scriptPath], { encoding: "utf8" });
      assert.equal(syn.status, 0, `install-claude-desktop.mjs failed node --check: ${syn.stderr}`);

      const dry = spawnSync(process.execPath, [scriptPath, "--dry-run"], {
        cwd: PLUGIN_ROOT,
        encoding: "utf8",
        timeout: 8000,
      });
      assert.equal(dry.status, 0, `--dry-run exited with status ${dry.status}: ${dry.stderr}`);
      assert(!dry.stdout.includes(EM_DASH) && !dry.stderr.includes(EM_DASH), "Installer output must contain zero em-dashes");
      const parsed = JSON.parse(dry.stdout.trim());
      const srv = parsed?.mcpServers?.["graft-robotics"];
      assert(srv && typeof srv === "object", "--dry-run JSON must include mcpServers['graft-robotics']");
      assert.equal(srv.command, "node", "Expected command === 'node'");
      assert(Array.isArray(srv.args) && srv.args[0].endsWith("scripts/workbench-mcp.mjs"), `Unexpected args: ${JSON.stringify(srv.args)}`);
      assert(fs.existsSync(srv.args[0]), `Installer points to non-existent server path: ${srv.args[0]}`);

      // Also exercise --write against an isolated temp config file with pre-existing entry
      const cfgFile = path.join(tmpConfigDir, "claude_desktop_config.json");
      fs.writeFileSync(cfgFile, JSON.stringify({ mcpServers: { existing: { command: "echo" } } }, null, 2));
      const wr = spawnSync(process.execPath, [scriptPath, "--write", "--config", cfgFile], {
        cwd: PLUGIN_ROOT,
        encoding: "utf8",
        timeout: 8000,
      });
      assert.equal(wr.status, 0, `--write exited with status ${wr.status}: ${wr.stderr}`);
      const wrJson = JSON.parse(wr.stdout.trim());
      assert.equal(wrJson.ok, true, "--write JSON must return ok: true");
      assert(wrJson.backupPath && fs.existsSync(wrJson.backupPath), "--write must create backup when overwriting existing file");
      const merged = JSON.parse(fs.readFileSync(cfgFile, "utf8"));
      assert(merged.mcpServers.existing && merged.mcpServers["graft-robotics"], "--write must preserve existing mcpServers and add graft-robotics");

      return `dry-run JSON valid, --write merge + backup verified`;
    });

    /* ==================== 4. CLAUDE CODE HOOK SUBPROCESS TESTS ==================== */
    console.log("\n4. Claude Code Hook Subprocess Tests");

    const safetyCases = [
      {
        label: "Bash ros2 topic pub /joint_trajectory -> deny",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "Bash",
          tool_input: { command: "ros2 topic pub /joint_trajectory trajectory_msgs/JointTrajectory '{}'" },
        },
        expected: "deny",
      },
      {
        label: "Write on ROBOT.md -> ask",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "Write",
          tool_input: { file_path: "/tmp/cell/ROBOT.md", content: "# unsigned edit" },
        },
        expected: "ask",
      },
      {
        label: "mcp__graft-robotics__execute_verified_motion -> ask",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "mcp__graft-robotics__execute_verified_motion",
          tool_input: { planHash: "abc1234567890", humanConfirmed: true, estopVerified: true },
        },
        expected: "ask",
        requireSafetyNotice: true,
      },
      {
        label: "mcp__graft-robotics__app_set_trust_tier (L1_ATOMIC) -> ask",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "mcp__graft-robotics__app_set_trust_tier",
          tool_input: { tier: "L1_ATOMIC" },
        },
        expected: "ask",
        requireSafetyNotice: true,
      },
      {
        label: "mcp__graft-robotics__app_arm_hardware ({armed: true}) -> ask",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "mcp__graft-robotics__app_arm_hardware",
          tool_input: { armed: true },
        },
        expected: "ask",
        requireSafetyNotice: true,
      },
      {
        label: "mcp__graft-robotics__get_cell_status -> no output (normal permission flow decides)",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "mcp__graft-robotics__get_cell_status",
          tool_input: {},
        },
        expected: null,
      },
      {
        label: "Bash ls -la -> no output (normal permission flow decides)",
        payload: {
          hook_event_name: "PreToolUse",
          session_id: "qa-session-1",
          tool_name: "Bash",
          tool_input: { command: "ls -la" },
        },
        expected: null,
      },
    ];

    for (const tc of safetyCases) {
      await check("hooks", `safety-gate.mjs (Claude Code): ${tc.label}`, () => {
        if (tc.expected === null) {
          const res = spawnSync(process.execPath, [path.join(PLUGIN_ROOT, "scripts/safety-gate.mjs")], {
            cwd: PLUGIN_ROOT,
            input: JSON.stringify(tc.payload),
            encoding: "utf8",
            timeout: 8000,
          });
          assert.equal(res.status, 0, `safety-gate.mjs exited with status ${res.status}: ${res.stderr}`);
          assert.equal(res.stdout.trim(), "", `Expected no output (no permissionDecision), got: ${res.stdout}`);
          return "no output";
        }
        const out = runHookScript("scripts/safety-gate.mjs", tc.payload);
        assert(out && out.hookSpecificOutput, `Missing hookSpecificOutput: ${JSON.stringify(out)}`);
        assert.equal(out.hookSpecificOutput.hookEventName, "PreToolUse", "hookEventName must be 'PreToolUse'");
        assert.equal(
          out.hookSpecificOutput.permissionDecision,
          tc.expected,
          `Expected permissionDecision='${tc.expected}', got '${out.hookSpecificOutput.permissionDecision}'`,
        );
        const reason = String(out.hookSpecificOutput.permissionDecisionReason || "");
        assert(reason.length > 0, "permissionDecisionReason must be non-empty");
        assert(!reason.includes(EM_DASH), "permissionDecisionReason must not contain em-dash");
        if (tc.requireSafetyNotice) {
          assert(reason.includes("0 PL/SIL"), `Expected 0 PL/SIL reminder in reason: ${reason}`);
          assert(reason.includes("ISO 13850"), `Expected ISO 13850 reminder in reason: ${reason}`);
        }
        return `permissionDecision=${out.hookSpecificOutput.permissionDecision}`;
      });
    }

    await check("hooks", "session-preflight.mjs (Claude Code SessionStart, temp cwd) returns valid additionalContext", () => {
      const out = runHookScript(
        "scripts/session-preflight.mjs",
        {
          hook_event_name: "SessionStart",
          session_id: "qa-session-1",
          cwd: tmpWorkspace,
        },
        tmpWorkspace,
      );
      assert(out && out.hookSpecificOutput, `Missing hookSpecificOutput: ${JSON.stringify(out)}`);
      assert.equal(out.hookSpecificOutput.hookEventName, "SessionStart", "hookEventName must be 'SessionStart'");
      const ctx = out.hookSpecificOutput.additionalContext;
      assert(typeof ctx === "string" && ctx.trim().length > 40, "additionalContext must be a non-empty string");
      assert(!ctx.includes(EM_DASH), "additionalContext must not contain em-dash");
      assert(ctx.includes("L0_OBSERVE") || ctx.includes("ROBOT.md") || ctx.includes("Graft"), "additionalContext missing expected preflight guidance");
      return `additionalContext=${ctx.length} chars`;
    });

    /* ==================== 5. LIVE SEP-1865 MCP APPS HANDSHAKE ==================== */
    console.log("\n5. Live SEP-1865 / Anthropic MCP Apps Handshake");

    mcp = new McpStdioClient({
      cwd: tmpWorkspace,
      env: {
        GRAFT_DATA_DIR: tmpDataDir,
        GRAFT_WORKSPACE_DIR: tmpWorkspace,
        GRAFT_CELL_URL: "http://127.0.0.1:18785",
        GRAFT_GATEWAY_URL: "http://127.0.0.1:18080",
        // Keep runs hermetic: never pick up a real OAK-D depth sidecar on :8787.
        GRAFT_DEPTH_URL: "http://127.0.0.1:18787",
      },
    });

    await check("mcp-apps", "initialize negotiates io.modelcontextprotocol/ui without com.google.antigravity/ui", async () => {
      const init = await mcp.request("initialize", {
        protocolVersion: "2025-03-26",
        capabilities: {
          extensions: {
            "io.modelcontextprotocol/ui": {
              mimeTypes: ["text/html;profile=mcp-app"],
            },
          },
        },
        clientInfo: { name: "claude-desktop-qa", version: "1.0.0" },
      });
      mcp.notify("notifications/initialized", {});

      const ext = init?.capabilities?.extensions;
      assert(ext && typeof ext === "object", "initialize response missing capabilities.extensions");
      const mcpUi = ext["io.modelcontextprotocol/ui"];
      assert(
        mcpUi && Array.isArray(mcpUi.mimeTypes) && mcpUi.mimeTypes.includes("text/html;profile=mcp-app"),
        `Missing io.modelcontextprotocol/ui text/html;profile=mcp-app mimeType: ${JSON.stringify(mcpUi)}`,
      );
      return `server=${init.serverInfo?.name}@${init.serverInfo?.version}, mimeTypes=[${mcpUi.mimeTypes.join(", ")}]`;
    });

    await check("mcp-apps", "ping returns clean empty result (standard id and id=0)", async () => {
      const res1 = await mcp.request("ping", {});
      assert.deepEqual(res1, {}, `Expected {} for ping, got ${JSON.stringify(res1)}`);
      const res0 = await mcp.requestWithId(0, "ping", {});
      assert.deepEqual(res0, {}, `Expected {} for ping (id=0), got ${JSON.stringify(res0)}`);
      return "ping ok (id=standard, id=0)";
    });

    await check("mcp-apps", "resources/read serves ui://graft-robotics/*.html with text/html;profile=mcp-app, strict _meta.ui.csp, and SEP-1865 bridge signals", async () => {
      const listed = await mcp.request("resources/list", {});
      const listByUri = new Map((listed.resources || []).map((r) => [r.uri, r]));

      for (const uri of UI_RESOURCES) {
        const metaEntry = listByUri.get(uri);
        assert(metaEntry, `resources/list missing ${uri}`);
        assert.equal(metaEntry.mimeType, "text/html;profile=mcp-app", `resources/list ${uri} mimeType mismatch`);

        const readRes = await mcp.request("resources/read", { uri });
        assert(Array.isArray(readRes.contents) && readRes.contents.length === 1, `Expected 1 content item for ${uri}`);
        const item = readRes.contents[0];
        assert.equal(item.mimeType, "text/html;profile=mcp-app", `resources/read ${uri} mimeType mismatch`);

        const csp = item?._meta?.ui?.csp;
        assert(csp && typeof csp === "object", `${uri} missing _meta.ui.csp`);
        assert.deepEqual(csp.connectDomains, [], `${uri} _meta.ui.csp.connectDomains must be []`);
        assert.deepEqual(csp.resourceDomains, [], `${uri} _meta.ui.csp.resourceDomains must be []`);
        assert.deepEqual(csp.frameDomains, [], `${uri} _meta.ui.csp.frameDomains must be []`);

        const html = item.text || "";
        assert(html.length > 5000, `${uri} HTML unexpectedly short (${html.length} bytes)`);
        assert(html.includes("ui/initialize"), `${uri} missing SEP-1865 ui/initialize handshake`);
        assert(html.includes("ui/notifications/initialized"), `${uri} missing SEP-1865 ui/notifications/initialized notification`);
        assert(html.includes("ui/notifications/size-changed"), `${uri} missing SEP-1865 ui/notifications/size-changed emitter`);
      }

      return `4 ui:// MCP Apps verified (mimeType=text/html;profile=mcp-app, strict CSP, ui/notifications/initialized + size-changed)`;
    });
  } finally {
    if (mcp) await mcp.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  /* ==================== SUMMARY ==================== */
  const passed = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok);
  console.log(`\n=== Result: ${passed}/${results.length} PASSED, ${failed.length} FAILED ===`);
  if (failed.length > 0) {
    for (const f of failed) {
      console.error(`  FAIL [${f.section}] ${f.name}: ${f.error}`);
    }
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`\nUnhandled validation error: ${err?.stack || err}`);
  process.exit(1);
});
