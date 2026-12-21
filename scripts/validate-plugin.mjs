#!/usr/bin/env node
/**
 * Graft Robotics Plugin - End-to-End QA & Integration Validation Suite
 *
 * Verifies every manifest, static contract, UI <-> MCP tool/schema contract,
 * live stdio JSON-RPC 2.0 MCP server workflow (against fresh temp directories),
 * pqc-hybrid-v1 signatures (ML-DSA-65 + Ed25519), SHA-256 audit hash-chain continuity, and hooks.json
 * subprocess behaviors.
 *
 * Zero external dependencies - Node.js >= 20 ESM only.
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import {
  SO_ARM101_SAFE_LIMITS_DEG,
  canonicalizeJcs,
  computeArmLinks3D,
  sha256Hex,
  solveArmIK3D,
} from "./geometry-kernel.mjs";
import { patchRuntimeState, readRuntimeState } from "./cell-scaffolder.mjs";
import { ml_dsa65 } from "./vendor/noble-ml-dsa65.mjs";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(SCRIPT_DIR, "..");

const ALLOWED_PLUGIN_KEYS = new Set([
  "$schema",
  "name",
  "displayName",
  "description",
  "version",
  "disabled",
  "logo",
  "suggestedPrompts",
  "skills",
  "author",
  "homepage",
  "repository",
  "license",
  "keywords",
  "extensions",
]);

const VALID_AGENT_TOOLS = new Set([
  "read_file",
  "view_file",
  "write_to_file",
  "replace_file_content",
  "run_command",
  "send_message",
  "grep_search",
  "find_by_name",
  "list_dir",
  "call_mcp_tool",
]);

const REQUIRED_SKILLS = [
  "bench-record",
  "compliance-audit",
  "operate-robot",
  "preflight-move",
  "robot-diagnose",
  "setup-robot-cell",
];

const EXPECTED_SKILLS = [
  "bench-record",
  "cell-memory",
  "compliance-audit",
  "google-robotics-on-gated-cell",
  "hearaura-assist",
  "operate-robot",
  "preflight-move",
  "robot-diagnose",
  "setup-robot-cell",
];

const UI_FILES = [
  "ui/workbench.html",
  "ui/motion-approval.html",
  "ui/cell-scaffolder.html",
  "ui/demo-stage.html",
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
    results.push({ section, name, ok: false, ms: Date.now() - start, error: err?.message || String(err) });
    process.stdout.write(`  [FAIL] ${name}\n         ${err?.message || String(err)}\n`);
  }
}

/* -------------------------------------------------------------------------- */
/*  Helpers: Frontmatter, Permissions, Signatures, UI callTool Extractor      */
/* -------------------------------------------------------------------------- */

function parseFrontmatter(mdText) {
  const match = mdText.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)/);
  if (!match) return null;
  const raw = match[1];
  const data = {};
  const lines = raw.split(/\r?\n/);
  let currentListKey = null;

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith("#")) continue;
    const listItem = line.match(/^\s+-\s+(.*)$/);
    if (listItem && currentListKey) {
      data[currentListKey].push(stripQuotes(listItem[1].trim()));
      continue;
    }
    const kv = line.match(/^([A-Za-z0-9_-]+)\s*:\s*(.*)$/);
    if (!kv) {
      throw new Error(`Malformed YAML frontmatter line: ${line}`);
    }
    const key = kv[1];
    const valRaw = kv[2].trim();
    if (valRaw === "") {
      data[key] = [];
      currentListKey = key;
    } else {
      currentListKey = null;
      if (valRaw === "true") data[key] = true;
      else if (valRaw === "false") data[key] = false;
      else if (/^-?\d+(?:\.\d+)?$/.test(valRaw)) data[key] = Number(valRaw);
      else data[key] = stripQuotes(valRaw);
    }
  }
  return data;
}

function stripQuotes(str) {
  if ((str.startsWith('"') && str.endsWith('"')) || (str.startsWith("'") && str.endsWith("'"))) {
    return str.slice(1, -1);
  }
  return str;
}

function fileModeOctal(filePath) {
  return fs.statSync(filePath).mode & 0o777;
}

function formatOctal(mode) {
  return `0${mode.toString(8).padStart(3, "0")}`;
}

function decodeSig(sig) {
  const trimmed = String(sig || "").trim();
  if (trimmed.includes("+") || trimmed.includes("/") || trimmed.includes("=")) {
    return Buffer.from(trimmed, "base64");
  }
  return Buffer.from(trimmed, "base64url");
}

/**
 * Independent pqc-hybrid-v1 check (not via scripts/pqsig.mjs): Ed25519 half through node:crypto,
 * ML-DSA-65 half through the vendored @noble/post-quantum build. Both must verify.
 */
function readHybridPublicKey(pubKeyPath) {
  const doc = JSON.parse(fs.readFileSync(pubKeyPath, "utf8"));
  assert.equal(doc.kind, "robot-gate-public-key", `${pubKeyPath} must be a robot-gate-public-key JSON file`);
  assert.equal(doc.profile, "pqc-hybrid-v1", `${pubKeyPath} must be a pqc-hybrid-v1 key`);
  assert(!doc.ed25519.sec && !doc.ml_dsa.seed, `${pubKeyPath} must not carry private key material`);
  const edRaw = Buffer.from(doc.ed25519.pub, "base64");
  const mlPub = Buffer.from(doc.ml_dsa.pub, "base64");
  assert.equal(edRaw.length, 32, "Ed25519 public key must be 32 bytes");
  assert.equal(mlPub.length, 1952, "ML-DSA-65 public key must be 1952 bytes");
  assert.equal(crypto.createHash("sha256").update(mlPub).digest("hex").slice(0, 8), doc.pq_kid, "pq_kid must match ML-DSA-65 public key");
  const edPub = crypto.createPublicKey({
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), edRaw]),
    format: "der",
    type: "spki",
  });
  return { edPub, mlPub, pqKid: doc.pq_kid };
}

function verifyHybridIndependent(payload, value, pub, label) {
  const parts = String(value || "").split(".");
  assert.equal(parts.length, 3, `${label} signature must be pqc-hybrid-v1.<ed25519>.<ml_dsa>`);
  assert.equal(parts[0], "pqc-hybrid-v1", `${label} signature profile must be pqc-hybrid-v1`);
  const ed = Buffer.from(parts[1], "base64url");
  const ml = Buffer.from(parts[2], "base64url");
  assert.equal(ed.length, 64, `${label} Ed25519 half must be 64 bytes`);
  assert.equal(ml.length, 3309, `${label} ML-DSA-65 half must be 3309 bytes`);
  const msg = Buffer.from(payload, "utf8");
  assert.equal(crypto.verify(null, msg, pub.edPub, ed), true, `Independent Ed25519 half verification of ${label} failed`);
  assert.equal(
    ml_dsa65.verify(new Uint8Array(ml), new Uint8Array(msg), new Uint8Array(pub.mlPub)),
    true,
    `Independent ML-DSA-65 half verification of ${label} failed`,
  );
}

function verifyRobotMdIndependent(robotMdPath, pubKeyPath) {
  const text = fs.readFileSync(robotMdPath, "utf8");
  const pub = readHybridPublicKey(pubKeyPath);
  // v=3 footer, as robot-md / robot-md-gateway define it: MANIFEST_SIG_CONTEXT + body, where the body
  // ends before the newline that precedes the footer.
  const m = /\n<!--\s*ROBOT-MD-SIG\s+v=3\s+kid=(\S+)\s+pq_kid=([0-9a-f]{8})\s+sig=([A-Za-z0-9+/=._-]+)\s*-->\s*$/.exec(text);
  assert(m, "ROBOT.md missing <!-- ROBOT-MD-SIG v=3 kid=... pq_kid=... sig=pqc-hybrid-v1... --> footer");
  assert.equal(m[2], pub.pqKid, "ROBOT.md footer pq_kid must match the cell key");
  const body = Buffer.concat([Buffer.from("robot-md/manifest-signature/v2\n", "utf8"), Buffer.from(text.slice(0, m.index), "utf8")]);
  verifyHybridIndependent(body, m[3], pub, "ROBOT.md");
  return { kid: m[1] };
}

function verifySignedJsonIndependent(jsonPath, pubKeyPath, label) {
  const obj = JSON.parse(fs.readFileSync(jsonPath, "utf8"));
  const pub = readHybridPublicKey(pubKeyPath);
  assert(obj.signature && obj.signature.sig, `${label} missing signature block`);
  const { signature, ...unsigned } = obj;
  assert.equal(signature.alg, "pqc-hybrid-v1", `${label} signature.alg must be pqc-hybrid-v1`);
  assert.equal(signature.pq_kid, pub.pqKid, `${label} signature.pq_kid must match the cell key`);
  const canonical = canonicalizeJcs(unsigned);
  if (signature.sha256) {
    assert.equal(sha256Hex(canonical), signature.sha256, `${label} canonical SHA-256 mismatch`);
  }
  verifyHybridIndependent(canonical, signature.sig, pub, label);
  return obj;
}

/**
 * Extracts every `callTool("tool_name", { ... })` invocation and its top-level object keys
 * from an HTML file's `<script>` content, ignoring comments and string literals.
 */
function extractUiCallToolInvocations(scriptText) {
  const invocations = [];
  const callRe = /\bcallTool\s*\(\s*(['"])([^'"]+)\1/g;
  let match;

  while ((match = callRe.exec(scriptText)) !== null) {
    const toolName = match[2];
    let idx = match.index + match[0].length;
    while (idx < scriptText.length && /\s/.test(scriptText[idx])) idx++;

    let argKeys = [];
    let hasObjectArg = false;

    if (scriptText[idx] === ",") {
      idx++;
      while (idx < scriptText.length && /\s/.test(scriptText[idx])) idx++;
      if (scriptText.slice(idx).startsWith("withWorkspace(")) {
        idx += "withWorkspace(".length;
        while (idx < scriptText.length && /\s/.test(scriptText[idx])) idx++;
      }
      if (scriptText[idx] === "{") {
        hasObjectArg = true;
        const objBlock = readBalancedBlock(scriptText, idx, "{", "}");
        argKeys = extractTopLevelObjectKeys(objBlock);
      }
    }

    const line = scriptText.slice(0, match.index).split("\n").length;
    invocations.push({ toolName, argKeys, hasObjectArg, line });
  }
  return invocations;
}

function readBalancedBlock(src, startIdx, openChar, closeChar) {
  let depth = 0;
  let inStr = null;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = startIdx; i < src.length; i++) {
    const ch = src[i];
    const next = src[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inStr) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      inStr = ch;
      continue;
    }
    if (ch === openChar) depth++;
    else if (ch === closeChar) {
      depth--;
      if (depth === 0) return src.slice(startIdx, i + 1);
    }
  }
  throw new Error(`Unbalanced ${openChar}${closeChar} block starting at index ${startIdx}`);
}

function extractTopLevelObjectKeys(objLiteral) {
  const inner = objLiteral.slice(1, -1);
  const parts = [];
  let depthBrace = 0;
  let depthBracket = 0;
  let depthParen = 0;
  let inStr = null;
  let inLineComment = false;
  let inBlockComment = false;
  let start = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    const next = inner[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i++;
      }
      continue;
    }
    if (inStr) {
      if (ch === "\\") {
        i++;
        continue;
      }
      if (ch === inStr) inStr = null;
      continue;
    }
    if (ch === "/" && next === "/") {
      inLineComment = true;
      i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      inStr = ch;
      continue;
    }
    if (ch === "{") depthBrace++;
    else if (ch === "}") depthBrace--;
    else if (ch === "[") depthBracket++;
    else if (ch === "]") depthBracket--;
    else if (ch === "(") depthParen++;
    else if (ch === ")") depthParen--;
    else if (ch === "," && depthBrace === 0 && depthBracket === 0 && depthParen === 0) {
      parts.push(inner.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(inner.slice(start));

  const keys = [];
  for (const rawPart of parts) {
    const clean = rawPart
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/[^\n]*/g, "")
      .trim();
    if (!clean || clean.startsWith("...")) continue;
    const colonMatch = clean.match(/^(?:(['"])([^'"]+)\1|([A-Za-z_$][A-Za-z0-9_$]*))\s*:/);
    if (colonMatch) {
      keys.push(colonMatch[2] || colonMatch[3]);
      continue;
    }
    const shorthandMatch = clean.match(/^([A-Za-z_$][A-Za-z0-9_$]*)$/);
    if (shorthandMatch) {
      keys.push(shorthandMatch[1]);
    }
  }
  return keys;
}

/* -------------------------------------------------------------------------- */
/*  MCP Stdio JSON-RPC 2.0 Client Harness                                     */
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
      } catch (err) {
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

  request(method, params = {}, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method} (id=${id}). stderr: ${this.stderr}`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  notify(method, params = {}) {
    this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  }

  callTool(name, args = {}) {
    return this.request("tools/call", { name, arguments: args });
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
/*  Main Validation Sequence                                                  */
/* -------------------------------------------------------------------------- */

async function main() {
  console.log(`\n=== Graft Robotics Plugin QA & Integration Validation ===`);
  console.log(`Plugin root: ${PLUGIN_ROOT}\n`);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "graft-plugin-qa-"));
  const tmpWorkspace = path.join(tmpRoot, "empty-cell");
  const tmpDemoWorkspace = path.join(tmpRoot, "demo-cell");
  const tmpDataDir = path.join(tmpRoot, "data");
  fs.mkdirSync(tmpWorkspace, { recursive: true });
  fs.mkdirSync(tmpDemoWorkspace, { recursive: true });
  fs.mkdirSync(tmpDataDir, { recursive: true });

  let eagerToolNames = [];
  let liveToolsByName = new Map();
  let mcp = null;

  try {
    /* ==================== 1. MANIFEST & STATIC CHECKS ==================== */
    console.log("1. Manifest & Static Plugin Checks");

    await check("static", "plugin.json schema, keys, kebab-case name, displayName, suggestedPrompts, logo", () => {
      const multiPath = path.join(PLUGIN_ROOT, ".antigravity-plugin", "plugin.json");
      const rootPath = path.join(PLUGIN_ROOT, "plugin.json");
      const pPath = fs.existsSync(multiPath) ? multiPath : rootPath;
      assert(fs.existsSync(pPath), `Neither .antigravity-plugin/plugin.json nor plugin.json found in ${PLUGIN_ROOT}`);
      const manifest = JSON.parse(fs.readFileSync(pPath, "utf8"));

      assert.equal(
        manifest.$schema,
        "https://antigravity.google/schemas/v1/plugin.json",
        "$schema must point to Antigravity v1 plugin schema",
      );

      const extraKeys = Object.keys(manifest).filter((k) => !ALLOWED_PLUGIN_KEYS.has(k));
      assert.deepEqual(extraKeys, [], `Disallowed additionalProperties in plugin.json: ${extraKeys.join(", ")}`);

      assert(
        typeof manifest.name === "string" && /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(manifest.name),
        `name must be kebab-case, got '${manifest.name}'`,
      );
      assert(typeof manifest.displayName === "string" && manifest.displayName.trim().length > 0, "displayName required");
      assert(
        !/^(?:Plugin|MCP|Antigravity|Gemini)\b|\b(?:Plugin|MCP|Antigravity|Gemini)$/i.test(manifest.displayName.trim()),
        `displayName must not have Plugin/MCP/Antigravity/Gemini prefix/suffix: '${manifest.displayName}'`,
      );
      assert(Array.isArray(manifest.suggestedPrompts), "suggestedPrompts must be an array");
      assert(
        manifest.suggestedPrompts.length <= 3,
        `suggestedPrompts.length must be <= 3, got ${manifest.suggestedPrompts.length}`,
      );
      assert(typeof manifest.logo === "string" && manifest.logo.length > 0, "logo path required");

      const logoPath = path.join(PLUGIN_ROOT, manifest.logo);
      assert(fs.existsSync(logoPath), `logo file missing at ${logoPath}`);
      const svg = fs.readFileSync(logoPath, "utf8");
      assert(/<svg\b[^>]*>/i.test(svg) && /<\/svg>/i.test(svg), "logo must be valid SVG");
      assert(/viewBox\s*=\s*["']0\s+0\s+128\s+128["']/.test(svg), "logo SVG must have viewBox='0 0 128 128'");
      assert(/width\s*=\s*["']128["']/.test(svg) && /height\s*=\s*["']128["']/.test(svg), "logo SVG must be 128x128 (1:1)");

      return `name=${manifest.name}, displayName="${manifest.displayName}", prompts=${manifest.suggestedPrompts.length}, logo=128x128 SVG`;
    });

    await check("static", "mcp_config.json valid, script exists, no variables array, eager tools captured", () => {
      const cfgPath = path.join(PLUGIN_ROOT, "mcp_config.json");
      const cfg = JSON.parse(fs.readFileSync(cfgPath, "utf8"));
      assert(!("variables" in cfg), "mcp_config.json must NOT contain top-level variables array");
      assert(cfg.mcpServers && typeof cfg.mcpServers === "object", "mcpServers object required");

      const serverEntries = Object.entries(cfg.mcpServers);
      assert(serverEntries.length >= 1, "At least one MCP server must be configured");

      const collectedEager = [];
      for (const [serverName, srv] of serverEntries) {
        assert(!("variables" in srv), `mcpServers.${serverName} must NOT contain variables array`);
        assert(Array.isArray(srv.args) && srv.args.length > 0, `mcpServers.${serverName}.args required`);
        const scriptArg = srv.args[0].replaceAll("${PLUGIN_ROOT}", PLUGIN_ROOT);
        assert(fs.existsSync(scriptArg), `Referenced MCP script missing: ${scriptArg}`);
        if (srv.tools && typeof srv.tools === "object") {
          for (const [toolName, tCfg] of Object.entries(srv.tools)) {
            if (tCfg && tCfg.eager === true) collectedEager.push(toolName);
          }
        }
      }
      assert(collectedEager.length > 0, "Expected eager tool definitions in mcp_config.json");
      eagerToolNames = collectedEager;
      return `servers=${serverEntries.length}, eager=[${eagerToolNames.join(", ")}]`;
    });

    await check("static", "hooks.json schema (SessionStart no matcher, PreToolUse with matcher) & executable 0755 scripts", () => {
      const hPath = path.join(PLUGIN_ROOT, "hooks.json");
      const hooks = JSON.parse(fs.readFileSync(hPath, "utf8"));
      const groups = Object.entries(hooks);
      assert(groups.length >= 1, "hooks.json must define at least one hook group");

      const checkedScripts = [];
      for (const [groupName, group] of groups) {
        assert(Array.isArray(group.SessionStart) && group.SessionStart.length > 0, `${groupName}.SessionStart must be non-empty array`);
        for (const entry of group.SessionStart) {
          assert(!("matcher" in entry), `${groupName}.SessionStart entry must NOT have matcher`);
          assert.equal(entry.type, "command", "SessionStart hook type must be 'command'");
          assert(typeof entry.command === "string" && entry.command.trim(), "SessionStart command required");
          const scriptMatch = entry.command.match(/(\.\/[^\s]+\.m?js)/);
          assert(scriptMatch, `Could not locate script path in command: ${entry.command}`);
          const absScript = path.resolve(PLUGIN_ROOT, scriptMatch[1]);
          assert(fs.existsSync(absScript), `Hook script missing: ${absScript}`);
          const mode = fileModeOctal(absScript);
          assert(mode === 0o755 || mode === 0o775, `Expected mode 0755 or 0775 on ${scriptMatch[1]}, got ${formatOctal(mode)}`);
          checkedScripts.push(`${scriptMatch[1]}(${formatOctal(mode)})`);
        }

        assert(Array.isArray(group.PreToolUse) && group.PreToolUse.length > 0, `${groupName}.PreToolUse must be non-empty array`);
        for (const entry of group.PreToolUse) {
          assert(typeof entry.matcher === "string" && entry.matcher.trim().length > 0, `${groupName}.PreToolUse entry must have matcher`);
          assert(Array.isArray(entry.hooks) && entry.hooks.length > 0, `${groupName}.PreToolUse entry must have hooks array`);
          for (const h of entry.hooks) {
            assert.equal(h.type, "command", "PreToolUse hook type must be 'command'");
            const scriptMatch = h.command.match(/(\.\/[^\s]+\.m?js)/);
            assert(scriptMatch, `Could not locate script path in command: ${h.command}`);
            const absScript = path.resolve(PLUGIN_ROOT, scriptMatch[1]);
            assert(fs.existsSync(absScript), `Hook script missing: ${absScript}`);
            const mode = fileModeOctal(absScript);
            assert(mode === 0o755 || mode === 0o775, `Expected mode 0755 or 0775 on ${scriptMatch[1]}, got ${formatOctal(mode)}`);
            checkedScripts.push(`${scriptMatch[1]}(${formatOctal(mode)})`);
          }
        }
      }
      return checkedScripts.join(", ");
    });

    await check("static", "sidecars/robot-gate/sidecar.json valid & run-sidecar.sh executable (0755)", () => {
      const sidecarDir = path.join(PLUGIN_ROOT, "sidecars/robot-gate");
      const sidecarJson = JSON.parse(fs.readFileSync(path.join(sidecarDir, "sidecar.json"), "utf8"));
      assert(typeof sidecarJson.display_name === "string" && sidecarJson.display_name.trim(), "display_name required");
      assert(typeof sidecarJson.command === "string" && sidecarJson.command.trim(), "command required");
      assert(Array.isArray(sidecarJson.args) && sidecarJson.args.includes("./run-sidecar.sh"), "args must reference ./run-sidecar.sh");

      const runSh = path.join(sidecarDir, "run-sidecar.sh");
      assert(fs.existsSync(runSh), "run-sidecar.sh missing");
      const mode = fileModeOctal(runSh);
      assert(mode === 0o755 || mode === 0o775, `Expected mode 0755 or 0775 on run-sidecar.sh, got ${formatOctal(mode)}`);
      const shCheck = spawnSync("/bin/sh", ["-n", runSh], { encoding: "utf8" });
      assert.equal(shCheck.status, 0, `run-sidecar.sh syntax error: ${shCheck.stderr}`);
      return `display_name="${sidecarJson.display_name}", run-sidecar.sh(${formatOctal(mode)}, sh -n OK)`;
    });

    await check("static", "All scripts/*.mjs pass node --check", () => {
      const scriptsDir = path.join(PLUGIN_ROOT, "scripts");
      const mjsFiles = fs.readdirSync(scriptsDir).filter((f) => f.endsWith(".mjs")).sort();
      assert(mjsFiles.length >= 5, `Expected at least 5 .mjs files in scripts/, got ${mjsFiles.length}`);
      for (const f of mjsFiles) {
        const res = spawnSync(process.execPath, ["--check", path.join(scriptsDir, f)], { encoding: "utf8" });
        assert.equal(res.status, 0, `scripts/${f} failed node --check:\n${res.stderr}`);
      }
      return `${mjsFiles.length} ESM scripts syntax OK (${mjsFiles.join(", ")})`;
    });

    await check("static", "rules/AGENTS.md (no frontmatter) & rules/robot-manifest-guard.md (trigger: glob)", () => {
      const agentsMd = fs.readFileSync(path.join(PLUGIN_ROOT, "rules/AGENTS.md"), "utf8");
      assert(!agentsMd.trimStart().startsWith("---"), "rules/AGENTS.md must NOT have YAML frontmatter");

      const guardMd = fs.readFileSync(path.join(PLUGIN_ROOT, "rules/robot-manifest-guard.md"), "utf8");
      const fm = parseFrontmatter(guardMd);
      assert(fm, "rules/robot-manifest-guard.md must have valid YAML frontmatter");
      assert.equal(fm.trigger, "glob", `Expected trigger: glob, got '${fm.trigger}'`);
      assert(typeof fm.globs === "string" && fm.globs.includes("ROBOT.md"), "globs must cover ROBOT.md");
      return `AGENTS.md clean, robot-manifest-guard.md trigger=${fm.trigger} globs="${fm.globs}"`;
    });

    await check("static", "All skills/*/SKILL.md frontmatter name matches parent directory", () => {
      const skillsDir = path.join(PLUGIN_ROOT, "skills");
      const dirs = fs.readdirSync(skillsDir).filter((d) => fs.statSync(path.join(skillsDir, d)).isDirectory()).sort();
      const missingReq = REQUIRED_SKILLS.filter((s) => !dirs.includes(s));
      assert.deepEqual(missingReq, [], `Missing required skills: [${missingReq.join(", ")}]`);
      const unexpected = dirs.filter((d) => !EXPECTED_SKILLS.includes(d));
      assert.deepEqual(unexpected, [], `Unexpected skill directories: [${unexpected.join(", ")}]`);

      for (const dir of dirs) {
        const skillMd = fs.readFileSync(path.join(skillsDir, dir, "SKILL.md"), "utf8");
        const fm = parseFrontmatter(skillMd);
        assert(fm, `skills/${dir}/SKILL.md missing valid YAML frontmatter`);
        assert.equal(fm.name, dir, `skills/${dir}/SKILL.md name '${fm.name}' !== directory '${dir}'`);
        assert(typeof fm.description === "string" && fm.description.trim().length > 10, `skills/${dir}/SKILL.md description required`);
      }
      return `${dirs.length} skills verified (${dirs.join(", ")})`;
    });

    await check("static", "agents/cell-auditor.md frontmatter (subagent: true, valid tools)", () => {
      const agentMd = fs.readFileSync(path.join(PLUGIN_ROOT, "agents/cell-auditor.md"), "utf8");
      const fm = parseFrontmatter(agentMd);
      assert(fm, "agents/cell-auditor.md missing valid YAML frontmatter");
      assert.equal(fm.name, "cell-auditor", `Expected name 'cell-auditor', got '${fm.name}'`);
      assert.equal(fm.subagent, true, "Expected subagent: true");
      assert(Array.isArray(fm.tools) && fm.tools.length > 0, "Expected non-empty tools list");
      const invalidTools = fm.tools.filter((t) => !VALID_AGENT_TOOLS.has(t));
      assert.deepEqual(invalidTools, [], `Invalid agent tools: ${invalidTools.join(", ")}`);
      return `subagent=${fm.subagent}, tools=[${fm.tools.join(", ")}]`;
    });

    /* ==================== 2. LIVE MCP PROTOCOL & UI CONTRACTS ==================== */
    console.log("\n2. Live MCP Protocol, Entrypoints, Resources & UI <-> MCP Contracts");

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

    await check("mcp", "initialize exposes io.modelcontextprotocol/ui and com.google.antigravity/ui", async () => {
      const init = await mcp.request("initialize", {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "graft-qa-validator", version: "1.0.0" },
      });
      mcp.notify("notifications/initialized", {});

      const ext = init?.capabilities?.extensions;
      assert(ext && typeof ext === "object", "capabilities.extensions missing");
      const mcpUi = ext["io.modelcontextprotocol/ui"];
      const agUi = ext["com.google.antigravity/ui"];
      assert(mcpUi && Array.isArray(mcpUi.mimeTypes) && mcpUi.mimeTypes.includes("text/html;profile=mcp-app"), "Missing io.modelcontextprotocol/ui mimeTypes");
      assert(agUi && Array.isArray(agUi.entrypoints), "Missing com.google.antigravity/ui entrypoints");
      for (const ep of ["global", "aux_pane", "file"]) {
        assert(agUi.entrypoints.includes(ep), `Missing entrypoint capability '${ep}'`);
      }
      return `server=${init.serverInfo.name}@${init.serverInfo.version}, entrypoints=[${agUi.entrypoints.join(", ")}]`;
    });

    await check("mcp", "tools/list: 16 model + 22 app-only tools, exact entrypoints & eager tool parity", async () => {
      const listed = await mcp.request("tools/list", {});
      assert(Array.isArray(listed.tools), "tools/list must return tools array");

      const modelTools = [];
      const appOnlyTools = [];
      for (const t of listed.tools) {
        liveToolsByName.set(t.name, t);
        const vis = t._meta?.ui?.visibility;
        if (Array.isArray(vis) && vis.length === 1 && vis[0] === "app") {
          appOnlyTools.push(t.name);
        } else {
          modelTools.push(t.name);
        }
      }

      assert.equal(modelTools.length, 16, `Expected 16 model tools, got ${modelTools.length}: ${modelTools.join(", ")}`);
      assert.equal(appOnlyTools.length, 22, `Expected 22 app-only tools, got ${appOnlyTools.length}: ${appOnlyTools.join(", ")}`);
      for (const reqModel of ["open_demo_stage", "run_compliance_check", "check_annex_m_contact", "export_compliance_bundle", "workbench_say", "get_scene_marks", "annotate_scene", "watch_space", "cell_memory"]) {
        assert(modelTools.includes(reqModel), `Missing expected model tool: ${reqModel}`);
      }
      for (const reqApp of ["app_demo_stage_action", "app_get_camera_frame", "app_preview_joints", "app_export_sim_handoff", "app_bob_move_pose", "app_command_gripper", "app_arm_hardware", "app_run_compliance", "app_chat", "app_scene_marks", "workbench_memory_state", "workbench_memory_action"]) {
        assert(appOnlyTools.includes(reqApp), `Missing expected app-only tool: ${reqApp}`);
      }

      // Verify exact entrypoints
      const wb = liveToolsByName.get("open_workbench");
      const wbEps = wb?._meta?.["com.google.antigravity/ui"]?.entrypoints?.map((e) => e.type) || [];
      assert(wbEps.includes("global") && wbEps.includes("aux_pane"), `open_workbench must declare global+aux_pane, got [${wbEps.join(", ")}]`);
      assert.equal(wb?._meta?.ui?.resourceUri, "ui://graft-robotics/workbench.html");
      assert.equal(wb?._meta?.["openai/outputTemplate"], "ui://graft-robotics/workbench.html");

      const ds = liveToolsByName.get("open_demo_stage");
      assert.equal(ds?._meta?.ui?.resourceUri, "ui://graft-robotics/demo-stage.html");
      assert.equal(ds?._meta?.["openai/outputTemplate"], "ui://graft-robotics/demo-stage.html");

      const pm = liveToolsByName.get("propose_motion");
      assert.equal(pm?._meta?.ui?.resourceUri, "ui://graft-robotics/motion-approval.html");
      assert(!pm?._meta?.["com.google.antigravity/ui"]?.entrypoints, "propose_motion must be inline-only (no com.google.antigravity/ui entrypoints)");

      const sc = liveToolsByName.get("scaffold_robot_cell");
      assert.equal(sc?._meta?.ui?.resourceUri, "ui://graft-robotics/cell-scaffolder.html");
      assert(!sc?._meta?.["com.google.antigravity/ui"]?.entrypoints, "scaffold_robot_cell must be inline-only (no com.google.antigravity/ui entrypoints)");

      const cv = liveToolsByName.get("open_charter_viewer");
      const cvEps = cv?._meta?.["com.google.antigravity/ui"]?.entrypoints || [];
      assert(cvEps.some((e) => e.type === "file" && Array.isArray(e.extensions) && e.extensions.includes(".robotmd")), "open_charter_viewer must declare file entrypoint for .robotmd");

      // Every eager tool in mcp_config.json must exist in tools/list
      const missingEager = eagerToolNames.filter((n) => !liveToolsByName.has(n));
      assert.deepEqual(missingEager, [], `Eager tools in mcp_config.json missing from tools/list: ${missingEager.join(", ")}`);

      // Every tool carries a title and all four behaviour hints (Anthropic directory policy 5E).
      const hintKeys = ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"];
      for (const tool of listed.tools) {
        const a = tool.annotations;
        assert(a && typeof a === "object", `${tool.name} has no annotations`);
        assert(typeof a.title === "string" && a.title && tool.title === a.title, `${tool.name} needs a title`);
        for (const k of hintKeys) assert.equal(typeof a[k], "boolean", `${tool.name}.annotations.${k} must be a boolean`);
        assert(!(a.readOnlyHint && a.destructiveHint), `${tool.name} cannot be both read-only and destructive`);
      }
      // Anything that can move the arm must be marked destructive.
      for (const name of ["execute_verified_motion", "app_execute_motion", "app_bob_move_pose", "app_command_gripper", "app_arm_hardware"]) {
        assert.equal(liveToolsByName.get(name)?.annotations?.destructiveHint, true, `${name} must be destructiveHint: true`);
      }
      // Preview-only and handoff export tools must never be marked destructive.
      assert.equal(liveToolsByName.get("app_preview_joints")?.annotations?.readOnlyHint, true, "app_preview_joints must be readOnlyHint: true");
      assert.equal(liveToolsByName.get("app_preview_joints")?.annotations?.destructiveHint, false, "app_preview_joints must be destructiveHint: false");
      assert.equal(liveToolsByName.get("app_export_sim_handoff")?.annotations?.destructiveHint, false, "app_export_sim_handoff must be destructiveHint: false");
      assert.equal(liveToolsByName.get("watch_space")?.annotations?.destructiveHint, false, "watch_space must be destructiveHint: false");
      assert.equal(liveToolsByName.get("cell_memory")?.annotations?.destructiveHint, false, "cell_memory must be destructiveHint: false");
      assert.equal(liveToolsByName.get("workbench_memory_state")?.annotations?.readOnlyHint, true, "workbench_memory_state must be readOnlyHint: true");
      assert.equal(liveToolsByName.get("workbench_memory_state")?.annotations?.destructiveHint, false, "workbench_memory_state must be destructiveHint: false");
      assert.equal(liveToolsByName.get("workbench_memory_action")?.annotations?.destructiveHint, false, "workbench_memory_action must be destructiveHint: false");
      assert.equal(liveToolsByName.get("open_demo_stage")?.annotations?.destructiveHint, false, "open_demo_stage must be destructiveHint: false");
      assert.equal(liveToolsByName.get("app_demo_stage_action")?.annotations?.destructiveHint, false, "app_demo_stage_action must be destructiveHint: false");

      return `16 model + 22 app-only = ${listed.tools.length} tools, all annotated; all ${eagerToolNames.length} eager tools verified`;
    });

    await check("mcp", "resources/list & resources/read serve all 4 ui:// HTML apps with strict CSP", async () => {
      const resList = await mcp.request("resources/list", {});
      const uris = (resList.resources || []).map((r) => r.uri);
      const expectedUris = [
        "ui://graft-robotics/workbench.html",
        "ui://graft-robotics/motion-approval.html",
        "ui://graft-robotics/cell-scaffolder.html",
        "ui://graft-robotics/demo-stage.html",
      ];
      for (const uri of expectedUris) {
        assert(uris.includes(uri), `resources/list missing ${uri}`);
        const readRes = await mcp.request("resources/read", { uri });
        assert(Array.isArray(readRes.contents) && readRes.contents.length === 1, `Expected 1 content block for ${uri}`);
        const item = readRes.contents[0];
        assert.equal(item.mimeType, "text/html;profile=mcp-app", `${uri} mimeType mismatch`);
        assert(item._meta?.ui?.csp, `${uri} missing _meta.ui.csp`);
        assert.deepEqual(item._meta.ui.csp.connectDomains, [], `${uri} CSP connectDomains must be empty`);
        assert.deepEqual(item._meta.ui.csp.resourceDomains, [], `${uri} CSP resourceDomains must be empty`);
        assert(!item.text.includes("was not present on disk"), `${uri} served fallback HTML instead of real UI asset`);
        assert(item.text.length > 5000, `${uri} HTML unexpectedly short (${item.text.length} bytes)`);
      }
      return `4 ui:// resources verified (mimeType=text/html;profile=mcp-app, strict CSP)`;
    });

    await check("ui", "Cross-worker UI callTool() names & argument keys match workbench-mcp.mjs inputSchema.properties", () => {
      let totalCalls = 0;
      const summary = [];
      for (const rel of UI_FILES) {
        const html = fs.readFileSync(path.join(PLUGIN_ROOT, rel), "utf8");
        const scriptMatches = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
        assert(scriptMatches.length > 0, `${rel} contains no <script> block`);
        const fullScript = scriptMatches.map((m) => m[1]).join("\n");
        const calls = extractUiCallToolInvocations(fullScript);
        assert(calls.length > 0, `${rel} made zero callTool() invocations`);

        for (const call of calls) {
          totalCalls++;
          const toolDef = liveToolsByName.get(call.toolName);
          assert(toolDef, `${rel}:${call.line} calls unknown MCP tool '${call.toolName}'`);
          const allowedProps = new Set(Object.keys(toolDef.inputSchema?.properties || {}));
          const badKeys = call.argKeys.filter((k) => !allowedProps.has(k));
          assert.deepEqual(
            badKeys,
            [],
            `${rel}:${call.line} callTool("${call.toolName}") passes undeclared schema key(s): [${badKeys.join(", ")}] (allowed: [${[...allowedProps].join(", ")}])`,
          );
        }
        summary.push(`${path.basename(rel)}:${calls.length}`);
      }
      return `${totalCalls} callTool() invocations verified (${summary.join(", ")})`;
    });

    await check("ui", "Zero external http(s) loads (default-deny CSP safe) & valid JS syntax (node --check)", () => {
      const checkedFiles = [];
      for (const rel of UI_FILES) {
        const html = fs.readFileSync(path.join(PLUGIN_ROOT, rel), "utf8");
        const tagExt = html.match(/<(?:script|link|img|iframe|source)\b[^>]*(?:src|href)\s*=\s*["']https?:\/\/[^"']+["']/gi) || [];
        const cssUrlExt = html.match(/url\(\s*["']?https?:\/\/[^)]+\)/gi) || [];
        const cssImportExt = html.match(/@import\s+(?:url\()?["']?https?:\/\/[^;)]+/gi) || [];
        assert.deepEqual(tagExt, [], `${rel} contains external tag load(s): ${tagExt.join(", ")}`);
        assert.deepEqual(cssUrlExt, [], `${rel} contains external CSS url(): ${cssUrlExt.join(", ")}`);
        assert.deepEqual(cssImportExt, [], `${rel} contains external @import: ${cssImportExt.join(", ")}`);

        const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
        assert(scripts.length > 0, `${rel} missing <script>`);
        scripts.forEach((m, idx) => {
          const tmpJs = path.join(tmpRoot, `${path.basename(rel)}.script${idx}.js`);
          fs.writeFileSync(tmpJs, m[1], "utf8");
          const res = spawnSync(process.execPath, ["--check", tmpJs], { encoding: "utf8" });
          assert.equal(res.status, 0, `${rel} script[${idx}] failed node --check:\n${res.stderr}`);
        });
        checkedFiles.push(path.basename(rel));
      }
      return `0 external loads, node --check PASS on [${checkedFiles.join(", ")}]`;
    });

    /* ==================== 3. LIVE E2E WORKFLOW TESTS ==================== */
    console.log("\n3. Live End-to-End Integration Tests (Fresh Empty Temp Dir)");

    await check("e2e", "Empty dir: get_cell_status & app_get_state succeed with initialized=false, L0 (levelNumber=0)", async () => {
      const statusRes = await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace });
      assert(!statusRes.isError, "get_cell_status returned isError");
      const st1 = statusRes.structuredContent;
      assert.equal(st1.initialized, false, "Expected initialized === false on empty dir");
      assert.equal(st1.trust.level, "L0_OBSERVE", `Expected L0_OBSERVE, got ${st1.trust.level}`);
      assert.equal(st1.trust.levelNumber, 0, `Expected trust.levelNumber === 0, got ${st1.trust.levelNumber}`);

      const appRes = await mcp.callTool("app_get_state", { workspaceDir: tmpWorkspace });
      assert(!appRes.isError, "app_get_state returned isError");
      const st2 = appRes.structuredContent;
      assert.equal(st2.initialized, false, "Expected initialized === false on app_get_state");
      assert.equal(st2.trust.level, "L0_OBSERVE");
      assert.equal(st2.trust.levelNumber, 0);
      return `initialized=false, trust=${st2.trust.level} (levelNumber=${st2.trust.levelNumber})`;
    });

    await check("e2e", "app_scaffold_cell (so-arm101): writes all files, exact perms, valid pqc-hybrid-v1 sigs (ML-DSA-65 + Ed25519) & audit chain", async () => {
      const scafRes = await mcp.callTool("app_scaffold_cell", {
        workspaceDir: tmpWorkspace,
        preset: "so-arm101",
        cellName: "qa-so-arm101",
      });
      assert(!scafRes.isError, "app_scaffold_cell returned isError");
      const sc = scafRes.structuredContent;
      assert.equal(sc.initialized, true, "Cell must be initialized after scaffold");
      assert.equal(sc.preset, "so-arm101");
      assert.equal(sc.trust.level, "L0_OBSERVE");
      assert.equal(sc.trust.levelNumber, 0);
      assert.equal(sc.charter.signed, true, "charter.signed must be true");
      assert.equal(sc.auditChainValid, true, "auditChainValid must be true");

      const expectedFiles = [
        "ROBOT.md",
        "envelope.json",
        ".robot-gate/envelope.json",
        "gate.yaml",
        "foreseen_changes.yaml",
        "hardware_safety_boundary.json",
        "gateway/bearers.yaml",
        "gateway/start-gateway.sh",
        ".robot-gate/keys/robot_gate.key.json",
        ".robot-gate/keys/robot_gate.pub.json",
        ".robot-gate/trust_ladder.json",
        ".robot-gate/gate_receipt.json",
        ".robot-gate/audit_log.jsonl",
      ];
      for (const rel of expectedFiles) {
        assert(fs.existsSync(path.join(tmpWorkspace, rel)), `Missing scaffolded file: ${rel}`);
      }

      // Check strict file modes & script syntax
      assert.equal(fileModeOctal(path.join(tmpWorkspace, "gateway/bearers.yaml")), 0o600, "gateway/bearers.yaml must be 0600");
      assert.equal(fileModeOctal(path.join(tmpWorkspace, "gateway/start-gateway.sh")), 0o755, "gateway/start-gateway.sh must be 0755");
      assert.equal(fileModeOctal(path.join(tmpWorkspace, ".robot-gate/keys/robot_gate.key.json")), 0o600, "robot_gate.key.json must be 0600");
      assert.equal(sc.charter.signatureProfile, "pqc-hybrid-v1", "charter.signatureProfile must be pqc-hybrid-v1");
      const gwSyntax = spawnSync("bash", ["-n", path.join(tmpWorkspace, "gateway/start-gateway.sh")], { encoding: "utf8" });
      assert.equal(gwSyntax.status, 0, `gateway/start-gateway.sh bash -n failed: ${gwSyntax.stderr}`);

      // Independent pqc-hybrid-v1 verification (node:crypto Ed25519 + vendored ML-DSA-65)
      const pubPath = path.join(tmpWorkspace, ".robot-gate/keys/robot_gate.pub.json");
      const { kid } = verifyRobotMdIndependent(path.join(tmpWorkspace, "ROBOT.md"), pubPath);
      verifySignedJsonIndependent(path.join(tmpWorkspace, "envelope.json"), pubPath, "envelope.json");
      verifySignedJsonIndependent(path.join(tmpWorkspace, ".robot-gate/gate_receipt.json"), pubPath, "gate_receipt.json");

      return `13 files written, perms 0600/0755/0600 & bash -n OK, pqc-hybrid-v1 verified, both halves (kid=${kid}), auditChainValid=true`;
    });

    await check("e2e", "app_run_demo_sequence: 6 moves with 4 ALLOW + 2 DENY (so-arm101 & uninitialized demo-arm)", async () => {
      // 1. On scaffolded so-arm101 cell
      const res1 = await mcp.callTool("app_run_demo_sequence", { workspaceDir: tmpWorkspace });
      assert(!res1.isError, "app_run_demo_sequence failed on so-arm101");
      const sum1 = res1.structuredContent.demoSummary;
      assert.equal(sum1.total, 6, `Expected 6 moves on so-arm101, got ${sum1.total}`);
      assert.equal(sum1.allowed, 4, `Expected 4 ALLOW on so-arm101, got ${sum1.allowed}`);
      assert.equal(sum1.denied, 2, `Expected 2 DENY on so-arm101, got ${sum1.denied}`);

      // 2. On uninitialized demo-arm cell
      const res2 = await mcp.callTool("app_run_demo_sequence", { workspaceDir: tmpDemoWorkspace });
      assert(!res2.isError, "app_run_demo_sequence failed on demo-arm");
      const sum2 = res2.structuredContent.demoSummary;
      assert.equal(sum2.total, 6, `Expected 6 moves on demo-arm, got ${sum2.total}`);
      assert.equal(sum2.allowed, 4, `Expected 4 ALLOW on demo-arm, got ${sum2.allowed}`);
      assert.equal(sum2.denied, 2, `Expected 2 DENY on demo-arm, got ${sum2.denied}`);

      // Restore active workspace to tmpWorkspace
      await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace });
      return `so-arm101=${sum1.allowed}A/${sum1.denied}D, demo-arm=${sum2.allowed}A/${sum2.denied}D`;
    });

    let validPlanHash = null;
    const validTarget = [0.18, 0.1, 0.18];

    await check("e2e", "propose_motion: 1 valid ALLOW target + 1 keep-out DENY target (planHash, stages, segments)", async () => {
      // Violating target inside so-arm101 operator_front keep-out ([-0.3..-0.18, -0.4..0.4, 0..0.28])
      const denyRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        goal: "Test keep-out intrusion into operator_front",
        steps: [{ label: "Intrude operator_front", target_m: [-0.19, 0.0, 0.14], velocity_mps: 0.15, force_n: 5.0 }],
      });
      assert(!denyRes.isError, "propose_motion should return structured DENY without protocol error");
      const denySc = denyRes.structuredContent;
      assert.equal(denySc.approved, false, "Keep-out violating move must be denied");
      assert.equal(denySc.verdict, "DENY");
      assert(denySc.denyCodes.includes("KEEPOUT_VIOLATION"), `Expected KEEPOUT_VIOLATION, got [${denySc.denyCodes.join(", ")}]`);
      assert(/^[0-9a-f]{64}$/.test(denySc.planHash), "planHash must be 64-char SHA-256 hex");
      assert(Array.isArray(denySc.stages) && denySc.stages.length === 5, "Expected 5 gate stages");
      assert(Array.isArray(denySc.segments) && denySc.segments.length === 1 && denySc.segments[0].breaches.length > 0, "Expected breach metadata on segment");

      // Valid target inside so-arm101 workspace and clear of all keep-outs
      const allowRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        goal: "Move cleanly to inspection perch",
        steps: [{ label: "Inspection perch", target_m: validTarget, velocity_mps: 0.15, force_n: 5.0 }],
      });
      assert(!allowRes.isError, "propose_motion valid target returned isError");
      const allowSc = allowRes.structuredContent;
      assert.equal(allowSc.approved, true, "Valid move must be approved");
      assert.equal(allowSc.verdict, "ALLOW");
      assert(/^[0-9a-f]{64}$/.test(allowSc.planHash), "planHash must be 64-char SHA-256 hex");
      assert(Array.isArray(allowSc.stages) && allowSc.stages.length === 5 && allowSc.stages.every((s) => s.passed), "All 5 stages must pass");
      assert(Array.isArray(allowSc.segments) && allowSc.segments.length === 1 && allowSc.segments[0].minMarginMm > 0, "Positive clearance margin expected");

      validPlanHash = allowSc.planHash;
      return `ALLOW(margin=${allowSc.minMarginMm}mm, hash=${validPlanHash.slice(0, 10)}…), DENY(KEEPOUT_VIOLATION)`;
    });

    await check("e2e", "execute_verified_motion in L0_OBSERVE MUST refuse", async () => {
      const execL0 = await mcp.callTool("execute_verified_motion", {
        workspaceDir: tmpWorkspace,
        planHash: validPlanHash,
        humanConfirmed: true,
        estopVerified: true,
      });
      assert.equal(execL0.isError, true, "execute_verified_motion in L0_OBSERVE must return isError=true");
      assert.equal(execL0.structuredContent.executed, false, "executed must be false in L0_OBSERVE");
      assert(
        execL0.structuredContent.denyCodes.includes("L0_OBSERVE_SHADOW_DENY"),
        `Expected L0_OBSERVE_SHADOW_DENY, got [${execL0.structuredContent.denyCodes.join(", ")}]`,
      );
      return `refused with ${execL0.structuredContent.denyCodes.join(", ")}`;
    });

    await check("e2e", "app_set_trust_tier: refuses tier 1 without estopVerified; promotes with workspaceClear+estopVerified", async () => {
      const refuseRes = await mcp.callTool("app_set_trust_tier", {
        workspaceDir: tmpWorkspace,
        level: 1,
        workspaceClear: true,
        estopVerified: false,
      });
      assert.equal(refuseRes.isError, true, "Promoting without estopVerified=true MUST refuse");
      assert.equal(refuseRes.structuredContent.trust.level, "L0_OBSERVE", "Must remain L0_OBSERVE after refused promotion");

      const okRes = await mcp.callTool("app_set_trust_tier", {
        workspaceDir: tmpWorkspace,
        level: 1,
        workspaceClear: true,
        estopVerified: true,
      });
      assert(!okRes.isError, `Promotion with workspaceClear+estopVerified failed: ${okRes.content?.[0]?.text}`);
      assert.equal(okRes.structuredContent.trust.level, "L1_ATOMIC");
      assert.equal(okRes.structuredContent.trust.levelNumber, 1);
      return `refused w/o estopVerified -> promoted to ${okRes.structuredContent.trust.level} (levelNumber=1)`;
    });

    await check("e2e", "execute_verified_motion in L1_ATOMIC succeeds, updates tcp_m, writes signed receipt & valid audit chain", async () => {
      const execRes = await mcp.callTool("execute_verified_motion", {
        workspaceDir: tmpWorkspace,
        planHash: validPlanHash,
        humanConfirmed: true,
        estopVerified: true,
      });
      assert(!execRes.isError, `execute_verified_motion failed: ${execRes.content?.[0]?.text}`);
      const sc = execRes.structuredContent;
      assert.equal(sc.executed, true, "executed must be true");
      assert.equal(sc.verdict, "ALLOW");
      assert.deepEqual(sc.tcp_m, validTarget, `Expected tcp_m ${JSON.stringify(validTarget)}, got ${JSON.stringify(sc.tcp_m)}`);
      assert.equal(sc.auditChainValid, true, "auditChainValid must remain true");

      const pubPath = path.join(tmpWorkspace, ".robot-gate/keys/robot_gate.pub.json");
      const receipt = verifySignedJsonIndependent(
        path.join(tmpWorkspace, ".robot-gate/gate_receipt.json"),
        pubPath,
        "post-execution gate_receipt.json",
      );
      assert.equal(receipt.planHash, validPlanHash, "Signed receipt planHash must match executed plan");
      assert.equal(receipt.executed, true, "Signed receipt executed flag must be true");
      return `tcp_m=[${sc.tcp_m.join(", ")}], receipt=${receipt.receiptId} pqc-hybrid-v1 verified, auditChainValid=true`;
    });

    await check("e2e", "app_update_bounds tightening re-signs and preserves L1_ATOMIC trust tier", async () => {
      const before = (await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
      const tightenedWs = {
        min_m: before.envelope.workspace.min_m.slice(),
        max_m: [before.envelope.workspace.max_m[0] - 0.02, before.envelope.workspace.max_m[1], before.envelope.workspace.max_m[2]],
      };
      const updRes = await mcp.callTool("app_update_bounds", {
        workspaceDir: tmpWorkspace,
        workspace: tightenedWs,
        keepOuts: before.envelope.keepOuts,
      });
      assert(!updRes.isError, `app_update_bounds tighten failed: ${updRes.content?.[0]?.text}`);
      const sc = updRes.structuredContent;
      assert.equal(sc.widened, false, "widened must be false on tighten");
      assert.equal(sc.demotedToL0, false, "demotedToL0 must be false on tighten");
      assert.equal(sc.trust.level, "L1_ATOMIC", "Tightening must preserve L1_ATOMIC trust tier");
      assert.equal(sc.charter.signed, true);
      assert.equal(sc.auditChainValid, true);
      return `widened=false, trust preserved at ${sc.trust.level}`;
    });

    await check("e2e", "app_update_bounds widening re-signs ROBOT.md & envelope.json, sets widened=true, auto-demotes to L0_OBSERVE", async () => {
      const before = (await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
      const widenedWs = {
        min_m: before.envelope.workspace.min_m.slice(),
        max_m: [before.envelope.workspace.max_m[0] + 0.08, before.envelope.workspace.max_m[1], before.envelope.workspace.max_m[2]],
      };

      const updRes = await mcp.callTool("app_update_bounds", {
        workspaceDir: tmpWorkspace,
        workspace: widenedWs,
        keepOuts: before.envelope.keepOuts,
      });
      assert(!updRes.isError, `app_update_bounds failed: ${updRes.content?.[0]?.text}`);
      const sc = updRes.structuredContent;
      assert.equal(sc.widened, true, "widened must be true");
      assert.equal(sc.demotedToL0, true, "demotedToL0 must be true");
      assert.equal(sc.trust.level, "L0_OBSERVE", "Must auto-demote to L0_OBSERVE on workspace widening");
      assert.equal(sc.trust.levelNumber, 0);
      assert.equal(sc.charter.signed, true, "Charter must remain signed after update");
      assert.equal(sc.auditChainValid, true, "auditChainValid must remain true");

      const pubPath = path.join(tmpWorkspace, ".robot-gate/keys/robot_gate.pub.json");
      verifyRobotMdIndependent(path.join(tmpWorkspace, "ROBOT.md"), pubPath);
      const env = verifySignedJsonIndependent(path.join(tmpWorkspace, "envelope.json"), pubPath, "re-signed envelope.json");
      assert.equal(env.workspace.max_m[0], widenedWs.max_m[0], "envelope.json must contain widened X max");
      return `widened=true, auto-demoted L1_ATOMIC -> L0_OBSERVE, ROBOT.md & envelope.json pqc-hybrid-v1 re-verified`;
    });

    await check("e2e", "software_hold latches softwareHold=true, stays L0_OBSERVE, blocks promotion", async () => {
      const holdRes = await mcp.callTool("software_hold", {
        workspaceDir: tmpWorkspace,
        reason: "QA integration hold latch check",
      });
      assert(!holdRes.isError, "software_hold returned isError");
      const sc = holdRes.structuredContent;
      assert.equal(sc.estop.softwareHold, true, "estop.softwareHold must be true");
      assert.equal(sc.trust.level, "L0_OBSERVE", "trust.level must stay L0_OBSERVE");
      assert.equal(sc.auditChainValid, true, "auditChainValid must stay true");

      const blockedPromo = await mcp.callTool("app_set_trust_tier", {
        workspaceDir: tmpWorkspace,
        level: 1,
        workspaceClear: true,
        estopVerified: true,
      });
      assert.equal(blockedPromo.isError, true, "Promotion must fail while softwareHold is latched");
      return `softwareHold=true, trust=${sc.trust.level}, promotion blocked while latched`;
    });

    await check("e2e", "ROBOT.md on-disk tamper detected and fails closed with ERR_INVALID_SIGNATURE", async () => {
      const robotMdPath = path.join(tmpWorkspace, "ROBOT.md");
      const original = fs.readFileSync(robotMdPath, "utf8");
      try {
        fs.writeFileSync(robotMdPath, original.replace("max_tcp_velocity_mps:", "max_tcp_velocity_mps: 9.9 #"), "utf8");
        const st = (await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
        assert.equal(st.charter.signed, false, "Tampered ROBOT.md must report charter.signed === false");

        const prop = (
          await mcp.callTool("propose_motion", {
            workspaceDir: tmpWorkspace,
            goal: "Attempt motion under tampered charter",
            steps: [{ label: "Tampered test", target_m: validTarget, velocity_mps: 0.15, force_n: 5.0 }],
          })
        ).structuredContent;
        assert.equal(prop.approved, false, "Tampered charter must fail closed");
        assert(prop.denyCodes.includes("ERR_INVALID_SIGNATURE"), `Expected ERR_INVALID_SIGNATURE, got [${prop.denyCodes.join(", ")}]`);
        return `charter.signed=false, propose_motion denied with ERR_INVALID_SIGNATURE`;
      } finally {
        fs.writeFileSync(robotMdPath, original, "utf8");
      }
    });

    await check("e2e", "ISO 10218-2:2025 Annex M 29-region contact limits & app_run_compliance parity", async () => {
      const allowChest = (await mcp.callTool("check_annex_m_contact", {
        body_region: "chest",
        force_n: 100,
        pressure_n_cm2: 90,
        transient: false,
      })).structuredContent;
      assert.equal(allowChest.allowed, true, "Expected chest 100N/90Ncm2 quasi-static ALLOW");
      assert.equal(allowChest.software_pl_sil_credit, 0, "Annex M must report 0 PL/SIL credit");

      const denyChest = (await mcp.callTool("check_annex_m_contact", {
        body_region: "chest",
        force_n: 180,
        transient: false,
      })).structuredContent;
      assert.equal(denyChest.allowed, false, "Expected chest 180N quasi-static DENY");

      const denySkullTr = (await mcp.callTool("check_annex_m_contact", {
        body_region: "skull_forehead",
        force_n: 10,
        transient: true,
      })).structuredContent;
      assert.equal(denySkullTr.allowed, false, "Expected skull_forehead transient DENY");

      const appRes = (await mcp.callTool("app_run_compliance", {
        action: "annex_m",
        body_region: "neck_larynx",
        force_n: 10,
        transient: true,
      })).structuredContent;
      assert.equal(appRes.annexM.allowed, false, "Expected neck_larynx transient DENY via app_run_compliance");
      return `chest(100N)=ALLOW, chest(180N)=DENY, skull_forehead/neck_larynx(transient)=DENY, 0 PL/SIL`;
    });

    await check("e2e", "Reality-accurate multi-link FK (armLinks3D) & bounded SO-ARM101 IK inside physical safe stops", () => {
      const fkNeutral = computeArmLinks3D(
        "so-arm101",
        { shoulder_pan: 0, shoulder_lift: -25, elbow_flex: 30, wrist_flex: 0, wrist_roll: 0 },
        { gripperPct: 50 },
      );
      assert.deepEqual(fkNeutral.linkLengths, { d1: 0.06, L1: 0.125, L2: 0.125, L3: 0.12 });
      assert.deepEqual(
        fkNeutral.jointPositions.map((j) => j.name),
        ["base", "shoulder", "elbow", "wrist", "tcp"],
      );
      assert.equal(fkNeutral.segments.length, 4, "Expected 4 articulated link segments");
      assert.equal(fkNeutral.allWithinSafeLimits, true, "Neutral SO-ARM101 pose must be within safe limits");

      // Verify +Y downward pitch convention (increasing pitch angles lowers TCP Z)
      const fkDown = computeArmLinks3D(
        "so-arm101",
        { shoulder_pan: 0, shoulder_lift: 10, elbow_flex: 30, wrist_flex: 10, wrist_roll: 0 },
        { gripperPct: 50 },
      );
      assert(fkDown.tcp_m[2] < fkNeutral.tcp_m[2], "+Y pitch must lower TCP Z toward table");

      // Verify gripper jaw opening scales monotonically with gripperPct & camera frustum is orthonormal
      const fkClosed = computeArmLinks3D("so-arm101", fkNeutral.jointsDeg, { gripperPct: 0 });
      const fkOpen = computeArmLinks3D("so-arm101", fkNeutral.jointsDeg, { gripperPct: 100 });
      assert(fkOpen.gripperJaws.openingM > fkClosed.gripperJaws.openingM, "Gripper openingM must increase from 0% to 100%");
      const fwdNorm = Math.hypot(...fkNeutral.cameraFrustum.forward_unit);
      assert(Math.abs(fwdNorm - 1.0) < 0.01, `Camera frustum forward_unit must be unit length, got ${fwdNorm}`);
      assert(fkNeutral.cameraFrustum.fovDeg > 0, "Camera frustum fovDeg must be positive");

      // Verify bounded SO-ARM101 IK stays strictly inside SO_ARM101_SAFE_LIMITS_DEG for reachable, near-base & extreme targets
      for (const tgt of [
        [0.32, 0.0, 0.08],
        [0.30, 0.12, 0.06],
        [0.30, -0.12, 0.04],
        [0.16, 0.0, 0.14],
        [0.85, 0.45, -0.25],
      ]) {
        const sol = solveArmIK3D("so-arm101", tgt, { gripperPct: 60 });
        assert.equal(sol.armLinks3D.allWithinSafeLimits, true, `IK for ${JSON.stringify(tgt)} must stay within physical safe limits`);
        for (const [jName, lim] of Object.entries(SO_ARM101_SAFE_LIMITS_DEG)) {
          if (jName === "gripper") continue;
          const deg = sol.jointsDeg[jName];
          assert(
            deg >= lim.min - 1e-6 && deg <= lim.max + 1e-6,
            `IK joint ${jName}=${deg} outside physical safe stop [${lim.min}, ${lim.max}]`,
          );
        }
      }
      const reachSol = solveArmIK3D("so-arm101", [0.32, 0.0, 0.08], { gripperPct: 60 });
      assert(reachSol.positionError_m < 0.002, `Expected reachable SO-ARM101 IK positionError_m < 0.002, got ${reachSol.positionError_m} m`);
      assert(reachSol.toolPitchDeg >= 25, `Expected downward pitch >= 25 deg on tabletop target, got ${reachSol.toolPitchDeg}`);
      const leftSol = solveArmIK3D("so-arm101", [0.30, 0.12, 0.06], { gripperPct: 60 });
      const rightSol = solveArmIK3D("so-arm101", [0.30, -0.12, 0.06], { gripperPct: 60 });
      assert(leftSol.jointsDeg.shoulder_pan > 15 && rightSol.jointsDeg.shoulder_pan < -15, "Lateral Y targets must match shoulder_pan sign");

      // Verify other arm presets also compute realistic multi-link geometry
      for (const presetId of ["demo-arm", "ur5e", "franka-fr3"]) {
        const links = computeArmLinks3D(presetId, null, { gripperPct: 40 });
        assert.equal(links.points.length, 5, `${presetId} must return 5 joint points`);
      }

      return `SO-ARM101 FK/IK error=${reachSol.positionErrorMm}mm, pitch=${reachSol.toolPitchDeg}deg, wrist_flex<=${SO_ARM101_SAFE_LIMITS_DEG.wrist_flex.max}deg, 4 presets verified`;
    });

    await check("e2e", "CellState exposes kinematics, cameras & strictly read-only opt-in roboticsEcosystem", async () => {
      const calPath = path.join(tmpWorkspace, ".robot_calibration.json");
      fs.writeFileSync(calPath, JSON.stringify({ surface_z: 0.012, updated_at: new Date().toISOString() }, null, 2));
      try {
        const st = (await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
        assert(st.kinematics && st.kinematics.armLinks3D?.points?.length === 5, "CellState missing kinematics.armLinks3D");
        assert(st.kinematics.jointLimitsDeg && st.kinematics.jointHeadroom, "CellState missing kinematics joint limits/headroom");
        assert(typeof st.kinematics.gripperPct === "number", "CellState missing kinematics.gripperPct");
        assert(st.cameras && st.cameras.wrist && st.cameras.overhead, "CellState missing structured cameras object");

        const eco = st.roboticsEcosystem;
        assert(eco && typeof eco === "object", "CellState missing roboticsEcosystem");
        assert.equal(eco.optIn, true, "roboticsEcosystem.optIn must be true");
        assert.equal(eco.readOnly, true, "roboticsEcosystem.readOnly must be true");
        assert(String(eco.singleBusOwner || "").includes("8785"), "roboticsEcosystem must name robot-gate (:8785) as singleBusOwner");
        assert.equal(eco.workspaceCalibration?.present, true, "roboticsEcosystem must passively detect .robot_calibration.json");
        assert.equal(eco.workspaceCalibration?.surfaceZ, 0.012, "roboticsEcosystem must parse surface_z");
        return `armLinks3D=5pts, eco optIn=true readOnly=true, calibration surfaceZ=${eco.workspaceCalibration.surfaceZ}`;
      } finally {
        fs.rmSync(calPath, { force: true });
      }
    });

    await check("e2e", "Beginner propose_motion modes (target_mark, relative_m, joints_deg, joint_deltas_deg, gripper_pct) & joint stop fail-closed", async () => {
      // Agents engage a HOLD; people release it. The tool refuses even with the old flags set.
      const clearRes = await mcp.callTool("app_clear_software_hold", {
        workspaceDir: tmpWorkspace,
        humanConfirmed: true,
        estopVerified: true,
      });
      assert(clearRes.isError, "app_clear_software_hold must refuse: no tool releases a HOLD");
      assert(/robot-gate hold release --dir/.test(clearRes.content?.[0]?.text || ""), "refusal must name robot-gate hold release");
      // This sim workspace has no gate. The harness stands in for the person and clears the
      // Workbench's own latch file directly, so the motion checks below can run.
      {
        const stateDir = path.join(tmpDataDir, "graft-robotics-state");
        const rt = readRuntimeState(tmpWorkspace, stateDir);
        patchRuntimeState(tmpWorkspace, stateDir, { estop: { ...(rt.estop || {}), softwareHold: false, holdReason: null, heldAt: null } });
      }

      // Seed a scene mark via annotate_scene
      const markRes = await mcp.callTool("annotate_scene", {
        workspaceDir: tmpWorkspace,
        label: "red_block",
        role: "object",
        kind: "point",
        x: 0.55,
        y: 0.52,
        note: "QA test block",
      });
      assert(!markRes.isError, "annotate_scene failed");

      // 1. target_mark pick auto-builds safe hover/approach/grasp/retract waypoints with gripper flags
      const pickRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        target_mark: "red_block",
        action: "pick",
        approach_m: 0.05,
      });
      assert(!pickRes.isError, "propose_motion(target_mark) returned isError");
      const pickSc = pickRes.structuredContent;
      assert.equal(pickSc.targetMark?.label, "red_block", "Expected targetMark.label === red_block");
      assert.equal(pickSc.targetMark?.action, "pick", "Expected targetMark.action === pick");
      assert(pickSc.startArmLinks3D?.points?.length === 5 && pickSc.targetArmLinks3D?.points?.length === 5, "Expected 5-point start/target armLinks3D");
      assert(Array.isArray(pickSc.segments) && pickSc.segments.length >= 2, "Pick action must generate multi-step waypoints");
      assert(
        pickSc.segments.some((s) => s.gripper_open === true) && pickSc.segments.some((s) => s.gripper_close === true),
        "Pick waypoints must include gripper_open and gripper_close flags",
      );

      // 2. relative_m nudge from current TCP
      const relRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        relative_m: [0.02, 0.01, 0.01],
      });
      assert(!relRes.isError, "propose_motion(relative_m) returned isError");
      assert.equal(
        relRes.structuredContent.approved,
        true,
        `Safe relative_m nudge must be approved (got verdict=${relRes.structuredContent.verdict}, denyCodes=${JSON.stringify(relRes.structuredContent.denyCodes)}, stages=${JSON.stringify(relRes.structuredContent.stages?.filter((s) => !s.passed))})`,
      );
      assert(/^[0-9a-f]{64}$/.test(relRes.structuredContent.planHash), "relative_m must return 64-hex planHash");

      // 3. joints_deg + gripper_pct inside safe physical stops -> ALLOW
      const jAllowRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        joints_deg: { shoulder_pan: 10, shoulder_lift: -15, elbow_flex: 35, wrist_flex: -10, wrist_roll: 0 },
        gripper_pct: 65,
      });
      assert(!jAllowRes.isError, "propose_motion(joints_deg) returned isError");
      assert.equal(jAllowRes.structuredContent.approved, true, "Safe joints_deg must be approved");
      assert.equal(jAllowRes.structuredContent.targetGripperPct, 65, "Expected targetGripperPct === 65");
      assert.equal(jAllowRes.structuredContent.allWithinSafeLimits, true, "Expected allWithinSafeLimits === true");

      // 4. joint_deltas_deg + gripper_pct
      const jDeltaRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        joint_deltas_deg: { shoulder_pan: 5 },
        gripper_pct: 70,
      });
      assert(!jDeltaRes.isError && jDeltaRes.structuredContent.approved === true, "Safe joint_deltas_deg must be approved");

      // 5. gripper_pct standalone
      const gripOnlyRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        gripper_pct: 80,
      });
      assert(!gripOnlyRes.isError && gripOnlyRes.structuredContent.approved === true, "gripper_pct standalone must be approved");
      assert.equal(gripOnlyRes.structuredContent.targetGripperPct, 80, "Expected targetGripperPct === 80");

      // 6. joints_deg breaching SO-ARM101 wrist_flex +23.5 deg physical stop MUST fail closed
      const jDenyRes = await mcp.callTool("propose_motion", {
        workspaceDir: tmpWorkspace,
        joints_deg: { wrist_flex: 45 },
      });
      assert(!jDenyRes.isError, "propose_motion physical stop breach should return structured DENY");
      assert.equal(jDenyRes.structuredContent.approved, false, "Out-of-stop wrist_flex MUST be denied");
      assert.equal(jDenyRes.structuredContent.verdict, "DENY");
      assert(
        jDenyRes.structuredContent.denyCodes.includes("JOINT_LIMIT_VIOLATION"),
        `Expected JOINT_LIMIT_VIOLATION, got [${jDenyRes.structuredContent.denyCodes.join(", ")}]`,
      );

      return `target_mark(pick=${pickSc.segments.length} steps), relative_m, joints_deg, joint_deltas_deg, gripper_pct & wrist_flex DENY verified`;
    });

    await check("e2e", "app_preview_joints (zero actuation) & app_export_sim_handoff (Real-to-Sim JSON, 0 private keys)", async () => {
      // 1. Interactive 3D target drag IK + live_propose planHash on a reachable SO-ARM101 tabletop point
      const prevDrag = (await mcp.callTool("app_preview_joints", {
        workspaceDir: tmpWorkspace,
        target_m: [0.32, 0.0, 0.08],
        gripper_pct: 55,
        live_propose: true,
      })).structuredContent;
      assert.equal(prevDrag.ok, true);
      assert.equal(prevDrag.actuated, false, "app_preview_joints must ALWAYS report actuated === false");
      assert(prevDrag.armLinks3D?.points?.length === 5, "Expected 5-point armLinks3D");
      assert(prevDrag.ikSolution && prevDrag.ikSolution.positionError_m < 0.002, `Expected valid ikSolution, got ${JSON.stringify(prevDrag.ikSolution)}`);
      assert(Number.isFinite(prevDrag.clearance_m), "Expected finite clearance_m");
      assert(/^[0-9a-f]{64}$/.test(prevDrag.planHash), "Expected 64-hex planHash on live_propose=true");
      assert.equal(prevDrag.proposed, true, "Expected proposed === true when live_propose=true");

      // 2. Joint-stop violation inside app_preview_joints -> DENY
      const prevBad = (await mcp.callTool("app_preview_joints", {
        workspaceDir: tmpWorkspace,
        joints_deg: { wrist_flex: 42 },
      })).structuredContent;
      assert.equal(prevBad.actuated, false);
      assert.equal(prevBad.approved, false, "app_preview_joints must deny wrist_flex=42");
      assert.equal(prevBad.allWithinSafeLimits, false);
      assert(prevBad.denyCodes.includes("JOINT_LIMIT_VIOLATION"), "Expected JOINT_LIMIT_VIOLATION on bad wrist_flex");

      // 3. Export Real-to-Sim handoff JSON
      const expRes = await mcp.callTool("app_export_sim_handoff", {
        workspaceDir: tmpWorkspace,
        includeSceneMarks: true,
      });
      assert(!expRes.isError, "app_export_sim_handoff returned isError");
      const exp = expRes.structuredContent;
      assert.equal(exp.ok, true);
      assert.equal(exp.schema, "graft.sim_handoff/0.1");
      assert(fs.existsSync(exp.handoffPath), `Missing exported sim_handoff.json at ${exp.handoffPath}`);
      const rawText = fs.readFileSync(exp.handoffPath, "utf8");
      assert(!rawText.includes("BEGIN PRIVATE KEY"), "sim_handoff.json must NEVER leak private keys");
      const doc = JSON.parse(rawText);
      assert.equal(doc.safetyBoundary?.softwarePlSilCredit, 0, "Expected 0 PL/SIL in sim_handoff.json");
      assert.equal(doc.safetyBoundary?.iso13850EstopRequired, true, "Expected ISO 13850 flag in sim_handoff.json");
      assert(doc.envelope?.workspace && Array.isArray(doc.envelope?.keepOuts), "Expected signed envelope in sim_handoff.json");
      assert(doc.currentPose?.armLinks3D?.points?.length === 5, "Expected armLinks3D in sim_handoff.json");
      assert(doc.sceneMarks?.marks?.some((m) => m.label === "red_block"), "Expected red_block mark in sim_handoff.json");
      assert.equal(exp.roboticsEcosystem?.simHandoff?.present, true, "Expected roboticsEcosystem.simHandoff.present === true");

      return `app_preview_joints(actuated=false, ikErr=${prevDrag.ikSolution.positionErrorMm}mm), sim_handoff.json verified (0 private keys)`;
    });

    await check("e2e", "Standardized mount geometry (z_min < 0), surgical RCAN v=2 bounds patching & deny-code recovery registry", async () => {
      const { deriveMountGeometry, resolveDenyRecovery, generateEd25519Keypair } = await import(
        path.join(PLUGIN_ROOT, "scripts", "geometry-kernel.mjs")
      );
      const {
        patchExistingRobotMdBounds,
        signRobotMdContentV2,
        verifyRobotMdSignature,
        scaffoldCell,
      } = await import(path.join(PLUGIN_ROOT, "scripts", "cell-scaffolder.mjs"));

      // 1. Mount geometry derivation (flat tabletop vs elevated wheeled chassis)
      const mFlat = deriveMountGeometry({ min_m: [-0.2, -0.3, 0], max_m: [0.34, 0.3, 0.25] }, []);
      assert.equal(mFlat.elevated, false);
      assert.equal(mFlat.floorZ_m, 0);

      const mChassis = deriveMountGeometry({ min_m: [-0.2, -0.34, -0.25], max_m: [0.34, 0.34, 0.25] }, []);
      assert.equal(mChassis.elevated, true);
      assert.equal(mChassis.floorZ_m, -0.25);
      assert.equal(mChassis.elevationMm, 250);
      assert(mChassis.deckBox && mChassis.deckBox.min_m[2] === -0.25 && mChassis.deckBox.max_m[2] === 0, "Expected chassis deckBox from floorZ to 0");

      // 2. Elevated scaffoldCell(mountHeightMm: 180, addChassisKeepOut: true)
      const tmpElevated = path.join(tmpRoot, "elevated-cell");
      scaffoldCell({
        workspaceDir: tmpElevated,
        preset: "so-arm101",
        cellName: "elevated-qa",
        mountHeightMm: 180,
        addChassisKeepOut: true,
      });
      const elevEnv = JSON.parse(fs.readFileSync(path.join(tmpElevated, "envelope.json"), "utf8"));
      assert.equal(elevEnv.workspace.min_m[2], -0.18, "Expected elevated scaffold z_min = -0.18");
      assert(elevEnv.keep_outs.some((k) => k.id === "chassis_deck"), "Expected chassis_deck keep-out");

      // 3. Surgical RCAN v=2 ROBOT.md bounds patch preserves custom fields & verifies Ed25519 v=2
      const kp = generateEd25519Keypair();
      const rcanBody = [
        "---",
        "rcan_version: '3.0'",
        "physics:",
        "  kinematics:",
        "    - id: shoulder_pan",
        "      zero_pose_steps: 1970",
        "  workspace:",
        "    bounds_mm:",
        "      x:",
        "        - -200",
        "        - 340",
        "      y:",
        "        - -340",
        "        - 340",
        "      z:",
        "        - 0",
        "        - 250",
        "---",
        "# Custom RCAN Rig",
        "Preserved camera intrinsics and prose.",
      ].join("\n");
      const rcanV2 = signRobotMdContentV2(rcanBody, kp.privateKeyPem, "qa-rcan-2026");
      const vBefore = verifyRobotMdSignature(rcanV2, kp.publicKeyPem);
      assert.equal(vBefore.valid, true, "Initial v=2 signature must verify");
      assert.equal(vBefore.version, 2, "Expected v=2 signature version");

      const patchedBody = patchExistingRobotMdBounds(rcanV2, {
        min_m: [-0.2, -0.34, -0.25],
        max_m: [0.34, 0.34, 0.25],
      });
      assert(patchedBody && patchedBody.includes("- -250") && patchedBody.includes("zero_pose_steps: 1970"), "Surgical patch must update z_min and preserve zero_pose_steps");
      const rcanResigned = signRobotMdContentV2(patchedBody, kp.privateKeyPem, "qa-rcan-2026");
      const vAfter = verifyRobotMdSignature(rcanResigned, kp.publicKeyPem);
      assert.equal(vAfter.valid, true, "Re-signed v=2 RCAN manifest must verify");
      assert.equal(vAfter.kid, "qa-rcan-2026");

      // 4. Standardized deny-code recovery routing
      const recHold = resolveDenyRecovery(["SOFTWARE_ESTOP_LATCHED"]);
      assert.equal(recHold.code, "SOFTWARE_ESTOP_LATCHED");
      assert.equal(recHold.primaryAction.id, "release_hold");
      assert(!recHold.chatPrompt.toLowerCase().includes("workspace boundary"), "SW HOLD recovery must NEVER blame workspace boundary");

      const recDrift = resolveDenyRecovery("actuator zero/pose drift 1.0 rad");
      assert.equal(recDrift.code, "HARDWARE_DRIFT");
      assert.equal(recDrift.primaryAction.id, "rebaseline_l0");

      const recBounds = resolveDenyRecovery(["WORKSPACE_BOUNDS_VIOLATION"]);
      assert.equal(recBounds.code, "WORKSPACE_BOUNDS_VIOLATION");
      assert.equal(recBounds.primaryAction.id, "replan_bounds");

      return `mount(z=-0.25m, deckBox OK), elevated scaffold(-180mm + chassis_deck), surgical v=2 RCAN re-sign & 3 deny recoveries verified`;
    });

    /* ==================== 4. HOOKS SUBPROCESS TESTS ==================== */
    console.log("\n4. Hooks Subprocess Verification (session-preflight.mjs & safety-gate.mjs)");

    await check("hooks", "session-preflight.mjs returns valid injectSteps JSON (empty & scaffolded cell)", () => {
      const outEmpty = runHookScript("scripts/session-preflight.mjs", { workspacePaths: [tmpDemoWorkspace] });
      assert(Array.isArray(outEmpty.injectSteps) && outEmpty.injectSteps.length === 1, "Expected 1 injectSteps entry");
      const msgEmpty = outEmpty.injectSteps[0]?.systemMessage?.systemMessage || "";
      assert(msgEmpty.includes("0 PL/SIL") && msgEmpty.includes("L0_OBSERVE"), "Missing safety posture in preflight message");

      const outCell = runHookScript("scripts/session-preflight.mjs", { workspacePaths: [tmpWorkspace] });
      const msgCell = outCell.injectSteps[0]?.systemMessage?.systemMessage || "";
      assert(msgCell.includes("ROBOT.md") && msgCell.includes("signed"), `Expected signed ROBOT.md detection, got: ${msgCell}`);
      assert(msgCell.includes("gate.yaml") && msgCell.includes("envelope.json"), "Expected gate.yaml & envelope.json detection");
      assert(msgCell.includes("sim_handoff.json"), "Expected passive detection of .robot-gate/sim_handoff.json");
      assert(msgCell.includes("read-only, strictly opt-in"), "Expected passive read-only opt-in ecosystem notice");
      assert(!msgCell.includes("\u2014"), "session-preflight output must contain zero em-dashes");
      return `valid injectSteps JSON; detected signed ROBOT.md + gate.yaml + envelope.json + sim_handoff.json + opt-in ecosystem`;
    });

    await check("hooks", "safety-gate.mjs denies direct ROS actuation & unsigned ROBOT.md shell write", () => {
      const rosDeny = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "run_command",
          args: { CommandLine: "ros2 topic pub /joint_trajectory trajectory_msgs/msg/JointTrajectory '{}'" },
        },
      });
      assert.equal(rosDeny.decision, "deny", `Expected deny for ros2 topic pub /joint_trajectory, got ${rosDeny.decision}`);

      const robotMdDeny = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "run_command",
          args: { CommandLine: "echo 'max_tcp_velocity_mps: 9.9' >> ROBOT.md" },
        },
      });
      assert.equal(robotMdDeny.decision, "deny", `Expected deny for unsigned ROBOT.md write, got ${robotMdDeny.decision}`);

      const compactWriteDeny = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "run_command",
          args: { CommandLine: "printf 'hack'>ROBOT.md" },
        },
      });
      assert.equal(compactWriteDeny.decision, "deny", `Expected deny for >ROBOT.md write, got ${compactWriteDeny.decision}`);
      return `deny confirmed for ros2 topic pub & unsigned ROBOT.md writes`;
    });

    await check("hooks", "safety-gate.mjs returns force_ask for execute_verified_motion & app_set_trust_tier", () => {
      const execAsk1 = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_execute_verified_motion",
          args: { planHash: "abc123", humanConfirmed: true, estopVerified: true },
        },
      });
      assert.equal(execAsk1.decision, "force_ask", `Expected force_ask for execute_verified_motion, got ${execAsk1.decision}`);

      const execAsk2 = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "call_mcp_tool",
          args: { ToolName: "execute_verified_motion", Arguments: { planHash: "abc123" } },
        },
      });
      assert.equal(execAsk2.decision, "force_ask", `Expected force_ask for call_mcp_tool(execute_verified_motion), got ${execAsk2.decision}`);

      const trustAsk = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_app_set_trust_tier",
          args: { level: 1, workspaceClear: true, estopVerified: true },
        },
      });
      assert.equal(trustAsk.decision, "force_ask", `Expected force_ask for app_set_trust_tier, got ${trustAsk.decision}`);
      return `force_ask confirmed for execute_verified_motion (direct & call_mcp_tool) and app_set_trust_tier`;
    });

    await check("hooks", "safety-gate.mjs allows benign commands (ls -la) and read-only MCP tools (get_cell_status)", () => {
      const lsAllow = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "run_command",
          args: { CommandLine: "ls -la" },
        },
      });
      assert.equal(lsAllow.decision, "allow", `Expected allow for ls -la, got ${lsAllow.decision}`);

      const statusAllow1 = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_get_cell_status",
          args: {},
        },
      });
      assert.equal(statusAllow1.decision, "allow", `Expected allow for get_cell_status, got ${statusAllow1.decision}`);

      const statusAllow2 = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "call_mcp_tool",
          args: { ToolName: "get_cell_status", Arguments: {} },
        },
      });
      assert.equal(statusAllow2.decision, "allow", `Expected allow for call_mcp_tool(get_cell_status), got ${statusAllow2.decision}`);
      return `allow confirmed for ls -la and get_cell_status`;
    });

    await check("hooks", "safety-gate.mjs returns force_ask for live app_bob_move_pose, app_command_gripper & app_arm_hardware", () => {
      const poseAsk = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_app_bob_move_pose",
          args: { pose: "ready", liveHardware: true, estopVerified: true },
        },
      });
      assert.equal(poseAsk.decision, "force_ask", `Expected force_ask for live app_bob_move_pose, got ${poseAsk.decision}`);

      const gripAsk = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_app_command_gripper",
          args: { action: "set", positionPct: 60, liveHardware: true, estopVerified: true },
        },
      });
      assert.equal(gripAsk.decision, "force_ask", `Expected force_ask for live app_command_gripper, got ${gripAsk.decision}`);

      const armAsk = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_app_arm_hardware",
          args: { armed: true, estopVerified: true },
        },
      });
      assert.equal(armAsk.decision, "force_ask", `Expected force_ask for app_arm_hardware(armed:true), got ${armAsk.decision}`);

      const disarmAllow = runHookScript("scripts/safety-gate.mjs", {
        toolCall: {
          name: "mcp_graft-robotics_app_arm_hardware",
          args: { armed: false },
        },
      });
      assert.equal(disarmAllow.decision, "allow", `Expected allow for app_arm_hardware(armed:false), got ${disarmAllow.decision}`);
      return `force_ask confirmed on live pose/gripper/arm; allow on disarm`;
    });

    /* ==================== 5. LIVE HTTP BRIDGE INTEGRATION ==================== */
    console.log("\n5. Live HTTP Bridge Integration Tests (Mock :8785 robot-gate + :8080 gateway)");

    await check("bridge", "Mock :8785 + :8080 bridge: servos, camera JPEG->base64, arm, bob pose, gripper & hold", async () => {
      const hits = [];
      const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);

      const readBody = (req) => new Promise((resolve) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          try { resolve(JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}")); }
          catch { resolve({}); }
        });
      });

        let highResistanceMode = false;
        const cellSrv = http.createServer(async (req, res) => {
        const urlPath = (req.url || "").split("?")[0];
        hits.push(`cell:${req.method}:${urlPath}`);
        if (urlPath === "/v1/health") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, version: "0.5.3", mode: "live", estop_latched: false }));
          return;
        }
        if (urlPath === "/v1/bob/status") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ armed: false, gripper_pct: highResistanceMode ? 22 : 50 }));
          return;
        }
        if (urlPath === "/v1/camera/status") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ connected: true, device: "/dev/video0" }));
          return;
        }
        if (urlPath === "/v1/camera/frame.jpg") {
          res.writeHead(200, {
            "Content-Type": "image/jpeg",
            "X-Camera-Connected": "true",
            "X-Camera-Device": "/dev/video0",
          });
          res.end(fakeJpeg);
          return;
        }
        if (urlPath === "/v1/servos/read") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({
            servos: [
              { id: 1, name: "shoulder_pan", deg: 3.5, temp_c: 39, voltage_v: 12.2, load_ratio: 0.08, online: true },
              { id: 2, name: "shoulder_lift", deg: -22.0, temp_c: 44, voltage_v: 12.1, load_ratio: highResistanceMode ? 0.44 : 0.14, following_error_deg: highResistanceMode ? 9.5 : 0.4, online: true },
              { id: 3, name: "elbow_flex", deg: 34.0, temp_c: 41, voltage_v: 12.1, load_ratio: 0.11, online: true },
              { id: 4, name: "wrist_flex", deg: -8.0, temp_c: 36, voltage_v: 12.2, load_ratio: 0.06, online: true },
              { id: 5, name: "wrist_roll", deg: 1.0, temp_c: 34, voltage_v: 12.2, load_ratio: 0.04, online: true },
              { id: 6, name: "gripper", deg: highResistanceMode ? 22.0 : 50.0, temp_c: 35, voltage_v: 12.2, load_ratio: highResistanceMode ? 0.28 : 0.05, online: true },
            ],
            ...(highResistanceMode
              ? {
                  contact_resistance: {
                    connected: true,
                    max_load_pct: 44.0,
                    max_load_joint: "shoulder_lift",
                    resistance_detected: true,
                    resistance_joints: ["shoulder_lift"],
                    gripper_object_detected: true,
                    is_hardware_estop: false,
                    safety_notice: "0 PL/SIL software contact sensing only; never replaces hardwired ISO 13850 E-stop.",
                  },
                }
              : {}),
          }));
          return;
        }
        const body = await readBody(req);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, echoed: body }));
      });

      const gwSrv = http.createServer((req, res) => {
        const urlPath = (req.url || "").split("?")[0];
        hits.push(`gw:${req.method}:${urlPath}`);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, service: "robot-md-gateway" }));
      });

      const depthSrv = http.createServer((req, res) => {
        const urlPath = (req.url || "").split("?")[0];
        hits.push(`depth:${req.method}:${urlPath}`);
        if (urlPath === "/health") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, device: "mock-overhead" }));
          return;
        }
        if (urlPath === "/frame.jpg") {
          res.writeHead(200, {
            "Content-Type": "image/jpeg",
            "X-Camera-Device": "Mock Overhead (:8787)",
          });
          res.end(fakeJpeg);
          return;
        }
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false }));
      });

      await new Promise((r) => cellSrv.listen(0, "127.0.0.1", r));
      await new Promise((r) => gwSrv.listen(0, "127.0.0.1", r));
      await new Promise((r) => depthSrv.listen(0, "127.0.0.1", r));
      const cellPort = cellSrv.address().port;
      const gwPort = gwSrv.address().port;
      const depthPort = depthSrv.address().port;

      const liveMcp = new McpStdioClient({
        cwd: tmpWorkspace,
        env: {
          GRAFT_DATA_DIR: path.join(tmpRoot, "live-data"),
          GRAFT_WORKSPACE_DIR: tmpWorkspace,
          GRAFT_CELL_URL: `http://127.0.0.1:${cellPort}`,
          GRAFT_GATEWAY_URL: `http://127.0.0.1:${gwPort}`,
          GRAFT_DEPTH_URL: `http://127.0.0.1:${depthPort}`,
        },
      });

      try {
        await liveMcp.request("initialize", {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "graft-bridge-qa", version: "1.0.0" },
        });
        liveMcp.notify("notifications/initialized", {});

        // Clear any prior hold on tmpWorkspace, probe live bridge + servos
        await liveMcp.callTool("app_clear_software_hold", { workspaceDir: tmpWorkspace });
        const stRes = await liveMcp.callTool("app_get_state", { workspaceDir: tmpWorkspace });
        const st = stRes.structuredContent;
        assert.equal(st.mode, "live_bridge", `Expected mode='live_bridge', got '${st.mode}'`);
        assert.equal(st.bridge.reachable, true, "bridge.reachable must be true");
        assert.equal(st.bridge.gatewayReachable, true, "bridge.gatewayReachable must be true");
        assert.equal(st.joints[0].tempC, 39, `Expected live servo tempC=39, got ${st.joints[0].tempC}`);
        assert.equal(st.servoTelemetry?.connected, true, "Expected servoTelemetry.connected === true");
        assert.equal(st.servoTelemetry?.maxLoadJoint, "shoulder_lift", "Expected shoulder_lift as maxLoadJoint");
        assert.equal(st.servoTelemetry?.contactResistanceDetected, false, "Low-load baseline must report contactResistanceDetected === false");
        assert(String(st.servoTelemetry?.safetyNotice || "").includes("0 PL/SIL"), "servoTelemetry.safetyNotice must state 0 PL/SIL");
        assert(String(st.servoTelemetry?.safetyNotice || "").includes("ISO 13850"), "servoTelemetry.safetyNotice must state ISO 13850");
        assert.equal(typeof st.joints[1].loadPct, "number", "state.joints[1] must expose numeric loadPct");
        assert.equal(st.joints[1].resistanceDetected, false, "state.joints[1] baseline resistanceDetected must be false");

        // Flip mock servos into elevated contact-resistance + gripper-object state and verify both get_cell_status and get_scene_marks
        highResistanceMode = true;
        const resistStatus = (await liveMcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
        assert.equal(resistStatus.servoTelemetry?.contactResistanceDetected, true, "High load must flag servoTelemetry.contactResistanceDetected === true");
        assert(resistStatus.servoTelemetry?.maxLoadPct >= 40, `Expected maxLoadPct >= 40, got ${resistStatus.servoTelemetry?.maxLoadPct}`);
        assert(resistStatus.servoTelemetry?.contactResistanceJoints?.includes("shoulder_lift"), "Expected shoulder_lift in contactResistanceJoints");
        assert.equal(resistStatus.servoTelemetry?.gripperObjectDetected, true, "Expected gripperObjectDetected === true on loaded closed gripper");
        assert.equal(resistStatus.joints[1].resistanceDetected, true, "state.joints[1] must flag resistanceDetected === true under load");
        const resistScene = (await liveMcp.callTool("get_scene_marks", { workspaceDir: tmpWorkspace, includeServos: true })).structuredContent;
        assert.equal(resistScene.liveServos?.contactResistanceDetected, true, "get_scene_marks(includeServos=true) must surface contactResistanceDetected === true");
        assert(String(resistScene.liveServos?.safetyNotice || "").includes("0 PL/SIL"), "get_scene_marks liveServos.safetyNotice must state 0 PL/SIL");
        highResistanceMode = false;

        // Camera frames proxied as CSP-safe JPEG base64 data URIs (wrist :8785 & overhead :8787)
        const camRes = await liveMcp.callTool("app_get_camera_frame", { source: "wrist" });
        const cam = camRes.structuredContent;
        assert.equal(cam.connected, true, "Wrist camera must report connected=true");
        assert.equal(cam.source, "live_camera", "Wrist camera source must be live_camera");
        assert(cam.dataUri.startsWith("data:image/jpeg;base64,"), "Wrist camera dataUri must be JPEG base64");

        const overRes = await liveMcp.callTool("app_get_camera_frame", { source: "overhead" });
        const overCam = overRes.structuredContent;
        assert.equal(overCam.connected, true, "Overhead camera must report connected=true");
        assert(overCam.dataUri.startsWith("data:image/jpeg;base64,"), "Overhead camera dataUri must be JPEG base64");

        // Promote to L1 -> Arm -> Verify app_preview_joints NEVER actuates even when ARMED -> Move Bob Pose -> Command Gripper -> Hold
        const pRes = await liveMcp.callTool("app_set_trust_tier", {
          workspaceDir: tmpWorkspace,
          level: 1,
          workspaceClear: true,
          estopVerified: true,
        });
        assert(!pRes.isError, "L1 promotion over live bridge failed");

        const armRes = await liveMcp.callTool("app_arm_hardware", {
          workspaceDir: tmpWorkspace,
          armed: true,
          estopVerified: true,
        });
        assert(!armRes.isError && armRes.structuredContent.armed === true, "app_arm_hardware(true) failed");

        const hitsBeforePreview = hits.length;
        const armedPreview = await liveMcp.callTool("app_preview_joints", {
          workspaceDir: tmpWorkspace,
          joints_deg: { shoulder_pan: 10, shoulder_lift: -20, elbow_flex: 35, wrist_flex: -10, wrist_roll: 0 },
          gripper_pct: 45,
        });
        assert(!armedPreview.isError && armedPreview.structuredContent.actuated === false, "app_preview_joints must return actuated=false");
        const hitsDuringPreview = hits.slice(hitsBeforePreview);
        for (const h of hitsDuringPreview) {
          assert(
            !h.includes("/v1/bob/move") && !h.includes("/v1/gripper/command") && !h.includes("/v1/plan/execute"),
            `app_preview_joints MUST NEVER actuate live hardware, saw HTTP call: ${h}`,
          );
        }

        const poseRes = await liveMcp.callTool("app_bob_move_pose", {
          workspaceDir: tmpWorkspace,
          pose: "ready",
          liveHardware: true,
          estopVerified: true,
        });
        assert(!poseRes.isError && poseRes.structuredContent.liveDispatched === true, "app_bob_move_pose live dispatch failed");

        const gripRes = await liveMcp.callTool("app_command_gripper", {
          workspaceDir: tmpWorkspace,
          action: "set",
          positionPct: 75,
          liveHardware: true,
          estopVerified: true,
        });
        assert(!gripRes.isError && gripRes.structuredContent.gripperPct === 75 && gripRes.structuredContent.liveDispatched === true, "app_command_gripper live dispatch failed");

        const holdRes = await liveMcp.callTool("software_hold", {
          workspaceDir: tmpWorkspace,
          reason: "qa_live_bridge_hold",
        });
        assert(!holdRes.isError && holdRes.structuredContent.armed === false, "software_hold must disarm hardware");

        // Zero-shell MCP vision + live servos capture via get_scene_marks
        const visRes = await liveMcp.callTool("get_scene_marks", {
          workspaceDir: tmpWorkspace,
          captureCamera: "both",
          includeServos: true,
        });
        assert(!visRes.isError, "get_scene_marks(captureCamera=both, includeServos=true) failed");
        const imgBlocks = (visRes.content || []).filter((c) => c.type === "image");
        assert(imgBlocks.length >= 2, `Expected >= 2 inline MCP image blocks (wrist + overhead), got ${imgBlocks.length}`);
        assert.equal(visRes.structuredContent.liveServos?.connected, true, "Expected liveServos.connected === true");

        // Denied proposal under SW HOLD must carry accurate SOFTWARE_ESTOP_LATCHED recovery (not workspace boundary)
        const holdDenyProp = await liveMcp.callTool("propose_motion", {
          workspaceDir: tmpWorkspace,
          pose: "ready",
        });
        assert.equal(holdDenyProp.structuredContent.approved, false);
        assert.equal(holdDenyProp.structuredContent.recovery?.code, "SOFTWARE_ESTOP_LATCHED");
        assert.equal(holdDenyProp.structuredContent.recovery?.primaryAction?.id, "release_hold");

        for (const expectedHit of [
          "cell:GET:/v1/health",
          "gw:GET:/healthz",
          "cell:GET:/v1/servos/read",
          "cell:GET:/v1/camera/frame.jpg",
          "depth:GET:/frame.jpg",
          "cell:POST:/v1/trust/promote",
          "cell:POST:/v1/arm",
          "cell:POST:/v1/bob/move",
          "cell:POST:/v1/gripper/command",
          "cell:POST:/v1/hold",
        ]) {
          assert(hits.includes(expectedHit), `Expected live HTTP call '${expectedHit}', saw [${hits.join(", ")}]`);
        }
        return `all 10 live HTTP endpoints + zero-shell dual MCP vision/servos + SW HOLD recovery verified`;
      } finally {
        await liveMcp.close();
        await new Promise((r) => cellSrv.close(r));
        await new Promise((r) => gwSrv.close(r));
        await new Promise((r) => depthSrv.close(r));
      }
    });

    await check("mcp", "watch_space: L0 Shadow Intuition fit, semantic blocklist, hand intrusion hold & swept planHash", async () => {
      const cfg = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "configure",
        enabled: true,
        mode: "shadow_l0",
        targetContainer: { label: "open_box", interiorMm: [120, 80, 60], clearanceMarginMm: 8 },
        gripperMaxWidthMm: 42,
        useLocalVlm: false,
      });
      assert(!cfg.isError && cfg.structuredContent?.ok === true, "watch_space configure failed");
      assert.equal(cfg.structuredContent.watchSpace.mode, "shadow_l0");

      const fitRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "fitting_brick",
      });
      assert(!fitRes.isError && fitRes.structuredContent?.ok === true, "watch_space simulate fitting_brick failed");
      const fitWs = fitRes.structuredContent.watchSpace;
      assert.equal(fitWs.status, "WOULD_ACT", `Expected WOULD_ACT, got ${fitWs.status}`);
      assert.equal(fitWs.decisions[0]?.verdict, "SHADOW_WOULD_ACT");
      assert.equal(fitWs.decisions[0]?.gateApproved, true);
      assert(/^[0-9a-f]{64}$/.test(fitWs.lastPlan?.planHash || ""), "Expected 64-hex swept planHash on fitting_brick");
      const rev1 = fitWs.sceneRevision;
      assert(rev1 >= 1, `Expected sceneRevision >= 1, got ${rev1}`);

      const bigRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "oversized_box",
      });
      const bigWs = bigRes.structuredContent.watchSpace;
      assert.equal(bigWs.decisions[0]?.verdict, "SKIP_TOO_BIG_FOR_BOX");
      assert.equal(bigWs.lastPlan, null, "Oversized item must not produce an actionable plan");
      assert(bigWs.sceneRevision > rev1, "sceneRevision must increment when object changes");

      const mugRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "blocked_mug",
      });
      assert.equal(mugRes.structuredContent.watchSpace.decisions[0]?.verdict, "SKIP_BLOCKED_CLASS");

      const handRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "hand_intrusion",
      });
      const handWs = handRes.structuredContent.watchSpace;
      assert.equal(handWs.status, "HOLD_HAND_INTRUSION");
      assert.equal(handWs.handIntrusion, true);
      assert.equal(handWs.lastPlan, null, "Hand intrusion must fail-closed clear lastPlan");

      const clearRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "clear",
      });
      assert.equal(clearRes.structuredContent.watchSpace.status, "IDLE");
      assert.equal(clearRes.structuredContent.watchSpace.trackedObjects.length, 0);

      // Strict SIM vs LIVE isolation: a live tick must NOT bleed leftover sim_drop items
      await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "simulate",
        scenario: "fitting_brick",
      });
      const liveIsoRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "tick",
        useLiveCamera: true,
      });
      const liveItems = liveIsoRes.structuredContent.watchSpace.trackedObjects || [];
      assert(!liveItems.some((o) => o.source === "sim_drop"), "Live tick must never leak sim_drop items into trackedObjects");

      // Self-arm occlusion + far-field zone filtering on oakd_detect items
      const st = await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace });
      assert(st.structuredContent?.watchSpace?.schema === "graft.watch_space/0.1", "get_cell_status must surface watchSpace state");
      const tcpArm = st.structuredContent?.kinematics?.armLinks3D?.joints?.tcp || st.structuredContent?.tcp_m || [0.18, 0.1, 0.18];
      const occRes = await mcp.callTool("watch_space", {
        workspaceDir: tmpWorkspace,
        action: "tick",
        observedObjects: [
          { id: "det-arm", label: "blue object", source: "oakd_detect", zone: "bench", xyz_m: tcpArm, size_m: [0.04, 0.03] },
          { id: "det-far", label: "dark box", source: "oakd_detect", zone: "far", median_m: 0.92, xyz_m: [0.12, 0.0, 0.06], size_m: [0.05, 0.05] },
        ],
      });
      const occVerdicts = (occRes.structuredContent.watchSpace.decisions || []).map((d) => d.verdict);
      assert(occVerdicts.includes("SKIP_SELF_ARM_OCCLUSION"), `Expected SKIP_SELF_ARM_OCCLUSION, got [${occVerdicts.join(", ")}]`);
      assert(occVerdicts.includes("SKIP_OUT_OF_BENCH_ZONE"), `Expected SKIP_OUT_OF_BENCH_ZONE, got [${occVerdicts.join(", ")}]`);

      return `fitting_brick=SHADOW_WOULD_ACT (+${fitWs.decisions[0].minMarginMm}mm), oversized=SKIP_TOO_BIG_FOR_BOX, mug=SKIP_BLOCKED_CLASS, hand=HOLD_HAND_INTRUSION, SIM/LIVE isolated, self-arm+far filtered`;
    });

    await check("mcp", "cell_memory & workbench_memory_*: pqc-hybrid-v1 pack, <10ms T1 recall, swap pack, adapter pin & dataset export", async () => {
      const rem = await mcp.callTool("cell_memory", {
        workspaceDir: tmpWorkspace,
        action: "remember",
        label: "qa_lego_brick",
        role: "object",
        policy: "allow",
        sizeMm: [16, 32, 10],
        xyz_m: [0.10, -0.10, 0.06],
      });
      assert(!rem.isError && rem.structuredContent?.ok === true, "cell_memory remember failed");
      assert.equal(rem.structuredContent?.summary?.signatureValid, true, "signed .graftmem pack must verify");

      const rec = await mcp.callTool("cell_memory", {
        workspaceDir: tmpWorkspace,
        action: "recall",
        label: "qa_lego_brick",
        role: "object",
        sizeMm: [16, 32, 10],
      });
      assert(!rec.isError && rec.structuredContent?.result?.hit === true, "T1 memory recall must hit");
      assert.equal(rec.structuredContent?.result?.tierUsed, "T1_MEMORY");
      assert(rec.structuredContent?.result?.latencyMs < 10, `Expected <10ms T1 hit, got ${rec.structuredContent?.result?.latencyMs}ms`);

      const memSt = await mcp.callTool("workbench_memory_state", { workspaceDir: tmpWorkspace, verify: true });
      assert(!memSt.isError && memSt.structuredContent?.signature?.valid === true, "workbench_memory_state signature must be valid");
      assert.equal(memSt.structuredContent?.signature?.profile, "pqc-hybrid-v1");

      const sw = await mcp.callTool("workbench_memory_action", {
        workspaceDir: tmpWorkspace,
        action: "create_pack",
        packId: "qa_alt_pack",
        createIfMissing: true,
      });
      assert(!sw.isError && sw.structuredContent?.summary?.activePackId === "qa_alt_pack");

      const swBack = await mcp.callTool("workbench_memory_action", {
        workspaceDir: tmpWorkspace,
        action: "swap_pack",
        packId: "default",
      });
      assert(!swBack.isError && swBack.structuredContent?.summary?.activePackId === "default");

      const statusWithMem = (await mcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
      assert.equal(statusWithMem.cellMemory?.activePackId, "default");
      assert.equal(statusWithMem.cellMemory?.signatureValid, true);
      assert.equal(statusWithMem.cellMemory?.entryCount, 1);

      return `pqc-hybrid-v1 verified, T1 hit=${rec.structuredContent.result.latencyMs}ms, pack swap OK, get_cell_status.cellMemory OK`;
    });

    await check("bridge", "iPhone Pro LiDAR Side Sensor Bridge (:8788): RGB-D ingest, depth PNG, 3D vertical gap & MCP capture", async () => {
      const { createLidarSensorBridge } = await import(path.join(PLUGIN_ROOT, "scripts/lidar-sensor-bridge.mjs"));
      const lidarToken = "qa-lidar-token-0123456789";
      const lidarSrv = createLidarSensorBridge({ host: "127.0.0.1", port: 0, httpsPort: null, token: lidarToken });
      const info = await lidarSrv.start();
      const lidarBase = `http://127.0.0.1:${info.port}`;
      const lidarMcp = new McpStdioClient({
        cwd: tmpWorkspace,
        env: {
          GRAFT_DATA_DIR: path.join(tmpRoot, "lidar-data"),
          GRAFT_WORKSPACE_DIR: tmpWorkspace,
          GRAFT_LIDAR_URL: lidarBase,
          GRAFT_CELL_URL: "http://127.0.0.1:19999",
          GRAFT_GATEWAY_URL: "http://127.0.0.1:19998",
          GRAFT_DEPTH_URL: "http://127.0.0.1:19997",
        },
      });
      try {
        await lidarMcp.request("initialize", {
          protocolVersion: "2025-03-26",
          capabilities: {},
          clientInfo: { name: "graft-lidar-qa", version: "1.0.0" },
        });
        const fakeJpg = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(128, 0x33), Buffer.from([0xff, 0xd9])]);
        const dw = 64;
        const dh = 48;
        const dBuf = Buffer.alloc(dw * dh * 2);
        for (let i = 0; i < dw * dh; i += 1) dBuf.writeUInt16LE(500, i * 2);

        const ing = await fetch(`${lidarBase}/v1/ingest/rgbd`, {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Graft-Sensor-Token": lidarToken },
          body: JSON.stringify({
            rgbBase64: fakeJpg.toString("base64"),
            rgbWidth: 640,
            rgbHeight: 480,
            depthMmBase64: dBuf.toString("base64"),
            depthWidth: dw,
            depthHeight: dh,
            intrinsics: [500, 500, 320, 240],
            cameraPose4x4: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
            deviceName: "iPhone Pro QA LiDAR",
            hasLidar: true,
          }),
        }).then((r) => r.json());
        assert.equal(ing.ok, true, "LiDAR RGB-D ingest failed");
        assert.equal(ing.hasLidar, true, "Expected hasLidar === true");

        const sideRes = await lidarMcp.callTool("get_scene_marks", {
          workspaceDir: tmpWorkspace,
          captureCamera: "side",
          includeSideDepth: true,
          measureSideGap: { a: [0.5, 0.48], b: [0.5, 0.52] },
        });
        assert(!sideRes.isError, "get_scene_marks(captureCamera=side) failed");
        const imgs = (sideRes.content || []).filter((c) => c.type === "image");
        assert.equal(imgs.length, 2, `Expected 2 inline images (side RGB + LiDAR depth PNG), got ${imgs.length}`);
        const gap = sideRes.structuredContent?.sideGapMeasurement;
        assert(gap?.ok && Math.abs(gap.vertical_gap_mm - 19.2) <= 0.5, `Expected vertical_gap_mm ~19.2, got ${JSON.stringify(gap)}`);

        const pipRes = await lidarMcp.callTool("app_get_camera_frame", {
          workspaceDir: tmpWorkspace,
          source: "side",
        });
        assert(!pipRes.isError && pipRes.structuredContent?.connected === true && pipRes.structuredContent?.hasLidar === true, "app_get_camera_frame(source=side) failed");
        assert.equal(pipRes.structuredContent?.sourceTag, "[LiDAR]", "Expected app_get_camera_frame(source=side) sourceTag === '[LiDAR]'");
        assert(pipRes.structuredContent?.availableCameras?.some((c) => c.id === "side" && c.hasLidar === true), "availableCameras must list side iPhone LiDAR entry");
        assert.equal(pipRes.structuredContent?.iphoneParticipant?.schema, "graft.lidar_sensor/0.1", "app_get_camera_frame must expose iphoneParticipant");

        // Verify iPhone active participant across get_cell_status, app_get_state, watch_space, and app_scene_marks
        const ipStatus = (await lidarMcp.callTool("get_cell_status", { workspaceDir: tmpWorkspace })).structuredContent;
        const ipAppState = (await lidarMcp.callTool("app_get_state", { workspaceDir: tmpWorkspace })).structuredContent;
        for (const [lbl, payload] of [["get_cell_status", ipStatus], ["app_get_state", ipAppState]]) {
          const ip = payload?.iphoneParticipant;
          assert(ip && ip.schema === "graft.lidar_sensor/0.1", `${lbl} missing iphoneParticipant schema`);
          assert.equal(ip.active, true, `${lbl} iphoneParticipant.active must be true`);
          assert.equal(ip.connected, true, `${lbl} iphoneParticipant.connected must be true`);
          assert.equal(ip.hasLidar, true, `${lbl} iphoneParticipant.hasLidar must be true`);
          assert.equal(ip.mode, "lidar", `${lbl} iphoneParticipant.mode must be 'lidar'`);
          assert.equal(ip.sourceTag, "[LiDAR]", `${lbl} iphoneParticipant.sourceTag must be '[LiDAR]'`);
          assert.equal(ip.standStable, true, `${lbl} iphoneParticipant.standStable must be true`);
          assert(Number.isFinite(ip.centerDepthMm) && ip.centerDepthMm > 0, `${lbl} iphoneParticipant.centerDepthMm must be > 0`);
          assert(String(ip.safetyNotice || "").includes("0 PL/SIL") && String(ip.safetyNotice || "").includes("ISO 13850"), `${lbl} iphoneParticipant.safetyNotice must include 0 PL/SIL and ISO 13850`);
          assert.equal(payload?.cameras?.side?.active, true, `${lbl} cameras.side.active must mirror iphoneParticipant`);
        }

        const wsSide = (await lidarMcp.callTool("watch_space", { workspaceDir: tmpWorkspace, action: "status" })).structuredContent;
        assert.equal(wsSide?.iphoneParticipant?.active, true, "watch_space top-level iphoneParticipant must be active");
        assert.equal(wsSide?.watchSpace?.iphoneParticipant?.sourceTag, "[LiDAR]", "watchSpace.iphoneParticipant.sourceTag must be '[LiDAR]'");
        assert(wsSide?.watchSpace?.activeParticipants?.includes("[LiDAR]"), "watchSpace.activeParticipants must include '[LiDAR]'");

        const appGap = (await lidarMcp.callTool("app_scene_marks", {
          workspaceDir: tmpWorkspace,
          action: "measure_side_gap",
          a: [0.5, 0.48],
          b: [0.5, 0.52],
        })).structuredContent;
        assert(appGap?.ok === true && Math.abs(appGap.vertical_gap_mm - 19.2) <= 0.5, `app_scene_marks measure_side_gap failed: ${JSON.stringify(appGap)}`);
        assert(String(appGap.safetyNotice || "").includes("0 PL/SIL"), "app_scene_marks measure_side_gap must include 0 PL/SIL safetyNotice");

        const sideMark = (await lidarMcp.callTool("app_scene_marks", {
          workspaceDir: tmpWorkspace,
          action: "save",
          frameSource: "iphone-lidar",
          mark: { label: "qa_lidar_pt", role: "object", kind: "point", x: 0.5, y: 0.5 },
        })).structuredContent;
        assert(sideMark?.ok !== false && Array.isArray(sideMark?.marks) && sideMark.marks.some((m) => m.label === "qa_lidar_pt"), "app_scene_marks save with frameSource=iphone-lidar failed");

        return `RGB-D ingest OK, active iphoneParticipant across status/state/watch_space, app_scene_marks gap=${appGap.vertical_gap_mm}mm & mark OK`;
      } finally {
        await lidarMcp.close();
        await lidarSrv.close();
      }
    });
  } finally {
    if (mcp) await mcp.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  /* ==================== SUMMARY ==================== */
  const passed = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok).length;
  const total = results.length;

  console.log(`\n=== Summary: ${passed}/${total} PASSED, ${failed} FAILED ===`);
  if (failed > 0) {
    console.error("\nFailed checks:");
    for (const f of results.filter((r) => !r.ok)) {
      console.error(`  - [${f.section}] ${f.name}: ${f.error}`);
    }
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(`\n[FATAL] Unhandled validator error: ${err?.stack || err}`);
  process.exit(1);
});
