#!/usr/bin/env node
/**
 * Graft Robotics Plugin — End-to-End QA & Integration Validation Suite
 *
 * Verifies every manifest, static contract, UI <-> MCP tool/schema contract,
 * live stdio JSON-RPC 2.0 MCP server workflow (against fresh temp directories),
 * pqc-hybrid-v1 signatures (ML-DSA-65 + Ed25519), SHA-256 audit hash-chain continuity, and hooks.json
 * subprocess behaviors.
 *
 * Zero external dependencies — Node.js >= 20 ESM only.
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

import { canonicalizeJcs, sha256Hex } from "./geometry-kernel.mjs";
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

const EXPECTED_SKILLS = [
  "bench-record",
  "compliance-audit",
  "preflight-move",
  "robot-diagnose",
  "setup-robot-cell",
];

const UI_FILES = [
  "ui/workbench.html",
  "ui/motion-approval.html",
  "ui/cell-scaffolder.html",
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
    process.stdout.write(`  [PASS] ${name}${detail ? ` — ${detail}` : ""}\n`);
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
    if (!clean) continue;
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

    await check("static", "All 5 skills/*/SKILL.md frontmatter name matches parent directory", () => {
      const skillsDir = path.join(PLUGIN_ROOT, "skills");
      const dirs = fs.readdirSync(skillsDir).filter((d) => fs.statSync(path.join(skillsDir, d)).isDirectory()).sort();
      assert.deepEqual(dirs, EXPECTED_SKILLS, `Expected skills [${EXPECTED_SKILLS.join(", ")}], found [${dirs.join(", ")}]`);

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

    await check("mcp", "tools/list: 13 model + 17 app-only tools, exact entrypoints & eager tool parity", async () => {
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

      assert.equal(modelTools.length, 13, `Expected 13 model tools, got ${modelTools.length}: ${modelTools.join(", ")}`);
      assert.equal(appOnlyTools.length, 17, `Expected 17 app-only tools, got ${appOnlyTools.length}: ${appOnlyTools.join(", ")}`);
      for (const reqModel of ["run_compliance_check", "check_annex_m_contact", "export_compliance_bundle", "workbench_say", "get_scene_marks", "annotate_scene"]) {
        assert(modelTools.includes(reqModel), `Missing expected compliance model tool: ${reqModel}`);
      }
      for (const reqApp of ["app_get_camera_frame", "app_bob_move_pose", "app_command_gripper", "app_arm_hardware", "app_run_compliance", "app_chat", "app_scene_marks"]) {
        assert(appOnlyTools.includes(reqApp), `Missing expected live-bridge/compliance app-only tool: ${reqApp}`);
      }

      // Verify exact entrypoints
      const wb = liveToolsByName.get("open_workbench");
      const wbEps = wb?._meta?.["com.google.antigravity/ui"]?.entrypoints?.map((e) => e.type) || [];
      assert(wbEps.includes("global") && wbEps.includes("aux_pane"), `open_workbench must declare global+aux_pane, got [${wbEps.join(", ")}]`);
      assert.equal(wb?._meta?.ui?.resourceUri, "ui://graft-robotics/workbench.html");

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

      return `13 model + 17 app-only = ${listed.tools.length} tools, all annotated; all ${eagerToolNames.length} eager tools verified`;
    });

    await check("mcp", "resources/list & resources/read serve all 3 ui:// HTML apps with strict CSP", async () => {
      const resList = await mcp.request("resources/list", {});
      const uris = (resList.resources || []).map((r) => r.uri);
      const expectedUris = [
        "ui://graft-robotics/workbench.html",
        "ui://graft-robotics/motion-approval.html",
        "ui://graft-robotics/cell-scaffolder.html",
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
      return `3 ui:// resources verified (mimeType=text/html;profile=mcp-app, strict CSP)`;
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
      return `valid injectSteps JSON; detected signed ROBOT.md + gate.yaml + envelope.json`;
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

      const cellSrv = http.createServer(async (req, res) => {
        const urlPath = (req.url || "").split("?")[0];
        hits.push(`cell:${req.method}:${urlPath}`);
        if (urlPath === "/v1/health") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, version: "0.5.1", mode: "live", estop_latched: false }));
          return;
        }
        if (urlPath === "/v1/bob/status") {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ armed: false, gripper_pct: 50 }));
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
              { id: 2, name: "shoulder_lift", deg: -22.0, temp_c: 44, voltage_v: 12.1, load_ratio: 0.14, online: true },
              { id: 3, name: "elbow_flex", deg: 34.0, temp_c: 41, voltage_v: 12.1, load_ratio: 0.11, online: true },
              { id: 4, name: "wrist_flex", deg: -8.0, temp_c: 36, voltage_v: 12.2, load_ratio: 0.06, online: true },
              { id: 5, name: "wrist_roll", deg: 1.0, temp_c: 34, voltage_v: 12.2, load_ratio: 0.04, online: true },
              { id: 6, name: "gripper", deg: 50.0, temp_c: 35, voltage_v: 12.2, load_ratio: 0.05, online: true },
            ],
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

      await new Promise((r) => cellSrv.listen(0, "127.0.0.1", r));
      await new Promise((r) => gwSrv.listen(0, "127.0.0.1", r));
      const cellPort = cellSrv.address().port;
      const gwPort = gwSrv.address().port;

      const liveMcp = new McpStdioClient({
        cwd: tmpWorkspace,
        env: {
          GRAFT_DATA_DIR: path.join(tmpRoot, "live-data"),
          GRAFT_WORKSPACE_DIR: tmpWorkspace,
          GRAFT_CELL_URL: `http://127.0.0.1:${cellPort}`,
          GRAFT_GATEWAY_URL: `http://127.0.0.1:${gwPort}`,
          // Keep runs hermetic: never pick up a real OAK-D depth sidecar on :8787.
          GRAFT_DEPTH_URL: "http://127.0.0.1:18787",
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

        // Camera frame proxied as CSP-safe JPEG base64 data URI
        const camRes = await liveMcp.callTool("app_get_camera_frame", {});
        const cam = camRes.structuredContent;
        assert.equal(cam.connected, true, "Camera must report connected=true");
        assert.equal(cam.source, "live_camera", "Camera source must be live_camera");
        assert(cam.dataUri.startsWith("data:image/jpeg;base64,"), "Camera dataUri must be JPEG base64");

        // Promote to L1 -> Arm -> Move Bob Pose -> Command Gripper -> Hold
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

        for (const expectedHit of [
          "cell:GET:/v1/health",
          "gw:GET:/healthz",
          "cell:GET:/v1/servos/read",
          "cell:GET:/v1/camera/frame.jpg",
          "cell:POST:/v1/trust/promote",
          "cell:POST:/v1/arm",
          "cell:POST:/v1/bob/move",
          "cell:POST:/v1/gripper/command",
          "cell:POST:/v1/hold",
        ]) {
          assert(hits.includes(expectedHit), `Expected live HTTP call '${expectedHit}', saw [${hits.join(", ")}]`);
        }
        return `all 9 live HTTP endpoints verified (servos, JPEG->base64, /healthz, arm, bob/move, gripper, hold)`;
      } finally {
        await liveMcp.close();
        await new Promise((r) => cellSrv.close(r));
        await new Promise((r) => gwSrv.close(r));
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
