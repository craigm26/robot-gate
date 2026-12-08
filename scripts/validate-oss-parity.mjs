#!/usr/bin/env node
/**
 * Graft Robotics - Open-Source Stack Core + Strictly Opt-In Parity QA Suite
 *
 * Verifies:
 * 1. Cross-Engine Parity (JS Plugin <-> Python robot-gate / bounded-embodiment <-> Rust graft-verify)
 *    - JS-scaffolded cell verifies cleanly under Python `robot-gate verify` & `verify-audit`
 *    - Tampering root `envelope.json` (split-brain envelope) fails closed in BOTH JS and Python
 *    - Byte-exact RFC 8785 JCS parity across JS, Python (`bounded-embodiment`), and Rust (`graft-verify canon`)
 *    - `robot-gate stack --dir <tmp> --json` offline-only default-OFF verification
 *    - `robot-gate init --with-gateway --with-rcan --rrf-url ...` flips opted-in layers ON cleanly
 *      (both on fresh cells AND when opting in on an already-initialized cell)
 *    - Reverse JS opt-in scaffolding matches Python `robot-gate stack --json`
 * 2. Strict Opt-In Guarantee in Plugin & Provisioning (Live MCP JSON-RPC)
 *    - `get_cell_status` & `app_get_state` return `ossStack` with core active and all optIn OFF
 *    - `app_probe_hardware({ includeNetwork: true })` default `bootstrapCmd` never forces
 *      `robot-md-gateway`, `robot-md`, `rcan`, or `castor-hal`
 *    - `live-bridge.mjs` passive `:8080` probe reports `gatewayOptIn: true` & `gatewayStatus: "opt_in_offline"`
 * 3. CHARTER & Copy Hygiene across both repositories
 *    - Zero em-dashes (U+2014) and zero forbidden hype claims across all new files,
 *      all added/modified diff lines, and user-facing docs/site surfaces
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

import {
  loadCellState,
  parseGateIntegrations,
  readOssStackStatus,
  resolveCellPublicKeys,
  scaffoldRobotCell,
  verifyAuditChain,
  verifyEnvelopeSignature,
  verifyRobotMdSignature,
} from "./cell-scaffolder.mjs";
import { canonicalizeJcs } from "./geometry-kernel.mjs";
import { createLiveBridge } from "./live-bridge.mjs";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(SCRIPT_DIR, "..");
const REPO_ROOT = fs.existsSync(path.join(PLUGIN_ROOT, "robot-gate", "pyproject.toml"))
  ? PLUGIN_ROOT
  : process.env.GRAFT_REPO_ROOT && fs.existsSync(path.join(process.env.GRAFT_REPO_ROOT, "robot-gate", "pyproject.toml"))
    ? path.resolve(process.env.GRAFT_REPO_ROOT)
    : path.join(os.homedir(), "projects", "robot-gate");
const PY_PKG_DIR = path.join(REPO_ROOT, "robot-gate");
const RUST_VERIFY_BIN = path.join(REPO_ROOT, "graft-verify", "target", "debug", "graft-verify");
const SITE_REPO_ROOT = path.resolve(REPO_ROOT, "..", "physical-ai-venture");

const EM_DASH = "\u2014";
const FORBIDDEN_PATTERNS = [
  { label: "safety-rated", re: /\bsafety-rated\b/i },
  { label: "certified", re: /\bcertified\b/i },
  { label: "not a substantial modification", re: /\bnot a substantial modification\b/i },
  { label: "Civqo", re: /\bcivqo\b/i },
];

const OPT_IN_KEYS = ["robot_md_gateway", "robot_md", "rcan", "rrf", "castor_hal", "cell_memory", "local_vlm", "micro_head"];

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
/*  Subprocess & MCP Helpers                                                  */
/* -------------------------------------------------------------------------- */

function cleanOfflineEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"]) {
    delete env[k];
  }
  for (const k of [
    "ROBOT_GATE_ENABLE_GATEWAY",
    "ROBOT_GATE_ENABLE_ROBOT_MD",
    "ROBOT_GATE_ENABLE_RCAN",
    "ROBOT_GATE_ENABLE_RRF",
    "ROBOT_GATE_RRF_URL",
    "ROBOT_GATE_ENABLE_HAL",
    "ROBOT_GATE_ENABLE_CELL_MEMORY",
    "ROBOT_GATE_ENABLE_LOCAL_VLM",
    "ROBOT_GATE_ENABLE_MICRO_HEAD",
  ]) {
    delete env[k];
  }
  return env;
}

function runRobotGate(args, { expectZero = true, extraEnv = {} } = {}) {
  const res = spawnSync(
    "uv",
    ["--directory", PY_PKG_DIR, "run", "--no-sync", "robot-gate", ...args],
    {
      encoding: "utf8",
      env: cleanOfflineEnv({ GRAFT_REQUIRE_RUST_KERNEL: "1", ...extraEnv }),
      timeout: 30000,
    },
  );
  if (res.error) throw res.error;
  if (expectZero && res.status !== 0) {
    throw new Error(
      `robot-gate ${args.join(" ")} exited ${res.status}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`,
    );
  }
  return res;
}

function runPythonSnippet(code) {
  const res = spawnSync(
    "uv",
    ["--directory", PY_PKG_DIR, "run", "--no-sync", "python", "-c", code],
    {
      encoding: "utf8",
      env: cleanOfflineEnv({ GRAFT_REQUIRE_RUST_KERNEL: "1" }),
      timeout: 30000,
    },
  );
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`python snippet exited ${res.status}\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
  }
  return res.stdout;
}

class McpClient {
  constructor(cwd, env = {}) {
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = "";
    this.proc = spawn(process.execPath, [path.join(PLUGIN_ROOT, "scripts/workbench-mcp.mjs")], {
      cwd,
      env: cleanOfflineEnv(env),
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

  request(method, params = {}, timeoutMs = 15000) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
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

  async callTool(name, args = {}, timeoutMs = 20000) {
    const res = await this.request("tools/call", { name, arguments: args }, timeoutMs);
    if (res?.structuredContent) return res.structuredContent;
    const textItem = Array.isArray(res?.content) ? res.content.find((c) => c.type === "text") : null;
    if (textItem?.text) {
      try {
        return JSON.parse(textItem.text);
      } catch {
        return { text: textItem.text, raw: res };
      }
    }
    return res;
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

function scanTextForHygiene(label, text, { checkForbiddenTerms = true } = {}) {
  const emIdx = text.indexOf(EM_DASH);
  if (emIdx !== -1) {
    const line = text.slice(0, emIdx).split("\n").length;
    assert.fail(`${label}:${line} contains forbidden em-dash (U+2014)`);
  }
  if (!checkForbiddenTerms) return;
  for (const { label: term, re } of FORBIDDEN_PATTERNS) {
    const m = re.exec(text);
    if (m) {
      const line = text.slice(0, m.index).split("\n").length;
      assert.fail(`${label}:${line} contains forbidden term '${term}'`);
    }
  }
}

/* -------------------------------------------------------------------------- */
/*  Main Validation Sequence                                                  */
/* -------------------------------------------------------------------------- */

async function main() {
  console.log("\n=== Graft Robotics Open-Source Stack Core + Strictly Opt-In Parity QA ===");
  console.log(`Plugin root: ${PLUGIN_ROOT}`);
  console.log(`Repo root:   ${REPO_ROOT}`);
  console.log(`Site root:   ${SITE_REPO_ROOT}\n`);

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "graft-oss-parity-"));
  const tmpCellDefault = path.join(tmpRoot, "js-cell-default");
  const tmpCellTampered = path.join(tmpRoot, "js-cell-tampered");
  const tmpCellPyOptIn = path.join(tmpRoot, "py-cell-optin");
  const tmpCellPyExisting = path.join(tmpRoot, "py-cell-existing-optin");
  const tmpCellJsOptIn = path.join(tmpRoot, "js-cell-optin");
  const tmpDataDir = path.join(tmpRoot, "plugin-data");
  fs.mkdirSync(tmpDataDir, { recursive: true });

  let mcp = null;

  try {
    /* ==================== 1. CROSS-ENGINE PARITY ==================== */
    console.log("1. Cross-Engine Parity (JS Plugin <-> Python robot-gate <-> Rust graft-verify)");

    await check("parity", "JS scaffoldRobotCell (default opt-in OFF) produces valid ROBOT.md, envelope.json, audit chain, and integrations: false", () => {
      const scaffoldRes = scaffoldRobotCell({
        workspaceDir: tmpCellDefault,
        preset: "so-arm101",
        cellName: "oss-parity-cell",
        organization: "Graft QA Lab",
      });
      assert.equal(scaffoldRes.ok, true, "scaffoldRobotCell must return ok: true");

      const robotMdPath = path.join(tmpCellDefault, "ROBOT.md");
      const envelopePath = path.join(tmpCellDefault, "envelope.json");
      const gateYamlPath = path.join(tmpCellDefault, "gate.yaml");
      const auditPath = path.join(tmpCellDefault, ".robot-gate", "audit_log.jsonl");

      for (const p of [robotMdPath, envelopePath, gateYamlPath, auditPath]) {
        assert(fs.existsSync(p), `Missing scaffolded file: ${path.relative(tmpCellDefault, p)}`);
      }

      const gateYamlText = fs.readFileSync(gateYamlPath, "utf8");
      const integrations = parseGateIntegrations(gateYamlText);
      for (const key of OPT_IN_KEYS) {
        assert.equal(integrations[key]?.enabled, false, `Expected gate.yaml integrations.${key}.enabled === false by default`);
      }
      assert.equal(integrations.rrf.url, null, "Expected gate.yaml integrations.rrf.url === null by default");

      const pubKeys = resolveCellPublicKeys(tmpCellDefault, { gateYamlText });
      assert(Array.isArray(pubKeys) && pubKeys.length > 0 && pubKeys[0].pem, "Expected resolved cell public key PEM");
      const pubKeyPems = pubKeys.map((k) => k.pem);

      const robotVerify = verifyRobotMdSignature(fs.readFileSync(robotMdPath, "utf8"), pubKeyPems);
      assert.equal(robotVerify.valid, true, `JS ROBOT.md verify failed: ${robotVerify.reason}`);

      const envObj = JSON.parse(fs.readFileSync(envelopePath, "utf8"));
      const envVerify = verifyEnvelopeSignature(envObj, pubKeyPems);
      assert.equal(envVerify.valid, true, `JS envelope.json verify failed: ${envVerify.reason}`);

      const auditVerify = verifyAuditChain(auditPath);
      assert.equal(auditVerify.valid, true, `JS audit chain verify failed: ${auditVerify.reason}`);

      const jsStack = readOssStackStatus(tmpCellDefault);
      assert.equal(jsStack.core.bounded_embodiment.spec, "graft.envelope/0.2");
      assert.equal(jsStack.core.robot_md.spec, "ROBOT.md/1.1");
      for (const key of OPT_IN_KEYS) {
        assert.equal(jsStack.optIn[key].enabled, false, `JS readOssStackStatus optIn.${key}.enabled must be false`);
      }

      return `kid=${robotVerify.kid || "local"}, ${auditVerify.count} audit entry, all ${OPT_IN_KEYS.length} opt-in layers OFF`;
    });

    await check("parity", "Python robot-gate verify & verify-audit PASS on JS-scaffolded cell", () => {
      const verifyRes = runRobotGate(["verify", "--dir", tmpCellDefault, "--json"]);
      const parsed = JSON.parse(verifyRes.stdout);
      assert.equal(parsed.ok, true, `Python robot-gate verify failed: ${verifyRes.stdout}`);

      const auditRes = runRobotGate(["verify-audit", "--dir", tmpCellDefault]);
      assert.equal(auditRes.status, 0, "robot-gate verify-audit must succeed");

      return "Python verify ok=true, verify-audit PASS";
    });

    await check("parity", "Tampering root envelope.json (split-brain) fails closed in BOTH JS loadCellState and Python robot-gate verify", () => {
      fs.cpSync(tmpCellDefault, tmpCellTampered, { recursive: true });
      const envPath = path.join(tmpCellTampered, "envelope.json");
      const envObj = JSON.parse(fs.readFileSync(envPath, "utf8"));
      envObj.workspace.max_m[0] = Number(envObj.workspace.max_m[0]) + 1.5;
      fs.writeFileSync(envPath, `${JSON.stringify(envObj, null, 2)}\n`, "utf8");

      const pubKeyPems = resolveCellPublicKeys(tmpCellTampered).map((k) => k.pem);
      const jsVerify = verifyEnvelopeSignature(envObj, pubKeyPems);
      assert.equal(jsVerify.valid, false, "JS verifyEnvelopeSignature MUST fail closed on tampered envelope");

      const jsState = loadCellState(tmpCellTampered, tmpDataDir);
      assert.equal(jsState.charter.signed, false, "JS loadCellState MUST fail closed when root envelope.json is tampered");

      const pyVerify = runRobotGate(["verify", "--dir", tmpCellTampered, "--json"], { expectZero: false });
      assert.notEqual(pyVerify.status, 0, "Python robot-gate verify MUST fail closed when root envelope.json is tampered");

      return `JS charter.signed=false, Python exit=${pyVerify.status}`;
    });

    await check("parity", "Three-engine RFC 8785 JCS parity (JS <-> Python bounded-embodiment <-> Rust graft-verify canon)", () => {
      const envPath = path.join(tmpCellDefault, "envelope.json");
      const envObj = JSON.parse(fs.readFileSync(envPath, "utf8"));
      const { signature: _sig, ...unsignedPayload } = envObj;
      const unsignedPath = path.join(tmpRoot, "unsigned-envelope.json");
      fs.writeFileSync(unsignedPath, JSON.stringify(unsignedPayload, null, 2), "utf8");

      const jsCanon = canonicalizeJcs(unsignedPayload);
      const pyCanon = runPythonSnippet(
        `import json, pathlib; from robot_gate.bounded_bridge import canonical_json_bytes; ` +
          `obj = json.loads(pathlib.Path(${JSON.stringify(unsignedPath)}).read_text()); ` +
          `print(canonical_json_bytes(obj).decode("utf-8"), end="")`,
      );
      assert.equal(jsCanon, pyCanon, "JS and Python bounded-embodiment RFC 8785 JCS outputs differ!");

      let rustStatus = "binary skipped";
      if (fs.existsSync(RUST_VERIFY_BIN)) {
        const rustRes = spawnSync(RUST_VERIFY_BIN, ["canon", unsignedPath], {
          encoding: "utf8",
          timeout: 10000,
        });
        assert.equal(rustRes.status, 0, `graft-verify canon failed: ${rustRes.stderr}`);
        const rustCanon = rustRes.stdout.trimEnd();
        assert.equal(jsCanon, rustCanon, "JS and Rust graft-verify RFC 8785 JCS outputs differ!");
        rustStatus = "Rust graft-verify exact byte match";
      }

      return `${jsCanon.length} canonical bytes matched across JS, Python, and ${rustStatus}`;
    });

    await check("parity", "Python robot-gate stack --dir <tmp> --json runs offline with core active and all opt-in OFF", () => {
      const stackRes = runRobotGate(["stack", "--dir", tmpCellDefault, "--json"]);
      const data = JSON.parse(stackRes.stdout);

      assert.equal(data.offline_core_only_by_default, true);
      assert.equal(data.network_calls_made, 0);
      assert.equal(data.gate_yaml_present, true);
      assert.equal(data.core?.bounded_embodiment?.active, true);
      assert.equal(data.core?.bounded_embodiment?.spec, "graft.envelope/0.2");
      assert.equal(data.core?.robot_md_spec, "1.1");

      for (const key of OPT_IN_KEYS) {
        assert.equal(data.opt_in?.[key]?.enabled, false, `Expected robot-gate stack opt_in.${key}.enabled === false`);
      }
      assert.equal(data.opt_in?.rrf?.url, null);

      return `bounded-embodiment v${data.core.bounded_embodiment.version}, rust_kernel=${data.core.graft_core.rust_kernel_active}, 0 network calls`;
    });

    await check("parity", "Python robot-gate init --with-gateway --with-rcan --rrf-url flips opted-in integrations ON cleanly", () => {
      runRobotGate([
        "init",
        "--dir",
        tmpCellPyOptIn,
        "--preset",
        "so-arm101",
        "--with-gateway",
        "--with-rcan",
        "--rrf-url",
        "http://127.0.0.1:8090",
      ]);

      const pyStackRes = runRobotGate(["stack", "--dir", tmpCellPyOptIn, "--json"]);
      const pyStack = JSON.parse(pyStackRes.stdout);
      assert.equal(pyStack.opt_in.robot_md_gateway.enabled, true, "Expected robot_md_gateway enabled");
      assert.equal(pyStack.opt_in.rcan.enabled, true, "Expected rcan enabled");
      assert.equal(pyStack.opt_in.rrf.enabled, true, "Expected rrf enabled");
      assert.equal(pyStack.opt_in.rrf.url, "http://127.0.0.1:8090", "Expected rrf.url preserved");
      assert.equal(pyStack.opt_in.robot_md.enabled, false, "Expected robot_md to remain disabled");
      assert.equal(pyStack.opt_in.castor_hal.enabled, false, "Expected castor_hal to remain disabled");

      const jsStack = readOssStackStatus(tmpCellPyOptIn);
      assert.equal(jsStack.optIn.robot_md_gateway.enabled, true, "JS reader must agree robot_md_gateway=true");
      assert.equal(jsStack.optIn.rcan.enabled, true, "JS reader must agree rcan=true");
      assert.equal(jsStack.optIn.rrf.enabled, true, "JS reader must agree rrf=true");
      assert.equal(jsStack.optIn.rrf.url, "http://127.0.0.1:8090", "JS reader must agree rrf.url");
      assert.equal(jsStack.optIn.robot_md.enabled, false, "JS reader must agree robot_md=false");
      assert.equal(jsStack.optIn.castor_hal.enabled, false, "JS reader must agree castor_hal=false");

      const pyVerify = runRobotGate(["verify", "--dir", tmpCellPyOptIn, "--json"]);
      assert.equal(JSON.parse(pyVerify.stdout).ok, true, "Python verify must pass on opted-in cell");

      return "Python stack + JS readOssStackStatus 100% aligned on opt-in toggles";
    });

    await check("parity", "Opting in on an ALREADY-initialized cell via robot-gate init --with-gateway --rrf-url updates gate.yaml", () => {
      runRobotGate(["init", "--dir", tmpCellPyExisting, "--preset", "so-arm101", "--sign"]);
      const before = JSON.parse(runRobotGate(["stack", "--dir", tmpCellPyExisting, "--json"]).stdout);
      assert.equal(before.opt_in.robot_md_gateway.enabled, false);
      assert.equal(before.opt_in.rrf.enabled, false);

      runRobotGate([
        "init",
        "--dir",
        tmpCellPyExisting,
        "--with-gateway",
        "--rrf-url",
        "https://robotregistryfoundation.org",
      ]);

      const after = JSON.parse(runRobotGate(["stack", "--dir", tmpCellPyExisting, "--json"]).stdout);
      assert.equal(after.opt_in.robot_md_gateway.enabled, true, "Existing cell opt-in must enable robot_md_gateway");
      assert.equal(after.opt_in.rrf.enabled, true, "Existing cell opt-in must enable rrf");
      assert.equal(after.opt_in.rrf.url, "https://robotregistryfoundation.org");
      assert.equal(after.opt_in.rcan.enabled, false, "Non-requested opt-in must remain false");

      const pyVerify = JSON.parse(runRobotGate(["verify", "--dir", tmpCellPyExisting, "--json"]).stdout);
      assert.equal(pyVerify.ok, true, "Existing cell signature must stay valid after opt-in update");

      return "existing gate.yaml updated cleanly without breaking ROBOT.md signature";
    });

    await check("parity", "JS scaffoldRobotCell with explicit optIn flags matches Python robot-gate stack & verify", () => {
      const res = scaffoldRobotCell({
        workspaceDir: tmpCellJsOptIn,
        preset: "so-arm101",
        cellName: "js-optin-cell",
        optIn: {
          robotMdGateway: true,
          rcan: true,
          rrfUrl: "http://127.0.0.1:8090",
          castorHal: true,
        },
      });
      assert.equal(res.ok, true);

      const pyStack = JSON.parse(runRobotGate(["stack", "--dir", tmpCellJsOptIn, "--json"]).stdout);
      assert.equal(pyStack.opt_in.robot_md_gateway.enabled, true);
      assert.equal(pyStack.opt_in.rcan.enabled, true);
      assert.equal(pyStack.opt_in.rrf.enabled, true);
      assert.equal(pyStack.opt_in.rrf.url, "http://127.0.0.1:8090");
      assert.equal(pyStack.opt_in.castor_hal.enabled, true);
      assert.equal(pyStack.opt_in.robot_md.enabled, false);

      const pyVerify = JSON.parse(runRobotGate(["verify", "--dir", tmpCellJsOptIn, "--json"]).stdout);
      assert.equal(pyVerify.ok, true, "Python verify must pass on JS opt-in scaffolded cell");

      return "JS optIn -> gate.yaml -> Python stack & verify aligned";
    });

    /* ==================== 2. STRICT OPT-IN IN PLUGIN & PROVISIONING ==================== */
    console.log("\n2. Strict Opt-In Guarantee in Plugin & Provisioning (Live MCP)");

    mcp = new McpClient(tmpCellDefault, {
      GRAFT_WORKSPACE_DIR: tmpCellDefault,
      GRAFT_DATA_DIR: tmpDataDir,
    });

    await check("plugin", "MCP initialize, get_cell_status & app_get_state expose ossStack with core active and all optIn OFF", async () => {
      const initRes = await mcp.request("initialize", {
        protocolVersion: "2025-03-26",
        capabilities: {},
        clientInfo: { name: "validate-oss-parity", version: "1.0.0" },
      });
      assert(initRes.serverInfo?.name, "Expected MCP serverInfo");
      mcp.notify("notifications/initialized", {});

      const statusPayload = await mcp.callTool("get_cell_status", {});
      const appStatePayload = await mcp.callTool("app_get_state", {});

      for (const [label, payload] of [
        ["get_cell_status", statusPayload],
        ["app_get_state", appStatePayload],
      ]) {
        const oss = payload?.ossStack;
        assert(oss && typeof oss === "object", `${label} missing ossStack`);
        assert.equal(oss.core?.bounded_embodiment?.spec, "graft.envelope/0.2", `${label} missing bounded_embodiment spec`);
        assert.equal(oss.core?.bounded_embodiment?.active, true, `${label} bounded_embodiment must be active`);
        assert.equal(oss.core?.robot_md?.spec, "ROBOT.md/1.1", `${label} missing robot_md spec`);
        for (const key of OPT_IN_KEYS) {
          assert.equal(
            oss.optIn?.[key]?.enabled,
            false,
            `${label} ossStack.optIn.${key}.enabled must be false on default cell`,
          );
        }
      }

      return `get_cell_status & app_get_state both return core active + ${OPT_IN_KEYS.length} optIn OFF`;
    });

    await check("plugin", "app_probe_hardware({ includeNetwork: true }) default bootstrapCmd never forces opt-in packages", async () => {
      const probePayload = await mcp.callTool("app_probe_hardware", { includeNetwork: true }, 25000);
      assert(probePayload && typeof probePayload === "object", "Expected probe payload");

      const networkHosts = Array.isArray(probePayload.networkHosts)
        ? probePayload.networkHosts
        : Array.isArray(probePayload.hardware?.networkHosts)
          ? probePayload.hardware.networkHosts
          : [];

      const forbiddenInDefaultBootstrap = [
        "robot-md-gateway",
        "robot-md",
        "robot-gate[gateway]",
        "robot-gate[robot-md]",
        "robot-gate[rcan]",
        "robot-gate[hal]",
        "robot-gate[memory]",
        "robot-gate[vlm]",
        "robot-gate[stack]",
        "castor-hal",
        "--with-gateway",
        "--with-robot-md",
        "--with-rcan",
        "--with-hal",
        "--with-cell-memory",
        "--with-local-vlm",
        "--with-micro-head",
      ];

      for (const host of networkHosts) {
        const cmd = String(host?.bootstrapCmd || "");
        for (const token of forbiddenInDefaultBootstrap) {
          assert(
            !cmd.includes(token),
            `Host '${host?.alias || host?.host || "unknown"}' default bootstrapCmd forced opt-in token '${token}': ${cmd}`,
          );
        }
        const tunnel = String(host?.tunnelCmd || "");
        assert(
          !tunnel.includes("8080"),
          `Host '${host?.alias || host?.host || "unknown"}' default tunnelCmd forced opt-in :8080 port: ${tunnel}`,
        );
        if (Array.isArray(host?.missingCore)) {
          for (const item of host.missingCore) {
            const s = String(item);
            assert(!/robot-md-gateway|castor-hal|\brcan\b/i.test(s), `Opt-in package leaked into missingCore: ${s}`);
          }
        }
      }

      const oss = probePayload.ossStack;
      assert(oss?.core?.bounded_embodiment?.active === true, "app_probe_hardware must include ossStack.core");
      for (const key of OPT_IN_KEYS) {
        assert.equal(oss.optIn?.[key]?.enabled, false, `app_probe_hardware ossStack.optIn.${key}.enabled must be false`);
      }

      return `checked ${networkHosts.length} discovered network host(s); 0 forced opt-in packages or :8080 tunnels`;
    });

    await check("plugin", "live-bridge.mjs passive :8080 gateway probe stays strictly opt-in and non-blocking", async () => {
      const bridge = createLiveBridge({
        cellUrl: "http://127.0.0.1:1",
        gatewayUrl: "http://127.0.0.1:1",
        healthTimeoutMs: 250,
      });
      const probeRes = await bridge.probe();
      assert.equal(probeRes.gatewayReachable, false);
      assert.equal(probeRes.gatewayOptIn, true, "probe() must tag gatewayOptIn: true");
      assert.equal(probeRes.gatewayPassive, true, "probe() must tag gatewayPassive: true");
      assert.equal(probeRes.gatewayStatus, "opt_in_offline", "probe() must report opt_in_offline when absent");
      return `gatewayReachable=false, gatewayOptIn=true, gatewayStatus=${probeRes.gatewayStatus}`;
    });

    /* ==================== 3. CHARTER & COPY HYGIENE ==================== */
    console.log("\n3. CHARTER & Copy Hygiene (Both Repositories)");

    await check("hygiene", "Zero em-dashes (U+2014) and zero forbidden hype claims across all new files, diff lines, and OSS docs/UI/site files", () => {
      const repos = [REPO_ROOT];
      if (fs.existsSync(SITE_REPO_ROOT)) repos.push(SITE_REPO_ROOT);

      const testFileRe = /(?:^|\/)(?:tests\/|scripts\/validate-)/;
      let scannedDiffLines = 0;
      let scannedFullFiles = 0;

      // 1. Scan all added/modified lines in git diff across both repos
      for (const repoDir of repos) {
        const diffRes = spawnSync("git", ["-C", repoDir, "diff", "-U0"], {
          encoding: "utf8",
          maxBuffer: 20 * 1024 * 1024,
          timeout: 10000,
        });
        assert.equal(diffRes.status, 0, `git diff failed in ${repoDir}`);
        let curFile = null;
        for (const line of diffRes.stdout.split(/\r?\n/)) {
          if (line.startsWith("+++ b/")) {
            curFile = line.slice(6);
            continue;
          }
          if (!line.startsWith("+") || line.startsWith("+++") || !curFile) continue;
          const content = line.slice(1);
          scannedDiffLines++;
          scanTextForHygiene(`${path.basename(repoDir)}/${curFile} (diff)`, content, {
            checkForbiddenTerms: !testFileRe.test(curFile),
          });
        }

        // 2. Scan all untracked/new files in full
        const newRes = spawnSync("git", ["-C", repoDir, "ls-files", "--others", "--exclude-standard"], {
          encoding: "utf8",
          timeout: 5000,
        });
        for (const rel of newRes.stdout.split(/\r?\n/).filter(Boolean)) {
          const abs = path.join(repoDir, rel);
          if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
          const text = fs.readFileSync(abs, "utf8");
          scannedFullFiles++;
          scanTextForHygiene(`${path.basename(repoDir)}/${rel}`, text, {
            checkForbiddenTerms: !testFileRe.test(rel),
          });
        }
      }

      // 3. Always full-file scan key OSS docs, UI, skills, commands, rules, iOS, Python stack, and site files
      const mandatoryFullFiles = [
        path.join(PLUGIN_ROOT, "docs/OPEN_SOURCE_STACK.md"),
        path.join(PLUGIN_ROOT, "docs/CLAUDE_DESKTOP.md"),
        path.join(PLUGIN_ROOT, "README.md"),
        path.join(PLUGIN_ROOT, "CLAUDE.md"),
        path.join(PLUGIN_ROOT, "GEMINI.md"),
        path.join(PLUGIN_ROOT, "rules/AGENTS.md"),
        path.join(PLUGIN_ROOT, "rules/robot-manifest-guard.md"),
        path.join(PLUGIN_ROOT, "agents/cell-auditor.md"),
        path.join(PLUGIN_ROOT, "ui/workbench.html"),
        path.join(PLUGIN_ROOT, "ui/motion-approval.html"),
        path.join(PLUGIN_ROOT, "ui/cell-scaffolder.html"),
        path.join(REPO_ROOT, "robot-gate/src/robot_gate/oss_stack.py"),
        path.join(SITE_REPO_ROOT, "site/public/connect/index.html"),
        path.join(SITE_REPO_ROOT, "site/public/verify/index.html"),
        path.join(SITE_REPO_ROOT, "site/public/compliance/eu-verifiers.js"),
      ];
      for (const dirRel of ["skills", "commands", "ios/GraftEyeKit/Sources/GraftEyeKit", "ios/GraftEye/Sources"]) {
        const dirAbs = path.join(PLUGIN_ROOT, dirRel);
        if (!fs.existsSync(dirAbs)) continue;
        const walk = (d) => {
          for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
            const p = path.join(d, ent.name);
            if (ent.isDirectory()) walk(p);
            else if (/\.(md|swift|yml)$/i.test(ent.name)) mandatoryFullFiles.push(p);
          }
        };
        walk(dirAbs);
      }
      for (const abs of mandatoryFullFiles) {
        if (!fs.existsSync(abs)) continue;
        scannedFullFiles++;
        scanTextForHygiene(path.basename(abs), fs.readFileSync(abs, "utf8"), {
          checkForbiddenTerms: true,
        });
      }

      return `scanned ${scannedDiffLines} added diff lines + ${scannedFullFiles} full files across both repos (0 violations)`;
    });
  } finally {
    if (mcp) await mcp.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }

  /* ==================== SUMMARY ==================== */
  const passed = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n=== Summary: ${passed}/${results.length} PASSED, ${failed} FAILED ===`);
  if (failed > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`\n[FATAL] ${err?.stack || err}`);
  process.exit(1);
});
