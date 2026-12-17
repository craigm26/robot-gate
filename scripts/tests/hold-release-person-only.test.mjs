// Agents engage a HOLD; people release it. No Workbench MCP tool (model or app-only)
// releases a HOLD, and the live bridge never reads the clear token (file or environment).
// Runs against an in-process mock gate on an ephemeral loopback port, with a temporary
// HOME, XDG_RUNTIME_DIR and TMPDIR holding a made-up clear token file; nothing talks to a
// real gate and no real token file is read.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import { createLiveBridge } from "../live-bridge.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const MADE_UP_TOKEN = "made-up-clear-token-for-test-7Hq2";

function mockGate() {
  const g = { seen: [], holdLatched: false, receipts: [] };
  g.server = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      const urlPath = (req.url || "").split("?")[0];
      g.seen.push({ method: req.method, url: req.url, path: urlPath, headers: req.headers, body });
      const send = (code, obj) => { res.writeHead(code, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
      if (urlPath === "/v1/health") return send(200, { ok: true, version: "test", mode: "sim" });
      if (urlPath === "/v1/ready") return send(200, { hold_latched: g.holdLatched });
      if (urlPath === "/v1/audit/receipts") return send(200, { receipts: g.receipts });
      if (urlPath === "/v1/hold") { g.holdLatched = true; return send(200, { hold_latched: true }); }
      if (urlPath === "/v1/release" || urlPath === "/v1/estop/clear") { g.holdLatched = false; return send(200, { ok: true }); }
      return send(404, { detail: "not here" });
    });
  });
  return new Promise((resolve) => g.server.listen(0, "127.0.0.1", () => { g.port = g.server.address().port; resolve(g); }));
}

function sawToken(g) {
  return g.seen.some((r) => JSON.stringify(r.headers).includes(MADE_UP_TOKEN) || r.body.includes(MADE_UP_TOKEN) || "x-graft-clear-token" in r.headers);
}

function tempEnv() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rg-hold-person-"));
  const xdg = path.join(dir, "xdg");
  const tmp = path.join(dir, "tmp");
  const ws = path.join(dir, "ws");
  for (const d of [xdg, tmp, ws, path.join(dir, "data"), path.join(dir, "home")]) fs.mkdirSync(d, { recursive: true });
  // Made-up token files where the old bridge looked: it must never read or send them.
  fs.writeFileSync(path.join(xdg, "graft-clear.token"), MADE_UP_TOKEN, { mode: 0o600 });
  const uid = typeof process.getuid === "function" ? process.getuid() : process.pid;
  fs.writeFileSync(path.join(tmp, `graft-clear-${uid}.token`), MADE_UP_TOKEN, { mode: 0o600 });
  return { dir, xdg, tmp, ws };
}

class Mcp {
  constructor(env, cwd) {
    this.nextId = 1;
    this.pending = new Map();
    this.stderr = "";
    this.proc = spawn(process.execPath, [path.join(ROOT, "scripts/workbench-mcp.mjs")], { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (c) => { this.stderr += c; });
    readline.createInterface({ input: this.proc.stdout }).on("line", (line) => {
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message)); else p.resolve(msg.result);
    });
  }
  request(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`timeout ${method}: ${this.stderr}`)); }, 15000);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }
  call(name, args) { return this.request("tools/call", { name, arguments: args }); }
  close() { this.proc.kill(); }
}

async function startMcp(g, t) {
  const env = {
    PATH: process.env.PATH,
    HOME: path.join(t.dir, "home"),
    XDG_RUNTIME_DIR: t.xdg,
    TMPDIR: t.tmp,
    GRAFT_DATA_DIR: path.join(t.dir, "data"),
    GRAFT_WORKSPACE_DIR: t.ws,
    GRAFT_CELL_URL: `http://127.0.0.1:${g.port}`,
    GRAFT_GATEWAY_URL: "http://127.0.0.1:9",
    GRAFT_DEPTH_URL: "http://127.0.0.1:9",
    GRAFT_LIDAR_URL: "http://127.0.0.1:9",
  };
  const mcp = new Mcp(env, t.ws);
  await mcp.request("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "hold-test", version: "1" } });
  return mcp;
}

test("live-bridge.mjs has no release call and no clear-token reader", () => {
  const src = fs.readFileSync(path.join(ROOT, "scripts/live-bridge.mjs"), "utf8");
  for (const needle of ["graft-clear", "GRAFT_CLEAR_TOKEN", "GRAFT_API_TOKEN", "readFileSync", "/v1/release", "/v1/estop/clear", "X-Graft-Clear-Token\":"]) {
    assert.equal(src.includes(needle), false, `live-bridge.mjs must not contain ${needle}`);
  }
  const bridge = createLiveBridge({ cellUrl: "http://127.0.0.1:9" });
  assert.equal("releaseHold" in bridge, false);
  assert.equal(typeof bridge.engageHold, "function");
});

test("readHoldStatus reads with GET only and sends no clear token", async () => {
  const g = await mockGate();
  const saved = { x: process.env.XDG_RUNTIME_DIR, c: process.env.GRAFT_CLEAR_TOKEN };
  const t = tempEnv();
  process.env.XDG_RUNTIME_DIR = t.xdg;
  process.env.GRAFT_CLEAR_TOKEN = MADE_UP_TOKEN;
  try {
    const bridge = createLiveBridge({ cellUrl: `http://127.0.0.1:${g.port}` });
    g.receipts = [{ ts: "2026-12-17T10:00:05Z", event: "harness.estop_clear", decision: "ALLOW" }];
    const st = await bridge.readHoldStatus();
    assert.equal(st.ok, true);
    assert.equal(st.holdLatched, false);
    assert.equal(st.lastReleaseAt, "2026-12-17T10:00:05Z");
    assert.ok(g.seen.every((r) => r.method === "GET"));
    assert.equal(sawToken(g), false);
  } finally {
    if (saved.x === undefined) delete process.env.XDG_RUNTIME_DIR; else process.env.XDG_RUNTIME_DIR = saved.x;
    if (saved.c === undefined) delete process.env.GRAFT_CLEAR_TOKEN; else process.env.GRAFT_CLEAR_TOKEN = saved.c;
    g.server.close();
    fs.rmSync(t.dir, { recursive: true, force: true });
  }
});

test("Workbench: HOLD engages; no tool releases it; the Workbench follows only a person's release", async () => {
  const g = await mockGate();
  const t = tempEnv();
  const mcp = await startMcp(g, t);
  try {
    // No tool the model sees can release a HOLD; the app-only follow tool takes no confirmations.
    const listed = await mcp.request("tools/list", {});
    for (const tool of listed.tools) {
      const vis = tool._meta?.ui?.visibility || ["model", "app"];
      if (vis.includes("model")) assert.doesNotMatch(tool.name, /release|clear_software_hold/);
    }
    const follow = listed.tools.find((x) => x.name === "app_clear_software_hold");
    assert.deepEqual(Object.keys(follow.inputSchema.properties), ["workspaceDir"]);

    // Engage: always allowed, forwarded to the gate at once.
    const held = await mcp.call("software_hold", { workspaceDir: t.ws, reason: "test hold" });
    assert.equal(held.isError, undefined);
    assert.equal(held.structuredContent.holdAction.softwareHold, true);
    assert.ok(g.seen.some((r) => r.method === "POST" && r.path === "/v1/hold"));
    assert.equal(g.holdLatched, true);

    // An agent setting the old confirmation flags is refused, and nothing is released.
    const tried = await mcp.call("app_clear_software_hold", { workspaceDir: t.ws, humanConfirmed: true, estopVerified: true });
    assert.equal(tried.isError, true);
    assert.match(tried.content[0].text, /AI agent cannot release a HOLD/);
    assert.match(tried.content[0].text, /robot-gate hold release --dir/);
    assert.match(tried.content[0].text, /Cell Console/);
    assert.equal(tried.structuredContent.holdAction.error, "HOLD_RELEASE_PERSON_ONLY");
    assert.equal(g.holdLatched, true);

    // The gate shows no HOLD, but no release after this latch: the HOLD goes back on the gate.
    g.holdLatched = false;
    g.receipts = [{ ts: "2001-01-01T00:00:00Z", event: "harness.estop_clear", decision: "ALLOW" }];
    const stale = await mcp.call("app_clear_software_hold", { workspaceDir: t.ws });
    assert.equal(stale.isError, true);
    assert.equal(stale.structuredContent.holdAction.gateHoldForwarded, true);
    assert.equal(g.holdLatched, true);

    // A person released it at the robot (the gate recorded it after the latch): the Workbench follows.
    g.holdLatched = false;
    g.receipts = [{ ts: new Date(Date.now() + 5000).toISOString().replace(/\.\d{3}Z$/, "Z"), event: "harness.estop_clear", decision: "ALLOW" }];
    const followed = await mcp.call("app_clear_software_hold", { workspaceDir: t.ws });
    assert.equal(followed.isError, undefined, followed.content?.[0]?.text);
    assert.equal(followed.structuredContent.holdAction.followedGateRelease, true);
    assert.equal(followed.structuredContent.estop.softwareHold, false);

    // Never a release request, never the clear token.
    assert.equal(g.seen.some((r) => r.path === "/v1/release" || r.path === "/v1/estop/clear"), false);
    assert.equal(sawToken(g), false);
  } finally {
    mcp.close();
    g.server.close();
    fs.rmSync(t.dir, { recursive: true, force: true });
  }
});

test("Workbench: with no gate serving the cell the HOLD stays and the refusal names the person paths", async () => {
  const g = await mockGate();
  const t = tempEnv();
  const port = g.port;
  const mcp = await startMcp(g, t);
  try {
    await mcp.call("software_hold", { workspaceDir: t.ws, reason: "test hold" });
    await new Promise((r) => g.server.close(r));
    const tried = await mcp.call("app_clear_software_hold", { workspaceDir: t.ws, humanConfirmed: true, estopVerified: true });
    assert.equal(tried.isError, true);
    assert.match(tried.content[0].text, /robot-gate hold release --dir/);
    const st = await mcp.call("get_cell_status", { workspaceDir: t.ws });
    assert.equal(Boolean(st.structuredContent.estop?.softwareHold), true, `port ${port}`);
  } finally {
    mcp.close();
    fs.rmSync(t.dir, { recursive: true, force: true });
  }
});
