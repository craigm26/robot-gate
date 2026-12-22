// A stand-in gate for the Workbench tests, and the Workbench server itself as a child process.
//
// The stand-in answers with replies a real gate gave (fixtures/gate-replies.json, and the shared
// robot-gate/tests/fixtures/glance/vectors.json). It listens on a free port on this machine only.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), "utf8"));
const REPLIES = readJson("scripts/tests/fixtures/gate-replies.json").replies;
const VECTORS = readJson("robot-gate/tests/fixtures/glance/vectors.json").vectors;

/** One recorded reply: `{status, body}`, a fresh copy. */
export function recorded(name) {
  assert.ok(REPLIES[name], `no recorded reply '${name}'`);
  return structuredClone(REPLIES[name]);
}
/** One recorded `GET /v1/ready` reply from the shared glance vectors. */
export function readyVector(name) {
  const v = VECTORS.find((x) => x.name === name);
  assert.ok(v, `no recorded ready state '${name}'`);
  return { status: 200, body: structuredClone(v.ready) };
}

/** Put a cell that `robot-gate init --preset so-arm101` made and signed into `ws` (no private key). */
export function putGateMadeCell(ws) {
  fs.cpSync(path.join(ROOT, "scripts/tests/fixtures/gate-made-cell"), ws, { recursive: true });
  fs.renameSync(path.join(ws, "dot-robot-gate"), path.join(ws, ".robot-gate"));
}

/** `gate.on["GET /v1/ready"]` is a reply, a function that makes one, or "hang" (never answers). */
export async function startGate(on = {}, { port = 0 } = {}) {
  const gate = { on, seen: [], sockets: new Set() };
  gate.server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://gate");
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8");
      const body = text ? JSON.parse(text) : null;
      const key = `${req.method} ${url.pathname}`;
      gate.seen.push({ key, body, query: url.search });
      let reply = gate.on[key];
      if (typeof reply === "function") reply = reply(body, url);
      if (reply === "hang") return;
      reply ??= { status: 404, body: { detail: "Not Found" } };
      res.writeHead(reply.status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(reply.body));
    });
  });
  gate.server.on("connection", (s) => { gate.sockets.add(s); s.on("close", () => gate.sockets.delete(s)); });
  await new Promise((r) => gate.server.listen(port, "127.0.0.1", r));
  gate.port = gate.server.address().port;
  gate.sent = (key) => gate.seen.filter((r) => r.key === key);
  gate.stop = async () => {
    const closed = new Promise((r) => gate.server.close(r));
    for (const s of gate.sockets) s.destroy();
    await closed;
  };
  return gate;
}

/** The replies of a gate that serves `workspace` and stands in the state `ready`. */
export function serving(workspace, ready, extra = {}) {
  const health = recorded("health_l1_armed");
  health.body.workspace = workspace;
  return {
    "GET /v1/health": health,
    "GET /v1/ready": ready,
    "GET /v1/bob/status": recorded("bob_status_l1_armed"),
    "GET /v1/audit/receipts": { status: 200, body: { receipts: [] } },
    ...extra,
  };
}

export class Workbench {
  static async start({ port, dir = null }) {
    const w = new Workbench();
    w.root = dir || fs.mkdtempSync(path.join(os.tmpdir(), "rg-workbench-"));
    w.ws = path.join(w.root, "ws");
    for (const d of ["data", "home", "tmp", "ws"]) fs.mkdirSync(path.join(w.root, d), { recursive: true });
    const env = {
      PATH: process.env.PATH, HOME: path.join(w.root, "home"), TMPDIR: path.join(w.root, "tmp"),
      GRAFT_DATA_DIR: path.join(w.root, "data"), GRAFT_WORKSPACE_DIR: w.ws, GRAFT_CELL_URL: `http://127.0.0.1:${port}`,
      GRAFT_GATEWAY_URL: "http://127.0.0.1:9", GRAFT_DEPTH_URL: "http://127.0.0.1:9", GRAFT_LIDAR_URL: "http://127.0.0.1:9",
    };
    w.nextId = 1;
    w.pending = new Map();
    w.stderr = "";
    w.proc = spawn(process.execPath, [path.join(ROOT, "scripts/workbench-mcp.mjs")], { cwd: w.ws, env, stdio: ["pipe", "pipe", "pipe"] });
    w.proc.stderr.on("data", (c) => { w.stderr += c; });
    readline.createInterface({ input: w.proc.stdout }).on("line", (line) => {
      const msg = JSON.parse(line);
      const p = w.pending.get(msg.id);
      if (!p) return;
      w.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message)); else p.resolve(msg.result);
    });
    await w.request("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    return w;
  }

  request(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.nextId++;
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`timeout ${method}: ${this.stderr}`)); }, 20000);
      this.pending.set(id, { resolve, reject, timer });
      this.proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }

  /** One tool call on the workspace: `{text, isError, ...structuredContent}` and the raw reply. */
  async call(name, args = {}) {
    const raw = await this.request("tools/call", { name, arguments: { workspaceDir: this.ws, ...args } });
    return { raw, isError: Boolean(raw.isError), text: raw.content?.[0]?.text || "", sc: raw.structuredContent };
  }

  stop() {
    this.proc.kill();
    fs.rmSync(this.root, { recursive: true, force: true });
  }
}

/** A gate-made cell with its motors on (L1), the Workbench on it, and both stopped after `body`. */
export async function withArmedCell(body, extra = {}) {
  const gate = await startGate();
  const w = await Workbench.start({ port: gate.port });
  try {
    putGateMadeCell(w.ws);
    gate.on = serving(w.ws, recorded("ready_l1_armed"), {
      "GET /v1/pending": recorded("pending_moved"),
      "GET /v1/servos/read": { status: 503, body: { detail: "no bus" } },
      ...extra,
    });
    await body(w, gate);
  } finally {
    w.stop();
    await gate.stop();
  }
}

/** The gate's card reply, with its 30 seconds counted from now. */
export function cardOut(gate, name = "dry_run_card", leftMs = 30_000) {
  const r = recorded(name);
  r.body.expires_at_ms = Date.now() + leftMs;
  r.body.pending_auth.expires_at_ms = r.body.expires_at_ms;
  gate.on["POST /v1/plan/dry-run"] = r;
  const pending = recorded("pending_card_waiting");
  pending.body.pending.pending_auth.message_id = r.body.pending_auth.message_id;
  gate.on["GET /v1/pending"] = pending;
  return r.body;
}
