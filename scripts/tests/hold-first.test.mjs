// A HOLD goes to the gate before the Workbench writes its own record of it. Until 0.6.6 a record
// that could not be written (a full disk, a folder of another account) stopped the HOLD.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import { scaffoldCell } from "../cell-scaffolder.mjs";

const SERVER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../workbench-mcp.mjs");

test("HOLD reaches the gate when the cell's record cannot be written", { skip: process.getuid?.() === 0 }, async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "graft-hold-first-"));
  const ws = path.join(root, "cell");
  fs.mkdirSync(ws);
  scaffoldCell({ workspaceDir: ws, preset: "so-arm101", cellName: "hold-first", organization: "Test" });
  const audit = path.join(ws, ".robot-gate", "audit_log.jsonl");
  fs.chmodSync(audit, 0o000);

  const seen = [];
  const gate = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    const ok = { ok: true, status: "ok", mode: "sim", workspace: ws, cell_dir: ws, embodiment: "so-arm101", held: seen.includes("POST /v1/hold") };
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(ok));
  });
  await new Promise((r) => gate.listen(0, "127.0.0.1", r));
  const off = "http://127.0.0.1:9";
  const proc = spawn(process.execPath, [SERVER], {
    env: { ...process.env, HOME: root, GRAFT_DATA_DIR: path.join(root, "data"), CLAUDE_PLUGIN_DATA: path.join(root, "data"),
      GRAFT_CELL_URL: `http://127.0.0.1:${gate.address().port}`, GRAFT_GATEWAY_URL: off, GRAFT_LIDAR_URL: off },
    stdio: ["pipe", "pipe", "ignore"],
  });
  try {
    const reply = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`no reply; the gate saw ${seen}`)), 30000);
      readline.createInterface({ input: proc.stdout }).on("line", (line) => {
        const msg = JSON.parse(line);
        if (msg.id === 2) { clearTimeout(timer); resolve(msg); }
      });
    });
    const send = (m) => proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", ...m })}\n`);
    send({ id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } } });
    send({ id: 2, method: "tools/call", params: { name: "software_hold", arguments: { workspaceDir: ws, reason: "person said stop" } } });
    const msg = await reply;
    assert.ok(seen.includes("POST /v1/hold"), `the gate saw: ${seen}`);
    assert.equal(msg.error, undefined, JSON.stringify(msg.error));
    assert.equal(msg.result.structuredContent.holdAction.bridgeForwarded, true);
  } finally {
    proc.kill();
    gate.closeAllConnections();
    await new Promise((r) => gate.close(r));
    fs.chmodSync(audit, 0o600);
    fs.rmSync(root, { recursive: true, force: true });
  }
});
