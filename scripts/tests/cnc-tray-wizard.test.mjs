import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  CNC_TENDING_TEMPLATES,
  buildCncTendingKeepOuts,
  loadCellState,
  scaffoldCell,
} from "../cell-scaffolder.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MCP_PATH = path.resolve(__dirname, "..", "workbench-mcp.mjs");

function makeTmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function startMcpClient(workspaceDir) {
  const child = spawn(process.execPath, [MCP_PATH], {
    env: { ...process.env, GRAFT_WORKSPACE_DIR: workspaceDir, GRAFT_DATA_DIR: path.join(workspaceDir, ".state") },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let buf = "";
  let nextId = 1;
  const pending = new Map();
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message || JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    }
  });
  const request = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  return {
    async init() {
      await request("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1.0" } });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    },
    callTool(name, args) {
      return request("tools/call", { name, arguments: args });
    },
    close() {
      child.kill("SIGTERM");
    },
  };
}

test("CNC tending keep-out template tightens signed ROBOT.md & envelope.json in L0_OBSERVE without widening bounds", () => {
  const baseDir = makeTmpDir("graft-cnc-base-");
  const cncDir = makeTmpDir("graft-cnc-tpl-");
  try {
    const baseRes = scaffoldCell({ workspaceDir: baseDir, preset: "doosan-m1013", cellName: "base-doosan" });
    const cncRes = scaffoldCell({
      workspaceDir: cncDir,
      preset: "doosan-m1013",
      cellName: "haas-doosan",
      cncTendingTemplate: "cnc-haas-vf2",
    });

    assert.equal(cncRes.cncTendingTemplate, "cnc-haas-vf2");
    assert.ok(cncRes.keepOutIds.includes("cnc_enclosure_wall"));
    assert.ok(cncRes.keepOutIds.includes("cnc_door_frame_header"));
    assert.ok(cncRes.keepOutIds.includes("fixture_tray_deck"));

    const baseState = loadCellState(baseDir, path.join(baseDir, ".state"));
    const cncState = loadCellState(cncDir, path.join(cncDir, ".state"));

    assert.equal(cncState.trust.level, "L0_OBSERVE");
    assert.equal(cncState.charter.signed, true);
    assert.equal(cncState.charter.signatureProfile, "pqc-hybrid-v1");
    assert.deepEqual(cncState.envelope.workspace, baseState.envelope.workspace, "CNC template must never widen workspace bounds");
    assert.ok(cncState.envelope.keepOuts.length >= baseState.envelope.keepOuts.length + 3);

    assert.throws(() => buildCncTendingKeepOuts("nonexistent-mill"), /Unknown cncTendingTemplate/);
    assert.ok(Object.keys(CNC_TENDING_TEMPLATES).includes("cnc-tormach-1100mx"));
  } finally {
    fs.rmSync(baseDir, { recursive: true, force: true });
    fs.rmSync(cncDir, { recursive: true, force: true });
  }
});

test("MCP workbench-mcp: scaffold_robot_cell(cncTendingTemplate) + annotate_scene(trayGrid) + propose_motion(target_mark)", async () => {
  const ws = makeTmpDir("graft-tray-mcp-");
  const client = startMcpClient(ws);
  try {
    await client.init();

    const sc = await client.callTool("scaffold_robot_cell", {
      preset: "doosan-m1013",
      cellName: "kuph-cnc-01",
      cncTendingTemplate: "cnc-haas-vf2",
      writeNow: true,
      workspaceDir: ws,
    });
    assert.equal(Boolean(sc.isError), false, "scaffold_robot_cell must succeed");
    assert.equal(sc.structuredContent.trust.level, "L0_OBSERVE");
    assert.ok(sc.structuredContent.envelope.keepOuts.some((k) => k.id === "cnc_enclosure_wall"));

    // Map a 3x3 billet fixture tray using 4 perspective corners (single call!)
    const gridRes = await client.callTool("annotate_scene", {
      trayGrid: {
        rows: 3,
        cols: 3,
        origin: [0.52, 0.56],
        colEnd: [0.84, 0.58],
        rowEnd: [0.48, 0.80],
        diagEnd: [0.86, 0.84],
        prefix: "billet",
        role: "object",
        slotW: 0.06,
        slotH: 0.06,
        note: "6061 aluminum stock",
      },
      workspaceDir: ws,
    });
    assert.equal(Boolean(gridRes.isError), false, "trayGrid annotate_scene must succeed");
    assert.equal(gridRes.structuredContent.createdCount, 9);
    assert.equal(gridRes.structuredContent.count, 9);
    const labels = gridRes.structuredContent.marks.map((m) => m.label);
    assert.deepEqual(labels, [
      "billet_r1_c1", "billet_r1_c2", "billet_r1_c3",
      "billet_r2_c1", "billet_r2_c2", "billet_r2_c3",
      "billet_r3_c1", "billet_r3_c2", "billet_r3_c3",
    ]);

    // Verify bilinear center slot position (r2_c2 should average all 4 corners -> [0.675, 0.695], box x = cx - 0.03, y = cy - 0.03)
    const centerMark = gridRes.structuredContent.marks.find((m) => m.label === "billet_r2_c2");
    assert.equal(centerMark.kind, "box");
    assert.ok(Math.abs(centerMark.x - (0.675 - 0.03)) < 0.002);
    assert.ok(Math.abs(centerMark.y - (0.695 - 0.03)) < 0.002);

    // Idempotent re-run updates existing 9 marks without duplicating
    const rerun = await client.callTool("annotate_scene", {
      trayGrid: {
        rows: 3,
        cols: 3,
        origin: [0.52, 0.56],
        colEnd: [0.84, 0.58],
        rowEnd: [0.48, 0.80],
        diagEnd: [0.86, 0.84],
        prefix: "billet",
      },
      workspaceDir: ws,
    });
    assert.equal(Boolean(rerun.isError), false);
    assert.equal(rerun.structuredContent.count, 9, "re-running trayGrid must update in place without doubling marks");

    // Out-of-bounds corner fails closed
    const bad = await client.callTool("annotate_scene", {
      trayGrid: { rows: 3, cols: 3, origin: [0.8, 0.8], colEnd: [1.2, 0.8], rowEnd: [0.8, 0.9] },
      workspaceDir: ws,
    });
    assert.equal(bad.isError, true, "out-of-bounds trayGrid must fail closed");

    // Zero-IK pre-flight preview targeting generated tray slot works in L0_OBSERVE without energizing motors
    const prop = await client.callTool("propose_motion", {
      target_mark: "billet_r2_c2",
      action: "hover",
      workspaceDir: ws,
    });
    assert.equal(Boolean(prop.isError), false, "propose_motion on generated tray slot must succeed");
    assert.ok(prop.structuredContent.proposal?.planHash, "propose_motion must return deterministic planHash");
  } finally {
    client.close();
    fs.rmSync(ws, { recursive: true, force: true });
  }
});
