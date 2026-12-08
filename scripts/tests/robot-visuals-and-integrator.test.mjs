import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import { PRESET_LIST } from "../geometry-kernel.mjs";
import {
  clearVisualCache,
  getAllRobotStageVisuals,
  getAllRobotThumbnails,
  getRobotVisual,
} from "../robot-visuals.mjs";
import {
  BUILTIN_TRAY_RECIPES,
  buildIntegratorSummary,
  deleteCatalogEntity,
  getTrayRecipe,
  upsertCatalogCell,
  upsertClient,
  upsertFactory,
  upsertLine,
  upsertTrayRecipe,
} from "../integrator-catalog.mjs";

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

test("All 28 robot presets + 2 process props ship local transparent WebP visuals under tight MCP size budget", () => {
  clearVisualCache();
  const presetIds = PRESET_LIST.map((p) => p.id);
  const thumbs = getAllRobotThumbnails(presetIds);
  const stages = getAllRobotStageVisuals(presetIds);

  assert.equal(presetIds.length, 28, "expected 28 robot presets");
  for (const id of [...presetIds, "graft-eye-iphone", "iso13850-estop"]) {
    assert.ok(thumbs[id]?.startsWith("data:image/webp;base64,"), `missing thumb WebP for ${id}`);
    assert.ok(stages[id]?.startsWith("data:image/webp;base64,"), `missing stage WebP for ${id}`);
  }

  const totalThumbBytes = Object.values(thumbs).reduce((a, s) => a + s.length, 0);
  const totalStageBytes = Object.values(stages).reduce((a, s) => a + s.length, 0);
  assert.ok(totalThumbBytes < 200_000, `all 30 thumb data URIs must stay lightweight (got ${totalThumbBytes})`);
  assert.ok(totalStageBytes < 650_000, `all 30 stage data URIs must stay lightweight (got ${totalStageBytes})`);

  const duck = getRobotVisual("microduck");
  assert.ok(duck.stageDataUri.length < 30_000, `single active stage cutout must stay <30KB base64 (got ${duck.stageDataUri.length})`);
  assert.equal(duck.motionProfile, "biped-bob");
  assert.ok(duck.props.estopDataUri.startsWith("data:image/webp;base64,"));
  assert.ok(duck.props.graftEyeDataUri.startsWith("data:image/webp;base64,"));

  const bob = getRobotVisual("so-arm101");
  assert.equal(bob.motionProfile, "arm-sweep");
});

test("Integrator catalog manages Clients -> Factories -> Lines -> Cells -> Tray Recipes locally with cascading delete", () => {
  const ws = makeTmpDir("graft-int-cat-");
  try {
    const init = buildIntegratorSummary(ws);
    assert.equal(init.counts.clients, 0);
    assert.equal(init.counts.trayRecipes, BUILTIN_TRAY_RECIPES.length);

    const cRes = upsertClient(ws, { name: "Kuph Precision CNC", contactEmail: "ops@kuph.example", region: "US-West" });
    assert.equal(cRes.ok, true);
    const fRes = upsertFactory(ws, { clientId: cRes.client.id, name: "Bay 2 Machine Shop", siteCode: "SAC-02", estopChecklistVerified: true });
    assert.equal(fRes.ok, true);
    const lRes = upsertLine(ws, { factoryId: fRes.factory.id, name: "VMC Tending Line A", processType: "cnc_tending", targetCycleSec: 38 });
    assert.equal(lRes.ok, true);
    const cellRes = upsertCatalogCell(ws, {
      lineId: lRes.line.id,
      cellName: "doosan-haas-01",
      preset: "doosan-m1013",
      cncTendingTemplate: "cnc-haas-vf2",
      activeTrayRecipeId: "billet-3x3-6061",
    });
    assert.equal(cellRes.ok, true);
    assert.equal(cellRes.cell.clientId, cRes.client.id);
    assert.equal(cellRes.cell.factoryId, fRes.factory.id);

    const recRes = upsertTrayRecipe(ws, {
      name: "Kuph 4x3 Aluminum Plate",
      rows: 4,
      cols: 3,
      prefix: "kuph_slot",
      material: "6061-T6",
      clientId: cRes.client.id,
      lineId: lRes.line.id,
    });
    assert.equal(recRes.ok, true);
    assert.equal(getTrayRecipe(ws, recRes.recipe.id).rows, 4);

    // Built-in recipes cannot be deleted
    const refuseBuiltin = deleteCatalogEntity(ws, { entityType: "tray_recipe", id: "billet-3x3-6061" });
    assert.equal(refuseBuiltin.ok, false);

    // Deleting client cascades to factories, lines, and linked cells
    const delClient = deleteCatalogEntity(ws, { entityType: "client", id: cRes.client.id });
    assert.equal(delClient.ok, true);
    assert.equal(delClient.catalog.clients.length, 0);
    assert.equal(delClient.catalog.factories.length, 0);
    assert.equal(delClient.catalog.lines.length, 0);
    assert.equal(delClient.catalog.cells.length, 0);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("Live MCP flow: scaffold with Client/Factory/Line + robot visuals + apply & save tray recipe + propose_motion", async () => {
  const ws = makeTmpDir("graft-int-mcp-");
  const client = startMcpClient(ws);
  try {
    await client.init();

    // Preview card returns all 30 thumbs & stages
    const prev = await client.callTool("scaffold_robot_cell", {
      preset: "microduck",
      writeNow: false,
      workspaceDir: ws,
    });
    assert.equal(Boolean(prev.isError), false);
    assert.ok(prev.structuredContent.robotVisuals?.active?.stageDataUri?.startsWith("data:image/webp;base64,"));
    assert.ok(prev.structuredContent.robotVisuals?.thumbs?.["microduck"]?.startsWith("data:image/webp;base64,"));
    assert.ok(prev.structuredContent.robotVisuals?.thumbs?.["so-arm101"]?.startsWith("data:image/webp;base64,"));

    // Scaffold Doosan CNC tending cell linked to Client -> Factory -> Line
    const sc = await client.callTool("scaffold_robot_cell", {
      preset: "doosan-m1013",
      cellName: "kuph-cell-a1",
      cncTendingTemplate: "cnc-haas-vf2",
      clientName: "Acme Aerospace",
      factoryName: "Plant 1",
      lineName: "Haas Tending Line A",
      trayRecipeId: "billet-3x3-6061",
      writeNow: true,
      workspaceDir: ws,
    });
    assert.equal(Boolean(sc.isError), false);
    assert.equal(sc.structuredContent.integratorCatalog.counts.clients, 1);
    assert.equal(sc.structuredContent.integratorCatalog.counts.lines, 1);
    assert.equal(sc.structuredContent.integratorCatalog.counts.cells, 1);
    assert.ok(sc.structuredContent.robotVisual.stageDataUri.startsWith("data:image/webp;base64,"));

    // Apply built-in 3x3 tray recipe in 1 call via app_scene_marks (Workbench UI button)
    const appApply = await client.callTool("app_scene_marks", {
      action: "integrator_apply_tray_recipe",
      recipeId: "billet-3x3-6061",
      workspaceDir: ws,
    });
    assert.equal(Boolean(appApply.isError), false);
    assert.equal(appApply.structuredContent.createdCount, 9);

    // Save a custom tray grid via annotate_scene(saveAsRecipe)
    const savedCustom = await client.callTool("annotate_scene", {
      trayGrid: {
        rows: 2,
        cols: 4,
        origin: [0.50, 0.56],
        colEnd: [0.86, 0.58],
        rowEnd: [0.48, 0.76],
        diagEnd: [0.86, 0.78],
        prefix: "part",
      },
      saveAsRecipe: { name: "Acme 2x4 Vise Billet Plate", material: "7075 Aluminum" },
      workspaceDir: ws,
    });
    assert.equal(Boolean(savedCustom.isError), false);
    assert.equal(savedCustom.structuredContent.createdCount, 8);
    assert.ok(savedCustom.structuredContent.savedRecipe?.id);

    // propose_motion returns active robotVisual for Motion Approval card
    const prop = await client.callTool("propose_motion", {
      target_mark: "part_r1_c1",
      action: "hover",
      workspaceDir: ws,
    });
    assert.equal(Boolean(prop.isError), false);
    assert.ok(prop.structuredContent.robotVisual?.stageDataUri?.startsWith("data:image/webp;base64,"));
  } finally {
    client.close();
    fs.rmSync(ws, { recursive: true, force: true });
  }
});
