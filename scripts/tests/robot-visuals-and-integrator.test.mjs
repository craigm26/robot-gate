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
  evaluateTrayCalibration,
  exportCatalogCsv,
  exportCatalogJson,
  getTrayRecipe,
  importCatalogCsv,
  importCatalogJson,
  startRecipeQueue,
  updateRecipeQueue,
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

    // v2: CSV & JSON export/import round-trip + LiDAR 3-corner snap + No-CAD foundry queue via MCP
    const csvOut = await client.callTool("app_scene_marks", {
      action: "integrator_export_csv",
      workspaceDir: ws,
    });
    assert.equal(Boolean(csvOut.isError), false);
    assert.ok(csvOut.structuredContent.csv.includes("Acme Aerospace"));
    assert.ok(csvOut.structuredContent.csv.includes("kuph-cell-a1"));

    const lidarSnap = await client.callTool("app_scene_marks", {
      action: "integrator_lidar_snap_tray",
      recipeId: "foundry-gate-riser-grind",
      workspaceDir: ws,
    });
    assert.equal(Boolean(lidarSnap.isError), false);
    assert.equal(lidarSnap.structuredContent.createdCount, 6);
    assert.equal(lidarSnap.structuredContent.calibration.cadRequired, false);
    assert.equal(lidarSnap.structuredContent.calibration.safetyCredit, "0 PL/SIL");
    assert.equal(lidarSnap.structuredContent.queue.slots.length, 6);

    const qDone = await client.callTool("app_scene_marks", {
      action: "integrator_queue_action",
      op: "mark_done",
      workspaceDir: ws,
    });
    assert.equal(Boolean(qDone.isError), false);
    assert.equal(qDone.structuredContent.catalog.activeQueue.completedSlots, 1);
  } finally {
    client.close();
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("Integrator v2: RFC-4180 CSV & JSON bulk portability, private-key rejection, LiDAR skew check, and No-CAD foundry queue", () => {
  const ws = makeTmpDir("graft-int-v2-");
  try {
    // 4 built-in recipes including high-mix no-CAD foundry grinding
    assert.ok(BUILTIN_TRAY_RECIPES.length >= 4);
    const foundry = getTrayRecipe(ws, "foundry-gate-riser-grind");
    assert.ok(foundry);
    assert.equal(foundry.mode, "adaptive_scan_part");
    assert.equal(foundry.cadRequired, false);

    // Seed two client lines and a custom recipe
    upsertCatalogCell(ws, {
      cellName: "kuph-haas-01",
      clientName: 'Acme "Precision", LLC',
      factoryName: "Bay 2",
      lineName: "VMC Line A",
      preset: "doosan-m1013",
      cncTendingTemplate: "cnc-haas-vf2",
      trayRecipeId: "billet-3x3-6061",
    });
    upsertCatalogCell(ws, {
      cellName: "instinct-grind-01",
      clientName: "Midwest Iron Foundry",
      factoryName: "Cleaning Room",
      lineName: "Small-Batch Grinding Line 1",
      processType: "foundry_grinding",
      preset: "ur10e",
      trayRecipeId: "foundry-gate-riser-grind",
    });
    upsertTrayRecipe(ws, {
      id: "custom-2x3-flange",
      name: "2x3 Cast Flange Plate",
      mode: "adaptive_scan_part",
      rows: 2,
      cols: 3,
      prefix: "flange",
      material: "Ductile Iron",
    });

    // CSV round-trip into a brand-new workspace
    const expCsv = exportCatalogCsv(ws);
    assert.equal(expCsv.ok, true);
    assert.ok(expCsv.csv.includes('"Acme ""Precision"", LLC"'));
    assert.ok(expCsv.csv.includes("foundry_grinding"));

    const ws2 = makeTmpDir("graft-int-csv-");
    try {
      const imp = importCatalogCsv(ws2, expCsv.csv, { mode: "replace" });
      assert.equal(imp.ok, true);
      assert.equal(imp.importedCells, 2);
      assert.equal(imp.catalog.clients.length, 2);
      assert.ok(getTrayRecipe(ws2, "custom-2x3-flange"));

      // Refuse private keys in CSV and JSON
      const badCsv = importCatalogCsv(ws2, "record_type,client_name\ncell,-----BEGIN PRIVATE KEY-----");
      assert.equal(badCsv.ok, false);
      const badJson = importCatalogJson(ws2, '{"key":"-----BEGIN PRIVATE KEY-----"}');
      assert.equal(badJson.ok, false);

      // Web-exported nested JSON format (from /integrators/) imports cleanly
      const webJson = {
        schema: "graft.integrator_catalog/0.1",
        clients: [{
          name: "Valley Aero",
          factories: [{
            name: "Plant West",
            lines: [{
              name: "Haas Line 3",
              cnc_template: "cnc-haas-vf2",
              cells: [{ cell_id: "valley-haas-3", preset: "doosan-m1013", default_tray_recipe: "billet-3x3-6061" }],
            }],
          }],
        }],
        tray_recipes: [{ id: "web-3x4-hex", name: "3x4 Hex Bar", rows: 3, cols: 4, prefix: "hex", pitch_mm: 70, approach_clearance_mm: 55 }],
      };
      const impWeb = importCatalogJson(ws2, webJson, { mode: "merge" });
      assert.equal(impWeb.ok, true);
      assert.equal(impWeb.importedCells, 1);
      assert.equal(impWeb.importedRecipes, 1);
      assert.ok(getTrayRecipe(ws2, "web-3x4-hex"));
    } finally {
      fs.rmSync(ws2, { recursive: true, force: true });
    }

    // LiDAR 3-corner geometry & skew check
    const calOk = evaluateTrayCalibration(
      getTrayRecipe(ws, "billet-3x3-6061"),
      { origin: [0.2, 0.2], colEnd: [0.5, 0.2], rowEnd: [0.2, 0.5] },
      { lidarState: { active: true, centerDepthMm: 412.5 } },
    );
    assert.equal(calOk.status, "PASS");
    assert.equal(calOk.source, "iphone_lidar_3corner_snap");
    assert.equal(calOk.skewDeg, 0);
    assert.equal(calOk.slotCount, 9);

    const calSkew = evaluateTrayCalibration(
      getTrayRecipe(ws, "billet-3x3-6061"),
      { origin: [0.2, 0.2], colEnd: [0.5, 0.2], rowEnd: [0.35, 0.45] },
    );
    assert.equal(calSkew.status, "WARN_SKEW");
    assert.ok(calSkew.skewDeg > 5.0);

    // Operator batch queue stepping
    const qStart = startRecipeQueue(ws, foundry, { cellName: "instinct-grind-01" });
    assert.equal(qStart.ok, true);
    assert.equal(qStart.queue.slots.length, 6);
    const qPrev = updateRecipeQueue(ws, { op: "mark_previewed", slotId: "grind_zone_r1_c1", planHash: "abc123" });
    assert.equal(qPrev.updatedSlot.status, "previewed");
    const qDone = updateRecipeQueue(ws, { op: "mark_done", slotId: "grind_zone_r1_c1" });
    assert.equal(qDone.updatedSlot.status, "completed");
    assert.equal(qDone.nextSlot.slotId, "grind_zone_r1_c2");
    const qSkip = updateRecipeQueue(ws, { op: "skip" });
    assert.equal(qSkip.updatedSlot.status, "skipped");
    const qReset = updateRecipeQueue(ws, { op: "reset" });
    assert.equal(qReset.catalog.activeQueue.completedSlots, 0);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});
