import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  buildIntegratorSummary,
  buildScopeUri,
  exportCatalogCsv,
  exportCatalogJson,
  importCatalogCsv,
  importCatalogJson,
  listCellsByScope,
  matchesScope,
  normalizeClearanceMetadata,
  normalizeGateUrl,
  parseScopeUri,
  registerDatacenterCell,
  upsertCatalogCell,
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
      await request("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "dc-test", version: "1.0" } });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    },
    request,
    callTool(name, args) {
      return request("tools/call", { name, arguments: args });
    },
    close() {
      child.kill("SIGTERM");
    },
  };
}

function startMockRobotGate({ name = "gate" } = {}) {
  const holds = [];
  const swarmHolds = [];
  const tasks = new Map();
  let taskSeq = 1;

  const server = http.createServer((req, res) => {
    const urlObj = new URL(req.url, "http://127.0.0.1");
    let raw = "";
    req.on("data", (chunk) => { raw += chunk; });
    req.on("end", () => {
      let body = {};
      if (raw) {
        try { body = JSON.parse(raw); } catch { body = {}; }
      }
      const send = (status, obj) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify(obj));
      };

      if (req.method === "GET" && urlObj.pathname === "/health") {
        return send(200, { ok: true, status: "ok", cell_id: name, trust_level: "L0_OBSERVE" });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/hold") {
        holds.push({ body, at: new Date().toISOString() });
        return send(200, { ok: true, hold_latched: true, software_pl_sil_credit: 0, is_hardware_estop: false, reason: body.reason });
      }
      if (req.method === "GET" && urlObj.pathname === "/v1/swarm/board") {
        const scopeFilter = urlObj.searchParams.get("scope_uri") || null;
        return send(200, {
          ok: true,
          board_id: `board-${name}`,
          scope_filter: scopeFilter,
          supported_roles: [
            "cnc-tender", "material-handler", "qc-inspector", "safety-gate", "profit-optimizer",
            "micro_inspector", "heavy_manipulator", "quadruped_patrol", "human_remote_hands", "noc_supervisor",
          ],
          factory_roles: ["cnc-tender", "material-handler", "qc-inspector", "safety-gate", "profit-optimizer"],
          datacenter_roles: ["micro_inspector", "heavy_manipulator", "quadruped_patrol", "human_remote_hands", "noc_supervisor"],
          agents: ["microduck-r3", "g1-r3"],
          tasks: [...tasks.values()],
          active_holds: swarmHolds.map((h) => ({ scope_uri: h.scope_uri, reason: h.reason })),
          entries: [],
          entry_count: tasks.size + swarmHolds.length,
          head_hash: "abc123",
          chain_integrity: true,
          software_pl_sil_credit: 0,
          iso_13850_safety_boundary: "0 PL/SIL software only; hardwired ISO 13850 E-stop required.",
        });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/swarm/tasks") {
        const tid = body.task_id || `task-${taskSeq++}`;
        const task = {
          task_id: tid,
          title: body.title || body.summary || "untitled",
          role: body.role || "micro_inspector",
          scope_uri: body.scope_uri || null,
          priority: body.priority || "normal",
          status: "open",
          payload: body.payload || {},
        };
        tasks.set(tid, task);
        return send(200, {
          ok: true,
          task,
          entry: { seq: taskSeq, kind: "task_created", task_id: tid },
          scope_held: false,
          software_pl_sil_credit: 0,
          iso_13850_safety_boundary: "0 PL/SIL software only; hardwired ISO 13850 E-stop required.",
        });
      }
      const claimMatch = urlObj.pathname.match(/^\/v1\/swarm\/tasks\/([^/]+)\/claim$/);
      if (req.method === "POST" && claimMatch) {
        const tid = decodeURIComponent(claimMatch[1]);
        const task = tasks.get(tid);
        if (!task) return send(404, { ok: false, decision: "DENY", code: "ERR_TASK_NOT_FOUND", reason: "not found", software_pl_sil_credit: 0 });
        task.status = "claimed";
        task.claimed_by = body.agent_id || body.claimer || "agent";
        return send(200, {
          ok: true,
          task,
          entry: { kind: "task_claimed", task_id: tid },
          software_pl_sil_credit: 0,
          iso_13850_safety_boundary: "0 PL/SIL software only; hardwired ISO 13850 E-stop required.",
        });
      }
      const completeMatch = urlObj.pathname.match(/^\/v1\/swarm\/tasks\/([^/]+)\/complete$/);
      if (req.method === "POST" && completeMatch) {
        const tid = decodeURIComponent(completeMatch[1]);
        const task = tasks.get(tid);
        if (!task) return send(404, { ok: false, decision: "DENY", code: "ERR_TASK_NOT_FOUND", reason: "not found", software_pl_sil_credit: 0 });
        task.status = "completed";
        task.outcome = body.outcome || body.verdict || "completed";
        task.evidence = body.evidence || null;
        return send(200, {
          ok: true,
          task,
          entry: { kind: "task_completed", task_id: tid },
          software_pl_sil_credit: 0,
          iso_13850_safety_boundary: "0 PL/SIL software only; hardwired ISO 13850 E-stop required.",
        });
      }
      if (req.method === "POST" && urlObj.pathname === "/v1/swarm/hold") {
        swarmHolds.push(body);
        return send(200, {
          ok: true,
          decision: "HOLD",
          hold_latched: true,
          local_cell_latched: Boolean(body.latch_local_cell),
          scope_uri: body.scope_uri || "*",
          reason: body.reason || "segment hold",
          source: body.source || "graft-workbench",
          affected_task_ids: [...tasks.keys()],
          revoked_zone_leases: [],
          entry: { kind: "segment_hold", scope_uri: body.scope_uri || "*" },
          software_pl_sil_credit: 0,
          is_hardware_estop: false,
          iso_13850_safety_boundary: "0 PL/SIL software only; hardwired ISO 13850 E-stop required.",
        });
      }
      return send(404, { ok: false, error: `unhandled ${req.method} ${urlObj.pathname}` });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        holds,
        swarmHolds,
        tasks,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

test("parseScopeUri and matchesScope enforce hierarchical prefix matching and fail closed on invalid URIs", () => {
  const full = parseScopeUri("scope://Acme-Cloud/Campus-IA/Hall-2/Pod-A/Row-3/Hot-Aisle/Rack-A14/Bay-U04/");
  assert.equal(full.ok, true);
  assert.equal(full.uri, "scope://acme-cloud/campus-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14/bay-u04");
  assert.equal(full.depth, 8);
  assert.equal(full.datacenterLevels.tenant, "acme-cloud");
  assert.equal(full.datacenterLevels.campus, "campus-ia");
  assert.equal(full.datacenterLevels.hall, "hall-2");
  assert.equal(full.datacenterLevels.pod, "pod-a");
  assert.equal(full.datacenterLevels.row, "row-3");
  assert.equal(full.datacenterLevels.aisle, "hot-aisle");
  assert.equal(full.datacenterLevels.rack, "rack-a14");
  assert.equal(full.datacenterLevels.bay, "bay-u04");
  assert.equal(full.parentUri, "scope://acme-cloud/campus-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14");

  // Hierarchical prefix matching: whole hall matches all pods/rows underneath, while row-3 isolates Row 3
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14", "scope://dc-ia/hall-2"), true);
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-b/row-1/cold-aisle", "scope://dc-ia/hall-2"), true);
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-3/hot-aisle", "scope://dc-ia/hall-2/pod-a/row-3"), true);
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-3", "scope://dc-ia/hall-2/pod-a/row-3"), true);
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-4/hot-aisle", "scope://dc-ia/hall-2/pod-a/row-3"), false);
  // Segment boundary check: row-3 MUST NOT match row-30
  assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-30/hot-aisle", "scope://dc-ia/hall-2/pod-a/row-3"), false);
  // Broader cell does not match narrower target
  assert.equal(matchesScope("scope://dc-ia/hall-2", "scope://dc-ia/hall-2/pod-a/row-3"), false);

  // Fail closed on malformed URIs, traversal, query/fragment, private keys
  for (const bad of ["", "http://dc-ia/hall-2", "scope://", "scope://dc-ia/../etc", "scope://dc-ia/hall-2?x=1", "scope://dc-ia/hall 2", "scope://-----BEGIN PRIVATE KEY-----"]) {
    assert.equal(parseScopeUri(bad).ok, false, `expected parseScopeUri(${JSON.stringify(bad)}) to fail closed`);
    assert.equal(matchesScope("scope://dc-ia/hall-2/pod-a/row-3", bad), false);
    assert.equal(matchesScope(bad, "scope://dc-ia/hall-2"), false);
  }

  // buildScopeUri & clearance normalization & gateUrl validation
  const built = buildScopeUri({ domain: "datacenter", tenant: "CloudCo", campus: "IA-1", hall: "Hall 2", pod: "Pod A", row: "Row 3", aisle: "Hot Aisle" });
  assert.equal(built.ok, true);
  assert.equal(built.uri, "scope://cloudco/ia-1/hall-2/pod-a/row-3/hot-aisle");

  const cl = normalizeClearanceMetadata({
    crossbarCm: 31,
    aisleWidthCm: 90,
    grateType: "solid_hot_aisle",
    cameraPolicy: "roi_masked",
    elevationRangeU: "U1-U15",
  });
  assert.equal(cl.crossbarCm, 31);
  assert.equal(cl.aisleWidthCm, 90);
  assert.equal(cl.grateType, "solid_hot_aisle");
  assert.equal(cl.cameraPolicy, "roi_masked");
  assert.deepEqual(cl.elevationRangeU, { minU: 1, maxU: 15, label: "U1-U15" });

  assert.equal(normalizeGateUrl("http://127.0.0.1:8785/").url, "http://127.0.0.1:8785");
  assert.equal(normalizeGateUrl("file:///etc/passwd").ok, false);
  assert.equal(normalizeGateUrl("http://user:pass@127.0.0.1:8785").ok, false);
});

test("Dual-domain catalog supports factory CNC cells and datacenter Scope URI cells with clearance metadata & CSV/JSON round-trip", () => {
  const ws = makeTmpDir("graft-dc-cat-");
  try {
    // 1. Existing factory CNC cell stays 100% backward compatible
    const facRes = upsertCatalogCell(ws, {
      cellName: "haas-cell-01",
      clientName: "Acme Precision",
      factoryName: "Plant 1",
      lineName: "VMC Line A",
      preset: "doosan-m1013",
      cncTendingTemplate: "cnc-haas-vf2",
      trayRecipeId: "billet-3x3-6061",
    });
    assert.equal(facRes.ok, true);
    assert.equal(facRes.cell.domain, "factory");
    assert.ok(facRes.cell.scopeUri.startsWith("scope://acme-precision/plant-1/vmc-line-a/"));

    // 2. Datacenter cells across Hall 2 -> Pod A -> Row 3 & Row 4
    const dc1 = registerDatacenterCell(ws, {
      cellName: "microduck-r3-hot",
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14/bay-u04",
      tenant: "dc-ia",
      hall: "hall-2",
      pod: "pod-a",
      row: "row-3",
      aisle: "hot-aisle",
      rack: "rack-a14",
      bay: "bay-u04",
      preset: "microduck",
      robotRole: "micro_inspector",
      gateUrl: "http://127.0.0.1:18785",
      crossbarCm: 31,
      aisleWidthCm: 90,
      grateType: "solid_hot_aisle",
      cameraPolicy: "roi_masked",
      elevationRangeU: "U1-U15",
      cmdbAssetId: "CMDB-IA2-R3-A14",
    });
    assert.equal(dc1.ok, true);
    assert.equal(dc1.safetyCredit, "0 PL/SIL");
    assert.equal(dc1.cell.domain, "datacenter");
    assert.equal(dc1.cell.clearance.crossbarCm, 31);
    assert.equal(dc1.cell.clearance.aisleWidthCm, 90);
    assert.equal(dc1.cell.clearance.grateType, "solid_hot_aisle");
    assert.equal(dc1.cell.clearance.cameraPolicy, "roi_masked");
    assert.equal(dc1.cell.clearance.elevationRangeU.label, "U1-U15");

    const dc2 = registerDatacenterCell(ws, {
      cellName: "g1-r3-cold",
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3/cold-aisle/rack-a14",
      tenant: "dc-ia",
      hall: "hall-2",
      pod: "pod-a",
      row: "row-3",
      aisle: "cold-aisle",
      rack: "rack-a14",
      preset: "unitree-g1",
      robotRole: "heavy_manipulator",
      gateUrl: "http://127.0.0.1:18786",
      aisleWidthCm: 120,
      grateType: "perforated_cold_aisle",
      cameraPolicy: "local_only",
      elevationRangeU: [16, 42],
    });
    assert.equal(dc2.ok, true);

    const dc3 = registerDatacenterCell(ws, {
      cellName: "microduck-r4-hot",
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-4/hot-aisle/rack-b02",
      tenant: "dc-ia",
      hall: "hall-2",
      pod: "pod-a",
      row: "row-4",
      aisle: "hot-aisle",
      rack: "rack-b02",
      preset: "microduck",
      robotRole: "micro_inspector",
      gateUrl: "http://127.0.0.1:18787",
      grateType: "solid_hot_aisle",
      cameraPolicy: "camera_banned",
      elevationRangeU: "U1-U12",
    });
    assert.equal(dc3.ok, true);

    // 3. Scope queries: whole hall vs isolated row vs domain filter vs invalid scope
    const hallList = listCellsByScope(ws, "scope://dc-ia/hall-2");
    assert.equal(hallList.ok, true);
    assert.equal(hallList.count, 3);

    const row3List = listCellsByScope(ws, "scope://dc-ia/hall-2/pod-a/row-3");
    assert.equal(row3List.ok, true);
    assert.equal(row3List.count, 2);
    assert.deepEqual(row3List.cells.map((c) => c.cellName).sort(), ["g1-r3-cold", "microduck-r3-hot"]);

    const factoryOnly = listCellsByScope(ws, "", { domain: "factory" });
    assert.equal(factoryOnly.ok, true);
    assert.equal(factoryOnly.count, 1);
    assert.equal(factoryOnly.cells[0].cellName, "haas-cell-01");

    const invalidScope = listCellsByScope(ws, "bad://invalid");
    assert.equal(invalidScope.ok, false);
    assert.equal(invalidScope.count, 0);

    const summary = buildIntegratorSummary(ws);
    assert.equal(summary.counts.cells, 4);
    assert.equal(summary.counts.factoryCells, 1);
    assert.equal(summary.counts.datacenterCells, 3);

    // 4. CSV & JSON round-trip preserves Scope URI + clearance metadata
    const csvExp = exportCatalogCsv(ws);
    assert.equal(csvExp.ok, true);
    assert.ok(csvExp.csv.includes("scope://dc-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14/bay-u04"));
    assert.ok(csvExp.csv.includes("solid_hot_aisle"));
    assert.ok(csvExp.csv.includes("U1-U15"));

    const wsCsv = makeTmpDir("graft-dc-csv-");
    const wsJson = makeTmpDir("graft-dc-json-");
    try {
      const impCsv = importCatalogCsv(wsCsv, csvExp.csv, { mode: "replace" });
      assert.equal(impCsv.ok, true);
      assert.equal(impCsv.importedCells, 4);
      const r3AfterCsv = listCellsByScope(wsCsv, "scope://dc-ia/hall-2/pod-a/row-3");
      assert.equal(r3AfterCsv.count, 2);
      const duckAfterCsv = r3AfterCsv.cells.find((c) => c.cellName === "microduck-r3-hot");
      assert.equal(duckAfterCsv.clearance.crossbarCm, 31);
      assert.equal(duckAfterCsv.clearance.grateType, "solid_hot_aisle");
      assert.equal(duckAfterCsv.clearance.elevationRangeU.label, "U1-U15");

      const jsonExp = exportCatalogJson(ws);
      const impJson = importCatalogJson(wsJson, jsonExp.json, { mode: "replace" });
      assert.equal(impJson.ok, true);
      assert.equal(listCellsByScope(wsJson, "scope://dc-ia/hall-2/pod-a/row-3").count, 2);
    } finally {
      fs.rmSync(wsCsv, { recursive: true, force: true });
      fs.rmSync(wsJson, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("Workbench MCP preserves 16+22=38 tool budget, propagates scoped segment HOLD with Row isolation + 0 PL/SIL receipt & audit, and proxies /v1/swarm/*", async () => {
  const ws = makeTmpDir("graft-dc-mcp-");
  const row3DuckGate = await startMockRobotGate({ name: "r3-duck" });
  const row3G1Gate = await startMockRobotGate({ name: "r3-g1" });
  const row4DuckGate = await startMockRobotGate({ name: "r4-duck" });
  const client = startMcpClient(ws);

  try {
    await client.init();

    // 1. Verify exact MCP tool budget is preserved (16 model + 22 app-only = 38)
    const listed = await client.request("tools/list", {});
    const modelTools = listed.tools.filter((t) => !(Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app"));
    const appTools = listed.tools.filter((t) => Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app");
    assert.equal(modelTools.length, 16, `expected 16 model tools, got ${modelTools.length}`);
    assert.equal(appTools.length, 22, `expected 22 app-only tools, got ${appTools.length}`);
    assert.equal(listed.tools.length, 38);

    // 2. Scaffold initialized workspace so audit_log.jsonl is active
    const sc = await client.callTool("scaffold_robot_cell", {
      preset: "microduck",
      cellName: "noc-control-cell",
      writeNow: true,
      workspaceDir: ws,
    });
    assert.equal(Boolean(sc.isError), false);

    // 3. Register 3 datacenter cells (2 in Row 3, 1 in Row 4) via app_scene_marks
    for (const spec of [
      {
        cellName: "microduck-r3-hot",
        scopeUri: "scope://dc-ia/hall-2/pod-a/row-3/hot-aisle/rack-a14",
        gateUrl: row3DuckGate.url,
        preset: "microduck",
        robotRole: "micro_inspector",
        crossbarCm: 31,
        aisleWidthCm: 90,
        grateType: "solid_hot_aisle",
        cameraPolicy: "roi_masked",
        elevationRangeU: "U1-U15",
      },
      {
        cellName: "g1-r3-cold",
        scopeUri: "scope://dc-ia/hall-2/pod-a/row-3/cold-aisle/rack-a14",
        gateUrl: row3G1Gate.url,
        preset: "unitree-g1",
        robotRole: "heavy_manipulator",
        aisleWidthCm: 120,
        grateType: "perforated_cold_aisle",
        cameraPolicy: "local_only",
        elevationRangeU: "U16-U42",
      },
      {
        cellName: "microduck-r4-hot",
        scopeUri: "scope://dc-ia/hall-2/pod-a/row-4/hot-aisle/rack-b02",
        gateUrl: row4DuckGate.url,
        preset: "microduck",
        robotRole: "micro_inspector",
        grateType: "solid_hot_aisle",
        cameraPolicy: "camera_banned",
        elevationRangeU: "U1-U12",
      },
    ]) {
      const reg = await client.callTool("app_scene_marks", {
        action: "integrator_register_datacenter_cell",
        payload: spec,
        workspaceDir: ws,
      });
      assert.equal(Boolean(reg.isError), false, `failed to register ${spec.cellName}`);
    }

    // 4. Scoped listing via get_cell_status + includeSwarmBoard
    const st = await client.callTool("get_cell_status", {
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3",
      includeSwarmBoard: true,
      gateUrl: row3DuckGate.url,
      workspaceDir: ws,
    });
    assert.equal(Boolean(st.isError), false);
    assert.equal(st.structuredContent.segmentScope.count, 2);
    assert.equal(st.structuredContent.swarmBoard.ok, true);
    assert.equal(st.structuredContent.swarmBoard.safetyCredit, "0 PL/SIL");
    assert.equal(st.structuredContent.swarmBoard.board.board_id, "board-r3-duck");

    // 5. ShopSwarmBoard full proxy lifecycle: create -> board_get -> claim -> complete
    const created = await client.callTool("app_scene_marks", {
      action: "swarm_task_create",
      gateUrl: row3DuckGate.url,
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3/hot-aisle",
      payload: {
        title: "Verify rear UQD dry-break seating on Rack A14",
        role: "micro_inspector",
        priority: "high",
      },
      workspaceDir: ws,
    });
    assert.equal(Boolean(created.isError), false);
    const tid = created.structuredContent.task.task_id;
    assert.ok(tid);

    const claimed = await client.callTool("app_scene_marks", {
      action: "swarm_task_claim",
      gateUrl: row3DuckGate.url,
      taskId: tid,
      payload: { agent_id: "microduck-r3-hot", role: "micro_inspector" },
      workspaceDir: ws,
    });
    assert.equal(Boolean(claimed.isError), false);
    assert.equal(claimed.structuredContent.task.status, "claimed");

    const completed = await client.callTool("app_scene_marks", {
      action: "swarm_task_complete",
      gateUrl: row3DuckGate.url,
      taskId: tid,
      payload: { agent_id: "microduck-r3-hot", outcome: "verified_dry", evidence: { tof_protrusion_mm: 0.4 } },
      workspaceDir: ws,
    });
    assert.equal(Boolean(completed.isError), false);
    assert.equal(completed.structuredContent.task.status, "completed");

    // 6. Scoped Segment software_hold isolates Row 3 (does NOT hit Row 4), logs audit, returns 0 PL/SIL receipt
    const holdRes = await client.callTool("software_hold", {
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3",
      reason: "HOLD_PINCHED_FIBER on Rack A14 rail",
      gateUrl: row3DuckGate.url,
      workspaceDir: ws,
    });
    assert.equal(Boolean(holdRes.isError), false);
    const receipt = holdRes.structuredContent.segmentHoldReceipt;
    assert.ok(receipt);
    assert.equal(receipt.schema, "graft.segment_hold_receipt/0.1");
    assert.equal(receipt.scopeUri, "scope://dc-ia/hall-2/pod-a/row-3");
    assert.equal(receipt.safetyCredit, "0 PL/SIL");
    assert.equal(receipt.isHardwareEstop, false);
    assert.equal(receipt.estopRequired, true);
    assert.equal(receipt.matchedCount, 2);
    assert.equal(receipt.httpForwardedCount, 2);
    assert.equal(receipt.failedCount, 0);
    assert.equal(receipt.allDelivered, true);
    assert.equal(receipt.swarmHoldForwarded, true);
    assert.equal(receipt.auditLogged, true);

    assert.equal(row3DuckGate.holds.length, 1);
    assert.equal(row3G1Gate.holds.length, 1);
    assert.equal(row4DuckGate.holds.length, 0, "Row 4 MUST stay isolated when holding Row 3");
    assert.equal(row3DuckGate.holds[0].body.scope_uri, "scope://dc-ia/hall-2/pod-a/row-3");
    assert.equal(row3DuckGate.swarmHolds.length, 1);
    assert.equal(row3DuckGate.swarmHolds[0].scope_uri, "scope://dc-ia/hall-2/pod-a/row-3");

    // Verify audit_log.jsonl recorded SEGMENT_SOFTWARE_HOLD_ENGAGED with 0 PL/SIL metadata
    const auditText = fs.readFileSync(path.join(ws, ".robot-gate", "audit_log.jsonl"), "utf8");
    assert.ok(auditText.includes("SEGMENT_SOFTWARE_HOLD_ENGAGED"));
    assert.ok(auditText.includes("scope://dc-ia/hall-2/pod-a/row-3"));
    assert.ok(auditText.includes("0 PL/SIL"));

    // 7. Partial HTTP delivery failure: reachable cell still gets HOLD, unreachable cell fails closed with ISO 13850 warning
    await row3G1Gate.close();
    const partialHold = await client.callTool("software_hold", {
      scopeUri: "scope://dc-ia/hall-2/pod-a/row-3",
      reason: "HOLD_COOLANT_DRIP partial-delivery test",
      gateUrl: row3DuckGate.url,
      workspaceDir: ws,
    });
    assert.equal(Boolean(partialHold.isError), false);
    const pRec = partialHold.structuredContent.segmentHoldReceipt;
    assert.equal(pRec.matchedCount, 2);
    assert.equal(pRec.httpForwardedCount, 1);
    assert.equal(pRec.failedCount, 1);
    assert.equal(pRec.allDelivered, false);
    assert.equal(row3DuckGate.holds.length, 2, "reachable cell in Row 3 must still receive POST /v1/hold");
    assert.equal(row4DuckGate.holds.length, 0, "Row 4 must still remain untouched");
    assert.ok(partialHold.content[0].text.includes("ISO 13850"));

    // 8. Whole-hall scope://dc-ia/hall-2 matches ALL pods/rows underneath (including Row 4)
    const hallHold = await client.callTool("software_hold", {
      scopeUri: "scope://dc-ia/hall-2",
      reason: "Whole-hall fire-panel drill HOLD",
      gateUrl: row3DuckGate.url,
      workspaceDir: ws,
    });
    assert.equal(hallHold.structuredContent.segmentHoldReceipt.matchedCount, 3);
    assert.equal(row4DuckGate.holds.length, 1, "Whole-hall HOLD must propagate to Row 4");

    // 9. Malformed scopeUri on software_hold fails closed (latches local cell + global "*")
    const badHold = await client.callTool("software_hold", {
      scopeUri: "not-a-scope-uri",
      reason: "Emergency operator tap with typo",
      gateUrl: row3DuckGate.url,
      workspaceDir: ws,
    });
    assert.equal(Boolean(badHold.isError), false);
    assert.equal(badHold.structuredContent.segmentHoldReceipt.escalatedFailClosed, true);
    assert.equal(badHold.structuredContent.segmentHoldReceipt.scopeUri, "*");
    assert.equal(badHold.structuredContent.segmentHoldReceipt.safetyCredit, "0 PL/SIL");
    assert.equal(badHold.structuredContent.estop.softwareHold, true);
  } finally {
    client.close();
    await Promise.allSettled([row3DuckGate.close(), row3G1Gate.close(), row4DuckGate.close()]);
    fs.rmSync(ws, { recursive: true, force: true });
  }
});
