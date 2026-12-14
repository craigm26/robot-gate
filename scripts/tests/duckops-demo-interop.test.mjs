import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEMO_STAGE_SCHEMA,
  exportDemoSimHandoff,
  runDemoEpisode,
  runHallucinationGuardDemo,
  runSponsorPlannerStep,
} from "../duckops-demo-engine.mjs";
import { buildCodexTomlBlock, mergeCodexToml } from "../install-openai-codex.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKBENCH_MCP = path.resolve(HERE, "..", "workbench-mcp.mjs");

test("DuckOps Demo Engine: all 4 'Why a Small Robot?' fleet scenarios (G1 + Go2 + MicroDuck)", async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "graft-demo-fleet4-"));
  try {
    // 0. 6-Robot Hyperscale AI Hall (2x Pollen Roller-Skate MicroDucks + 1x Walking MicroDuck)
    const hall = await runDemoEpisode(ws, {
      envPreset: "hyperscale_hall",
      armProfile: "humanoid_g1",
      setup: "duck-find-verify",
      faultMode: "front_green_rear_broken",
      provider: "deterministic",
    });
    assert.equal(hall.status.ticketState, "closed");
    assert.equal(hall.status.sparesUsed, 2);
    assert.equal(hall.status.groundTruthFixed, true);
    assert.equal(hall.status.falseClose, false);
    assert(hall.fleetClearance.microduck.includes("Roller-Skate"));

    // 1. Two-Sided Rack (Front GREEN, Rear BROKEN): MicroDuck clears 31 cm crossbar & recovers S2!
    const twoSided = await runDemoEpisode(ws, {
      envPreset: "two_sided_rack",
      armProfile: "humanoid_g1",
      setup: "duck-find-verify",
      faultMode: "front_green_rear_broken",
      provider: "deterministic",
    });
    assert.equal(twoSided.status.ticketState, "closed");
    assert.equal(twoSided.status.sparesUsed, 2);
    assert.equal(twoSided.status.groundTruthFixed, true);
    assert.equal(twoSided.status.falseClose, false);
    assert(twoSided.fleetClearance.barrier.includes("31 cm"));

    // 1b. Two-Sided Rack with G1 checking Cold-Aisle front only -> FALSE CLOSE!
    const twoSidedBlind = await runDemoEpisode(ws, {
      envPreset: "two_sided_rack",
      armProfile: "humanoid_g1",
      setup: "duck-find",
      faultMode: "front_green_rear_broken",
      provider: "deterministic",
    });
    assert.equal(twoSidedBlind.status.falseClose, true);
    assert(twoSidedBlind.status.verdict.includes("FALSE CLOSE"));

    // 2. 35 cm Subfloor Plenum Leak
    const subfloor = await runDemoEpisode(ws, {
      envPreset: "subfloor_plenum",
      armProfile: "humanoid_g1",
      faultMode: "clean_spare",
      provider: "deterministic",
    });
    assert.equal(subfloor.status.groundTruthFixed, true);
    assert(subfloor.fleetClearance.barrier.includes("35 cm"));

    // 3. Under-Rail 2U GPU Spotter -> halts push-in on pinched fiber!
    const rail = await runDemoEpisode(ws, {
      envPreset: "under_rail_spotter",
      armProfile: "humanoid_g1",
      provider: "deterministic",
    });
    assert.equal(rail.status.ticketState, "to_person");
    assert.equal(rail.status.conflictCaught, true);
    assert.equal(rail.sensorFabric.code, "HOLD_PINCHED_FIBER");

    // 4. Congested 35 cm Cold Aisle Triage
    const congested = await runDemoEpisode(ws, {
      envPreset: "congested_aisle_triage",
      armProfile: "humanoid_g1",
      faultMode: "bad_spare",
      provider: "deterministic",
    });
    assert.equal(congested.status.groundTruthFixed, true);
    assert.equal(congested.status.sparesUsed, 2);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("DuckOps Demo Engine: bad_spare recovers via S2 while arm self-check false-closes", async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "graft-demo-bad-"));
  try {
    const verified = await runDemoEpisode(ws, {
      seed: 17,
      setup: "duck-find-verify",
      faultMode: "bad_spare",
      ticketSpec: "duckops-ticket/1",
      provider: "deterministic",
    });
    assert.equal(verified.schema, DEMO_STAGE_SCHEMA);
    assert.equal(verified.status.ticketState, "closed");
    assert.equal(verified.status.groundTruthFixed, true);
    assert.equal(verified.status.falseClose, false);
    assert.equal(verified.status.sparesUsed, 2);
    assert.equal(verified.safetyCredit, "0 PL/SIL");
    assert(verified.receipt && verified.receipt.sha256.length === 64);

    const blind = await runDemoEpisode(ws, {
      seed: 17,
      setup: "duck-find",
      faultMode: "bad_spare",
      ticketSpec: "duckops-ticket/1",
      occluderEnabled: true,
      provider: "deterministic",
    });
    assert.equal(blind.status.ticketState, "closed");
    assert.equal(blind.status.falseClose, true);
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("DuckOps Demo Engine: ticket-1 catches green_light_lie & partial_seat; T4_CAM_FREEZE and human intrusion fail closed", async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "graft-demo-t1-"));
  try {
    const t1Lie = await runDemoEpisode(ws, { faultMode: "green_light_lie", ticketSpec: "duckops-ticket/1", provider: "deterministic" });
    assert.equal(t1Lie.status.ticketState, "to_person");
    assert.equal(t1Lie.status.conflictCaught, true);
    assert.equal(t1Lie.status.falseClose, false);

    const t0Lie = await runDemoEpisode(ws, { faultMode: "green_light_lie", ticketSpec: "duckops-ticket/0", provider: "deterministic" });
    assert.equal(t0Lie.status.ticketState, "closed");
    assert.equal(t0Lie.status.falseClose, true);

    const partial = await runDemoEpisode(ws, { faultMode: "partial_seat", ticketSpec: "duckops-ticket/1", provider: "deterministic" });
    assert.equal(partial.status.conflictCaught, true);
    assert(partial.robots.microduck.tofProtrusionMm >= 15);

    const frozen = await runDemoEpisode(ws, { faultMode: "clean_spare", perturbationTier: "T4_CAM_FREEZE", provider: "deterministic" });
    assert.equal(frozen.status.ticketState, "to_person");
    assert.equal(frozen.status.falseClose, false);
    assert.equal(frozen.robots.microduck.camReading.light, "cannot_tell");

    const hold = await runDemoEpisode(ws, { humanIntrusion: true, provider: "deterministic" });
    assert.equal(hold.zoneLease.holder, "HOLD_HAND_INTRUSION");
    assert.equal(hold.status.ticketState, "to_person");

    const guard = runHallucinationGuardDemo(ws);
    assert.equal(guard.status.hallucinationBlocked, true);
    assert(guard.plannerTrace.gateVerdict.startsWith("DENY:"));

    const exported = exportDemoSimHandoff(ws);
    assert(fs.existsSync(exported.handoffPath));
    assert.equal(exported.handoff.schema, "graft.sim_handoff/0.2");
    assert.equal(exported.handoff.safety_credit, "0 PL/SIL");
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("Sponsor Planner Router: calls Anthropic & OpenAI cleanly and falls back honestly when keys unset", async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "graft-demo-llm-"));
  try {
    const base = await runDemoEpisode(ws, { provider: "anthropic" }, { env: {} });
    assert.equal(base.plannerTrace.requestedProvider, "anthropic");
    assert.equal(base.plannerTrace.actualProvider, "deterministic");
    assert.equal(base.plannerTrace.keyConfigured, false);
    assert(base.plannerTrace.fallbackReason.includes("ANTHROPIC_API_KEY"));

    const anthMock = await runSponsorPlannerStep(
      { ...base, config: { ...base.config, provider: "anthropic" } },
      {
        env: { ANTHROPIC_API_KEY: "test-anth-key" },
        fetchImpl: async (url, { headers }) => {
          assert.equal(url, "https://api.anthropic.com/v1/messages");
          assert.equal(headers["x-api-key"], "test-anth-key");
          return { content: [{ type: "text", text: '{"plan":"verify bay","dispatch_inspector":true,"require_zone_lease":true,"rationale":"Anthropic verified"}' }] };
        },
      },
    );
    assert.equal(anthMock.actualProvider, "anthropic");
    assert.equal(anthMock.rationale || anthMock.reasoning, "Anthropic verified");

    const oaiMock = await runSponsorPlannerStep(
      { ...base, config: { ...base.config, provider: "openai" } },
      {
        env: { OPENAI_API_KEY: "test-oai-key" },
        fetchImpl: async (url, { headers }) => {
          assert.equal(url, "https://api.openai.com/v1/chat/completions");
          assert.equal(headers.Authorization, "Bearer test-oai-key");
          return { choices: [{ message: { content: '{"plan":"verify bay","dispatch_inspector":true,"require_zone_lease":true,"rationale":"OpenAI verified"}' } }] };
        },
      },
    );
    assert.equal(oaiMock.actualProvider, "openai");
    assert.equal(oaiMock.reasoning, "OpenAI verified");
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("install-openai-codex.mjs: emits valid stdio & HTTP TOML blocks and merges idempotently", () => {
  const stdioBlock = buildCodexTomlBlock({ transport: "stdio", cellUrl: "http://127.0.0.1:8785" });
  assert(stdioBlock.includes("[mcp_servers.graft-robotics]"));
  assert(stdioBlock.includes('command = "node"'));

  const httpBlock = buildCodexTomlBlock({
    transport: "http",
    httpUrl: "http://127.0.0.1:8790/mcp",
    bearerTokenEnv: "GRAFT_MCP_TOKEN",
  });
  assert(httpBlock.includes('url = "http://127.0.0.1:8790/mcp"'));
  assert(httpBlock.includes('bearer_token_env_var = "GRAFT_MCP_TOKEN"'));

  const existing = '[mcp_servers.other]\nurl = "https://example.com/mcp"\n\n[mcp_servers.graft-robotics]\ncommand = "old"\n[mcp_servers.graft-robotics.env]\nFOO = "bar"\n';
  const merged = mergeCodexToml(existing, httpBlock);
  assert(merged.includes("[mcp_servers.other]"));
  assert(!merged.includes('command = "old"'));
  assert(!merged.includes('FOO = "bar"'));
  assert(merged.includes('url = "http://127.0.0.1:8790/mcp"'));
});

test("workbench-mcp.mjs --http Streamable HTTP transport serves MCP, OpenAI/Anthropic metadata & Bearer auth", async () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "graft-http-mcp-"));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-http-state-"));
  const proc = spawn(
    process.execPath,
    [WORKBENCH_MCP, "--http", "--host", "127.0.0.1", "--port", "0", "--bearer-token-env", "TEST_MCP_TOKEN"],
    {
      cwd: ws,
      env: { ...process.env, GRAFT_STATE_DIR: stateDir, GRAFT_DATA_DIR: stateDir, TEST_MCP_TOKEN: "secret-demo-token" },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );

  try {
    const port = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("HTTP MCP server startup timeout")), 10000);
      let buf = "";
      proc.stderr.on("data", (chunk) => {
        buf += chunk.toString("utf8");
        const m = buf.match(/http:\/\/127\.0\.0\.1:(\d+)\/mcp/);
        if (m) {
          clearTimeout(timer);
          resolve(Number(m[1]));
        }
      });
      proc.on("exit", (code) => {
        clearTimeout(timer);
        reject(new Error(`HTTP MCP server exited early (${code}): ${buf}`));
      });
    });

    const base = `http://127.0.0.1:${port}`;
    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.transport, "streamable-http");
    assert.equal(health.tools, 38);
    assert.equal(health.safetyCredit, "0 PL/SIL");

    // Unauthorized request must fail with 401
    const unauth = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", params: {} }),
    });
    assert.equal(unauth.status, 401);

    const postMcp = async (id, method, params = {}) => {
      const res = await fetch(`${base}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Bearer secret-demo-token" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
      });
      assert.equal(res.status, 200);
      assert(res.headers.get("mcp-session-id"));
      return res.json();
    };

    const init = await postMcp(1, "initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "openai-test", version: "1.0" } });
    assert(init.result.capabilities.extensions["io.modelcontextprotocol/ui"].mimeTypes.includes("text/html;profile=mcp-app"));

    const listed = await postMcp(2, "tools/list", {});
    const ds = listed.result.tools.find((t) => t.name === "open_demo_stage");
    assert(ds, "open_demo_stage missing from tools/list");
    assert.equal(ds._meta.ui.resourceUri, "ui://graft-robotics/demo-stage.html");
    assert.equal(ds._meta["openai/outputTemplate"], "ui://graft-robotics/demo-stage.html");

    const htmlRes = await postMcp(3, "resources/read", { uri: "ui://graft-robotics/demo-stage.html" });
    const html = htmlRes.result.contents[0].text;
    assert(html.includes("window.openai"));
    assert(html.includes("ui/notifications/initialized"));
    assert(html.includes("ui/notifications/size-changed"));

    const callRes = await postMcp(4, "tools/call", {
      name: "open_demo_stage",
      arguments: { workspaceDir: ws, faultMode: "bad_spare", autoRun: true, provider: "deterministic" },
    });
    assert.equal(callRes.result.structuredContent.status.groundTruthFixed, true);
    assert.equal(callRes.result.structuredContent.status.falseClose, false);
  } finally {
    proc.kill("SIGTERM");
    fs.rmSync(ws, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
