import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

import { validateEvenHubPageContainer } from "@evenrealities/even_hub_sdk";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function decodePngRgba(pngBuffer) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  assert.equal(pngBuffer.subarray(0, 8).equals(sig), true, "Valid PNG signature");
  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idatChunks = [];
  while (offset < pngBuffer.length) {
    const length = pngBuffer.readUInt32BE(offset);
    const type = pngBuffer.subarray(offset + 4, offset + 8).toString("ascii");
    const data = pngBuffer.subarray(offset + 8, offset + 8 + length);
    offset += 12 + length;
    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
    } else if (type === "IDAT") {
      idatChunks.push(data);
    } else if (type === "IEND") {
      break;
    }
  }
  assert.equal(bitDepth, 8, "8-bit PNG");
  assert.equal(colorType, 6, "RGBA PNG");
  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const pixels = new Uint8Array(width * height * 4);
  const stride = width * 4;
  for (let y = 0; y < height; y += 1) {
    const filter = raw[y * (1 + stride)];
    assert.equal(filter, 0, "Filter 0 (None)");
    raw.copy(pixels, y * stride, y * (1 + stride) + 1, (y + 1) * (1 + stride));
  }
  return { width, height, pixels };
}

test("app.json v0.3.0 and store-description.txt satisfy Even Hub manifest and review constraints", () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, "app.json"), "utf8")
  );
  assert.match(manifest.package_id, /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/);
  assert.ok(manifest.name.length >= 1 && manifest.name.length <= 20);
  assert.equal(/even/i.test(manifest.name), false, "Name must not contain 'Even'");
  assert.equal(manifest.version, "0.3.0");
  assert.equal(manifest.min_sdk_version, "0.0.16");
  assert.equal(manifest.entrypoint, "index.html");
  assert.equal(Array.isArray(manifest.permissions), true);
  const permNames = manifest.permissions.map((p) => p.name);
  assert.deepEqual(permNames, ["network", "g2-microphone", "phone-microphone"]);
  for (const perm of manifest.permissions) {
    assert.ok(perm.desc.length >= 1 && perm.desc.length <= 300);
  }
  const desc = fs.readFileSync(path.join(ROOT, "store-description.txt"), "utf8");
  assert.ok(desc.length >= 100 && desc.length <= 2000, `Description length ${desc.length}`);
});

test("assets/icon-24x24.png satisfies Even Hub CLI 4-rule pixel validator", () => {
  const iconPath = path.join(ROOT, "assets", "icon-24x24.png");
  const buf = fs.readFileSync(iconPath);
  assert.ok(buf.length <= 1024 * 1024, "Icon <= 1 MB");
  const { width, height, pixels } = decodePngRgba(buf);
  assert.equal(width, 24);
  assert.equal(height, 24);

  const isLit = (x, y) => {
    const i = (y * width + x) * 4;
    const [r, g, b, a] = [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]];
    if (a === 0) return false;
    assert.deepEqual([r, g, b, a], [0xf4, 0xf4, 0xf4, 0xff]);
    return true;
  };

  let litCount = 0;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      if (isLit(x, y)) litCount += 1;
    }
  }
  assert.ok(litCount > 0);

  const consumed = new Uint8Array(width * height);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = y * width + x;
      if (consumed[idx] || !isLit(x, y)) continue;
      assert.ok(x + 1 < width && y + 1 < height);
      for (const [dx, dy] of [
        [0, 0],
        [1, 0],
        [0, 1],
        [1, 1],
      ]) {
        const nIdx = (y + dy) * width + (x + dx);
        assert.equal(isLit(x + dx, y + dy), true);
        assert.equal(consumed[nIdx], 0);
        consumed[nIdx] = 1;
      }
    }
  }
});

test("safety module enforces two-step preconditions, permanently blocks HOLD release/promote, and checks zero-pixel boundary", async () => {
  const safety = await import("../src/safety.ts");
  assert.equal(
    safety.SOFTWARE_HOLD_LABEL,
    "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."
  );

  // Allowed standalone v0.2.0 routes
  for (const [method, route] of [
    ["GET", "/v1/health"],
    ["GET", "/v1/swarm/board"],
    ["GET", "/v1/autonomy/runner"],
    ["GET", "/v1/microduck/status"],
    ["GET", "/v1/microduck/thermal"],
    ["POST", "/v1/hold"],
    ["POST", "/v1/swarm/hold"],
    ["POST", "/v1/swarm/tasks"],
    ["POST", "/v1/autonomy/runner"],
    ["POST", "/v1/microduck/propose"],
    ["POST", "/v1/microduck/execute"],
    ["POST", "/v1/plan/dry-run"],
    ["POST", "/v1/plan/execute"],
  ]) {
    safety.assertAllowedGateRequest(method, route);
  }

  // Permanently forbidden routes
  for (const [method, route] of [
    ["POST", "/v1/release"],
    ["POST", "/v1/hold/release"],
    ["POST", "/v1/trust/promote"],
    ["POST", "/v1/arm"],
  ]) {
    assert.throws(() => safety.assertAllowedGateRequest(method, route));
  }

  // Two-step live execution preconditions
  assert.throws(() =>
    safety.assertLiveExecutionPreconditions({
      liveDispatchArmed: false,
      stopMeansConfirmed: true,
      softwareHoldLatched: false,
      proposalIdOrHash: "prop-1",
      confirmationMethod: "ring_hold",
      holdDurationMs: 1200,
    })
  );
  assert.throws(() =>
    safety.assertLiveExecutionPreconditions({
      liveDispatchArmed: true,
      stopMeansConfirmed: true,
      softwareHoldLatched: false,
      proposalIdOrHash: "prop-1",
      confirmationMethod: "ring_hold",
      holdDurationMs: 400, // too short (< 1000 ms)
    })
  );
  assert.throws(() =>
    safety.assertLiveExecutionPreconditions({
      liveDispatchArmed: true,
      stopMeansConfirmed: true,
      softwareHoldLatched: true, // HOLD active
      proposalIdOrHash: "prop-1",
      confirmationMethod: "head_nod",
    })
  );
  // Valid >= 1.0 s Ring hold & valid Head Nod pass
  safety.assertLiveExecutionPreconditions({
    liveDispatchArmed: true,
    stopMeansConfirmed: true,
    softwareHoldLatched: false,
    proposalIdOrHash: "prop-1",
    confirmationMethod: "ring_hold",
    holdDurationMs: 1050,
  });
  safety.assertLiveExecutionPreconditions({
    liveDispatchArmed: true,
    stopMeansConfirmed: true,
    softwareHoldLatched: false,
    proposalIdOrHash: "prop-1",
    confirmationMethod: "head_nod",
  });

  // Zero-pixel JEPA checks
  assert.equal(
    safety.validateZeroPixelPayload({ pixels_included: false, max_temp_c: 68.4 }).ok,
    true
  );
  assert.equal(
    safety.validateZeroPixelPayload({ pixels_included: true }).ok,
    false
  );
  assert.equal(
    safety.validateZeroPixelPayload({ image_base64: "AAAA" }).ok,
    false
  );
  assert.equal(
    safety.validateZeroPixelPayload({ blob: "x".repeat(4200) }).ok,
    false
  );
});

test("voice parser prioritizes STOP over actions, parses fleet/autonomy/duck commands, and IMU nod detector filters noise", async () => {
  const voice = await import("../src/voice-intent.ts");

  // Priority-0 STOP beats action words
  const mixed = voice.parseVoiceCommand("duck walk forward wait stop now");
  assert.equal(mixed.kind, "hold_all");
  assert.equal(mixed.priorityStop, true);

  // Scoped fleet hold
  const scoped = voice.parseVoiceCommand("hold aisle a");
  assert.equal(scoped.kind, "fleet_hold_scope");
  assert.equal(scoped.scopeUri, "site://hall-a/aisle-a");

  // Autonomy start/stop/step
  assert.equal(voice.parseVoiceCommand("start autonomous patrol").kind, "autonomy_start");
  assert.equal(voice.parseVoiceCommand("stop autonomy").kind, "autonomy_stop");
  assert.equal(voice.parseVoiceCommand("step autonomy").kind, "autonomy_step");

  // Fleet dispatch & Microduck presets
  assert.equal(voice.parseVoiceCommand("dispatch rack 12 cooling failure").kind, "fleet_dispatch");
  const crawl = voice.parseVoiceCommand("duck crawl under rack");
  assert.equal(crawl.kind, "duck_preset");
  assert.equal(crawl.presetId, "under-rack-crawl");

  // PCM audio RMS level
  const quiet = new Uint8Array(64);
  assert.equal(voice.computePcmRmsLevel(quiet), 0);
  const loud = new Uint8Array(64);
  const dv = new DataView(loud.buffer);
  for (let i = 0; i < 32; i += 1) dv.setInt16(i * 2, 12000, true);
  assert.ok(voice.computePcmRmsLevel(loud) > 0.5);

  // IMU head-nod detector: ignores single-sample spike, detects deliberate dip+return
  const nod = new voice.ImuNodDetector();
  assert.equal(nod.ingest(9.8, 1000), false);
  assert.equal(nod.ingest(9.8, 1100), false);
  assert.equal(nod.ingest(7.6, 1200), false); // dip starts
  assert.equal(nod.ingest(9.7, 1250), false); // too fast (< 150 ms bump)
  assert.equal(nod.ingest(9.7, 1500), true);  // confirmed recovery at 300 ms
  assert.equal(nod.ingest(7.5, 1700), false); // cooldown blocks immediate re-fire
  assert.equal(nod.ingest(9.8, 2000), false);
});

test("G2 HUD layouts (including Home ListContainerProperty) pass SDK validateEvenHubPageContainer across all 8 modes", async () => {
  const hud = await import("../src/hud-layout.ts");
  const md = await import("../src/microduck.ts");
  const fleet = await import("../src/fleet-autonomy.ts");

  const baseState = {
    mode: "home",
    homeIndex: 0,
    voiceMicOpen: true,
    voiceSource: "glasses",
    voiceAudioLevel: 0.6,
    voiceSpeakerRole: "self",
    voiceDirectionDeg: 12,
    voicePhraseIndex: 0,
    lastVoiceTranscript: "duck crawl",
    lastVoiceSummary: "Propose Microduck under-rack crawl.",
    imuNodEnabled: true,
    lastInputSource: "RING",
    ringHoldingConfirm: false,
    liveDispatchArmed: false,
    stopMeansConfirmed: false,
    fleetUseLive: false,
    fleetBoard: fleet.createPracticeFleetBoard(),
    fleetMissionIndex: 0,
    autonomy: fleet.createInitialAutonomySnapshot(),
    microduckIndex: 0,
    microduckUseLive: false,
    microduckLive: md.MICRODUCK_PRACTICE_SCENARIOS[0],
    duckMoveIndex: 0,
    lastDuckProposal: md.simulatePracticeProposal(md.MICRODUCK_MOVE_PRESETS[0], false),
    lastExecutionStatus: "",
    practiceIndex: 0,
    practiceHoldLatched: false,
    lastArmProposal: null,
    liveGate: {
      reachable: true,
      baseUrl: "http://192.168.1.50:8785",
      checkedAtIso: "2026-12-21T00:00:00Z",
      cellName: "bob-so101",
      trustTier: "L0_OBSERVE",
      softwareHold: false,
      stopMeans: "ISO 13850 E-stop",
      activitySummary: "Idle",
      pendingPhoneApproval: false,
      thermalPeakC: 34.2,
      thermalTrustworthy: true,
    },
    cardIndex: 0,
    localCaptions: [],
    holdBanner: "",
    glassesConnected: true,
    glassesWearing: true,
    batteryLevel: 84,
  };

  for (const mode of [
    "home",
    "voice",
    "fleet",
    "microduck",
    "duck_moves",
    "arm",
    "hearaura",
    "safety",
  ]) {
    const st = { ...baseState, mode };
    const startup = hud.buildStartupPage(st);
    const rebuild = hud.buildRebuildPage({
      ...st,
      holdBanner: "CONFIRMED BY GATE: Software HOLD latched (0 PL/SIL).",
    });
    assert.equal(validateEvenHubPageContainer(startup).valid, true, `startup ${mode}`);
    assert.equal(validateEvenHubPageContainer(rebuild).valid, true, `rebuild ${mode}`);
    if (mode === "home") {
      assert.equal((startup.listObject ?? []).length, 1, "Home uses ListContainerProperty");
    }
    for (const c of [...(startup.textObject ?? []), ...(startup.listObject ?? [])]) {
      assert.ok((c.xPosition ?? 0) + (c.width ?? 0) <= 576);
      assert.ok((c.yPosition ?? 0) + (c.height ?? 0) <= 288);
    }
  }
});

test("source scan: zero forbidden HOLD-release/torque-cut tokens and zero em/en dashes", () => {
  const filesToScan = [
    "app.json",
    "index.html",
    "README.md",
    "STORE_LISTING.md",
    "store-description.txt",
    "src/safety.ts",
    "src/voice-intent.ts",
    "src/fleet-autonomy.ts",
    "src/microduck.ts",
    "src/practice-cell.ts",
    "src/gate-client.ts",
    "src/hud-layout.ts",
    "src/main.ts",
  ];
  for (const rel of filesToScan) {
    const content = fs.readFileSync(path.join(ROOT, rel), "utf8");
    assert.equal(content.includes("\u2014"), false, `No em-dash in ${rel}`);
    assert.equal(content.includes("\u2013"), false, `No en-dash in ${rel}`);
    if (rel.startsWith("src/")) {
      for (const banned of ["robot.relax", "safety-rated", "certified"]) {
        assert.equal(content.includes(banned), false, `Forbidden token ${banned} in ${rel}`);
      }
    }
  }
});

test("gate-client integrates Fleet ShopSwarm, Watch Space Autonomy, Microduck two-step execute, Bearer auth, and HOLD", async () => {
  const client = await import("../src/gate-client.ts");
  const md = await import("../src/microduck.ts");
  const fleet = await import("../src/fleet-autonomy.ts");

  let sawBearer = false;
  let lastAutoAction = null;
  let lastExecBody = null;
  let lastSwarmTask = null;

  const server = http.createServer((req, res) => {
    if (req.headers.authorization === "Bearer local-op-token") {
      sawBearer = true;
    }
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      const body = bodyStr ? JSON.parse(bodyStr) : {};
      res.setHeader("Content-Type", "application/json");

      if (req.method === "GET" && req.url === "/v1/swarm/board") {
        res.end(
          JSON.stringify({
            tasks: [{ task_id: "t-1", title: "Inspect Rack 12", role: "microduck", scope_uri: "site://hall-a/aisle-a", status: "open", priority: "high" }],
            holds: [],
          })
        );
      } else if (req.method === "GET" && req.url === "/v1/interop/status") {
        res.end(
          JSON.stringify({
            peers: [{ peer_id: "microduck-01", role: "microduck", state: "active", trust_tier: "L1_ATOMIC", zone_id: "zone:rack-12" }],
          })
        );
      } else if (req.method === "GET" && req.url === "/v1/sensors/fabric") {
        res.end(JSON.stringify({ passed: true }));
      } else if (req.method === "POST" && req.url === "/v1/swarm/tasks") {
        lastSwarmTask = body;
        res.end(JSON.stringify({ ok: true, task_id: "task-r12-new" }));
      } else if (req.method === "POST" && req.url === "/v1/swarm/hold") {
        res.end(JSON.stringify({ ok: true, scope_uri: body.scope_uri }));
      } else if (req.method === "POST" && req.url === "/v1/autonomy/runner") {
        lastAutoAction = body.action;
        res.end(
          JSON.stringify({
            running: body.action !== "stop",
            dry_run: Boolean(body.dry_run),
            stage: body.action === "stop" ? "IDLE" : "WATCHING_IDLE",
            lease_valid: true,
            heartbeat_remaining_s: body.action === "stop" ? 0 : 30,
            cycles_completed: 2,
            status: `runner_${body.action}`,
          })
        );
      } else if (req.method === "POST" && req.url === "/v1/microduck/propose") {
        res.end(
          JSON.stringify({
            ok: true,
            decision: "ALLOW",
            proposal_id: "prop-duck-77",
            code: "MICRODUCK_ENVELOPE_OK",
            reason: "Clamped ok",
            clamped: { vx: 0.12, vy: 0, vyaw: 0, duration_s: 2.0 },
          })
        );
      } else if (req.method === "POST" && req.url === "/v1/microduck/execute") {
        lastExecBody = body;
        res.end(JSON.stringify({ ok: true, executed: true, code: "EXECUTED", reason: "Dispatched via robotd" }));
      } else if (req.method === "POST" && req.url === "/v1/hold") {
        res.end(JSON.stringify({ ok: true, software_hold: true }));
      } else {
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "not_found" }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const tok = "local-op-token";

  try {
    const board = await client.pollFleetBoard(baseUrl, tok);
    assert.equal(board.reachable, true);
    assert.equal(board.tasks.length, 1);
    assert.equal(board.robots.length, 1);
    assert.equal(board.hardGatesPassed, true);
    assert.equal(sawBearer, true);

    const dispatched = await client.dispatchSwarmMission(baseUrl, fleet.FLEET_MISSION_PRESETS[0], tok);
    assert.equal(dispatched.ok, true);
    assert.equal(dispatched.taskId, "task-r12-new");
    assert.equal(lastSwarmTask.created_by, "even_hub_g2");

    const autoStart = await client.controlAutonomyRunner(baseUrl, "start", false, tok);
    assert.equal(autoStart.running, true);
    assert.equal(autoStart.stage, "WATCHING_IDLE");
    assert.equal(lastAutoAction, "start");

    const autoHb = await client.controlAutonomyRunner(baseUrl, "heartbeat", false, tok);
    assert.equal(autoHb.heartbeatRemainingS, 30);
    assert.equal(lastAutoAction, "heartbeat");

    // Two-step Microduck propose -> >= 1.0 s Ring hold execute
    const prop = await client.proposeMicroduckMove(baseUrl, md.MICRODUCK_MOVE_PRESETS[0], tok);
    assert.equal(prop.proposalId, "prop-duck-77");

    // Must refuse when Live Dispatch is OFF
    await assert.rejects(() =>
      client.executeMicroduckProposal(
        baseUrl,
        prop,
        {
          liveDispatchArmed: false,
          stopMeansConfirmed: true,
          softwareHoldLatched: false,
          proposalIdOrHash: prop.proposalId,
          confirmationMethod: "ring_hold",
          holdDurationMs: 1200,
        },
        tok
      )
    );

    // Succeeds when Armed + stop means confirmed + >= 1.0 s Ring hold
    const execRes = await client.executeMicroduckProposal(
      baseUrl,
      prop,
      {
        liveDispatchArmed: true,
        stopMeansConfirmed: true,
        softwareHoldLatched: false,
        proposalIdOrHash: prop.proposalId,
        confirmationMethod: "ring_hold",
        holdDurationMs: 1200,
      },
      tok
    );
    assert.equal(execRes.ok, true);
    assert.equal(execRes.executed, true);
    assert.equal(lastExecBody.proposal_id, "prop-duck-77");
    assert.equal(lastExecBody.confirmed_by, "even_g2_ring_hold");

    const fHold = await client.sendScopedFleetHold(baseUrl, "site://hall-a/aisle-a", "voice_stop", tok);
    assert.equal(fHold.ok, true);
    assert.equal(fHold.confirmedByGate, true);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
