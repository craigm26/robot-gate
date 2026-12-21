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

test("app.json and store-description.txt satisfy Even Hub manifest and review constraints", () => {
  const manifest = JSON.parse(
    fs.readFileSync(path.join(ROOT, "app.json"), "utf8")
  );
  assert.match(manifest.package_id, /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/);
  assert.ok(manifest.name.length >= 1 && manifest.name.length <= 20);
  assert.equal(/even/i.test(manifest.name), false, "Name must not contain 'Even'");
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.equal(manifest.min_sdk_version, "0.0.16");
  assert.equal(manifest.entrypoint, "index.html");
  assert.equal(Array.isArray(manifest.permissions), true);
  for (const perm of manifest.permissions) {
    assert.equal(typeof perm.name, "string");
    assert.ok(perm.desc.length >= 1 && perm.desc.length <= 300);
    if (perm.name === "network") {
      assert.equal(Array.isArray(perm.whitelist), true);
    }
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
    const r = pixels[i];
    const g = pixels[i + 1];
    const b = pixels[i + 2];
    const a = pixels[i + 3];
    if (a === 0) return false;
    assert.deepEqual(
      [r, g, b, a],
      [0xf4, 0xf4, 0xf4, 0xff],
      `Pixel (${x},${y}) must be transparent or opaque #F4F4F4`
    );
    return true;
  };

  let litCount = 0;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      if (isLit(x, y)) litCount += 1;
    }
  }
  assert.ok(litCount > 0, "Icon must contain lit pixels");

  const consumed = new Uint8Array(width * height);
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const idx = y * width + x;
      if (consumed[idx] || !isLit(x, y)) continue;
      assert.ok(x + 1 < width && y + 1 < height, `2x2 block cannot sit on last row/col at (${x},${y})`);
      for (const [dx, dy] of [
        [0, 0],
        [1, 0],
        [0, 1],
        [1, 1],
      ]) {
        const nx = x + dx;
        const ny = y + dy;
        const nIdx = ny * width + nx;
        assert.equal(isLit(nx, ny), true, `Missing 2x2 neighbor at (${nx},${ny})`);
        assert.equal(consumed[nIdx], 0, `Overlapping 2x2 block at (${nx},${ny})`);
        consumed[nIdx] = 1;
      }
    }
  }
});

test("safety module enforces read-only + dry-run propose + POST /v1/hold and blocks live execution", async () => {
  const safety = await import("../src/safety.ts");
  assert.equal(
    safety.SOFTWARE_HOLD_LABEL,
    "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies."
  );

  // Allowed routes
  safety.assertAllowedGateRequest("GET", "/v1/health");
  safety.assertAllowedGateRequest("GET", "/v1/status");
  safety.assertAllowedGateRequest("GET", "/v1/activity");
  safety.assertAllowedGateRequest("GET", "/v1/microduck/status");
  safety.assertAllowedGateRequest("GET", "/v1/microduck/thermal");
  safety.assertAllowedGateRequest("GET", "/v1/microduck/thermal/history");
  safety.assertAllowedGateRequest("POST", "/v1/hold");
  safety.assertAllowedGateRequest("POST", "/v1/microduck/propose");

  // Forbidden actuation / approval / arming / release routes
  for (const [method, route] of [
    ["POST", "/v1/plan/execute"],
    ["POST", "/v1/microduck/execute"],
    ["POST", "/v1/arm"],
    ["POST", "/v1/authorize"],
    ["POST", "/v1/hold/release"],
    ["POST", "/v1/promote"],
  ]) {
    assert.throws(() => safety.assertAllowedGateRequest(method, route));
  }

  // Zero-pixel JEPA checks
  assert.equal(
    safety.validateZeroPixelPayload({
      schema: "graft.jepa_observation/0.1",
      pixels_included: false,
      max_temp_c: 68.4,
      trustworthy: true,
    }).ok,
    true
  );
  assert.equal(
    safety.validateZeroPixelPayload({ pixels_included: true, max_temp_c: 30 }).ok,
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

test("microduck module clamps twists to microduck_facts limits and fails closed on untrusted thermal", async () => {
  const md = await import("../src/microduck.ts");

  const clamped = md.clampMicroduckTwist({
    vx: 1.5,
    vy: -0.9,
    vyaw: 4.0,
    duration_s: 30.0,
  });
  assert.deepEqual(clamped, { vx: 0.2, vy: -0.1, vyaw: 1.0, duration_s: 5.0 });

  // Trusted hotspot radar bar shows '#' marker
  const hotBar = md.renderAzimuthRadarBar(md.MICRODUCK_PRACTICE_SCENARIOS[0].thermal);
  assert.match(hotBar, /^L\[.*#.*\]R$/);

  // Untrusted I2C error radar bar fails closed
  const faultBar = md.renderAzimuthRadarBar(md.MICRODUCK_PRACTICE_SCENARIOS[4].thermal);
  assert.match(faultBar, /UNTRUSTED THERMAL/);

  // Practice proposal denied when HOLD latched for move, allowed for stop
  const moveDenied = md.simulatePracticeProposal(md.MICRODUCK_MOVE_PRESETS[0], true);
  assert.equal(moveDenied.decision, "DENY");
  assert.equal(moveDenied.code, "HOLD_ACTIVE");

  const stopAllowed = md.simulatePracticeProposal(md.MICRODUCK_MOVE_PRESETS[5], true);
  assert.equal(stopAllowed.decision, "ALLOW");
  assert.equal(stopAllowed.action, "stop");
});

test("G2 HUD startup and rebuild layouts pass SDK validateEvenHubPageContainer across all 6 modes", async () => {
  const hud = await import("../src/hud-layout.ts");
  const md = await import("../src/microduck.ts");
  const baseLive = {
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
  };

  for (const mode of [
    "microduck",
    "duck_moves",
    "practice",
    "live",
    "hearaura",
    "safety",
  ]) {
    const state = {
      mode,
      microduckIndex: 0,
      microduckUseLive: false,
      microduckLive: md.MICRODUCK_PRACTICE_SCENARIOS[0],
      duckMoveIndex: 0,
      lastDuckProposal: md.simulatePracticeProposal(md.MICRODUCK_MOVE_PRESETS[0], false),
      practiceIndex: 0,
      practiceHoldLatched: false,
      cardIndex: 0,
      liveGate: baseLive,
      holdBanner: "",
      localCaptions: [],
      glassesConnected: true,
      batteryLevel: 84,
    };
    const startup = hud.buildStartupPage(state);
    const rebuild = hud.buildRebuildPage({
      ...state,
      holdBanner: "CONFIRMED BY GATE: Software HOLD latched (0 PL/SIL).",
    });
    assert.equal(validateEvenHubPageContainer(startup).valid, true);
    assert.equal(validateEvenHubPageContainer(rebuild).valid, true);
    for (const txt of startup.textObject ?? []) {
      assert.ok((txt.xPosition ?? 0) + (txt.width ?? 0) <= 576);
      assert.ok((txt.yPosition ?? 0) + (txt.height ?? 0) <= 288);
    }
  }
});

test("source scan: zero forbidden live-actuation endpoints and zero em/en dashes", () => {
  const filesToScan = [
    "app.json",
    "index.html",
    "README.md",
    "STORE_LISTING.md",
    "store-description.txt",
    "src/safety.ts",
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
      for (const banned of [
        "/v1/plan/execute",
        "/v1/microduck/execute",
        "/v1/arm",
        "/v1/authorize",
        "/v1/hold/release",
        "robot.relax",
        "safety-rated",
        "certified",
      ]) {
        assert.equal(
          content.includes(banned),
          false,
          `Forbidden token ${banned} in ${rel}`
        );
      }
    }
  }
});

test("gate-client polls live Microduck status, zero-pixel thermal history, dry-run propose, and fail-loud HOLD", async () => {
  const client = await import("../src/gate-client.ts");
  const md = await import("../src/microduck.ts");
  let holdFail = false;
  let leakPixels = false;
  let receivedHoldBody = null;
  let receivedProposeBody = null;
  let sawIncludeGridFalse = false;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const bodyStr = Buffer.concat(chunks).toString("utf8");
      res.setHeader("Content-Type", "application/json");
      if (req.method === "GET" && req.url === "/v1/health") {
        res.end(JSON.stringify({ ok: true, service: "robot-gate", cell_id: "bob-bench" }));
      } else if (req.method === "GET" && req.url === "/v1/status") {
        res.end(
          JSON.stringify({
            cell_id: "bob-bench",
            trust_tier: "L0_OBSERVE",
            software_hold: false,
            stop_means: { kind: "iso13850_estop", label: "Red ISO 13850 E-stop" },
          })
        );
      } else if (req.method === "GET" && req.url === "/v1/activity") {
        res.end(JSON.stringify({ state: "idle", summary: "Waiting for phone approval", pending_approval: true }));
      } else if (req.method === "GET" && req.url === "/v1/microduck/status") {
        res.end(
          JSON.stringify({
            ok: true,
            connected: true,
            state: "idle",
            held: false,
            trust_level: "L0_OBSERVE",
            health: { ok: true, battery_v: 7.5 },
            hard_gates: { passed: true, violations: [] },
            thermal: {
              sensor: "mlx90640_qwiic_110deg",
              i2c_addr: "0x33",
              status: "ok",
              trustworthy: true,
              stale: false,
              max_temp_c: 68.4,
              mean_temp_c: 29.1,
              hotspot_az_deg: 18,
              hotspot_el_deg: -4,
              fused_hotspot_dist_m: 0.62,
              hot_spot_detected: true,
            },
          })
        );
      } else if (req.method === "GET" && req.url?.startsWith("/v1/microduck/thermal?")) {
        if (req.url.includes("include_grid=false")) {
          sawIncludeGridFalse = true;
        }
        if (leakPixels) {
          res.end(JSON.stringify({ max_temp_c: 71.2, trustworthy: true, image_base64: "LEAK" }));
        } else {
          res.end(
            JSON.stringify({
              sensor: "mlx90640_qwiic_110deg",
              i2c_addr: "0x33",
              status: "ok",
              trustworthy: true,
              stale: false,
              max_temp_c: 68.4,
              min_temp_c: 23.0,
              mean_temp_c: 29.1,
              hotspot_az_deg: 18,
              hotspot_el_deg: -4,
              fused_hotspot_dist_m: 0.62,
              hot_spot_detected: true,
              cold_leak_detected: false,
              human_presence_detected: false,
              pixels_included: false,
            })
          );
        }
      } else if (req.method === "GET" && req.url?.startsWith("/v1/microduck/thermal/history")) {
        res.end(
          JSON.stringify({
            frames: [
              { max_temp_c: 29.4 },
              { max_temp_c: 44.2 },
              { max_temp_c: 68.4 },
            ],
          })
        );
      } else if (req.method === "POST" && req.url === "/v1/microduck/propose") {
        receivedProposeBody = JSON.parse(bodyStr || "{}");
        res.end(
          JSON.stringify({
            ok: true,
            decision: "ALLOW",
            proposal_id: "prop-duck-001",
            code: "MICRODUCK_ENVELOPE_OK",
            reason: "Dry-run checked; approve at operator terminal",
            clamped: { vx: 0.12, vy: 0.0, vyaw: 0.0, duration_s: 2.0 },
          })
        );
      } else if (req.method === "POST" && req.url === "/v1/hold") {
        receivedHoldBody = JSON.parse(bodyStr || "{}");
        if (holdFail) {
          res.statusCode = 503;
          res.end(JSON.stringify({ error: "bus_unreachable" }));
        } else {
          res.end(JSON.stringify({ ok: true, software_hold: true }));
        }
      } else if (req.method === "GET" && req.url === "/captions") {
        res.end(JSON.stringify({ lines: ["Server 12 cooling alert", "Fan bay R12-B4 hot"] }));
      } else {
        res.statusCode = 404;
        res.end(JSON.stringify({ error: "not_found" }));
      }
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const duckSnap = await client.pollMicroduckTelemetry(baseUrl);
    assert.equal(duckSnap.reachable, true);
    assert.equal(duckSnap.connected, true);
    assert.equal(duckSnap.batteryV, 7.5);
    assert.equal(duckSnap.batteryBelowFloor, false);
    assert.equal(duckSnap.thermal.maxTempC, 68.4);
    assert.equal(duckSnap.thermal.hotspotAzDeg, 18);
    assert.equal(duckSnap.thermal.fusedHotspotDistM, 0.62);
    assert.equal(duckSnap.thermal.hotSpotDetected, true);
    assert.deepEqual(duckSnap.thermalHistoryPeakC, [29.4, 44.2, 68.4]);
    assert.equal(sawIncludeGridFalse, true, "Must request include_grid=false");

    // Zero-pixel guard must mark thermal untrustworthy on pixel leak
    leakPixels = true;
    const leakedDuck = await client.pollMicroduckTelemetry(baseUrl);
    assert.equal(leakedDuck.thermal.trustworthy, false);
    assert.equal(leakedDuck.thermal.maxTempC, null);
    leakPixels = false;

    // Dry-run Microduck proposal
    const prop = await client.proposeMicroduckMove(baseUrl, md.MICRODUCK_MOVE_PRESETS[0]);
    assert.equal(prop.ok, true);
    assert.equal(prop.decision, "ALLOW");
    assert.equal(prop.proposalId, "prop-duck-001");
    assert.equal(receivedProposeBody.action, "move");
    assert.equal(receivedProposeBody.vx, 0.12);

    // Software HOLD succeeds and records source
    const holdOk = await client.sendSoftwareHoldToGate(baseUrl, "even_g2_test");
    assert.equal(holdOk.ok, true);
    assert.equal(holdOk.confirmedByGate, true);
    assert.equal(receivedHoldBody.source, "even_hub_g2");

    // Software HOLD fails loud on HTTP 503
    holdFail = true;
    const holdErr = await client.sendSoftwareHoldToGate(baseUrl, "even_g2_test");
    assert.equal(holdErr.ok, false);
    assert.equal(holdErr.confirmedByGate, false);
    assert.match(holdErr.message, /HOLD FAILED/);

    // Local LAN captions (zero cloud)
    const cap = await client.pollLocalCaptionFeed(`${baseUrl}/captions`);
    assert.equal(cap.ok, true);
    assert.deepEqual(cap.lines, ["Server 12 cooling alert", "Fan bay R12-B4 hot"]);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
