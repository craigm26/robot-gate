// node --test scripts/lidar-sensor-bridge.test.mjs
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, test } from "node:test";

import { createAuthQrSession, consumeAuthQrSession, enrollTotp, generateTotpCode } from "./autonomy-lease.mjs";
import { createLidarSensorBridge, measureDepthRegion, normalizePhoneMeasurement, pickPhoneAddress } from "./lidar-sensor-bridge.mjs";

const TOKEN = "test-token-0123456789";
let bridge;
let base;

before(async () => {
  bridge = createLidarSensorBridge({ host: "127.0.0.1", port: 0, httpsPort: null, token: TOKEN });
  const info = await bridge.start();
  base = `http://127.0.0.1:${info.port}`;
});
after(() => bridge.close());

const JPEG = Buffer.alloc(100, 0xff).toString("base64");
const pose = (x, y = 0, z = 0) => [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, x, y, z, 1];

async function post(path, body, token = TOKEN) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["X-Graft-Sensor-Token"] = token;
  const res = await fetch(base + path, { method: "POST", headers, body: JSON.stringify(body ?? {}) });
  return { status: res.status, json: await res.json() };
}
const ingest = (extra) => post("/v1/ingest/rgbd", { rgbBase64: JPEG, rgbWidth: 640, rgbHeight: 480, ...extra });

test("ingest rejects a wrong or missing token", async () => {
  assert.equal((await ingest({})).status, 200);
  assert.equal((await post("/v1/ingest/rgbd", { rgbBase64: JPEG }, "wrong")).status, 401);
  assert.equal((await post("/v1/ingest/rgbd", { rgbBase64: JPEG }, null)).status, 401);
});

test("reanchor needs the token, so a stranger on the LAN cannot clear the stand warning", async () => {
  await ingest({ sessionId: "s-reanchor", cameraPose4x4: pose(0) });
  await ingest({ sessionId: "s-reanchor", cameraPose4x4: pose(0.05) });
  assert.equal(bridge.state.standMovedMm, 50);
  assert.equal((await post("/v1/reanchor", {}, null)).status, 401);
  assert.equal(bridge.state.standMovedMm, 50);
  assert.equal((await post("/v1/reanchor", {})).status, 200);
  assert.equal(bridge.state.standMovedMm, 0);
});

test("a new ARKit session re-anchors instead of reporting a bumped stand", async () => {
  await ingest({ sessionId: "s-A", cameraPose4x4: pose(0), trackingState: "normal" });
  const moved = await ingest({ sessionId: "s-A", cameraPose4x4: pose(0.1) });
  assert.equal(moved.json.standMovedMm, 100);
  // App restarted tracking: world origin moved by 2 m, stand did not.
  const fresh = await ingest({ sessionId: "s-B", cameraPose4x4: pose(2) });
  assert.equal(fresh.json.standMovedMm, 0);
  assert.equal(fresh.json.reanchored, true);
  const again = await ingest({ sessionId: "s-B", cameraPose4x4: pose(2.02) });
  assert.equal(again.json.standMovedMm, 20);
});

test("stand stability is unknown while ARKit tracking is limited", async () => {
  await ingest({ sessionId: "s-C", cameraPose4x4: pose(0), trackingState: "limited" });
  const h = await (await fetch(base + "/health")).json();
  assert.equal(h.trackingState, "limited");
  assert.equal(h.standStable, null);
  await ingest({ sessionId: "s-C", cameraPose4x4: pose(0), trackingState: "normal" });
  assert.equal((await (await fetch(base + "/health")).json()).standStable, true);
});

test("phone measurements are stored, listed newest first and shown in health", async () => {
  const m = {
    label: "gripper to table",
    distanceMm: 182.4,
    verticalMm: -180.1,
    horizontalMm: 28.9,
    quality: "good",
    concerns: [],
    aWorldM: [0.1, 0.5, -1],
    bWorldM: [0.12, 0.32, -1.02],
    aImage: [0.5, 0.4],
    bImage: [0.5, 0.6],
    aDepthMm: 1000,
    bDepthMm: 1010,
    sessionId: "s-B",
  };
  assert.equal((await post("/v1/measurements", m, null)).status, 401);
  assert.equal((await post("/v1/measurements", { ...m, aWorldM: [1, 2] })).status, 400);
  const ok = await post("/v1/measurements", m);
  assert.equal(ok.status, 200);
  assert.equal(ok.json.measurement.source, "graft-eye");
  await post("/v1/measurements", { ...m, label: "second" });
  const list = await (await fetch(base + "/measurements")).json();
  assert.equal(list.measurements[0].label, "second");
  const h = await (await fetch(base + "/health")).json();
  assert.equal(h.lastMeasurement.label, "second");
  for (let i = 0; i < 30; i += 1) await post("/v1/measurements", { ...m, label: `n${i}` });
  assert.equal(bridge.state.measurements.length, 20);
});

test("normalizePhoneMeasurement refuses nonsense", () => {
  assert.equal(normalizePhoneMeasurement(null).ok, false);
  assert.equal(normalizePhoneMeasurement({ distanceMm: -1, aWorldM: [0, 0, 0], bWorldM: [0, 0, 0] }).ok, false);
  assert.equal(normalizePhoneMeasurement({ distanceMm: "x", aWorldM: [0, 0, 0], bWorldM: [0, 0, 0] }).ok, false);
  const r = normalizePhoneMeasurement({ distanceMm: 5, aWorldM: [0, 0, 0], bWorldM: [0, 0, 0.005], quality: "perfect" });
  assert.equal(r.measurement.quality, "check");
});

test("bridge region median matches GraftEyeKit (DepthGridTests.testBoxMatchesBridgeArithmetic)", () => {
  const w = 256;
  const h = 192;
  const depthU16 = new Uint16Array(w * h);
  for (let y = 0; y < h; y += 1) for (let x = 0; x < w; x += 1) depthU16[y * w + x] = 100 + x;
  const r = measureDepthRegion({ depthU16, depthWidth: w, depthHeight: h, rgbWidth: 640, rgbHeight: 480 }, { x: 0.5, y: 0.5 });
  assert.equal(r.median_mm, 227.5);
  assert.equal(r.min_mm, 222);
  assert.equal(r.max_mm, 233);
});

test("pickPhoneAddress prefers the home Wi-Fi over Tailscale and Docker", () => {
  assert.equal(
    pickPhoneAddress([
      { iface: "tailscale0", address: "100.122.199.6" },
      { iface: "docker0", address: "172.17.0.1" },
      { iface: "wlan0", address: "192.168.68.94" },
    ]),
    "192.168.68.94",
  );
  assert.equal(pickPhoneAddress([{ iface: "tailscale0", address: "100.1.2.3" }]), "100.1.2.3");
  assert.equal(pickPhoneAddress([]), "127.0.0.1");
});

test("Safari GET / requires valid token and never embeds the server token in HTML", async () => {
  const unauth = await fetch(base + "/");
  assert.equal(unauth.status, 401);
  assert.equal(unauth.headers.get("referrer-policy"), "no-referrer");
  const unauthBody = await unauth.text();
  assert.equal(unauthBody.includes(TOKEN), false);

  const wrong = await fetch(base + "/?token=wrong-token-123456");
  assert.equal(wrong.status, 401);
  const wrongBody = await wrong.text();
  assert.equal(wrongBody.includes(TOKEN), false);

  const ok = await fetch(base + `/?token=${encodeURIComponent(TOKEN)}`);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get("cache-control"), "no-store");
  assert.equal(ok.headers.get("referrer-policy"), "no-referrer");
  const okBody = await ok.text();
  assert.equal(okBody.includes(TOKEN), false);
  assert.equal(okBody.includes("history.replaceState"), true);
});

test("Generic ephemeral helper device (iPad / Android) declares capabilities with zero actuation authority", async () => {
  const rgbBase64 = Buffer.alloc(128, 0xaa).toString("base64");
  const ing = await fetch(base + "/v1/ingest/rgbd", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Graft-Sensor-Token": TOKEN },
    body: JSON.stringify({
      rgbBase64,
      rgbWidth: 640,
      rgbHeight: 480,
      hasLidar: false,
      deviceName: "iPad Pro Bench Helper",
      deviceType: "ipad",
      capabilities: ["rgb", "imu", "wide_rgb"],
    }),
  });
  assert.equal(ing.status, 200);
  const h = await (await fetch(base + "/health")).json();
  assert.equal(h.helperSchema, "graft.helper_sensor/0.1");
  assert.equal(h.ephemeral, true);
  assert.equal(h.authority, "none");
  assert.equal(h.deviceType, "ipad");
  assert.equal(h.sourceTag, "[iPAD]");
  assert.deepEqual(h.capabilities, ["imu", "rgb", "wide_rgb"]);
});

test("LAN Auth QR endpoints (/auth and /v1/auth/approve) approve remembered TOTP device cleanly", async () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-bridge-auth-"));
  const authBridge = createLidarSensorBridge({ host: "127.0.0.1", port: 0, httpsPort: null, token: TOKEN, workspaceDir: wsDir });
  const info = await authBridge.start();
  const authBase = `http://127.0.0.1:${info.port}`;
  try {
    const enrolled = enrollTotp(wsDir, { accountName: "bob-bridge" });
    assert.equal(enrolled.ok, true);
    const sess = createAuthQrSession(wsDir, { approveBaseUrl: authBase, ttlMinutes: 60 });
    assert.equal(sess.ok, true);

    // Missing session param -> 400
    const missing = await fetch(authBase + "/auth");
    assert.equal(missing.status, 400);

    // Valid session param -> 200 mobile approval page with no-store & one-time-code autofill
    const page = await fetch(authBase + `/auth?session=${encodeURIComponent(sess.sessionId)}`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("cache-control"), "no-store");
    assert.equal(page.headers.get("referrer-policy"), "no-referrer");
    const html = await page.text();
    assert(html.includes('autocomplete="one-time-code"'));
    assert(!html.includes(enrolled.secretBase32), "Auth page must never leak TOTP secret");

    // Submitting valid 6-digit TOTP approves session
    const code = generateTotpCode(enrolled.secretBase32);
    const approveRes = await fetch(authBase + "/v1/auth/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sessionId: sess.sessionId, totpCode: code }),
    });
    assert.equal(approveRes.status, 200);
    const approveJson = await approveRes.json();
    assert.equal(approveJson.ok, true);
    assert.equal(approveJson.status, "approved");

    // Session is now consumable by Workbench polling
    const consumed = consumeAuthQrSession(wsDir, sess.sessionId);
    assert.equal(consumed.ok, true);
    assert.equal(consumed.status, "approved");
  } finally {
    await authBridge.close();
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
