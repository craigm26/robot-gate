#!/usr/bin/env node
/**
 * Graft Robotics Universal iPhone Pro LiDAR & Side-Cam Sensor Bridge (Zero-Dependency Node ESM >=20)
 *
 * Receives live RGB + active ToF LiDAR depth (uint16 mm) + camera intrinsics + 6-DoF ARKit pose
 * over local Wi-Fi from the native SwiftUI/ARKit GraftEye iOS app (or zero-install HTTPS Safari fallback)
 * and serves standardized Graft Envelope 0.3 / OAK-D-compatible sensor endpoints:
 *   POST /v1/ingest/rgbd, GET /health, GET /frame.jpg, GET /depth_vis.png,
 *   GET /pair, POST /measure, POST /v1/reanchor, GET /
 *   POST /v1/measurements, GET /measurements (measurements a person made on the phone)
 *
 * Hardware Safety Boundary: 0 PL/SIL software perception and visual reference only.
 * Never commands motor actuation and NEVER replaces a hardwired ISO 13850 E-stop.
 */

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { approveAuthQrSession } from "./autonomy-lease.mjs";

export const LIDAR_SENSOR_SCHEMA = "graft.lidar_sensor/0.1";
export const HELPER_SENSOR_SCHEMA = "graft.helper_sensor/0.1";
export const SAFETY_NOTICE =
  "0 PL/SIL software perception and depth estimate only; never commands motion and never replaces a hardwired ISO 13850 E-stop.";

const ALLOWED_DEVICE_TYPES = new Set(["iphone", "ipad", "android", "tablet", "desktop", "camera", "helper"]);
const CAPABILITY_RE = /^[a-z0-9_]{2,24}$/;

export function normalizeHelperDeviceType(rawType, deviceName = "") {
  const explicit = String(rawType || "").trim().toLowerCase();
  if (ALLOWED_DEVICE_TYPES.has(explicit)) return explicit;
  const nm = String(deviceName || "").toLowerCase();
  if (nm.includes("ipad")) return "ipad";
  if (nm.includes("iphone")) return "iphone";
  if (nm.includes("android") || nm.includes("pixel") || nm.includes("galaxy")) return "android";
  if (nm.includes("tablet")) return "tablet";
  if (nm.includes("mac") || nm.includes("linux") || nm.includes("desktop") || nm.includes("laptop")) return "desktop";
  if (nm.includes("oak") || nm.includes("cam")) return "camera";
  return "helper";
}

export function normalizeHelperCapabilities(rawCaps, { hasRgb = false, hasLidar = false, hasPose = false } = {}) {
  const out = new Set();
  if (hasRgb) out.add("rgb");
  if (hasLidar) out.add("lidar_depth");
  if (hasPose) out.add("arkit_pose");
  if (Array.isArray(rawCaps)) {
    for (const item of rawCaps.slice(0, 12)) {
      const k = String(item || "").trim().toLowerCase().replace(/[^a-z0-9_]+/g, "_");
      if (CAPABILITY_RE.test(k)) out.add(k);
    }
  }
  return Array.from(out).sort();
}

const MAX_BODY_BYTES = 10 * 1024 * 1024;
const STAND_STABLE_MM = 15;
const MAX_PHONE_MEASUREMENTS = 20;
const CORS_HEADERS = Object.freeze({
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, X-Graft-Sensor-Token",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
});

const round1 = (v) => Math.round(Number(v) * 10) / 10;
const round4 = (v) => Math.round(Number(v) * 10000) / 10000;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));

/* Pure-JS Zero-Dependency PNG Encoder (LiDAR false-color depth maps) */
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(typeStr, data) {
  const typeBuf = Buffer.from(typeStr, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

export function encodeRgbPng(width, height, rgbBuffer) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // Truecolor RGB

  const stride = width * 3;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0;
    rgbBuffer.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const compressed = zlib.deflateSync(raw, { level: 3 });
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", compressed), pngChunk("IEND", Buffer.alloc(0))]);
}

function depthToTurboRgb(t) {
  const x = clamp(t, 0, 1);
  return [
    clamp(Math.round(255 * Math.min(1, Math.max(0, 1.5 - Math.abs(4 * x - 3)))), 0, 255),
    clamp(Math.round(255 * Math.min(1, Math.max(0, 1.5 - Math.abs(4 * x - 2)))), 0, 255),
    clamp(Math.round(255 * Math.min(1, Math.max(0, 1.5 - Math.abs(4 * x - 1)))), 0, 255),
  ];
}

export function renderDepthVisPng(depthU16, width, height, { minMm = 180, maxMm = 1800 } = {}) {
  const rgb = Buffer.alloc(width * height * 3);
  const span = Math.max(100, maxMm - minMm);
  for (let i = 0; i < width * height; i += 1) {
    const d = depthU16[i] || 0;
    const o = i * 3;
    if (d <= 0) {
      rgb[o] = 12;
      rgb[o + 1] = 14;
      rgb[o + 2] = 20;
    } else {
      const [r, g, b] = depthToTurboRgb((d - minMm) / span);
      rgb[o] = r;
      rgb[o + 1] = g;
      rgb[o + 2] = b;
    }
  }
  return encodeRgbPng(width, height, rgb);
}

/* Metric LiDAR Depth & 3D Gap Math */
function medianOfSorted(arr) {
  if (!arr.length) return null;
  const mid = arr.length >> 1;
  return arr.length % 2 === 1 ? arr[mid] : (arr[mid - 1] + arr[mid]) * 0.5;
}

export function measureDepthRegion(state, { x, y, w = 0.04, h = 0.04 } = {}) {
  if (!state.depthU16 || !state.depthWidth || !state.depthHeight) {
    return { ok: false, error: "No LiDAR depth buffer received yet (RGB-only mode active)" };
  }
  const nx = clamp(Number(x), 0, 1);
  const ny = clamp(Number(y), 0, 1);
  if (!Number.isFinite(nx) || !Number.isFinite(ny)) {
    return { ok: false, error: "x and y must be finite numbers in 0..1" };
  }
  const nw = clamp(Number(w || 0.04), 0.01, 0.5);
  const nh = clamp(Number(h || 0.04), 0.01, 0.5);
  const dw = state.depthWidth;
  const dh = state.depthHeight;
  const x0 = clamp(Math.floor((nx - nw * 0.5) * dw), 0, dw - 1);
  const x1 = clamp(Math.ceil((nx + nw * 0.5) * dw), x0 + 1, dw);
  const y0 = clamp(Math.floor((ny - nh * 0.5) * dh), 0, dh - 1);
  const y1 = clamp(Math.ceil((ny + nh * 0.5) * dh), y0 + 1, dh);

  const vals = [];
  let total = 0;
  for (let py = y0; py < y1; py += 1) {
    for (let px = x0; px < x1; px += 1) {
      total += 1;
      const idx = py * dw + px;
      const d = state.depthU16[idx];
      const conf = state.confidenceU8 ? state.confidenceU8[idx] : 2;
      if (d > 50 && d < 8000 && conf >= 1) vals.push(d);
    }
  }
  if (!vals.length) {
    return { ok: false, error: "No valid LiDAR depth pixels in selected region", valid_pct: 0 };
  }
  vals.sort((a, b) => a - b);
  const medMm = round1(medianOfSorted(vals));
  const medM = round4(medMm / 1000);
  const rgbW = state.rgbWidth || 640;
  const rgbH = state.rgbHeight || 480;
  const intr =
    Array.isArray(state.intrinsics) && state.intrinsics.length === 4
      ? state.intrinsics
      : [rgbW * 0.85, rgbW * 0.85, rgbW * 0.5, rgbH * 0.5];
  const [fx, fy, cx, cy] = intr.map(Number);

  return {
    ok: true,
    median_mm: medMm,
    median_m: medM,
    min_mm: vals[0],
    max_mm: vals[vals.length - 1],
    valid_pct: round1((vals.length / Math.max(1, total)) * 100),
    point_cam_m: [
      round4(((nx * rgbW - cx) * medM) / Math.max(1, fx)),
      round4(((ny * rgbH - cy) * medM) / Math.max(1, fy)),
      medM,
    ],
    box_size_mm: [
      round1((nw * rgbW * medMm) / Math.max(1, fx)),
      round1((nh * rgbH * medMm) / Math.max(1, fy)),
    ],
    intrinsics: intr,
  };
}

export function measureTwoPointsGap(state, a, b) {
  if (!Array.isArray(a) || a.length < 2 || !Array.isArray(b) || b.length < 2) {
    return { ok: false, error: "Provide a: [x1, y1] and b: [x2, y2] in normalized 0..1 image coordinates" };
  }
  const ma = measureDepthRegion(state, { x: a[0], y: a[1], w: 0.03, h: 0.03 });
  const mb = measureDepthRegion(state, { x: b[0], y: b[1], w: 0.03, h: 0.03 });
  if (!ma.ok || !mb.ok) {
    return { ok: false, error: `Gap measurement failed: a=${ma.error || "ok"}, b=${mb.error || "ok"}`, a: ma, b: mb };
  }
  const dxMm = round1((mb.point_cam_m[0] - ma.point_cam_m[0]) * 1000);
  const dyMm = round1((mb.point_cam_m[1] - ma.point_cam_m[1]) * 1000);
  const dzMm = round1((mb.point_cam_m[2] - ma.point_cam_m[2]) * 1000);
  return {
    ok: true,
    a: ma,
    b: mb,
    delta_cam_mm: [dxMm, dyMm, dzMm],
    horizontal_gap_mm: round1(Math.abs(dxMm)),
    vertical_gap_mm: round1(dyMm),
    depth_gap_mm: round1(dzMm),
    distance_3d_mm: round1(Math.hypot(dxMm, dyMm, dzMm)),
    safetyNotice: SAFETY_NOTICE,
  };
}

/* Token & Self-Signed LAN TLS Helpers */
export function loadOrCreateSensorToken(workspaceDir) {
  const baseDir = workspaceDir ? path.join(path.resolve(workspaceDir), ".robot-gate") : os.tmpdir();
  const tokPath = path.join(baseDir, "lidar_sensor.token");
  try {
    const existing = fs.readFileSync(tokPath, "utf8").trim();
    if (existing.length >= 16) return { token: existing, tokenPath: tokPath };
  } catch {
    // generate below
  }
  const token = crypto.randomBytes(18).toString("base64url");
  try {
    fs.mkdirSync(baseDir, { recursive: true });
    fs.writeFileSync(tokPath, token + "\n", { mode: 0o600 });
  } catch {
    // non-fatal
  }
  return { token, tokenPath: tokPath };
}

export function getLanAddresses() {
  const out = [];
  for (const [iface, list] of Object.entries(os.networkInterfaces())) {
    for (const item of list || []) {
      if (item && item.family === "IPv4" && !item.internal) out.push({ iface, address: item.address });
    }
  }
  return out;
}

function ensureSelfSignedCert(workspaceDir, lanIps = []) {
  const baseDir = workspaceDir ? path.join(path.resolve(workspaceDir), ".robot-gate") : os.tmpdir();
  const keyPath = path.join(baseDir, "lidar_tls_key.pem");
  const certPath = path.join(baseDir, "lidar_tls_cert.pem");
  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath), keyPath, certPath };
  }
  fs.mkdirSync(baseDir, { recursive: true });
  const sanEntries = ["DNS:localhost", "IP:127.0.0.1", ...lanIps.map((ip) => `IP:${ip}`)].join(",");
  execFileSync(
    "openssl",
    [
      "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "365", "-nodes",
      "-keyout", keyPath, "-out", certPath,
      "-subj", "/CN=GraftEye-Local-Sensor",
      "-addext", `subjectAltName=${sanEntries}`,
    ],
    { stdio: "ignore", timeout: 8000 },
  );
  try {
    fs.chmodSync(keyPath, 0o600);
  } catch {
    // ignore
  }
  return { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certPath), keyPath, certPath };
}

function renderSafariAuthGateHtml({ invalid = false } = {}) {
  const note = invalid
    ? "The token in that link did not match this bridge. Open the current pairing URL from the host terminal or paste the sensor token below."
    : "Open the Safari pairing URL printed by lidar-sensor-bridge.mjs (?token=...), or paste the sensor token below. Tokens are never embedded into unauthenticated pages.";
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"><title>Graft Eye · Pair Side Sensor</title><style>body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#0b0f18;color:#e5e7eb;display:flex;flex-direction:column;min-height:100vh}header{padding:12px 16px;border-bottom:1px solid #1f2937;display:flex;justify-content:space-between;align-items:center}.pill{font-size:11px;padding:3px 8px;border-radius:999px;background:#3f1d2e;color:#fda4af;font-weight:600}main{flex:1;padding:16px;display:flex;flex-direction:column;gap:12px;max-width:460px}.card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:12px;font-size:13px;line-height:1.45}input{width:100%;box-sizing:border-box;padding:11px 12px;border-radius:10px;border:1px solid #334155;background:#0f172a;color:#f8fafc;font-size:14px;font-family:ui-monospace,monospace}button{width:100%;margin-top:8px;padding:12px;border-radius:10px;border:none;font-size:15px;font-weight:600;cursor:pointer;background:#10b981;color:#042f2e}</style></head><body><header><strong>Graft Eye · Side Sensor</strong><span class="pill">TOKEN REQUIRED</span></header><main><div class="card">${note}</div><form class="card" id="pairForm"><label for="tokInput" style="display:block;margin-bottom:6px;font-weight:600">Sensor Token</label><input id="tokInput" type="password" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="Paste sensor token"><button type="submit">Open Side Cam</button></form><div class="card" style="color:#9ca3af">0 PL/SIL visual reference only. Never commands robot motion and never replaces a hardwired ISO 13850 E-stop.</div></main><script>(function(){document.getElementById("pairForm").addEventListener("submit",function(e){e.preventDefault();var v=document.getElementById("tokInput").value.trim();if(v)location.replace("/?token="+encodeURIComponent(v));});})();</script></body></html>`;
}

function renderMobileSafariHtml() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no"><title>Graft Eye · Helper Sensor</title><style>body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#0b0f18;color:#e5e7eb;display:flex;flex-direction:column;min-height:100vh}header{padding:12px 16px;border-bottom:1px solid #1f2937;display:flex;justify-content:space-between;align-items:center}.pill{font-size:11px;padding:3px 8px;border-radius:999px;background:#1e293b;color:#38bdf8;font-weight:600}.pill.live{background:#064e3b;color:#34d399}main{flex:1;padding:12px 16px;display:flex;flex-direction:column;gap:12px}video{width:100%;max-height:48vh;border-radius:12px;background:#000;object-fit:cover}.row{display:flex;gap:8px;flex-wrap:wrap}button{flex:1;min-width:120px;padding:12px;border-radius:10px;border:none;font-size:15px;font-weight:600;cursor:pointer}.primary{background:#10b981;color:#042f2e}.stop{background:#ef4444;color:#fff}.card{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:10px 12px;font-size:12px;line-height:1.45}code{font-family:ui-monospace,monospace;font-size:11px;color:#93c5fd;word-break:break-all}</style></head><body><header><strong>Graft Eye · Helper Sensor</strong><span class="pill" id="statusPill">STANDBY</span></header><main><video id="vid" autoplay playsinline muted></video><div class="row"><button class="primary" id="btnStart">Start Helper Stream (2 Hz)</button><button class="stop" id="btnStop" style="display:none">Stop</button></div><div class="card" id="telemetry">Any iPhone, iPad, or tablet browser streams live RGB frames ephemerally (zero actuation authority). For ARKit ToF LiDAR metric depth, run the native <strong>GraftEye</strong> app paired via QR.</div><div class="card"><strong>Session:</strong> <code id="tokText">Paired (token masked)</code></div><div class="card" style="color:#9ca3af">0 PL/SIL ephemeral helper sensor only. Never authorizes L3 autonomy, never commands motion, and never replaces a hardwired ISO 13850 E-stop.</div></main><script>(function(){const qs=new URLSearchParams(location.search);const token=(qs.get("token")||"").trim();if(location.search&&history.replaceState)history.replaceState(null,"",location.pathname);document.getElementById("tokText").textContent=token?"Paired (token held in memory only)":"Missing token in URL; reopen pairing link";const ua=navigator.userAgent||"";const isIpad=/iPad/i.test(ua)||(/Macintosh/i.test(ua)&&navigator.maxTouchPoints>1);const isIphone=/iPhone/i.test(ua);const isAndroid=/Android/i.test(ua);const deviceType=isIpad?"ipad":(isIphone?"iphone":(isAndroid?"android":"helper"));const deviceName=isIpad?"iPad Helper Browser Cam":(isIphone?"iPhone Helper Browser Cam":(isAndroid?"Android Helper Browser Cam":"Helper Browser Cam"));const caps=["rgb"];if("DeviceOrientationEvent"in window)caps.push("imu");const vid=document.getElementById("vid"),pill=document.getElementById("statusPill"),tel=document.getElementById("telemetry"),btnStart=document.getElementById("btnStart"),btnStop=document.getElementById("btnStop"),canvas=document.createElement("canvas");let timer=null,stream=null,sent=0;async function pushFrame(){if(!vid.videoWidth||!vid.videoHeight)return;const targetW=640,targetH=Math.round((vid.videoHeight/vid.videoWidth)*targetW);canvas.width=targetW;canvas.height=targetH;canvas.getContext("2d").drawImage(vid,0,0,targetW,targetH);const t0=performance.now();try{const res=await fetch("/v1/ingest/rgbd",{method:"POST",headers:{"Content-Type":"application/json","X-Graft-Sensor-Token":token},body:JSON.stringify({rgbBase64:canvas.toDataURL("image/jpeg",0.78),rgbWidth:targetW,rgbHeight:targetH,hasLidar:false,deviceName,deviceType,capabilities:caps,tsUtc:new Date().toISOString()})});const ms=Math.round(performance.now()-t0);if(res.ok){sent+=1;pill.textContent="LIVE "+ms+"ms";pill.className="pill live";tel.textContent="Streaming "+deviceName+" ("+targetW+"x"+targetH+") · caps="+caps.join(",")+" · frames="+sent+" · RTT="+ms+" ms";}else{tel.textContent="Ingest HTTP "+res.status;}}catch(e){tel.textContent="Upload error: "+e.message;}}btnStart.addEventListener("click",async()=>{if(!token){tel.textContent="No sensor token loaded; reopen the pairing URL.";return;}try{stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:"environment"},width:{ideal:1280}},audio:false});vid.srcObject=stream;btnStart.style.display="none";btnStop.style.display="block";timer=setInterval(pushFrame,500);}catch(e){tel.textContent="Camera permission error (use HTTPS on iOS/iPadOS Safari): "+e.message;}});btnStop.addEventListener("click",()=>{if(timer)clearInterval(timer);timer=null;if(stream)stream.getTracks().forEach(t=>t.stop());stream=null;pill.textContent="PAUSED";pill.className="pill";btnStop.style.display="none";btnStart.style.display="block";});})();</script></body></html>`;
}

/* Unified HTTP (+ Optional HTTPS) LiDAR Sensor Bridge */
function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_BODY_BYTES) {
        reject(new Error("Payload too large (>10 MiB)"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(new Error(`Invalid JSON body: ${err.message}`));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...CORS_HEADERS,
  });
  res.end(JSON.stringify(obj));
}

function extractPoseTranslation(m) {
  if (!Array.isArray(m) || m.length !== 16) return null;
  const xyz = [Number(m[12]), Number(m[13]), Number(m[14])];
  return xyz.every(Number.isFinite) ? xyz : null;
}

function tokenMatches(provided, expected) {
  const a = Buffer.from(String(provided));
  const b = Buffer.from(String(expected));
  return a.length === b.length && a.length > 0 && crypto.timingSafeEqual(a, b);
}

const finiteArray = (v, n) => Array.isArray(v) && v.length === n && v.every((x) => Number.isFinite(Number(x)));

/** Validates a measurement posted by the Graft Eye app (information only, never a gate bound). */
export function normalizePhoneMeasurement(body) {
  if (!body || typeof body !== "object") return { ok: false, error: "JSON object body required" };
  const distanceMm = Number(body.distanceMm);
  if (!Number.isFinite(distanceMm) || distanceMm < 0 || distanceMm > 50000) {
    return { ok: false, error: "distanceMm must be a number between 0 and 50000" };
  }
  for (const k of ["aWorldM", "bWorldM"]) {
    if (!finiteArray(body[k], 3)) return { ok: false, error: `${k} must be [x, y, z] in metres` };
  }
  const num = (v) => (Number.isFinite(Number(v)) ? round1(Number(v)) : null);
  return {
    ok: true,
    measurement: {
      label: String(body.label || "phone measurement").slice(0, 80),
      distanceMm: round1(distanceMm),
      verticalMm: num(body.verticalMm),
      horizontalMm: num(body.horizontalMm),
      quality: body.quality === "good" ? "good" : "check",
      concerns: Array.isArray(body.concerns) ? body.concerns.slice(0, 10).map((c) => String(c).slice(0, 120)) : [],
      aWorldM: body.aWorldM.map((v) => round4(Number(v))),
      bWorldM: body.bWorldM.map((v) => round4(Number(v))),
      aImage: finiteArray(body.aImage, 2) ? body.aImage.map((v) => round4(Number(v))) : null,
      bImage: finiteArray(body.bImage, 2) ? body.bImage.map((v) => round4(Number(v))) : null,
      aDepthMm: num(body.aDepthMm),
      bDepthMm: num(body.bDepthMm),
      sessionId: body.sessionId ? String(body.sessionId).slice(0, 64) : null,
      tsUtc: typeof body.tsUtc === "string" ? body.tsUtc.slice(0, 40) : new Date().toISOString(),
      receivedUtc: new Date().toISOString(),
      source: "graft-eye",
      safetyNotice: SAFETY_NOTICE,
    },
  };
}

function renderAuthApproveHtml(sessionId) {
  const safeSess = String(sessionId || "").replace(/[^a-zA-Z0-9_-]/g, "");
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1"><title>Graft Robotics · Approve L3 AUTO</title><style>body{margin:0;font-family:-apple-system,system-ui,sans-serif;background:#0b0f18;color:#e5e7eb;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:18px;box-sizing:border-box}.card{width:100%;max-width:380px;background:#111827;border:1px solid #1f2937;border-radius:14px;padding:18px;display:flex;flex-direction:column;gap:12px}h1{margin:0;font-size:17px}p{margin:0;font-size:13px;color:#9ca3af;line-height:1.45}input{width:100%;box-sizing:border-box;padding:14px;border-radius:10px;border:1px solid #374151;background:#0b0f18;color:#f9fafb;font-family:ui-monospace,monospace;font-size:24px;letter-spacing:0.25em;text-align:center}button{padding:13px;border-radius:10px;border:none;background:#8b5cf6;color:#fff;font-size:15px;font-weight:700;cursor:pointer}button:disabled{opacity:0.5}.status{font-size:13px;padding:10px 12px;border-radius:8px;background:#1f2937;color:#cbd5e1;display:none}.status.ok{background:#064e3b;color:#6ee7b7;display:block}.status.err{background:#7f1d1d;color:#fecaca;display:block}.note{font-size:11px;color:#9ca3af;line-height:1.4}</style></head><body><main class="card"><h1>Approve L3 · AUTO Unlock</h1><p>Tap the box below to auto-fill your saved 6-digit code from Apple Passwords / Authenticator, then approve.</p><input id="code" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="000000" autofocus><button id="btn">Approve L3 Unlock</button><div id="st" class="status"></div><div class="note">0 PL/SIL software authorization only. Verify physical workspace clearance and reachable hardwired ISO 13850 E-stop before approving.</div></main><script>(function(){const sessionId=${JSON.stringify(safeSess)};const inp=document.getElementById("code"),btn=document.getElementById("btn"),st=document.getElementById("st");function show(cls,msg){st.className="status "+cls;st.textContent=msg;}async function submit(){const clean=(inp.value||"").replace(/\\D/g,"").slice(0,6);if(clean.length!==6){show("err","Enter the 6-digit code from your authenticator.");return;}btn.disabled=true;show("","Verifying...");try{const res=await fetch("/v1/auth/approve",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sessionId,totpCode:clean})});const j=await res.json();if(res.ok&&j.ok){show("ok","Approved. Workbench is unlocking L3 AUTO now.");btn.textContent="Approved";}else{show("err",(j&&j.error)||"Verification failed.");btn.disabled=false;}}catch(e){show("err","Connection error: "+e.message);btn.disabled=false;}}btn.addEventListener("click",submit);inp.addEventListener("keydown",(e)=>{if(e.key==="Enter")submit();});})();</script></body></html>`;
}

export function createLidarSensorBridge({
  host = "127.0.0.1",
  port = 8788,
  httpsPort = null,
  token = null,
  workspaceDir = null,
} = {}) {
  const tokInfo = token ? { token, tokenPath: null } : loadOrCreateSensorToken(workspaceDir);
  const authToken = tokInfo.token;

  const state = {
    snapshotSeq: 0,
    snapshotId: null,
    deviceName: null,
    deviceType: "helper",
    declaredCapabilities: [],
    hasLidar: false,
    rgbBuffer: null,
    rgbWidth: 0,
    rgbHeight: 0,
    depthU16: null,
    confidenceU8: null,
    depthWidth: 0,
    depthHeight: 0,
    depthVisPng: null,
    intrinsics: null,
    cameraPose4x4: null,
    anchorPose4x4: null,
    standMovedMm: 0,
    sessionId: null,
    trackingState: null,
    appVersion: null,
    measurements: [],
    lastReceivedMs: 0,
    lastTsUtc: null,
    recentTimestamps: [],
  };

  function computeFps(nowMs) {
    const cutoff = nowMs - 5000;
    state.recentTimestamps = state.recentTimestamps.filter((t) => t >= cutoff);
    const n = state.recentTimestamps.length;
    if (n < 2) return n > 0 ? 1 : 0;
    const spanS = Math.max(0.25, (state.recentTimestamps[n - 1] - state.recentTimestamps[0]) / 1000);
    return round1((n - 1) / spanS);
  }

  function buildHealth() {
    const nowMs = Date.now();
    const ageMs = state.lastReceivedMs ? Math.max(0, nowMs - state.lastReceivedMs) : null;
    const connected = Boolean(state.rgbBuffer && ageMs !== null && ageMs < 8000);
    const hasLidar = Boolean(state.hasLidar && state.depthU16);
    const standMovedMm = round1(state.standMovedMm);
    const centerSample = state.depthU16 ? measureDepthRegion(state, { x: 0.5, y: 0.5, w: 0.06, h: 0.06 }) : null;
    const capabilities = normalizeHelperCapabilities(state.declaredCapabilities, {
      hasRgb: Boolean(state.rgbBuffer),
      hasLidar,
      hasPose: Boolean(state.cameraPose4x4),
    });
    const deviceType = normalizeHelperDeviceType(state.deviceType, state.deviceName || "");
    const sourceTag = connected
      ? (hasLidar ? "[LiDAR]" : (deviceType === "ipad" ? "[iPAD]" : (deviceType === "iphone" ? "[iPHONE]" : "[HELPER]")))
      : null;
    return {
      ok: true,
      schema: LIDAR_SENSOR_SCHEMA,
      helperSchema: HELPER_SENSOR_SCHEMA,
      connected,
      active: connected,
      ephemeral: true,
      authority: "none",
      hasFrame: Boolean(state.rgbBuffer),
      hasLidar,
      mode: connected ? (hasLidar ? "lidar" : "rgb") : "offline",
      sourceTag,
      deviceName: state.deviceName || "Helper Sensor Cam",
      deviceType,
      capabilities,
      snapshot: state.snapshotId,
      ageMs,
      fps: computeFps(nowMs),
      rgbSize: state.rgbWidth && state.rgbHeight ? [state.rgbWidth, state.rgbHeight] : null,
      depthSize: state.depthWidth && state.depthHeight ? [state.depthWidth, state.depthHeight] : null,
      intrinsics: state.intrinsics,
      cameraPose4x4: state.cameraPose4x4,
      standMovedMm,
      // Drift only means something while ARKit is tracking normally.
      standStable: connected && state.trackingState !== "limited" && state.trackingState !== "notAvailable"
        ? standMovedMm <= STAND_STABLE_MM
        : null,
      trackingState: state.trackingState,
      sessionId: state.sessionId,
      appVersion: state.appVersion,
      lastMeasurement: state.measurements.length ? state.measurements[state.measurements.length - 1] : null,
      centerDepthMm: centerSample?.ok ? centerSample.median_mm : null,
      lastTsUtc: state.lastTsUtc,
      safetyBoundary: SAFETY_NOTICE,
    };
  }

  async function handleRequest(req, res) {
    if (req.method === "OPTIONS") {
      res.writeHead(204, CORS_HEADERS);
      res.end();
      return;
    }

    const urlObj = new URL(req.url || "/", `http://${req.headers.host || "127.0.0.1"}`);
    const pathname = urlObj.pathname;

    const providedToken = String(req.headers["x-graft-sensor-token"] || urlObj.searchParams.get("token") || "").trim();
    const authorized = () => tokenMatches(providedToken, authToken);

    if (req.method === "GET" && pathname === "/") {
      const ok = authorized();
      res.writeHead(ok ? 200 : 401, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      });
      res.end(ok ? renderMobileSafariHtml() : renderSafariAuthGateHtml({ invalid: Boolean(providedToken) }));
      return;
    }
    if (req.method === "GET" && pathname === "/auth") {
      const sid = String(urlObj.searchParams.get("session") || "").trim();
      res.writeHead(sid ? 200 : 400, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
      });
      res.end(sid ? renderAuthApproveHtml(sid) : "Missing auth session parameter.");
      return;
    }

    if (req.method === "POST" && pathname === "/v1/auth/approve") {
      if (!workspaceDir) return sendJson(res, 503, { ok: false, error: "Bridge workspace not configured for Auth QR" });
      try {
        const body = await readJsonBody(req);
        const out = approveAuthQrSession(workspaceDir, {
          sessionId: body.sessionId,
          totpCode: body.totpCode || body.code,
        });
        return sendJson(res, out.ok ? 200 : 403, out);
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err.message });
      }
    }

    if (req.method === "GET" && pathname === "/health") return sendJson(res, 200, buildHealth());

    if (req.method === "POST" && pathname === "/v1/ingest/rgbd") {
      if (!authorized()) return sendJson(res, 401, { ok: false, error: "Invalid or missing X-Graft-Sensor-Token" });
      try {
        const body = await readJsonBody(req);
        const rawRgb = String(body.rgbBase64 || "").replace(/^data:image\/[a-zA-Z0-9+.-]+;base64,/, "").trim();
        if (!rawRgb) return sendJson(res, 400, { ok: false, error: "rgbBase64 is required" });
        const rgbBuf = Buffer.from(rawRgb, "base64");
        if (rgbBuf.byteLength < 64) return sendJson(res, 400, { ok: false, error: "rgbBase64 decoded buffer too small" });

        state.rgbBuffer = rgbBuf;
        state.rgbWidth = Number(body.rgbWidth) || state.rgbWidth || 640;
        state.rgbHeight = Number(body.rgbHeight) || state.rgbHeight || 480;
        const nextDeviceName = body.deviceName ? String(body.deviceName).slice(0, 80) : state.deviceName || "Helper Sensor Cam";
        const nextDeviceType = normalizeHelperDeviceType(body.deviceType, nextDeviceName);
        const deviceChanged = Boolean(
          (state.deviceName && nextDeviceName !== state.deviceName) ||
          (state.deviceType && nextDeviceType !== state.deviceType),
        );
        if (deviceChanged) {
          state.depthU16 = null;
          state.confidenceU8 = null;
          state.depthWidth = 0;
          state.depthHeight = 0;
          state.depthVisPng = null;
          state.hasLidar = false;
          state.cameraPose4x4 = null;
          state.anchorPose4x4 = null;
          state.standMovedMm = 0;
          state.trackingState = null;
          state.declaredCapabilities = [];
        }
        state.deviceName = nextDeviceName;
        state.deviceType = nextDeviceType;
        if (Array.isArray(body.capabilities)) {
          state.declaredCapabilities = normalizeHelperCapabilities(body.capabilities);
        }

        if (Array.isArray(body.intrinsics) && body.intrinsics.length === 4 && body.intrinsics.every((n) => Number.isFinite(Number(n)))) {
          state.intrinsics = body.intrinsics.map((n) => round4(Number(n)));
        }
        if (body.depthMmBase64 && Number(body.depthWidth) > 0 && Number(body.depthHeight) > 0) {
          const dw = Math.round(Number(body.depthWidth));
          const dh = Math.round(Number(body.depthHeight));
          const dBuf = Buffer.from(String(body.depthMmBase64).trim(), "base64");
          if (dBuf.byteLength === dw * dh * 2) {
            const u16 = new Uint16Array(dw * dh);
            for (let i = 0; i < u16.length; i += 1) u16[i] = dBuf.readUInt16LE(i * 2);
            state.depthU16 = u16;
            state.depthWidth = dw;
            state.depthHeight = dh;
            state.hasLidar = body.hasLidar !== false;
            state.confidenceU8 = body.confidenceBase64
              ? (() => {
                  const cBuf = Buffer.from(String(body.confidenceBase64).trim(), "base64");
                  return cBuf.byteLength === dw * dh ? new Uint8Array(cBuf) : null;
                })()
              : null;
            state.depthVisPng = null;
          }
        } else if (body.hasLidar === false) {
          state.hasLidar = false;
        }

        if (typeof body.trackingState === "string") state.trackingState = body.trackingState.slice(0, 20);
        if (typeof body.appVersion === "string") state.appVersion = body.appVersion.slice(0, 20);
        // A new ARKit run starts a new world origin; re-anchor instead of reporting a bumped stand.
        let newSession = false;
        if (typeof body.sessionId === "string" && body.sessionId && body.sessionId !== state.sessionId) {
          newSession = state.sessionId !== null || state.anchorPose4x4 !== null;
          state.sessionId = body.sessionId.slice(0, 64);
          state.anchorPose4x4 = null;
        }

        if (Array.isArray(body.cameraPose4x4) && body.cameraPose4x4.length === 16) {
          state.cameraPose4x4 = body.cameraPose4x4.map(Number);
          const curT = extractPoseTranslation(state.cameraPose4x4);
          if (!state.anchorPose4x4 && curT) {
            state.anchorPose4x4 = state.cameraPose4x4.slice();
            state.standMovedMm = 0;
          } else if (state.anchorPose4x4 && curT) {
            const ancT = extractPoseTranslation(state.anchorPose4x4);
            if (ancT) state.standMovedMm = round1(Math.hypot(curT[0] - ancT[0], curT[1] - ancT[1], curT[2] - ancT[2]) * 1000);
          }
        }

        const nowMs = Date.now();
        state.snapshotSeq += 1;
        state.snapshotId = `lidar-${state.snapshotSeq}`;
        state.lastReceivedMs = nowMs;
        state.lastTsUtc = body.tsUtc || new Date(nowMs).toISOString();
        state.recentTimestamps.push(nowMs);

        return sendJson(res, 200, {
          ok: true,
          snapshot: state.snapshotId,
          hasLidar: Boolean(state.hasLidar && state.depthU16),
          standMovedMm: state.standMovedMm,
          reanchored: newSession,
          fps: computeFps(nowMs),
        });
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/v1/reanchor") {
      // Authenticated: re-anchoring clears the "stand moved" warning the Workbench shows.
      if (!authorized()) return sendJson(res, 401, { ok: false, error: "Invalid or missing X-Graft-Sensor-Token" });
      if (state.cameraPose4x4) {
        state.anchorPose4x4 = state.cameraPose4x4.slice();
        state.standMovedMm = 0;
      }
      return sendJson(res, 200, { ok: true, standMovedMm: 0 });
    }

    if (req.method === "GET" && pathname === "/frame.jpg") {
      if (!state.rgbBuffer) return sendJson(res, 503, { ok: false, error: "No side camera frame received yet" });
      res.writeHead(200, {
        "Content-Type": "image/jpeg",
        "Cache-Control": "no-store",
        "X-Snapshot-Id": state.snapshotId || "",
        "X-Has-Lidar": state.hasLidar ? "1" : "0",
      });
      res.end(state.rgbBuffer);
      return;
    }

    if (req.method === "GET" && (pathname === "/depth_vis.png" || pathname === "/depth_vis.jpg")) {
      if (!state.depthU16) return sendJson(res, 503, { ok: false, error: "No LiDAR depth frame received yet" });
      state.depthVisPng ||= renderDepthVisPng(state.depthU16, state.depthWidth, state.depthHeight);
      res.writeHead(200, {
        "Content-Type": "image/png",
        "Cache-Control": "no-store",
        "X-Snapshot-Id": state.snapshotId || "",
      });
      res.end(state.depthVisPng);
      return;
    }

    if (req.method === "GET" && pathname === "/pair") {
      if (!state.rgbBuffer) return sendJson(res, 503, { ok: false, error: "No side camera frame received yet" });
      if (state.depthU16 && !state.depthVisPng) {
        state.depthVisPng = renderDepthVisPng(state.depthU16, state.depthWidth, state.depthHeight);
      }
      return sendJson(res, 200, {
        ...buildHealth(),
        rgb_data_uri: `data:image/jpeg;base64,${state.rgbBuffer.toString("base64")}`,
        depth_vis_data_uri: state.depthVisPng ? `data:image/png;base64,${state.depthVisPng.toString("base64")}` : null,
      });
    }

    if (req.method === "POST" && pathname === "/v1/measurements") {
      if (!authorized()) return sendJson(res, 401, { ok: false, error: "Invalid or missing X-Graft-Sensor-Token" });
      try {
        const m = normalizePhoneMeasurement(await readJsonBody(req));
        if (!m.ok) return sendJson(res, 400, m);
        state.measurements.push(m.measurement);
        if (state.measurements.length > MAX_PHONE_MEASUREMENTS) state.measurements.shift();
        return sendJson(res, 200, { ok: true, measurement: m.measurement, count: state.measurements.length });
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err.message });
      }
    }

    if (req.method === "GET" && pathname === "/measurements") {
      return sendJson(res, 200, { ok: true, measurements: state.measurements.slice().reverse(), safetyNotice: SAFETY_NOTICE });
    }

    if (req.method === "POST" && pathname === "/measure") {
      try {
        const body = await readJsonBody(req);
        const out = Array.isArray(body.a) && Array.isArray(body.b)
          ? measureTwoPointsGap(state, body.a, body.b)
          : measureDepthRegion(state, body);
        return sendJson(res, out.ok ? 200 : 400, out);
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err.message });
      }
    }

    return sendJson(res, 404, { ok: false, error: `Not found: ${pathname}` });
  }

  const dispatch = (req, res) =>
    handleRequest(req, res).catch((err) => sendJson(res, 500, { ok: false, error: err?.message || "Internal error" }));
  const httpServer = http.createServer(dispatch);
  let httpsServer = null;

  async function start() {
    await new Promise((resolve, reject) => {
      httpServer.once("error", reject);
      httpServer.listen(port, host, () => resolve());
    });
    const boundPort = httpServer.address().port;

    let boundHttpsPort = null;
    if (httpsPort !== null && httpsPort !== undefined) {
      try {
        const tlsOpts = ensureSelfSignedCert(workspaceDir, getLanAddresses().map((x) => x.address));
        httpsServer = https.createServer({ key: tlsOpts.key, cert: tlsOpts.cert }, dispatch);
        await new Promise((resolve, reject) => {
          httpsServer.once("error", reject);
          httpsServer.listen(httpsPort, host, () => resolve());
        });
        boundHttpsPort = httpsServer.address().port;
      } catch (err) {
        httpsServer = null;
        process.stderr.write(`[lidar-sensor-bridge] HTTPS disabled: ${err.message}\n`);
      }
    }

    return {
      host,
      port: boundPort,
      httpsPort: boundHttpsPort,
      token: authToken,
      tokenPath: tokInfo.tokenPath,
      lanAddresses: getLanAddresses(),
    };
  }

  async function close() {
    await new Promise((r) => httpServer.close(r));
    if (httpsServer) await new Promise((r) => httpsServer.close(r));
  }

  return { start, close, state, token: authToken };
}

/* Standalone CLI Entrypoint */
/** Prefer a home-LAN address the phone can reach over VPN or container interfaces. */
export function pickPhoneAddress(lanAddresses = []) {
  const addrs = lanAddresses.map((x) => x.address);
  const isPrivate = (a) => /^(192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a);
  const virtual = (name) => /^(docker|br-|veth|virbr|tailscale|utun|wg|zt)/.test(name || "");
  const real = lanAddresses.filter((x) => !virtual(x.iface) && isPrivate(x.address));
  return real[0]?.address || addrs.find(isPrivate) || addrs[0] || "127.0.0.1";
}

/** Text QR via qrencode or python3 qrcode, whichever is installed; null when neither is. */
function renderTerminalQr(text) {
  const attempts = [
    ["qrencode", ["-t", "ANSIUTF8", "-m", "2", text]],
    ["python3", ["-c", "import sys,qrcode;q=qrcode.QRCode(border=2);q.add_data(sys.argv[1]);q.print_ascii(invert=True)", text]],
  ];
  for (const [cmd, argv] of attempts) {
    try {
      const out = execFileSync(cmd, argv, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 });
      if (out && out.trim()) return out;
    } catch {
      // try the next tool
    }
  }
  return null;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const getArg = (flag, fallback) => {
    const idx = args.indexOf(flag);
    return idx >= 0 && args[idx + 1] ? args[idx + 1] : fallback;
  };
  const host = getArg("--host", "0.0.0.0");
  const port = Number(getArg("--port", "8788"));
  const httpsPortRaw = getArg("--https-port", "8789");
  const httpsPort = httpsPortRaw === "none" ? null : Number(httpsPortRaw);
  const workspaceDir = getArg("--workspace", process.cwd());

  createLidarSensorBridge({ host, port, httpsPort, workspaceDir })
    .start()
    .then((info) => {
      const primaryIp = getArg("--url-host", null) || pickPhoneAddress(info.lanAddresses);
      const httpUrl = `http://${primaryIp}:${info.port}`;
      console.log(
        JSON.stringify(
          {
            ok: true,
            schema: LIDAR_SENSOR_SCHEMA,
            httpUrl,
            httpsSafariUrl: info.httpsPort ? `https://${primaryIp}:${info.httpsPort}/?token=${info.token}` : null,
            pairUri: `graft-lidar://pair?url=${encodeURIComponent(httpUrl)}&token=${encodeURIComponent(info.token)}`,
            token: info.token,
            tokenPath: info.tokenPath,
            lanAddresses: info.lanAddresses,
            safetyBoundary: SAFETY_NOTICE,
          },
          null,
          2,
        ),
      );
      // QR for the Graft Eye app, on stderr so stdout stays one JSON document.
      const pairUri = `graft-lidar://pair?url=${encodeURIComponent(httpUrl)}&token=${encodeURIComponent(info.token)}`;
      const qr = renderTerminalQr(pairUri);
      process.stderr.write(
        qr
          ? `\nScan with Graft Eye (Pair > camera) to connect a phone:\n${qr}\n`
          : `\nNo QR tool found (apt install qrencode, or pip install qrcode). In Graft Eye, tap Pair > Type it instead and enter ${httpUrl} with the token above.\n`,
      );
    })
    .catch((err) => {
      console.error(`[lidar-sensor-bridge] fatal: ${err.message}`);
      process.exit(1);
    });
}
