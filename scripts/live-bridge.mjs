/**
 * Graft Robotics Live HTTP Bridge - Zero-Dependency Node.js ESM (>=20)
 *
 * Connects the Workbench MCP server to:
 * - `robot-gate serve` (:8785) for live Bob / SO-ARM101 health, STS3215 servo telemetry,
 *   V4L2 camera JPEG frames, named poses, gripper control, arm/disarm, HOLD (engage only: a person releases it at the robot), trust ladder, and plans.
 * - Optional opt-in `robot-md-gateway` (:8080) via passive read-only probes (never blocks when offline).
 * - OAK-D Lite depth sidecar (:8787) and iPhone Pro LiDAR side sensor (:8788/:8789).
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight bridge only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

export const DEFAULT_CELL_URL = "http://127.0.0.1:8785";
export const DEFAULT_GATEWAY_URL = "http://127.0.0.1:8080";
export const DEFAULT_DEPTH_URL = "http://127.0.0.1:8787";
export const DEFAULT_LIDAR_URL = "http://127.0.0.1:8788";
export const DEFAULT_LIDAR_HTTPS_URL = "https://127.0.0.1:8789";

export const HEALTH_TIMEOUT_MS = 500;
export const CALL_TIMEOUT_MS = 1800;
export const MOTION_TIMEOUT_MS = 15000;
/** A read of the gate's state, and a HOLD (GLANCE.md 3.3). No answer in this time is no answer. */
export const READY_TIMEOUT_MS = 4000;
export const HOLD_TIMEOUT_MS = 3000;
export const DEPTH_HEALTH_TIMEOUT_MS = 500;
export const DEPTH_CALL_TIMEOUT_MS = 2500;

export const CONTACT_RESISTANCE_LOAD_PCT = 35;
export const FOLLOWING_ERROR_RESISTANCE_DEG = 8;
export const GRIPPER_OBJECT_LOAD_PCT = 25;

export const SERVO_LOAD_SAFETY_NOTICE =
  "0 PL/SIL software load sensing only; never replaces hardware torque limits, mechanical stops, or a hardwired ISO 13850 E-stop.";
export const LIDAR_PARTICIPANT_SAFETY_NOTICE =
  "0 PL/SIL software perception and depth estimate only; never commands motion and never replaces a hardwired ISO 13850 E-stop.";
export const SWARM_BRIDGE_SAFETY_NOTICE =
  "0 PL/SIL software swarm coordination and segment HOLD proxy only; never widens signed ROBOT.md bounds and never replaces hardwired ISO 13850 E-stops.";

export const BOB_NAMED_POSES = Object.freeze({
  home: Object.freeze({
    label: "Home (Neutral Upright)",
    tcp_xyz_m: Object.freeze([0.08, 0.0, 0.16]),
    gripper_pct: 50,
    joints_deg: Object.freeze({ shoulder_pan: 0, shoulder_lift: -25, elbow_flex: 30, wrist_flex: 0, wrist_roll: 0 }),
  }),
  ready: Object.freeze({
    label: "Ready (Bench Task Pose)",
    tcp_xyz_m: Object.freeze([0.16, 0.0, 0.14]),
    gripper_pct: 60,
    joints_deg: Object.freeze({ shoulder_pan: 0, shoulder_lift: -10, elbow_flex: 40, wrist_flex: -20, wrist_roll: 0 }),
  }),
  inspect_mat: Object.freeze({
    label: "Inspect Mat (Camera Down)",
    tcp_xyz_m: Object.freeze([0.18, 0.0, 0.11]),
    gripper_pct: 50,
    joints_deg: Object.freeze({ shoulder_pan: 0, shoulder_lift: -35, elbow_flex: 52, wrist_flex: 23, wrist_roll: 0 }),
  }),
  retract: Object.freeze({
    label: "Retract (Tucked Clear)",
    tcp_xyz_m: Object.freeze([0.04, 0.0, 0.18]),
    gripper_pct: 25,
    joints_deg: Object.freeze({ shoulder_pan: 0, shoulder_lift: -45, elbow_flex: 55, wrist_flex: 10, wrist_roll: 0 }),
  }),
});

export const STS3215_CANONICAL_JOINTS = Object.freeze([
  Object.freeze({ id: 1, name: "shoulder_pan" }),
  Object.freeze({ id: 2, name: "shoulder_lift" }),
  Object.freeze({ id: 3, name: "elbow_flex" }),
  Object.freeze({ id: 4, name: "wrist_flex" }),
  Object.freeze({ id: 5, name: "wrist_roll" }),
  Object.freeze({ id: 6, name: "gripper" }),
]);

function normalizeBaseUrl(rawUrl, fallback) {
  const candidate = typeof rawUrl === "string" && rawUrl.trim() ? rawUrl.trim() : fallback;
  return candidate.replace(/\/+$/, "");
}

function roundNum(val, decimals = 2) {
  if (!Number.isFinite(val)) return 0;
  const factor = 10 ** decimals;
  return Math.round(val * factor) / factor;
}

function toFiniteNumber(val) {
  if (val === null || val === undefined || val === "") return null;
  const n = Number(val);
  return Number.isFinite(n) ? n : null;
}

function describeFetchError(err, timeoutMs) {
  if (!err) return "Unknown network error";
  if (err.name === "TimeoutError" || err.name === "AbortError") return `Request timed out after ${timeoutMs}ms`;
  const code = err.cause?.code || err.code;
  return code ? `${code}: ${err.message || "connection failed"}` : err.message || String(err);
}

function stripUndefined(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function isLoopbackUrl(rawUrl) {
  try {
    const host = (new URL(rawUrl).hostname || "").toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  } catch {
    return false;
  }
}

async function fetchJsonResilient(
  baseUrl,
  pathname,
  { method = "GET", body = undefined, headers = {}, timeoutMs = CALL_TIMEOUT_MS } = {},
) {
  const url = `${baseUrl}${pathname}`;
  const t0 = performance.now();
  const reqHeaders = { Accept: "application/json", ...headers };
  let encodedBody;
  if (body !== undefined) {
    reqHeaders["Content-Type"] = "application/json";
    encodedBody = JSON.stringify(body);
  }
  try {
    const res = await fetch(url, { method, headers: reqHeaders, body: encodedBody, signal: AbortSignal.timeout(timeoutMs) });
    const latencyMs = roundNum(performance.now() - t0, 2);
    const rawText = await res.text();
    let data = null;
    if (rawText) {
      try {
        data = JSON.parse(rawText);
      } catch {
        data = { raw: rawText };
      }
    }
    const error = res.ok
      ? null
      : (data && typeof data === "object" ? data.detail || data.error || data.message : null) || `HTTP ${res.status}`;
    const retryAfterS = toFiniteNumber(res.headers.get("retry-after"));
    return { ok: res.ok, reachable: true, status: res.status, latencyMs, data, error, ...(retryAfterS !== null ? { retryAfterS } : {}) };
  } catch (err) {
    return {
      ok: false,
      reachable: false,
      // Nobody is listening there. A gate that hangs or drops the line is not that.
      refused: ["ECONNREFUSED", "ENOTFOUND", "EHOSTUNREACH", "ENETUNREACH"].includes(err?.cause?.code || err?.code),
      status: 0,
      latencyMs: roundNum(performance.now() - t0, 2),
      data: null,
      error: describeFetchError(err, timeoutMs),
    };
  }
}

/** No picture. `gateAnswers` says whose fault it can be: the camera's, or the gate's. */
function buildOfflineCameraResult(gateAnswers, error) {
  const words = gateAnswers
    ? ["No camera picture.", "The gate is running. Check the camera cable."]
    : ["No answer from the gate.", "Check that the gate is running."];
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360" viewBox="0 0 640 360" role="img" aria-label="${words.join(" ")}"><defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stop-color="#0b1220"/><stop offset="100%" stop-color="#131e33"/></linearGradient><pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse"><path d="M 32 0 L 0 0 0 32" fill="none" stroke="#1e293b" stroke-width="1"/></pattern></defs><rect width="640" height="360" fill="url(#bg)"/><rect width="640" height="360" fill="url(#grid)" opacity="0.55"/><rect x="20" y="20" width="600" height="320" rx="14" fill="none" stroke="#334155" stroke-width="1.5" stroke-dasharray="6 6"/><g transform="translate(320 132)" fill="none" stroke="#64748b" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><rect x="-34" y="-22" width="52" height="44" rx="8"/><path d="M 18 -8 L 36 -18 L 36 18 L 18 8 Z"/><line x1="-40" y1="-30" x2="42" y2="30" stroke="#f59e0b" stroke-width="3"/></g><text x="320" y="206" text-anchor="middle" fill="#f8fafc" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="18" font-weight="600">${words[0]}</text><text x="320" y="236" text-anchor="middle" fill="#94a3b8" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="14">${words[1]}</text></svg>`;
  const buf = Buffer.from(svg, "utf8");
  return {
    ok: false,
    connected: false,
    device: null,
    dataUri: `data:image/svg+xml;base64,${buf.toString("base64")}`,
    bytes: buf.byteLength,
    source: "offline_fallback",
    fetchedAt: new Date().toISOString(),
    gateAnswers,
    words: words.join(" "),
    error: error || words[0],
  };
}

function extractRawServoEntries(payload) {
  if (Array.isArray(payload)) return payload;
  if (!payload || typeof payload !== "object") return [];
  if (Array.isArray(payload.servos)) return payload.servos;
  if (payload.servos && typeof payload.servos === "object") {
    return Object.entries(payload.servos).map(([key, val]) => ({
      id: Number(key),
      ...(val && typeof val === "object" ? val : {}),
    }));
  }
  return Array.isArray(payload.joints) ? payload.joints : Array.isArray(payload.motors) ? payload.motors : [];
}

function normalizeSts3215Servos(payload) {
  const rawEntries = extractRawServoEntries(payload);
  const byId = new Map();
  const byName = new Map();
  for (const entry of rawEntries) {
    if (!entry || typeof entry !== "object") continue;
    const id = toFiniteNumber(entry.id ?? entry.servo_id ?? entry.servoId);
    const name = typeof (entry.name ?? entry.joint) === "string" ? String(entry.name ?? entry.joint).trim().toLowerCase() : null;
    if (id !== null) byId.set(id, entry);
    if (name) byName.set(name, entry);
  }
  const backendErrors = payload?.contact_resistance?.following_error_deg || payload?.following_error_deg || null;

  return STS3215_CANONICAL_JOINTS.map(({ id, name }) => {
    const entry = byId.get(id) || byName.get(name) || null;
    if (!entry) {
      return {
        id,
        name,
        deg: 0,
        rad: 0,
        tempC: null,
        voltageV: null,
        loadRatio: 0,
        loadPct: 0,
        followingErrorDeg: null,
        resistanceDetected: false,
        online: false,
      };
    }

    let deg = toFiniteNumber(entry.deg ?? entry.position_deg ?? entry.angle_deg ?? entry.present_position_deg);
    if (deg === null) {
      const rad = toFiniteNumber(entry.position_rad ?? entry.rad);
      if (rad !== null) deg = (rad * 180) / Math.PI;
      else {
        const ticks = toFiniteNumber(entry.position ?? entry.raw_position ?? entry.present_position ?? entry.ticks);
        deg = ticks !== null ? ((ticks - 2048) * 360) / 4096 : 0;
      }
    }

    const tempVal = toFiniteNumber(entry.tempC ?? entry.temp_c ?? entry.temperature_c ?? entry.temperature ?? entry.present_temperature);
    let voltVal = toFiniteNumber(entry.voltageV ?? entry.voltage_v ?? entry.volts ?? entry.voltage ?? entry.present_voltage);
    if (voltVal !== null && entry.present_voltage !== undefined && voltVal > 50) voltVal /= 10;

    let loadRatio = toFiniteNumber(entry.loadRatio ?? entry.load_ratio);
    if (loadRatio === null) {
      const pct = toFiniteNumber(entry.loadPct ?? entry.load_pct ?? entry.present_load_pct);
      if (pct !== null) loadRatio = pct / 100;
      else {
        const rawLoad = toFiniteNumber(entry.load ?? entry.present_load);
        loadRatio = rawLoad !== null ? (Math.abs(rawLoad) > 1 ? rawLoad / 100 : rawLoad) : 0;
      }
    }
    const loadPct = roundNum(Math.min(100, Math.abs(loadRatio) * 100), 1);
    const followingErrRaw = toFiniteNumber(
      entry.followingErrorDeg ?? entry.following_error_deg ?? (backendErrors && typeof backendErrors === "object" ? backendErrors[name] : null),
    );
    const followingErrorDeg = followingErrRaw !== null ? roundNum(followingErrRaw, 2) : null;

    let online = true;
    if ("online" in entry) online = Boolean(entry.online);
    else if ("present" in entry) online = Boolean(entry.present);
    else if ("ok" in entry) online = Boolean(entry.ok);
    else if (entry.error) online = false;

    const resistanceDetected = Boolean(
      entry.resistanceDetected ??
        entry.resistance_detected ??
        (online &&
          (loadPct >= CONTACT_RESISTANCE_LOAD_PCT ||
            (followingErrorDeg !== null && Math.abs(followingErrorDeg) >= FOLLOWING_ERROR_RESISTANCE_DEG))),
    );

    return {
      id,
      name,
      deg: roundNum(deg, 2),
      rad: roundNum((deg * Math.PI) / 180, 4),
      tempC: tempVal !== null ? roundNum(tempVal, 1) : null,
      voltageV: voltVal !== null ? roundNum(voltVal, 2) : null,
      loadRatio: roundNum(loadRatio, 3),
      loadPct,
      followingErrorDeg,
      resistanceDetected,
      online,
    };
  });
}

/**
 * Compute compact 0 PL/SIL STS3215 servo load & contact-resistance telemetry summary.
 * Consumes backend `contact_resistance` when present and applies deterministic fallback heuristics.
 */
export function summarizeServoTelemetry(
  joints = [],
  { raw = null, connected = false, gripperPct = null, source = null } = {},
) {
  const cr = raw?.contact_resistance && typeof raw.contact_resistance === "object" ? raw.contact_resistance : null;
  const list = Array.isArray(joints) ? joints : [];
  const servos = list.map((j, idx) => {
    const loadRatio = toFiniteNumber(j?.loadRatio ?? j?.load_ratio) ?? (toFiniteNumber(j?.loadPct ?? j?.load_pct) ?? 0) / 100;
    const loadPct =
      toFiniteNumber(j?.loadPct ?? j?.load_pct) !== null
        ? roundNum(Math.min(100, Math.abs(Number(j.loadPct ?? j.load_pct))), 1)
        : roundNum(Math.min(100, Math.abs(loadRatio) * 100), 1);
    const followingErrorDeg = toFiniteNumber(j?.followingErrorDeg ?? j?.following_error_deg);
    const online = Boolean(j?.online ?? (connected && j?.live !== false));
    const resistanceDetected = Boolean(
      j?.resistanceDetected ??
        j?.resistance_detected ??
        (connected &&
          online &&
          (loadPct >= CONTACT_RESISTANCE_LOAD_PCT ||
            (followingErrorDeg !== null && Math.abs(followingErrorDeg) >= FOLLOWING_ERROR_RESISTANCE_DEG))),
    );
    return {
      id: j?.id ?? idx + 1,
      name: String(j?.name || `joint_${idx + 1}`),
      deg: roundNum(toFiniteNumber(j?.deg ?? j?.positionDeg) ?? 0, 2),
      loadPct,
      loadRatio: roundNum(loadRatio, 3),
      tempC: toFiniteNumber(j?.tempC ?? j?.temp_c),
      voltageV: toFiniteNumber(j?.voltageV ?? j?.voltage_v),
      followingErrorDeg: followingErrorDeg !== null ? roundNum(followingErrorDeg, 2) : null,
      resistanceDetected,
      online,
    };
  });

  const onlineServos = servos.filter((s) => s.online);
  let maxLoadPct = 0;
  let maxLoadJoint = null;
  let maxTempC = null;
  let minVoltageV = null;
  for (const s of connected ? onlineServos : servos) {
    if (s.loadPct > maxLoadPct) {
      maxLoadPct = s.loadPct;
      maxLoadJoint = s.name;
    }
    if (s.tempC !== null && (maxTempC === null || s.tempC > maxTempC)) maxTempC = s.tempC;
    if (s.voltageV !== null && (minVoltageV === null || s.voltageV < minVoltageV)) minVoltageV = s.voltageV;
  }
  const backendMax = toFiniteNumber(cr?.max_load_pct);
  if (backendMax !== null && backendMax > maxLoadPct) {
    maxLoadPct = roundNum(backendMax, 1);
    if (typeof cr?.max_load_joint === "string" && cr.max_load_joint.trim()) maxLoadJoint = cr.max_load_joint.trim();
  }

  const contactResistanceJoints = Array.from(
    new Set([
      ...servos.filter((s) => s.resistanceDetected).map((s) => s.name),
      ...(Array.isArray(cr?.resistance_joints) ? cr.resistance_joints.filter((j) => typeof j === "string" && j.trim()) : []),
    ]),
  );
  const gripperServo = servos.find((s) => s.name === "gripper" || s.id === 6);
  const resolvedGripperPct =
    toFiniteNumber(gripperPct ?? raw?.gripper_position_pct ?? raw?.gripperPct) ??
    (gripperServo && connected ? roundNum(Math.max(0, Math.min(100, gripperServo.deg)), 1) : null);

  const gripperObjectDetected = Boolean(
    cr?.gripper_object_detected ??
      (connected &&
        gripperServo?.online &&
        gripperServo.loadPct >= GRIPPER_OBJECT_LOAD_PCT &&
        resolvedGripperPct !== null &&
        resolvedGripperPct > 5 &&
        resolvedGripperPct < 85),
  );
  const contactResistanceDetected = Boolean(
    cr?.resistance_detected ?? (connected && (contactResistanceJoints.length > 0 || gripperObjectDetected)),
  );

  return {
    connected: Boolean(connected),
    source: source || (connected ? "live_servos" : "sim"),
    onlineCount: connected ? onlineServos.length : 0,
    totalCount: servos.length,
    gripperPct: resolvedGripperPct !== null ? roundNum(resolvedGripperPct, 1) : null,
    maxLoadPct: roundNum(maxLoadPct, 1),
    maxLoadJoint,
    maxTempC: maxTempC !== null ? roundNum(maxTempC, 1) : null,
    minVoltageV: minVoltageV !== null ? roundNum(minVoltageV, 2) : null,
    contactResistanceDetected,
    contactResistanceThresholdPct: CONTACT_RESISTANCE_LOAD_PCT,
    contactResistanceJoints,
    gripperObjectDetected,
    servos,
    safetyNotice: SERVO_LOAD_SAFETY_NOTICE,
  };
}

/**
 * Build canonical first-class iPhone LiDAR / Side Cam participant summary (`graft.lidar_sensor/0.1`).
 */
export function normalizeIphoneParticipant(
  lidarHealth = null,
  {
    lidarUrl = process.env.GRAFT_LIDAR_URL || DEFAULT_LIDAR_URL,
    httpsUrl = process.env.GRAFT_LIDAR_HTTPS_URL || DEFAULT_LIDAR_HTTPS_URL,
    fallbackConnected = false,
    fallbackHasLidar = false,
  } = {},
) {
  const url = normalizeBaseUrl(lidarHealth?.url || lidarUrl, DEFAULT_LIDAR_URL);
  const resolvedHttps = normalizeBaseUrl(httpsUrl, DEFAULT_LIDAR_HTTPS_URL);
  const connected = Boolean(lidarHealth ? lidarHealth.connected : fallbackConnected);
  const hasLidar = Boolean(connected && (lidarHealth ? lidarHealth.hasLidar : fallbackHasLidar));
  const mode = connected ? (hasLidar ? "lidar" : "rgb") : "offline";
  const sourceTag = connected ? (hasLidar ? "[LiDAR]" : "[iPHONE]") : null;
  const standMovedMm = toFiniteNumber(lidarHealth?.standMovedMm) ?? 0;
  const centerDepthMm = toFiniteNumber(lidarHealth?.centerDepthMm);
  const fps = connected ? roundNum(toFiniteNumber(lidarHealth?.fps) ?? 0, 1) : 0;

  return {
    schema: lidarHealth?.schema || "graft.lidar_sensor/0.1",
    active: connected,
    connected,
    hasLidar,
    mode,
    sourceTag,
    deviceName: lidarHealth?.deviceName || (hasLidar ? "iPhone Pro LiDAR" : "iPhone LiDAR Side Cam"),
    url,
    httpsUrl: resolvedHttps,
    frameUrl: `${url}/frame.jpg`,
    depthVisUrl: `${url}/depth_vis.png`,
    fps,
    snapshot: lidarHealth?.snapshot || null,
    ageMs: toFiniteNumber(lidarHealth?.ageMs),
    centerDepthMm: centerDepthMm !== null ? roundNum(centerDepthMm, 1) : null,
    standMovedMm: roundNum(standMovedMm, 1),
    standStable: connected
      ? (lidarHealth && Object.prototype.hasOwnProperty.call(lidarHealth, "standStable")
        ? (typeof lidarHealth.standStable === "boolean" ? lidarHealth.standStable : null)
        : standMovedMm <= 15)
      : null,
    trackingState: typeof lidarHealth?.trackingState === "string" ? lidarHealth.trackingState : null,
    sessionId: typeof lidarHealth?.sessionId === "string" ? lidarHealth.sessionId : null,
    appVersion: typeof lidarHealth?.appVersion === "string" ? lidarHealth.appVersion : null,
    lastMeasurement: lidarHealth?.lastMeasurement && typeof lidarHealth.lastMeasurement === "object" ? lidarHealth.lastMeasurement : null,
    rgbSize: Array.isArray(lidarHealth?.rgbSize) ? lidarHealth.rgbSize : null,
    depthSize: Array.isArray(lidarHealth?.depthSize) ? lidarHealth.depthSize : null,
    intrinsics: Array.isArray(lidarHealth?.intrinsics) ? lidarHealth.intrinsics : null,
    cameraPose4x4: Array.isArray(lidarHealth?.cameraPose4x4) && lidarHealth.cameraPose4x4.length === 16 ? lidarHealth.cameraPose4x4 : null,
    lastTsUtc: lidarHealth?.lastTsUtc || null,
    safetyNotice: LIDAR_PARTICIPANT_SAFETY_NOTICE,
  };
}

function normalizeSpocStatus(rawSpoc, fallbackState = null) {
  if (typeof rawSpoc === "string" && rawSpoc.trim()) return rawSpoc.trim();
  if (rawSpoc && typeof rawSpoc === "object") {
    if (typeof rawSpoc.status === "string" && rawSpoc.status.trim()) {
      return rawSpoc.active_holder ? `${rawSpoc.status.trim().toUpperCase()} (${rawSpoc.active_holder})` : rawSpoc.status.trim();
    }
    if (rawSpoc.active_holder) return `LOCKED (${rawSpoc.active_holder})`;
    if (rawSpoc.allowed === false) return "LOCKED";
    if (rawSpoc.allowed === true) return "CLEAR";
  }
  return typeof fallbackState === "string" && fallbackState.trim() ? fallbackState.trim() : null;
}

/** When this server last asked a gate to change something: a read from before that is old. */
export const gateTraffic = { lastPostAt: 0 };

/** A `GET /v1/ready` reply that says whether a HOLD is on. Anything else is not a good read. */
export function isGoodReady(res) {
  return Boolean(res?.ok && res.data && typeof res.data === "object" && typeof res.data.hold_latched === "boolean");
}

/**
 * What a gate's answer to `POST /v1/hold` says: "on", "incomplete" (it is on, but one of its stop
 * steps failed) or "failed" (refused, not reached, or no answer in time). Only the gate's own words
 * count. A reply that says nothing about the latch counts as on only when it says `ok: true`.
 */
export function readHoldReply(res) {
  const d = res?.data && typeof res.data === "object" ? res.data : {};
  const latched = typeof d.hold_latched === "boolean" ? d.hold_latched : typeof d.estop_latched === "boolean" ? d.estop_latched : d.ok === true;
  if (!res?.ok || d.ok === false || !latched) return "failed";
  return d.hold_complete === false ? "incomplete" : "on";
}

export function createLiveBridge({
  cellUrl = process.env.GRAFT_CELL_URL || DEFAULT_CELL_URL,
  gatewayUrl = process.env.GRAFT_GATEWAY_URL || DEFAULT_GATEWAY_URL,
  bearerToken = process.env.GRAFT_GATEWAY_TOKEN || process.env.ROBOT_MD_GATEWAY_TOKEN || null,
  healthTimeoutMs = HEALTH_TIMEOUT_MS,
  callTimeoutMs = CALL_TIMEOUT_MS,
  motionTimeoutMs = MOTION_TIMEOUT_MS,
  readyTimeoutMs = READY_TIMEOUT_MS,
  holdTimeoutMs = HOLD_TIMEOUT_MS,
} = {}) {
  const effectiveMotionTimeoutMs = Math.max(callTimeoutMs, motionTimeoutMs);
  const resolvedCellUrl = normalizeBaseUrl(cellUrl, process.env.GRAFT_CELL_URL || DEFAULT_CELL_URL);
  const resolvedGatewayUrl = normalizeBaseUrl(gatewayUrl, process.env.GRAFT_GATEWAY_URL || DEFAULT_GATEWAY_URL);
  const requestJson = (base, p, opts = {}) => fetchJsonResilient(base, p, { timeoutMs: callTimeoutMs, ...opts });

  async function probeGateway() {
    const paths = ["/healthz", "/v1/status", "/health", "/status", "/openapi.json", "/"];
    let last = { ok: false, reachable: false, optIn: true, passive: true, status: 0, latencyMs: null, data: null, endpoint: null, error: null };
    for (const p of paths) {
      const res = await requestJson(resolvedGatewayUrl, p, { timeoutMs: healthTimeoutMs });
      last = { ...res, optIn: true, passive: true, endpoint: p };
      if (!res.reachable) {
        last.error = null;
        break;
      }
      if (res.ok) {
        if (p === "/openapi.json" && (!res.data || typeof res.data !== "object" || (!res.data.openapi && !res.data.paths && !res.data.info))) {
          continue;
        }
        return last;
      }
      if (![401, 403, 404, 405].includes(res.status)) break;
    }
    return last;
  }

  /** The gate's state now: `GET /v1/ready`, and `GET /v1/health` for the cell folder it serves. */
  async function readGate({ timeoutMs = readyTimeoutMs } = {}) {
    const askedAt = performance.now();
    const [ready, health] = await Promise.all([
      requestJson(resolvedCellUrl, "/v1/ready", { timeoutMs }),
      requestJson(resolvedCellUrl, "/v1/health", { timeoutMs }),
    ]);
    const healthOk = Boolean(
      health.ok && (health.data && typeof health.data === "object" && "ok" in health.data ? Boolean(health.data.ok) : true),
    );
    return { answered: healthOk || isGoodReady(ready), good: isGoodReady(ready), ready, health, healthOk, askedAt, readAt: new Date().toISOString() };
  }

  async function probe() {
    const [gate, gwRes] = await Promise.all([readGate(), probeGateway()]);
    const healthRes = gate.healthOk ? gate.health : { ...gate.health, data: null, latencyMs: gate.ready.latencyMs };
    const bridgeReachable = gate.answered;

    let bobStatus = null;
    let cameraStatus = null;
    if (bridgeReachable) {
      const [bobRes, camRes] = await Promise.all([
        requestJson(resolvedCellUrl, "/v1/bob/status", { timeoutMs: readyTimeoutMs }),
        requestJson(resolvedCellUrl, "/v1/camera/status", { timeoutMs: callTimeoutMs }),
      ]);
      bobStatus = bobRes.ok ? bobRes.data : null;
      cameraStatus = camRes.ok ? camRes.data : null;
    }

    const gatewayReachable = Boolean(gwRes.ok);
    const gwData = gatewayReachable && gwRes.data && typeof gwRes.data === "object" ? gwRes.data : null;
    const isOpenApi = Boolean(gatewayReachable && (gwRes.endpoint === "/openapi.json" || (gwData?.openapi && gwData?.paths)));
    const gatewayService = gwData?.service ?? gwData?.info?.title ?? (gatewayReachable ? "robot-md-gateway" : null);
    const gatewayVersion = gwData?.version ?? gwData?.info?.version ?? null;
    let gatewayAttestationKid = gwData?.attestation_kid ?? gwData?.attestationKid ?? gwData?.signing_kid ?? gwData?.signingKid ?? gwData?.kid ?? null;
    let gatewayBearerTier = gwData?.bearer_tier ?? gwData?.bearerTier ?? gwData?.tier ?? null;
    let spocStatus = normalizeSpocStatus(gwData?.spoc_status ?? gwData?.spocStatus ?? gwData?.spoc ?? null, gwData?.safety_state ?? gwData?.state ?? null);

    if (gatewayReachable && isOpenApi && gwData?.paths?.["/v1/audit/last"]) {
      const token = bearerToken && String(bearerToken).trim() ? String(bearerToken).trim() : null;
      if (token) {
        const auditRes = await requestJson(resolvedGatewayUrl, "/v1/audit/last", {
          headers: { Authorization: `Bearer ${token}` },
          timeoutMs: healthTimeoutMs,
        });
        if (auditRes.ok && auditRes.data && typeof auditRes.data === "object") {
          gatewayAttestationKid ||= auditRes.data.attestation_kid ?? auditRes.data.signer_kid ?? auditRes.data.kid ?? auditRes.data.envelope_kid ?? null;
          gatewayBearerTier ||= auditRes.data.tier ?? null;
        }
      }
      if (!spocStatus && (gwData.paths["/v1/safety/clear"] || gwData.paths["/v1/safety/heartbeat"])) {
        spocStatus = "SAFETY_MONITOR_ACTIVE";
      }
    }
    if (!spocStatus && bridgeReachable) {
      spocStatus = normalizeSpocStatus(
        bobStatus?.spoc_status ?? bobStatus?.spocStatus ?? bobStatus?.spoc ?? healthRes.data?.spoc_status ?? healthRes.data?.spocStatus ?? healthRes.data?.spoc ?? null,
      );
    }

    const activeCellDir = bridgeReachable
      ? (bobStatus?.workspace_dir ?? bobStatus?.workspace ?? bobStatus?.cell_dir ?? bobStatus?.root_dir ?? bobStatus?.dir ??
         healthRes.data?.workspace_dir ?? healthRes.data?.workspace ?? healthRes.data?.cell_dir ?? healthRes.data?.root_dir ?? healthRes.data?.dir ?? null)
      : null;

    return {
      gate,
      bridgeReachable,
      bridgeLatencyMs: bridgeReachable ? healthRes.latencyMs : null,
      health: bridgeReachable ? healthRes.data : null,
      bobStatus,
      cameraStatus,
      activeCellDir,
      activeEmbodiment: bridgeReachable ? (bobStatus?.embodiment ?? healthRes.data?.embodiment ?? null) : null,
      gatewayReachable,
      gatewayOptIn: true,
      gatewayPassive: true,
      gatewayStatus: gatewayReachable ? "active" : "opt_in_offline",
      gatewayLatencyMs: gatewayReachable ? gwRes.latencyMs : null,
      gatewayHealth: gatewayReachable ? gwRes.data : null,
      gatewayEndpoint: gatewayReachable ? gwRes.endpoint || null : null,
      gatewayService,
      gatewayVersion,
      gatewayAttestationKid,
      gatewayBearerTier,
      spocStatus,
      cellUrl: resolvedCellUrl,
      gatewayUrl: resolvedGatewayUrl,
      probedAt: new Date().toISOString(),
    };
  }

  async function readLiveServos(port = undefined) {
    const query = port !== undefined && port !== null && String(port).trim() ? `?port=${encodeURIComponent(String(port).trim())}` : "";
    const res = await requestJson(resolvedCellUrl, `/v1/servos/read${query}`, { timeoutMs: Math.max(callTimeoutMs, 3500) });
    if (!res.ok || !res.data) {
      return {
        ok: false,
        reachable: res.reachable,
        status: res.status,
        latencyMs: res.latencyMs,
        port: port ?? null,
        joints: [],
        servoTelemetry: summarizeServoTelemetry([], { connected: false, source: "offline" }),
        raw: res.data,
        error: res.error || "Failed to read live servos",
      };
    }

    const joints = normalizeSts3215Servos(res.data);
    const anyOnline = joints.some((j) => j.online);
    const payloadOk = typeof res.data === "object" && "ok" in res.data ? Boolean(res.data.ok) : anyOnline;
    const gripperPositionPct = toFiniteNumber(res.data?.gripper_position_pct ?? res.data?.gripperPct);
    const ok = payloadOk && (anyOnline || extractRawServoEntries(res.data).length > 0);
    const servoTelemetry = summarizeServoTelemetry(joints, {
      raw: res.data,
      connected: ok,
      gripperPct: gripperPositionPct,
      source: ok ? "live_servos" : "offline",
    });

    return {
      ok,
      reachable: true,
      status: res.status,
      latencyMs: res.latencyMs,
      port: res.data?.port ?? port ?? null,
      onlineCount: servoTelemetry.onlineCount,
      gripperPositionPct: gripperPositionPct !== null ? roundNum(gripperPositionPct, 1) : null,
      maxLoadPct: servoTelemetry.maxLoadPct,
      contactResistanceDetected: servoTelemetry.contactResistanceDetected,
      servoTelemetry,
      joints,
      raw: res.data,
      error: payloadOk ? null : res.data?.error || "Servo read reported not ok",
    };
  }

  async function fetchCameraFrame() {
    try {
      const res = await fetch(`${resolvedCellUrl}/v1/camera/frame.jpg`, { signal: AbortSignal.timeout(callTimeoutMs) });
      if (!res.ok) return buildOfflineCameraResult(true, `HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (!buf.byteLength) return buildOfflineCameraResult(true, "Empty camera frame");
      const mimeType = (res.headers.get("content-type") || "image/jpeg").split(";")[0].trim().toLowerCase() || "image/jpeg";
      const connHdr = res.headers.get("x-camera-connected");
      const connected = connHdr === null ? true : !["false", "0", "no", "offline"].includes(connHdr.trim().toLowerCase());
      return {
        ok: true,
        connected,
        device: res.headers.get("x-camera-device") || null,
        dataUri: `data:${mimeType};base64,${buf.toString("base64")}`,
        bytes: buf.byteLength,
        source: "live_camera",
        fetchedAt: new Date().toISOString(),
      };
    } catch (err) {
      // The picture did not come. Ask the gate itself before saying whether it is running.
      return buildOfflineCameraResult((await readGate()).answered, describeFetchError(err, callTimeoutMs));
    }
  }

  const postCell = async (p, body, timeoutMs = callTimeoutMs, headers = {}) => {
    const res = await requestJson(resolvedCellUrl, p, { method: "POST", body, headers, timeoutMs });
    gateTraffic.lastPostAt = performance.now();
    return res;
  };
  const optBool = (v) => (v !== undefined ? Boolean(v) : undefined);

  // `authorization` (a signed RCAN AUTHORIZE from the approver's phone) and `skill_hash` are
  // forwarded unchanged; robot-gate verifies them. The bridge never builds an approval.
  const moveBob = ({ pose, xyz_m, joints_deg, gripper_pct, speed_pct, force_n, live_hardware, confirm_hardware_estop, port, authorization, skill_hash } = {}) =>
    postCell(
      "/v1/bob/move",
      stripUndefined({
        pose, xyz_m, joints_deg, gripper_pct, speed_pct, force_n,
        live_hardware: optBool(live_hardware),
        confirm_hardware_estop: optBool(confirm_hardware_estop),
        port, authorization, skill_hash,
      }),
      effectiveMotionTimeoutMs,
    );

  const commandGripper = ({ action, position_pct, live_hardware, confirm_hardware_estop, force_n, port, authorization, skill_hash } = {}) =>
    postCell(
      "/v1/gripper/command",
      stripUndefined({
        action, position_pct, force_n, port, authorization, skill_hash,
        live_hardware: optBool(live_hardware),
        confirm_hardware_estop: optBool(confirm_hardware_estop),
      }),
      effectiveMotionTimeoutMs,
    );

  const promoteTrust = ({ target_level, hardware_estop_verified, confirm_hardware_estop, operator_signoff, operator, sim_only } = {}) =>
    postCell(
      "/v1/trust/promote",
      stripUndefined({
        target_level, operator,
        hardware_estop_verified: optBool(hardware_estop_verified),
        confirm_hardware_estop: optBool(confirm_hardware_estop),
        operator_signoff: optBool(operator_signoff),
        sim_only: optBool(sim_only),
      }),
    );

  const demoteTrust = ({ target_level, reason, operator } = {}) => {
    let numericLevel = target_level;
    if (typeof target_level === "string") {
      const m = target_level.trim().toUpperCase().match(/^L?([0-3])/);
      numericLevel = m ? Number(m[1]) : 0;
    }
    return postCell("/v1/trust/demote", stripUndefined({ target_level: numericLevel, reason, operator }));
  };

  const recordTrustRun = ({ skill_name = "workbench_verified_l0_run", robot_id = undefined } = {}) =>
    postCell("/v1/trust/record-run", stripUndefined({ skill_name: String(skill_name || "workbench_verified_l0_run"), robot_id }));

  const arm = (payload = {}) => postCell("/v1/arm", payload && typeof payload === "object" ? payload : {});
  const disarm = (payload = {}) => postCell("/v1/disarm", payload && typeof payload === "object" ? payload : {});
  const engageHold = (reason = "Operator software HOLD engaged", { scopeUri = undefined, source = undefined } = {}) =>
    postCell(
      "/v1/hold",
      stripUndefined({
        reason: String(reason || "Operator software HOLD engaged"),
        scope_uri: scopeUri ? String(scopeUri) : undefined,
        source: source ? String(source) : undefined,
      }),
      holdTimeoutMs,
    );

  /**
   * Ask for one move, the way `examples/gemini-so101/gated_so101.py` does: the gate checks it, and
   * if it passes a card waits on the phone (30 seconds). Nothing moves here. The approval stays on
   * the phone: the bridge never builds or sends one.
   */
  const requestMove = async ({ kind = "bob.move", args }, { actorId = "graft-workbench" } = {}) => {
    const body = { kind, args, actor_id: actorId };
    const first = await postCell("/v1/plan/dry-run", body, effectiveMotionTimeoutMs);
    if (first.status !== 429 || !(first.retryAfterS <= 2)) return first;
    await new Promise((r) => setTimeout(r, first.retryAfterS * 1000));
    return postCell("/v1/plan/dry-run", body, effectiveMotionTimeoutMs);
  };

  const getCell = (p) => requestJson(resolvedCellUrl, p, { timeoutMs: readyTimeoutMs });
  /** The gate's own record of its last move, or null (`ok` false when it did not answer). */
  const readLastMove = async () => {
    const res = await getCell("/v1/bob/status");
    const last = res.ok && res.data?.last_move && typeof res.data.last_move === "object" ? res.data.last_move : null;
    return { ok: Boolean(res.ok), last, error: res.error };
  };
  const readLastGripper = async () => {
    const res = await getCell("/v1/gripper/status");
    const last = res.ok && res.data?.last_command && typeof res.data.last_command === "object" ? res.data.last_command : null;
    return { ok: Boolean(res.ok), last, error: res.error };
  };
  /** The card that waits now, and what the audit log says became of the card `messageId`. */
  const readCard = async (messageId) => {
    const [pend, rec] = await Promise.all([getCell("/v1/pending"), getCell("/v1/audit/receipts?event_prefix=hitl.&limit=20")]);
    const item = pend.ok ? pend.data?.pending ?? null : null;
    const rows = rec.ok && Array.isArray(rec.data?.receipts) ? rec.data.receipts : [];
    const of = (event) => Boolean(messageId) && rows.some((r) => r?.event === event && r?.details?.pending_message_id === messageId);
    return {
      ok: Boolean(pend.ok),
      waiting: Boolean(messageId) && item?.pending_auth?.message_id === messageId,
      rejected: of("hitl.reject"),
      approved: of("hitl.authorize"),
      error: pend.error,
    };
  };

  // ShopSwarmBoard HTTP proxy helpers (`/v1/swarm/*`, 0 PL/SIL) matching robot-gate server contract.
  const getSwarmBoard = ({ scopeUri = undefined, scope_uri = undefined, limit = undefined } = {}) => {
    const params = new URLSearchParams();
    const scopeVal = scopeUri ?? scope_uri;
    if (scopeVal && String(scopeVal).trim()) params.set("scope_uri", String(scopeVal).trim());
    if (Number.isFinite(Number(limit)) && Number(limit) > 0) params.set("limit", String(Math.round(Number(limit))));
    const qs = params.toString();
    return requestJson(resolvedCellUrl, `/v1/swarm/board${qs ? `?${qs}` : ""}`, { method: "GET", timeoutMs: callTimeoutMs });
  };

  const createSwarmTask = ({
    title = undefined,
    summary = undefined,
    role = undefined,
    scopeUri = undefined,
    scope_uri = undefined,
    priority = undefined,
    payload = undefined,
    createdBy = undefined,
    created_by = undefined,
    taskId = undefined,
    task_id = undefined,
  } = {}) =>
    postCell(
      "/v1/swarm/tasks",
      stripUndefined({
        title: title ?? summary,
        summary,
        role,
        scope_uri: scope_uri ?? scopeUri,
        priority,
        payload,
        created_by: created_by ?? createdBy,
        task_id: task_id ?? taskId,
      }),
    );

  const claimSwarmTask = (taskId, { agentId = undefined, agent_id = undefined, claimer = undefined, role = undefined } = {}) => {
    const tid = String(taskId ?? "").trim();
    if (!tid) {
      return Promise.resolve({ ok: false, reachable: false, status: 400, latencyMs: 0, data: null, error: "taskId is required" });
    }
    return postCell(
      `/v1/swarm/tasks/${encodeURIComponent(tid)}/claim`,
      stripUndefined({
        agent_id: agent_id ?? agentId ?? claimer,
        claimer,
        role,
      }),
    );
  };

  const completeSwarmTask = (
    taskId,
    { agentId = undefined, agent_id = undefined, claimer = undefined, outcome = undefined, verdict = undefined, evidence = undefined, note = undefined } = {},
  ) => {
    const tid = String(taskId ?? "").trim();
    if (!tid) {
      return Promise.resolve({ ok: false, reachable: false, status: 400, latencyMs: 0, data: null, error: "taskId is required" });
    }
    return postCell(
      `/v1/swarm/tasks/${encodeURIComponent(tid)}/complete`,
      stripUndefined({
        agent_id: agent_id ?? agentId ?? claimer,
        claimer,
        outcome: outcome ?? verdict ?? "completed",
        verdict,
        evidence,
        note,
      }),
    );
  };

  const engageSwarmHold = ({
    scopeUri = undefined,
    scope_uri = undefined,
    reason = "Operator segment software HOLD engaged",
    source = "graft-workbench",
    latchLocalCell = undefined,
    latch_local_cell = undefined,
  } = {}) =>
    postCell(
      "/v1/swarm/hold",
      stripUndefined({
        scope_uri: scope_uri ?? scopeUri,
        reason: String(reason || "Operator segment software HOLD engaged"),
        source: String(source || "graft-workbench"),
        latch_local_cell: latch_local_cell !== undefined ? Boolean(latch_local_cell) : (latchLocalCell !== undefined ? Boolean(latchLocalCell) : undefined),
      }),
      holdTimeoutMs,
    );

  // The bridge never releases a HOLD and never reads the gate's clear token (no file, no
  // environment variable). A person releases a HOLD at the robot: `robot-gate hold release` in a
  // terminal there, or Release in the Cell Console with the clear token they type. This only
  // reads, without any token, whether the gate still holds and when it last recorded a release
  // (the gate writes `harness.estop_clear` ALLOW only after a release with the clear token).
  const readLastRelease = async () => {
    const rec = await requestJson(
      resolvedCellUrl,
      "/v1/audit/receipts?event_prefix=harness.estop_clear&decision=ALLOW&limit=1",
      { method: "GET" },
    );
    const rows = Array.isArray(rec?.data?.receipts) ? rec.data.receipts : [];
    const ts = rows.length > 0 ? rows[rows.length - 1]?.ts : null;
    return typeof ts === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(ts) ? ts : null;
  };

  const readHoldStatus = async () => {
    const ready = await requestJson(resolvedCellUrl, "/v1/ready", { method: "GET", timeoutMs: readyTimeoutMs });
    const latched = ready?.data?.hold_latched;
    const holdLatched = typeof latched === "boolean" ? latched : null;
    const lastReleaseAt = ready.ok && holdLatched === false ? await readLastRelease() : null;
    return {
      ok: Boolean(ready.ok) && holdLatched !== null,
      reachable: Boolean(ready.reachable),
      status: ready.status,
      holdLatched,
      lastReleaseAt,
      error: ready.ok ? (holdLatched === null ? "the gate did not say whether a HOLD is on" : null) : ready.error || "the gate did not answer GET /v1/ready",
    };
  };

  async function executePlan(plan) {
    const payload = plan && typeof plan === "object" ? plan : {};
    const dryRun = await postCell("/v1/plan/dry-run", payload);
    const dryRunApproved = Boolean(dryRun.ok && dryRun.data?.ok !== false && dryRun.data?.approved !== false && dryRun.data?.verdict !== "DENY");
    if (!dryRunApproved) {
      return {
        ok: false, reachable: dryRun.reachable, status: dryRun.status, latencyMs: dryRun.latencyMs,
        dryRun, execute: null, data: dryRun.data, error: dryRun.error || "Bridge plan dry-run denied execution",
      };
    }
    const execPayload = {
      ...payload,
      ...(dryRun.data?.plan_hash && !payload.plan_hash ? { plan_hash: dryRun.data.plan_hash } : {}),
      ...(dryRun.data?.planHash && !payload.planHash ? { planHash: dryRun.data.planHash } : {}),
    };
    const execute = await postCell("/v1/plan/execute", execPayload, effectiveMotionTimeoutMs);
    const execOk = Boolean(execute.ok && execute.data?.ok !== false && execute.data?.verdict !== "DENY");
    return {
      ok: execOk, reachable: execute.reachable, status: execute.status, latencyMs: execute.latencyMs,
      dryRun, execute, data: execute.data, error: execOk ? null : execute.error || "Bridge plan execution denied",
    };
  }

  async function dispatchGateway(payload, tokenOverride = undefined) {
    const token =
      (tokenOverride !== undefined && tokenOverride !== null && String(tokenOverride).trim()) ||
      (bearerToken && String(bearerToken).trim()) ||
      null;
    const res = await requestJson(resolvedGatewayUrl, "/dispatch", {
      method: "POST",
      body: payload && typeof payload === "object" ? payload : {},
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    return { ...res, optIn: true };
  }

  return {
    cellUrl: resolvedCellUrl,
    gatewayUrl: resolvedGatewayUrl,
    probe,
    readGate,
    readLiveServos,
    fetchCameraFrame,
    moveBob,
    commandGripper,
    promoteTrust,
    demoteTrust,
    recordTrustRun,
    arm,
    disarm,
    engageHold,
    requestMove,
    readLastMove,
    readLastGripper,
    readCard,
    readLastRelease,
    readHoldStatus,
    executePlan,
    dispatchGateway,
    getSwarmBoard,
    createSwarmTask,
    claimSwarmTask,
    completeSwarmTask,
    engageSwarmHold,
  };
}

/**
 * Propagate an unauthenticated software HOLD (`POST /v1/hold`) directly to a target cell's
 * single-bus-owner `robot-gate` daemon. Fail-closed on invalid URL or transport error.
 * Boundary: 0 PL/SIL software HOLD only; never replaces a hardwired ISO 13850 E-stop.
 */
export async function postHoldToGate(
  gateUrl,
  { reason = "Operator segment software HOLD engaged", scopeUri = undefined, source = "graft-workbench", timeoutMs = HOLD_TIMEOUT_MS } = {},
) {
  const raw = typeof gateUrl === "string" ? gateUrl.trim() : "";
  if (!raw) {
    return { ok: false, reachable: false, status: 0, latencyMs: 0, data: null, error: "gateUrl is required", safetyCredit: "0 PL/SIL" };
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reachable: false, status: 0, latencyMs: 0, data: null, error: `Invalid gateUrl '${raw}'`, safetyCredit: "0 PL/SIL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reachable: false, status: 0, latencyMs: 0, data: null, error: `Unsupported protocol '${parsed.protocol}'`, safetyCredit: "0 PL/SIL" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reachable: false, status: 0, latencyMs: 0, data: null, error: "gateUrl must not contain embedded credentials", safetyCredit: "0 PL/SIL" };
  }
  const baseUrl = parsed.toString().replace(/\/+$/, "");
  const res = await fetchJsonResilient(baseUrl, "/v1/hold", {
    method: "POST",
    body: stripUndefined({
      reason: String(reason || "Operator segment software HOLD engaged"),
      scope_uri: scopeUri ? String(scopeUri) : undefined,
      source: source ? String(source) : undefined,
    }),
    timeoutMs,
  });
  return {
    ...res,
    holdState: readHoldReply(res),
    gateUrl: baseUrl,
    safetyCredit: "0 PL/SIL",
    isHardwareEstop: false,
  };
}

/* Shared JSON + Binary Client Helpers for Depth (:8787) and iPhone LiDAR (:8788) */
const depthHealthCache = new Map();
const lidarHealthCache = new Map();

async function fetchBinaryAsset(url, timeoutMs = DEPTH_CALL_TIMEOUT_MS) {
  try {
    const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return { ok: false, status: res.status, error: `HTTP ${res.status}` };
    const buffer = Buffer.from(await res.arrayBuffer());
    return { ok: true, status: res.status, buffer, headers: res.headers };
  } catch (err) {
    return { ok: false, error: describeFetchError(err, timeoutMs) };
  }
}

export function createDepthClient({ depthUrl, healthTtlMs = 4000 } = {}) {
  const base = normalizeBaseUrl(depthUrl, DEFAULT_DEPTH_URL);
  const getJson = (p, ms = DEPTH_CALL_TIMEOUT_MS) => fetchJsonResilient(base, p, { timeoutMs: ms });
  const postJson = (p, body, ms = DEPTH_CALL_TIMEOUT_MS) => fetchJsonResilient(base, p, { method: "POST", body: body ?? {}, timeoutMs: ms });

  async function health({ fresh = false } = {}) {
    const cached = depthHealthCache.get(base);
    if (!fresh && cached && Date.now() - cached.at < healthTtlMs) return cached.result;
    const res = await getJson("/health", DEPTH_HEALTH_TIMEOUT_MS);
    const result = res.ok && res.data?.ok
      ? { ok: true, url: base, ...res.data }
      : { ok: false, url: base, error: res.error || res.data?.error || "depth sidecar not streaming", ...(res.data || {}) };
    depthHealthCache.set(base, { at: Date.now(), result });
    return result;
  }

  async function pair({ vis = true, pin = false, detect = false } = {}) {
    const res = await getJson(`/pair?vis=${vis ? 1 : 0}${pin ? "&pin=1" : ""}${detect ? "&detect=1" : ""}`);
    if (!res.ok) {
      depthHealthCache.delete(base);
      return { ok: false, error: res.error };
    }
    return { ok: true, ...res.data };
  }

  async function detect({ snapshot = null, maxObjects = 8 } = {}) {
    const params = [];
    if (snapshot) params.push(`snapshot=${encodeURIComponent(snapshot)}`);
    if (Number.isFinite(Number(maxObjects))) params.push(`max_objects=${Math.max(1, Math.min(16, Math.round(Number(maxObjects))))}`);
    const res = await getJson(`/detect${params.length ? `?${params.join("&")}` : ""}`);
    return res.ok ? { ok: true, ...res.data } : { ok: false, status: res.status ?? null, error: res.error };
  }

  async function pin(snapshot) {
    const res = await postJson("/pin", { snapshot });
    return res.ok ? { ok: true, ...res.data } : { ok: false, error: res.error };
  }

  async function measure(body) {
    const res = await postJson("/measure", body);
    return res.ok ? { ok: true, ...res.data } : { ok: false, status: res.status ?? null, error: res.error };
  }

  async function depthVisJpeg(snapshot = null) {
    const q = snapshot ? `?snapshot=${encodeURIComponent(snapshot)}` : "";
    const res = await fetchBinaryAsset(`${base}/depth_vis.jpg${q}`);
    return res.ok ? { ok: true, buffer: res.buffer, snapshot: res.headers.get("x-snapshot-id") } : { ok: false, error: res.error };
  }

  async function frameJpeg(snapshot = null) {
    const q = snapshot ? `?snapshot=${encodeURIComponent(snapshot)}` : "";
    const res = await fetchBinaryAsset(`${base}/frame.jpg${q}`);
    if (!res.ok) return { ok: false, connected: false, status: res.status, error: res.error };
    if (!res.buffer.byteLength) return { ok: false, connected: false, error: "Empty overhead frame" };
    const mimeType = (res.headers.get("content-type") || "image/jpeg").split(";")[0].trim().toLowerCase() || "image/jpeg";
    return {
      ok: true,
      connected: true,
      buffer: res.buffer,
      bytes: res.buffer.byteLength,
      dataUri: `data:${mimeType};base64,${res.buffer.toString("base64")}`,
      snapshot: res.headers.get("x-snapshot-id") || null,
      device: res.headers.get("x-camera-device") || "Overhead Camera (:8787)",
      source: "overhead_camera",
      fetchedAt: new Date().toISOString(),
    };
  }

  return { url: base, health, pair, detect, pin, measure, depthVisJpeg, frameJpeg };
}

export function createLidarSensorClient({ lidarUrl, healthTtlMs = 2500 } = {}) {
  const base = normalizeBaseUrl(lidarUrl, DEFAULT_LIDAR_URL);
  const getJson = (p, ms = DEPTH_CALL_TIMEOUT_MS) => fetchJsonResilient(base, p, { timeoutMs: ms });
  const postJson = (p, body, ms = DEPTH_CALL_TIMEOUT_MS) => fetchJsonResilient(base, p, { method: "POST", body: body ?? {}, timeoutMs: ms });

  async function health({ fresh = false } = {}) {
    const cached = lidarHealthCache.get(base);
    if (!fresh && cached && Date.now() - cached.at < healthTtlMs) return cached.result;
    const res = await getJson("/health", DEPTH_HEALTH_TIMEOUT_MS);
    const result = res.ok && res.data?.ok
      ? { ok: true, url: base, ...res.data }
      : { ok: false, connected: false, hasLidar: false, url: base, error: res.error || "iPhone LiDAR bridge (:8788) offline" };
    lidarHealthCache.set(base, { at: Date.now(), result });
    return result;
  }

  async function frameJpeg() {
    const res = await fetchBinaryAsset(`${base}/frame.jpg`);
    if (!res.ok) return { ok: false, connected: false, status: res.status, error: res.error };
    if (!res.buffer.byteLength) return { ok: false, connected: false, error: "Empty side frame" };
    return {
      ok: true,
      connected: true,
      buffer: res.buffer,
      bytes: res.buffer.byteLength,
      dataUri: `data:image/jpeg;base64,${res.buffer.toString("base64")}`,
      snapshot: res.headers.get("x-snapshot-id") || null,
      hasLidar: res.headers.get("x-has-lidar") === "1",
      device: "iPhone LiDAR Side Cam (:8788)",
      source: "iphone_lidar_side",
      fetchedAt: new Date().toISOString(),
    };
  }

  async function depthVisPng() {
    const res = await fetchBinaryAsset(`${base}/depth_vis.png`);
    if (!res.ok) return { ok: false, status: res.status, error: res.error };
    return {
      ok: true,
      buffer: res.buffer,
      bytes: res.buffer.byteLength,
      dataUri: `data:image/png;base64,${res.buffer.toString("base64")}`,
      snapshot: res.headers.get("x-snapshot-id") || null,
    };
  }

  async function pair() {
    const res = await getJson("/pair");
    return res.ok ? { ok: true, ...res.data } : { ok: false, error: res.error };
  }

  async function measure(body) {
    const res = await postJson("/measure", body);
    return res.ok ? { ok: true, ...res.data } : { ok: false, status: res.status ?? null, error: res.error };
  }

  return { url: base, health, frameJpeg, depthVisPng, pair, measure };
}
