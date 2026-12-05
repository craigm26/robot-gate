/**
 * Graft Robotics Live HTTP Bridge - Zero-Dependency Node.js ESM (>=20)
 *
 * Connects the Workbench MCP server to:
 * - `robot-gate serve` (default http://127.0.0.1:8785) for live Bob / SO-ARM101
 *   health, STS3215 servo telemetry, V4L2 camera JPEG frames, named poses,
 *   gripper control, arm/disarm, software hold/release, trust ladder, and plans.
 * - Optional opt-in `robot-md-gateway` (default http://127.0.0.1:8080) via passive
 *   `GET /healthz` (with `/health` and `/` fallback) and `POST /dispatch` when running.
 *   Gateway probing is strictly passive and never errors or blocks when not installed.
 *
 * Uses built-in `fetch` + `AbortSignal.timeout` with strict short timeouts
 * (`500ms` health probes, `1800ms` operational calls) and NEVER throws
 * unhandled exceptions when services are offline or unreachable.
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight bridge only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

export const DEFAULT_CELL_URL = "http://127.0.0.1:8785";
export const DEFAULT_GATEWAY_URL = "http://127.0.0.1:8080";

export const HEALTH_TIMEOUT_MS = 500;
export const CALL_TIMEOUT_MS = 1800;

/**
 * Exact named poses matching `craigm26/robot-gate/src/robot_gate/server.py`.
 */
export const BOB_NAMED_POSES = Object.freeze({
  home: Object.freeze({
    label: "Home (Neutral Upright)",
    tcp_xyz_m: Object.freeze([0.08, 0.0, 0.16]),
    gripper_pct: 50,
    joints_deg: Object.freeze({
      shoulder_pan: 0,
      shoulder_lift: -25,
      elbow_flex: 30,
      wrist_flex: 0,
      wrist_roll: 0,
    }),
  }),
  ready: Object.freeze({
    label: "Ready (Bench Task Pose)",
    tcp_xyz_m: Object.freeze([0.16, 0.0, 0.14]),
    gripper_pct: 60,
    joints_deg: Object.freeze({
      shoulder_pan: 0,
      shoulder_lift: -10,
      elbow_flex: 40,
      wrist_flex: -20,
      wrist_roll: 0,
    }),
  }),
  inspect_mat: Object.freeze({
    label: "Inspect Mat (Camera Down)",
    tcp_xyz_m: Object.freeze([0.18, 0.0, 0.11]),
    gripper_pct: 50,
    joints_deg: Object.freeze({
      shoulder_pan: 0,
      shoulder_lift: -5,
      elbow_flex: 50,
      wrist_flex: -45,
      wrist_roll: 0,
    }),
  }),
  retract: Object.freeze({
    label: "Retract (Tucked Clear)",
    tcp_xyz_m: Object.freeze([0.04, 0.0, 0.18]),
    gripper_pct: 25,
    joints_deg: Object.freeze({
      shoulder_pan: 0,
      shoulder_lift: -45,
      elbow_flex: 55,
      wrist_flex: 10,
      wrist_roll: 0,
    }),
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
  const candidate =
    typeof rawUrl === "string" && rawUrl.trim() ? rawUrl.trim() : fallback;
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
  if (err.name === "TimeoutError" || err.name === "AbortError") {
    return `Request timed out after ${timeoutMs}ms`;
  }
  const code = err.cause?.code || err.code;
  if (code) return `${code}: ${err.message || "connection failed"}`;
  return err.message || String(err);
}

function buildOfflineCameraSvg(cellUrl) {
  const safeEndpoint = String(cellUrl || DEFAULT_CELL_URL)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  return `<svg xmlns="http://www.w3.org/2000/svg" width="640" height="360" viewBox="0 0 640 360" role="img" aria-label="Camera Offline">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#0b1220"/>
      <stop offset="100%" stop-color="#131e33"/>
    </linearGradient>
    <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
      <path d="M 32 0 L 0 0 0 32" fill="none" stroke="#1e293b" stroke-width="1"/>
    </pattern>
  </defs>
  <rect width="640" height="360" fill="url(#bg)"/>
  <rect width="640" height="360" fill="url(#grid)" opacity="0.55"/>
  <rect x="20" y="20" width="600" height="320" rx="14" fill="none" stroke="#334155" stroke-width="1.5" stroke-dasharray="6 6"/>
  <g transform="translate(320 132)" fill="none" stroke="#64748b" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
    <rect x="-34" y="-22" width="52" height="44" rx="8"/>
    <path d="M 18 -8 L 36 -18 L 36 18 L 18 8 Z"/>
    <line x1="-40" y1="-30" x2="42" y2="30" stroke="#f59e0b" stroke-width="3"/>
  </g>
  <text x="320" y="206" text-anchor="middle" fill="#f8fafc" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif" font-size="18" font-weight="600">Camera Offline · Start robot-gate serve on SSH: robot</text>
  <text x="320" y="236" text-anchor="middle" fill="#94a3b8" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12">${safeEndpoint}/v1/camera/frame.jpg</text>
  <g transform="translate(248 262)">
    <rect width="144" height="26" rx="13" fill="#1e293b" stroke="#475569" stroke-width="1"/>
    <circle cx="18" cy="13" r="4" fill="#f59e0b"/>
    <text x="32" y="17" fill="#cbd5e1" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11" font-weight="600">OFFLINE FALLBACK</text>
  </g>
</svg>`;
}

function buildOfflineCameraResult(cellUrl, error) {
  const svg = buildOfflineCameraSvg(cellUrl);
  const buf = Buffer.from(svg, "utf8");
  return {
    ok: false,
    connected: false,
    device: null,
    dataUri: `data:image/svg+xml;base64,${buf.toString("base64")}`,
    bytes: buf.byteLength,
    source: "offline_fallback",
    fetchedAt: new Date().toISOString(),
    error: error || "Camera bridge unreachable",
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
  if (Array.isArray(payload.joints)) return payload.joints;
  if (Array.isArray(payload.motors)) return payload.motors;
  return [];
}

function normalizeSts3215Servos(payload) {
  const rawEntries = extractRawServoEntries(payload);
  const byId = new Map();
  const byName = new Map();

  for (const entry of rawEntries) {
    if (!entry || typeof entry !== "object") continue;
    const id = toFiniteNumber(entry.id ?? entry.servo_id ?? entry.servoId);
    const name =
      typeof (entry.name ?? entry.joint) === "string"
        ? String(entry.name ?? entry.joint).trim().toLowerCase()
        : null;
    if (id !== null) byId.set(id, entry);
    if (name) byName.set(name, entry);
  }

  return STS3215_CANONICAL_JOINTS.map(({ id, name }) => {
    const entry = byId.get(id) || byName.get(name) || null;
    if (!entry) {
      return {
        id,
        name,
        deg: 0,
        tempC: null,
        voltageV: null,
        loadRatio: 0,
        online: false,
      };
    }

    let deg = toFiniteNumber(
      entry.deg ??
        entry.position_deg ??
        entry.angle_deg ??
        entry.present_position_deg,
    );
    if (deg === null) {
      const rad = toFiniteNumber(entry.position_rad ?? entry.rad);
      if (rad !== null) {
        deg = (rad * 180) / Math.PI;
      } else {
        const ticks = toFiniteNumber(
          entry.position ??
            entry.raw_position ??
            entry.present_position ??
            entry.ticks,
        );
        deg = ticks !== null ? ((ticks - 2048) * 360) / 4096 : 0;
      }
    }

    const tempVal = toFiniteNumber(
      entry.tempC ??
        entry.temp_c ??
        entry.temperature_c ??
        entry.temperature ??
        entry.present_temperature,
    );

    let voltVal = toFiniteNumber(
      entry.voltageV ??
        entry.voltage_v ??
        entry.volts ??
        entry.voltage ??
        entry.present_voltage,
    );
    if (voltVal !== null && entry.present_voltage !== undefined && voltVal > 50) {
      voltVal = voltVal / 10;
    }

    let loadRatio = toFiniteNumber(entry.loadRatio ?? entry.load_ratio);
    if (loadRatio === null) {
      const loadPct = toFiniteNumber(
        entry.loadPct ?? entry.load_pct ?? entry.present_load_pct,
      );
      if (loadPct !== null) {
        loadRatio = loadPct / 100;
      } else {
        const rawLoad = toFiniteNumber(entry.load ?? entry.present_load);
        if (rawLoad !== null) {
          loadRatio = Math.abs(rawLoad) > 1 ? rawLoad / 100 : rawLoad;
        } else {
          loadRatio = 0;
        }
      }
    }

    let online = true;
    if ("online" in entry) online = Boolean(entry.online);
    else if ("present" in entry) online = Boolean(entry.present);
    else if ("ok" in entry) online = Boolean(entry.ok);
    else if (entry.error) online = false;

    return {
      id,
      name,
      deg: roundNum(deg, 2),
      tempC: tempVal !== null ? roundNum(tempVal, 1) : null,
      voltageV: voltVal !== null ? roundNum(voltVal, 2) : null,
      loadRatio: roundNum(loadRatio, 3),
      online,
    };
  });
}

function stripUndefined(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

/**
 * Create a resilient, zero-dependency HTTP bridge client for `robot-gate serve`
 * (:8785) and `robot-md-gateway` (:8080).
 */
export function createLiveBridge({
  cellUrl = process.env.GRAFT_CELL_URL || DEFAULT_CELL_URL,
  gatewayUrl = process.env.GRAFT_GATEWAY_URL || DEFAULT_GATEWAY_URL,
  bearerToken = process.env.GRAFT_GATEWAY_TOKEN ||
    process.env.ROBOT_MD_GATEWAY_TOKEN ||
    null,
  healthTimeoutMs = HEALTH_TIMEOUT_MS,
  callTimeoutMs = CALL_TIMEOUT_MS,
} = {}) {
  const resolvedCellUrl = normalizeBaseUrl(
    cellUrl,
    process.env.GRAFT_CELL_URL || DEFAULT_CELL_URL,
  );
  const resolvedGatewayUrl = normalizeBaseUrl(
    gatewayUrl,
    process.env.GRAFT_GATEWAY_URL || DEFAULT_GATEWAY_URL,
  );

  async function requestJson(
    baseUrl,
    pathname,
    { method = "GET", body = undefined, headers = {}, timeoutMs = callTimeoutMs } = {},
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
      const res = await fetch(url, {
        method,
        headers: reqHeaders,
        body: encodedBody,
        signal: AbortSignal.timeout(timeoutMs),
      });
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
      const errorMsg = res.ok
        ? null
        : (data && typeof data === "object"
            ? data.detail || data.error || data.message
            : null) || `HTTP ${res.status}`;
      return {
        ok: res.ok,
        reachable: true,
        status: res.status,
        latencyMs,
        data,
        error: errorMsg,
      };
    } catch (err) {
      const latencyMs = roundNum(performance.now() - t0, 2);
      return {
        ok: false,
        reachable: false,
        status: 0,
        latencyMs,
        data: null,
        error: describeFetchError(err, timeoutMs),
      };
    }
  }

  function normalizeSpocStatus(rawSpoc, fallbackState = null) {
    if (typeof rawSpoc === "string" && rawSpoc.trim()) {
      return rawSpoc.trim();
    }
    if (rawSpoc && typeof rawSpoc === "object") {
      if (typeof rawSpoc.status === "string" && rawSpoc.status.trim()) {
        if (rawSpoc.active_holder) {
          return `${rawSpoc.status.trim().toUpperCase()} (${rawSpoc.active_holder})`;
        }
        return rawSpoc.status.trim();
      }
      if (rawSpoc.active_holder) {
        return `LOCKED (${rawSpoc.active_holder})`;
      }
      if (rawSpoc.allowed === false) return "LOCKED";
      if (rawSpoc.allowed === true) return "CLEAR";
    }
    if (typeof fallbackState === "string" && fallbackState.trim()) {
      return fallbackState.trim();
    }
    return null;
  }

  async function probeGateway() {
    // Strictly passive, opt-in loopback probe (never errors or blocks when gateway is not installed).
    // Keep /healthz FIRST for validate-plugin.mjs mock & legacy dispatcher compatibility,
    // then probe real robot-md-gateway status/health/OpenAPI routes on 401/403/404/405.
    const paths = ["/healthz", "/v1/status", "/health", "/status", "/openapi.json", "/"];
    let last = {
      ok: false,
      reachable: false,
      optIn: true,
      passive: true,
      status: 0,
      latencyMs: null,
      data: null,
      endpoint: null,
      error: null,
    };

    for (const p of paths) {
      const res = await requestJson(resolvedGatewayUrl, p, {
        method: "GET",
        timeoutMs: healthTimeoutMs,
      });
      last = { ...res, optIn: true, passive: true, endpoint: p };
      if (!res.reachable) {
        // Host/port unreachable or timed out: opt-in gateway is not running, do not repeat timeouts
        last.error = null;
        break;
      }
      if (res.ok) {
        if (p === "/openapi.json") {
          const d = res.data;
          if (!d || typeof d !== "object" || (!d.openapi && !d.paths && !d.info)) {
            continue;
          }
        }
        return last;
      }
      if (![401, 403, 404, 405].includes(res.status)) {
        break;
      }
    }
    return last;
  }

  async function probe() {
    const [healthRes, gwRes] = await Promise.all([
      requestJson(resolvedCellUrl, "/v1/health", {
        method: "GET",
        timeoutMs: healthTimeoutMs,
      }),
      probeGateway(),
    ]);

    const bridgeReachable = Boolean(
      healthRes.ok &&
        (healthRes.data && typeof healthRes.data === "object" && "ok" in healthRes.data
          ? Boolean(healthRes.data.ok)
          : true),
    );

    let bobStatus = null;
    let cameraStatus = null;
    if (bridgeReachable) {
      const [bobRes, camRes] = await Promise.all([
        requestJson(resolvedCellUrl, "/v1/bob/status", {
          method: "GET",
          timeoutMs: healthTimeoutMs,
        }),
        requestJson(resolvedCellUrl, "/v1/camera/status", {
          method: "GET",
          timeoutMs: healthTimeoutMs,
        }),
      ]);
      bobStatus = bobRes.ok ? bobRes.data : null;
      cameraStatus = camRes.ok ? camRes.data : null;
    }

    const gatewayReachable = Boolean(gwRes.ok);
    const gwData = gatewayReachable && gwRes.data && typeof gwRes.data === "object" ? gwRes.data : null;
    const isOpenApi = Boolean(
      gatewayReachable && (gwRes.endpoint === "/openapi.json" || (gwData?.openapi && gwData?.paths)),
    );

    let gatewayService = gwData?.service ?? gwData?.info?.title ?? (gatewayReachable ? "robot-md-gateway" : null);
    let gatewayVersion = gwData?.version ?? gwData?.info?.version ?? null;
    let gatewayAttestationKid =
      gwData?.attestation_kid ??
      gwData?.attestationKid ??
      gwData?.signing_kid ??
      gwData?.signingKid ??
      gwData?.kid ??
      null;
    let gatewayBearerTier =
      gwData?.bearer_tier ??
      gwData?.bearerTier ??
      gwData?.tier ??
      null;
    let spocStatus = normalizeSpocStatus(
      gwData?.spoc_status ?? gwData?.spocStatus ?? gwData?.spoc ?? null,
      gwData?.safety_state ?? gwData?.state ?? null,
    );

    // For real FastAPI robot-md-gateway (receiver.py), optionally query read-only /v1/audit/last
    // when a bearer token is configured to read attestation kid / bearer tier without actuation.
    if (gatewayReachable && isOpenApi && gwData?.paths?.["/v1/audit/last"]) {
      const token = bearerToken && String(bearerToken).trim() ? String(bearerToken).trim() : null;
      if (token) {
        const auditRes = await requestJson(resolvedGatewayUrl, "/v1/audit/last", {
          method: "GET",
          headers: { Authorization: `Bearer ${token}` },
          timeoutMs: healthTimeoutMs,
        });
        if (auditRes.ok && auditRes.data && typeof auditRes.data === "object") {
          gatewayAttestationKid ||=
            auditRes.data.attestation_kid ??
            auditRes.data.signer_kid ??
            auditRes.data.kid ??
            auditRes.data.envelope_kid ??
            null;
          gatewayBearerTier ||= auditRes.data.tier ?? null;
        }
      }
      if (!spocStatus && (gwData.paths["/v1/safety/clear"] || gwData.paths["/v1/safety/heartbeat"])) {
        spocStatus = "SAFETY_MONITOR_ACTIVE";
      }
    }

    if (!spocStatus && bridgeReachable) {
      spocStatus = normalizeSpocStatus(
        bobStatus?.spoc_status ??
          bobStatus?.spocStatus ??
          bobStatus?.spoc ??
          healthRes.data?.spoc_status ??
          healthRes.data?.spocStatus ??
          healthRes.data?.spoc ??
          null,
      );
    }

    const activeCellDir = bridgeReachable
      ? (bobStatus?.workspace_dir ??
          bobStatus?.workspace ??
          bobStatus?.cell_dir ??
          bobStatus?.root_dir ??
          bobStatus?.dir ??
          healthRes.data?.workspace_dir ??
          healthRes.data?.workspace ??
          healthRes.data?.cell_dir ??
          healthRes.data?.root_dir ??
          healthRes.data?.dir ??
          null)
      : null;
    const activeEmbodiment = bridgeReachable
      ? (bobStatus?.embodiment ?? healthRes.data?.embodiment ?? null)
      : null;

    return {
      bridgeReachable,
      bridgeLatencyMs: bridgeReachable ? healthRes.latencyMs : null,
      health: bridgeReachable ? healthRes.data : null,
      bobStatus,
      cameraStatus,
      activeCellDir,
      activeEmbodiment,
      gatewayReachable,
      gatewayOptIn: true,
      gatewayPassive: true,
      gatewayStatus: gatewayReachable ? "active" : "opt_in_offline",
      gatewayLatencyMs: gatewayReachable ? gwRes.latencyMs : null,
      gatewayHealth: gatewayReachable ? gwRes.data : null,
      gatewayEndpoint: gatewayReachable ? (gwRes.endpoint || null) : null,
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
    const query =
      port !== undefined && port !== null && String(port).trim()
        ? `?port=${encodeURIComponent(String(port).trim())}`
        : "";
    const res = await requestJson(resolvedCellUrl, `/v1/servos/read${query}`, {
      method: "GET",
      timeoutMs: Math.max(callTimeoutMs, 3500),
    });

    if (!res.ok || !res.data) {
      return {
        ok: false,
        reachable: res.reachable,
        status: res.status,
        latencyMs: res.latencyMs,
        port: port ?? null,
        joints: [],
        raw: res.data,
        error: res.error || "Failed to read live servos",
      };
    }

    const joints = normalizeSts3215Servos(res.data);
    const anyOnline = joints.some((j) => j.online);
    const payloadOk =
      typeof res.data === "object" && "ok" in res.data
        ? Boolean(res.data.ok)
        : anyOnline;

    return {
      ok: payloadOk && (anyOnline || extractRawServoEntries(res.data).length > 0),
      reachable: true,
      status: res.status,
      latencyMs: res.latencyMs,
      port: res.data?.port ?? port ?? null,
      joints,
      raw: res.data,
      error: payloadOk ? null : res.data?.error || "Servo read reported not ok",
    };
  }

  async function fetchCameraFrame() {
    const url = `${resolvedCellUrl}/v1/camera/frame.jpg`;
    try {
      const res = await fetch(url, {
        method: "GET",
        signal: AbortSignal.timeout(callTimeoutMs),
      });
      if (!res.ok) {
        return buildOfflineCameraResult(resolvedCellUrl, `HTTP ${res.status}`);
      }
      const arrBuf = await res.arrayBuffer();
      const buf = Buffer.from(arrBuf);
      if (buf.byteLength === 0) {
        return buildOfflineCameraResult(resolvedCellUrl, "Empty camera frame");
      }

      const contentTypeHeader = res.headers.get("content-type") || "image/jpeg";
      const mimeType =
        contentTypeHeader.split(";")[0].trim().toLowerCase() || "image/jpeg";
      const connectedHeader = res.headers.get("x-camera-connected");
      const connected =
        connectedHeader === null
          ? true
          : !["false", "0", "no", "offline"].includes(
              connectedHeader.trim().toLowerCase(),
            );
      const device = res.headers.get("x-camera-device") || null;

      return {
        ok: true,
        connected,
        device,
        dataUri: `data:${mimeType};base64,${buf.toString("base64")}`,
        bytes: buf.byteLength,
        source: "live_camera",
        fetchedAt: new Date().toISOString(),
      };
    } catch (err) {
      return buildOfflineCameraResult(
        resolvedCellUrl,
        describeFetchError(err, callTimeoutMs),
      );
    }
  }

  async function moveBob({
    pose,
    xyz_m,
    joints_deg,
    gripper_pct,
    speed_pct,
    force_n,
    live_hardware,
    confirm_hardware_estop,
    port,
  } = {}) {
    const body = stripUndefined({
      pose,
      xyz_m,
      joints_deg,
      gripper_pct,
      speed_pct,
      force_n,
      live_hardware:
        live_hardware !== undefined ? Boolean(live_hardware) : undefined,
      confirm_hardware_estop:
        confirm_hardware_estop !== undefined
          ? Boolean(confirm_hardware_estop)
          : undefined,
      port,
    });
    return requestJson(resolvedCellUrl, "/v1/bob/move", {
      method: "POST",
      body,
      timeoutMs: callTimeoutMs,
    });
  }

  async function commandGripper({
    action,
    position_pct,
    live_hardware,
    confirm_hardware_estop,
    force_n,
    port,
  } = {}) {
    const body = stripUndefined({
      action,
      position_pct,
      live_hardware:
        live_hardware !== undefined ? Boolean(live_hardware) : undefined,
      confirm_hardware_estop:
        confirm_hardware_estop !== undefined
          ? Boolean(confirm_hardware_estop)
          : undefined,
      force_n,
      port,
    });
    return requestJson(resolvedCellUrl, "/v1/gripper/command", {
      method: "POST",
      body,
      timeoutMs: callTimeoutMs,
    });
  }

  async function promoteTrust({
    target_level,
    hardware_estop_verified,
    confirm_hardware_estop,
    operator_signoff,
    operator,
    sim_only,
  } = {}) {
    const body = stripUndefined({
      target_level,
      hardware_estop_verified:
        hardware_estop_verified !== undefined
          ? Boolean(hardware_estop_verified)
          : undefined,
      confirm_hardware_estop:
        confirm_hardware_estop !== undefined
          ? Boolean(confirm_hardware_estop)
          : undefined,
      operator_signoff:
        operator_signoff !== undefined ? Boolean(operator_signoff) : undefined,
      operator,
      sim_only: sim_only !== undefined ? Boolean(sim_only) : undefined,
    });
    return requestJson(resolvedCellUrl, "/v1/trust/promote", {
      method: "POST",
      body,
      timeoutMs: callTimeoutMs,
    });
  }

  async function demoteTrust({ target_level, reason, operator } = {}) {
    let numericLevel = target_level;
    if (typeof target_level === "string") {
      const m = target_level.trim().toUpperCase().match(/^L?([0-3])/);
      numericLevel = m ? Number(m[1]) : 0;
    }
    const body = stripUndefined({
      target_level: numericLevel,
      reason,
      operator,
    });
    return requestJson(resolvedCellUrl, "/v1/trust/demote", {
      method: "POST",
      body,
      timeoutMs: callTimeoutMs,
    });
  }

  async function recordTrustRun({
    skill_name = "workbench_verified_l0_run",
    robot_id = undefined,
  } = {}) {
    const body = stripUndefined({
      skill_name: String(skill_name || "workbench_verified_l0_run"),
      robot_id,
    });
    return requestJson(resolvedCellUrl, "/v1/trust/record-run", {
      method: "POST",
      body,
      timeoutMs: callTimeoutMs,
    });
  }

  async function arm(payload = {}) {
    return requestJson(resolvedCellUrl, "/v1/arm", {
      method: "POST",
      body: payload && typeof payload === "object" ? payload : {},
      timeoutMs: callTimeoutMs,
    });
  }

  async function disarm(payload = {}) {
    return requestJson(resolvedCellUrl, "/v1/disarm", {
      method: "POST",
      body: payload && typeof payload === "object" ? payload : {},
      timeoutMs: callTimeoutMs,
    });
  }

  async function engageHold(reason = "Operator software HOLD engaged") {
    return requestJson(resolvedCellUrl, "/v1/hold", {
      method: "POST",
      body: { reason: String(reason || "Operator software HOLD engaged") },
      timeoutMs: callTimeoutMs,
    });
  }

  async function releaseHold({
    operator = "graft-workbench",
    physical_estop_verified = false,
  } = {}) {
    return requestJson(resolvedCellUrl, "/v1/release", {
      method: "POST",
      body: {
        operator: String(operator || "graft-workbench"),
        physical_estop_verified: Boolean(physical_estop_verified),
      },
      timeoutMs: callTimeoutMs,
    });
  }

  async function executePlan(plan) {
    const payload = plan && typeof plan === "object" ? plan : {};
    const dryRun = await requestJson(resolvedCellUrl, "/v1/plan/dry-run", {
      method: "POST",
      body: payload,
      timeoutMs: callTimeoutMs,
    });

    const dryRunApproved = Boolean(
      dryRun.ok &&
        dryRun.data?.ok !== false &&
        dryRun.data?.approved !== false &&
        dryRun.data?.verdict !== "DENY",
    );

    if (!dryRunApproved) {
      return {
        ok: false,
        reachable: dryRun.reachable,
        status: dryRun.status,
        latencyMs: dryRun.latencyMs,
        dryRun,
        execute: null,
        data: dryRun.data,
        error: dryRun.error || "Bridge plan dry-run denied execution",
      };
    }

    const execPayload = {
      ...payload,
      ...(dryRun.data?.plan_hash && !payload.plan_hash
        ? { plan_hash: dryRun.data.plan_hash }
        : {}),
      ...(dryRun.data?.planHash && !payload.planHash
        ? { planHash: dryRun.data.planHash }
        : {}),
    };

    const execute = await requestJson(resolvedCellUrl, "/v1/plan/execute", {
      method: "POST",
      body: execPayload,
      timeoutMs: callTimeoutMs,
    });

    const execOk = Boolean(
      execute.ok &&
        execute.data?.ok !== false &&
        execute.data?.verdict !== "DENY",
    );

    return {
      ok: execOk,
      reachable: execute.reachable,
      status: execute.status,
      latencyMs: execute.latencyMs,
      dryRun,
      execute,
      data: execute.data,
      error: execOk ? null : execute.error || "Bridge plan execution denied",
    };
  }

  async function dispatchGateway(payload, tokenOverride = undefined) {
    const token =
      tokenOverride !== undefined && tokenOverride !== null && String(tokenOverride).trim()
        ? String(tokenOverride).trim()
        : bearerToken && String(bearerToken).trim()
          ? String(bearerToken).trim()
          : null;
    const headers = token ? { Authorization: `Bearer ${token}` } : {};
    const res = await requestJson(resolvedGatewayUrl, "/dispatch", {
      method: "POST",
      body: payload && typeof payload === "object" ? payload : {},
      headers,
      timeoutMs: callTimeoutMs,
    });
    return { ...res, optIn: true };
  }

  return {
    cellUrl: resolvedCellUrl,
    gatewayUrl: resolvedGatewayUrl,
    probe,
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
    releaseHold,
    executePlan,
    dispatchGateway,
  };
}

/* -------------------------------------------------------------------------- */
/*  OAK-D Lite depth sidecar (sidecars/oakd-depth, default :8787)              */
/*  Passive stereo estimates, information only; never a gate bound.           */
/* -------------------------------------------------------------------------- */

export const DEFAULT_DEPTH_URL = "http://127.0.0.1:8787";
export const DEPTH_HEALTH_TIMEOUT_MS = 500;
export const DEPTH_CALL_TIMEOUT_MS = 2500;

const depthHealthCache = new Map(); // baseUrl -> { at, result }

/**
 * Small client for the depth sidecar. Every method resolves (never throws):
 * { ok: false, error } when the sidecar is down or refuses.
 */
export function createDepthClient({ depthUrl, healthTtlMs = 4000 } = {}) {
  const base = normalizeBaseUrl(depthUrl, DEFAULT_DEPTH_URL);

  async function getJson(pathAndQuery, timeoutMs) {
    try {
      const res = await fetch(`${base}${pathAndQuery}`, { signal: AbortSignal.timeout(timeoutMs) });
      let data = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }
      if (!res.ok) return { ok: false, status: res.status, error: data?.error || `HTTP ${res.status}`, data };
      return { ok: true, status: res.status, data };
    } catch (err) {
      return { ok: false, error: describeFetchError(err, timeoutMs) };
    }
  }

  async function postJson(pathName, body, timeoutMs = DEPTH_CALL_TIMEOUT_MS) {
    try {
      const res = await fetch(`${base}${pathName}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body ?? {}),
        signal: AbortSignal.timeout(timeoutMs),
      });
      let data = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }
      if (!res.ok) return { ok: false, status: res.status, error: data?.error || `HTTP ${res.status}`, data };
      return { ok: true, status: res.status, data };
    } catch (err) {
      return { ok: false, error: describeFetchError(err, timeoutMs) };
    }
  }

  /** /health within 500 ms; cached briefly so camera polling stays cheap. */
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

  /** Colour + depth visualisation (and optional 3D object detections) with one timestamp and a snapshot id. */
  async function pair({ vis = true, pin = false, detect = false } = {}) {
    const q = `/pair?vis=${vis ? 1 : 0}${pin ? "&pin=1" : ""}${detect ? "&detect=1" : ""}`;
    const res = await getJson(q, DEPTH_CALL_TIMEOUT_MS);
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
    const q = params.length ? `?${params.join("&")}` : "";
    const res = await getJson(`/detect${q}`, DEPTH_CALL_TIMEOUT_MS);
    if (!res.ok) return { ok: false, status: res.status ?? null, error: res.error };
    return { ok: true, ...res.data };
  }

  async function pin(snapshot) {
    const res = await postJson("/pin", { snapshot });
    return res.ok ? { ok: true, ...res.data } : { ok: false, error: res.error };
  }

  async function measure(body) {
    const res = await postJson("/measure", body);
    if (!res.ok) return { ok: false, status: res.status ?? null, error: res.error };
    return { ok: true, ...res.data };
  }

  /** JPEG bytes of the depth colormap (latest, or a held snapshot). */
  async function depthVisJpeg(snapshot = null) {
    const q = snapshot ? `?snapshot=${encodeURIComponent(snapshot)}` : "";
    try {
      const res = await fetch(`${base}/depth_vis.jpg${q}`, { signal: AbortSignal.timeout(DEPTH_CALL_TIMEOUT_MS) });
      if (!res.ok) return { ok: false, error: `HTTP ${res.status}` };
      const buf = Buffer.from(await res.arrayBuffer());
      return { ok: true, buffer: buf, snapshot: res.headers.get("x-snapshot-id") };
    } catch (err) {
      return { ok: false, error: describeFetchError(err, DEPTH_CALL_TIMEOUT_MS) };
    }
  }

  return { url: base, health, pair, detect, pin, measure, depthVisJpeg };
}
