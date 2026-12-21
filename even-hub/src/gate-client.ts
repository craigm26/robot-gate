/**
 * Local robot-gate, Microduck, Fleet/ShopSwarm, and Watch Space Autonomy client
 * for Graft Assist v0.2.0 (standalone Even Realities G2 + R1 Ring controller).
 *
 * Talks ONLY to the user's own local robot-gate or local LAN hosts.
 * Live execution endpoints (/v1/microduck/execute, /v1/plan/execute) are gated
 * by assertLiveExecutionPreconditions() (Live Dispatch armed + stop means
 * confirmed + valid Step-1 proposal + >= 1.0 s R1 Ring hold or verified nod).
 * HOLD release (/v1/release, /v1/hold/release) and trust promotion remain
 * permanently blocked here (people release a HOLD at the robot terminal only).
 */

import type {
  AutonomyRunnerSnapshot,
  FleetBoardSnapshot,
  FleetMissionPreset,
  FleetRobotNode,
  SwarmTaskItem,
} from "./fleet-autonomy.ts";
import {
  clampMicroduckTwist,
  MICRODUCK_LIMITS,
  type MicroduckMovePreset,
  type MicroduckProposalResult,
  type MicroduckTelemetrySnapshot,
  type MicroduckThermalSummary,
} from "./microduck.ts";
import {
  assertAllowedGateRequest,
  assertLiveExecutionPreconditions,
  normalizeLocalEndpointUrl,
  validateZeroPixelPayload,
  type LiveExecutionGuardInput,
} from "./safety.ts";

export interface LiveGateSnapshot {
  reachable: boolean;
  baseUrl: string;
  checkedAtIso: string;
  cellName: string;
  trustTier: string;
  softwareHold: boolean;
  stopMeans: string;
  activitySummary: string;
  pendingPhoneApproval: boolean;
  thermalPeakC: number | null;
  thermalTrustworthy: boolean | null;
  error?: string;
}

export interface HoldResponse {
  ok: boolean;
  confirmedByGate: boolean;
  message: string;
}

export interface LocalCaptionSnapshot {
  ok: boolean;
  lines: string[];
  error?: string;
}

export interface ExecutionResponse {
  ok: boolean;
  executed: boolean;
  code: string;
  message: string;
}

export interface ArmProposalResult {
  ok: boolean;
  decision: "ALLOW" | "DENY";
  planHash: string | null;
  pose: string;
  summary: string;
}

function authHeaders(bearerToken?: string, withJson = false): Record<string, string> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (withJson) {
    headers["Content-Type"] = "application/json";
  }
  const clean = (bearerToken ?? "").trim();
  if (clean) {
    headers.Authorization = `Bearer ${clean}`;
  }
  return headers;
}

async function fetchJsonWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 3500
): Promise<{ status: number; data: unknown }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...init, signal: controller.signal });
    const text = await response.text();
    let data: unknown = {};
    if (text.trim()) {
      try {
        data = JSON.parse(text);
      } catch {
        data = { raw: text.slice(0, 240) };
      }
    }
    return { status: response.status, data };
  } finally {
    clearTimeout(timer);
  }
}

function readStringField(
  obj: Record<string, unknown>,
  ...keys: string[]
): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      return val.trim();
    }
  }
  return undefined;
}

function readBoolField(
  obj: Record<string, unknown>,
  ...keys: string[]
): boolean | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "boolean") {
      return val;
    }
  }
  return undefined;
}

function readNumberField(
  obj: Record<string, unknown>,
  ...keys: string[]
): number | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "number" && Number.isFinite(val)) {
      return val;
    }
  }
  return undefined;
}

function emptyThermal(reason: string): MicroduckThermalSummary {
  return {
    sensor: "mlx90640_qwiic_110deg",
    i2cAddr: "0x33",
    status: "unavailable",
    trustworthy: false,
    stale: true,
    validFraction: 0,
    unusableReason: reason,
    maxTempC: null,
    minTempC: null,
    meanTempC: null,
    hotspotAzDeg: null,
    hotspotElDeg: null,
    fusedHotspotDistM: null,
    hotSpotDetected: false,
    coldLeakDetected: false,
    humanPresenceDetected: false,
  };
}

function parseThermalSummary(raw: unknown): MicroduckThermalSummary {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return emptyThermal("No thermal frame received");
  }
  const zCheck = validateZeroPixelPayload(raw);
  if (!zCheck.ok) {
    return emptyThermal(zCheck.reason ?? "Rejected unsafe thermal payload");
  }
  const t = raw as Record<string, unknown>;
  const status = readStringField(t, "status") ?? "unavailable";
  const stale = readBoolField(t, "stale") ?? false;
  const trustworthy =
    (readBoolField(t, "trustworthy") ?? false) && !stale && status === "ok";
  return {
    sensor: readStringField(t, "sensor") ?? "mlx90640_qwiic_110deg",
    i2cAddr: readStringField(t, "i2c_addr") ?? "0x33",
    status,
    trustworthy,
    stale,
    validFraction: readNumberField(t, "valid_fraction") ?? null,
    unusableReason: readStringField(t, "unusable_reason") ?? null,
    maxTempC: readNumberField(t, "max_temp_c", "max_c", "peak_c") ?? null,
    minTempC: readNumberField(t, "min_temp_c", "min_c") ?? null,
    meanTempC: readNumberField(t, "mean_temp_c", "mean_c") ?? null,
    hotspotAzDeg: readNumberField(t, "hotspot_az_deg") ?? null,
    hotspotElDeg: readNumberField(t, "hotspot_el_deg") ?? null,
    fusedHotspotDistM: readNumberField(t, "fused_hotspot_dist_m") ?? null,
    hotSpotDetected: readBoolField(t, "hot_spot_detected") ?? false,
    coldLeakDetected: readBoolField(t, "cold_leak_detected") ?? false,
    humanPresenceDetected: readBoolField(t, "human_presence_detected") ?? false,
  };
}

export async function pollLocalRobotGate(
  rawBaseUrl: string,
  bearerToken?: string
): Promise<LiveGateSnapshot> {
  const checkedAtIso = new Date().toISOString();
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      reachable: false,
      baseUrl: "",
      checkedAtIso,
      cellName: "Not configured",
      trustTier: "L0_OBSERVE",
      softwareHold: false,
      stopMeans: "Not checked",
      activitySummary: "Enter your local robot-gate URL on Live Gate tab.",
      pendingPhoneApproval: false,
      thermalPeakC: null,
      thermalTrustworthy: null,
      error: "No local robot-gate URL configured.",
    };
  }

  assertAllowedGateRequest("GET", "/v1/health");
  assertAllowedGateRequest("GET", "/v1/status");
  assertAllowedGateRequest("GET", "/v1/activity");
  assertAllowedGateRequest("GET", "/v1/microduck/thermal");

  const headers = authHeaders(bearerToken);
  try {
    const healthRes = await fetchJsonWithTimeout(`${baseUrl}/v1/health`, {
      method: "GET",
      headers,
    });
    if (healthRes.status < 200 || healthRes.status >= 300) {
      throw new Error(`HTTP ${healthRes.status} from /v1/health`);
    }
    const health =
      healthRes.data && typeof healthRes.data === "object"
        ? (healthRes.data as Record<string, unknown>)
        : {};

    let statusObj: Record<string, unknown> = {};
    try {
      const statusRes = await fetchJsonWithTimeout(`${baseUrl}/v1/status`, {
        method: "GET",
        headers,
      });
      if (
        statusRes.status >= 200 &&
        statusRes.status < 300 &&
        statusRes.data &&
        typeof statusRes.data === "object"
      ) {
        statusObj = statusRes.data as Record<string, unknown>;
      }
    } catch {
      // Optional when unauthenticated.
    }

    let activityObj: Record<string, unknown> = {};
    try {
      const actRes = await fetchJsonWithTimeout(`${baseUrl}/v1/activity`, {
        method: "GET",
        headers,
      });
      if (
        actRes.status >= 200 &&
        actRes.status < 300 &&
        actRes.data &&
        typeof actRes.data === "object"
      ) {
        activityObj = actRes.data as Record<string, unknown>;
      }
    } catch {
      // Optional endpoint.
    }

    let thermalPeakC: number | null = null;
    let thermalTrustworthy: boolean | null = null;
    try {
      const thermRes = await fetchJsonWithTimeout(
        `${baseUrl}/v1/microduck/thermal?include_grid=false`,
        { method: "GET", headers }
      );
      if (
        thermRes.status >= 200 &&
        thermRes.status < 300 &&
        thermRes.data &&
        typeof thermRes.data === "object"
      ) {
        const zCheck = validateZeroPixelPayload(thermRes.data);
        if (zCheck.ok) {
          const tObj = thermRes.data as Record<string, unknown>;
          thermalPeakC = readNumberField(tObj, "max_temp_c", "max_c", "peak_c") ?? null;
          thermalTrustworthy = readBoolField(tObj, "trustworthy") ?? null;
        }
      }
    } catch {
      // Optional thermal endpoint.
    }

    const cellName =
      readStringField(statusObj, "cell_id", "robot_name", "cell_name") ??
      readStringField(health, "cell_id", "robot_name", "service") ??
      "Local robot-gate";
    const trustTier =
      readStringField(statusObj, "trust_tier", "tier") ??
      readStringField(health, "trust_tier", "mode") ??
      "L0_OBSERVE";
    const softwareHold =
      readBoolField(statusObj, "software_hold", "hold_active", "hold") ??
      readBoolField(health, "software_hold", "hold_active", "hold") ??
      false;

    let stopMeans = "Check ROBOT.md";
    const rawStopMeans = statusObj.stop_means;
    if (typeof rawStopMeans === "string" && rawStopMeans.trim()) {
      stopMeans = rawStopMeans.trim();
    } else if (rawStopMeans && typeof rawStopMeans === "object") {
      const sm = rawStopMeans as Record<string, unknown>;
      stopMeans =
        readStringField(sm, "kind", "label", "summary") ?? "Declared in ROBOT.md";
    }

    const pendingPhoneApproval =
      readBoolField(activityObj, "pending_approval", "awaiting_phone", "card_waiting") ??
      false;
    const activitySummary =
      readStringField(activityObj, "summary", "state", "status") ??
      (softwareHold
        ? "Software HOLD latched. Release at robot."
        : "Ready. Use R1 Ring or Voice to propose.");

    return {
      reachable: true,
      baseUrl,
      checkedAtIso,
      cellName,
      trustTier,
      softwareHold,
      stopMeans,
      activitySummary,
      pendingPhoneApproval,
      thermalPeakC,
      thermalTrustworthy,
    };
  } catch (err) {
    return {
      reachable: false,
      baseUrl,
      checkedAtIso,
      cellName: "Offline",
      trustTier: "L0_OBSERVE",
      softwareHold: false,
      stopMeans: "Unverified",
      activitySummary: "Cannot reach local bridge. Check LAN or Practice mode.",
      pendingPhoneApproval: false,
      thermalPeakC: null,
      thermalTrustworthy: null,
      error: err instanceof Error ? err.message : "Could not reach local robot-gate.",
    };
  }
}

export async function pollMicroduckTelemetry(
  rawBaseUrl: string,
  bearerToken?: string
): Promise<MicroduckTelemetrySnapshot> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      source: "live",
      reachable: false,
      connected: false,
      state: "disconnected",
      held: false,
      trustLevel: "L0_OBSERVE",
      batteryV: null,
      batteryBelowFloor: false,
      hardGatesPassed: false,
      hardGateViolations: [],
      thermal: emptyThermal("No local robot-gate URL configured"),
      thermalHistoryPeakC: [],
      scenarioLabel: "Live Microduck (Unconfigured)",
      note: "Set your local robot-gate URL on Live Gate tab to control a live Microduck.",
      error: "No local robot-gate URL configured.",
    };
  }

  assertAllowedGateRequest("GET", "/v1/microduck/status");
  assertAllowedGateRequest("GET", "/v1/microduck/thermal");
  assertAllowedGateRequest("GET", "/v1/microduck/thermal/history");
  const headers = authHeaders(bearerToken);

  try {
    const stRes = await fetchJsonWithTimeout(`${baseUrl}/v1/microduck/status`, {
      method: "GET",
      headers,
    });
    if (stRes.status < 200 || stRes.status >= 300) {
      throw new Error(`HTTP ${stRes.status} from /v1/microduck/status`);
    }
    const zStatus = validateZeroPixelPayload(stRes.data);
    if (!zStatus.ok) {
      throw new Error(zStatus.reason ?? "Rejected unsafe Microduck status payload.");
    }
    const statusDoc = stRes.data as Record<string, unknown>;
    const healthObj =
      statusDoc.health && typeof statusDoc.health === "object"
        ? (statusDoc.health as Record<string, unknown>)
        : {};
    const hardGatesObj =
      statusDoc.hard_gates && typeof statusDoc.hard_gates === "object"
        ? (statusDoc.hard_gates as Record<string, unknown>)
        : {};

    const batteryV =
      readNumberField(healthObj, "battery_v", "voltage_v", "servo_rail_v") ?? null;
    const batteryBelowFloor =
      batteryV !== null && batteryV < MICRODUCK_LIMITS.batteryFloorV;
    const violations = Array.isArray(hardGatesObj.violations)
      ? hardGatesObj.violations.filter((x): x is string => typeof x === "string")
      : [];

    let thermal = parseThermalSummary(statusDoc.thermal);
    try {
      const thRes = await fetchJsonWithTimeout(
        `${baseUrl}/v1/microduck/thermal?include_grid=false`,
        { method: "GET", headers }
      );
      if (thRes.status >= 200 && thRes.status < 300) {
        thermal = parseThermalSummary(thRes.data);
      }
    } catch {
      // Keep statusDoc.thermal fallback.
    }

    let historyPeaks: number[] = [];
    try {
      const hRes = await fetchJsonWithTimeout(
        `${baseUrl}/v1/microduck/thermal/history?limit=6`,
        { method: "GET", headers }
      );
      if (
        hRes.status >= 200 &&
        hRes.status < 300 &&
        hRes.data &&
        typeof hRes.data === "object"
      ) {
        const zHist = validateZeroPixelPayload(hRes.data);
        if (zHist.ok) {
          const hDoc = hRes.data as Record<string, unknown>;
          const frames = Array.isArray(hDoc.frames)
            ? hDoc.frames
            : Array.isArray(hDoc.history)
              ? hDoc.history
              : [];
          historyPeaks = frames
            .map((f) =>
              f && typeof f === "object"
                ? readNumberField(f as Record<string, unknown>, "max_temp_c", "max_c")
                : undefined
            )
            .filter((v): v is number => typeof v === "number");
        }
      }
    } catch {
      // Optional history endpoint.
    }

    const connected = readBoolField(statusDoc, "connected") ?? false;
    const held = readBoolField(statusDoc, "held") ?? false;
    const state = readStringField(statusDoc, "state") ?? "disconnected";
    const trustLevel = readStringField(statusDoc, "trust_level") ?? "L0_OBSERVE";
    const bridgeError = readStringField(statusDoc, "bridge_error");

    return {
      source: "live",
      reachable: true,
      connected,
      state,
      held,
      trustLevel,
      batteryV,
      batteryBelowFloor,
      hardGatesPassed: readBoolField(hardGatesObj, "passed") ?? true,
      hardGateViolations: violations,
      thermal,
      thermalHistoryPeakC: historyPeaks,
      scenarioLabel: connected ? "Live Microduck (robotd)" : "Live Gate (Duck Offline)",
      note:
        bridgeError ??
        "No hardware E-stop on duck. Hold Select on gamepad to cut torque.",
      error: bridgeError,
    };
  } catch (err) {
    const msg =
      err instanceof Error ? err.message : "Could not read /v1/microduck/status.";
    return {
      source: "live",
      reachable: false,
      connected: false,
      state: "disconnected",
      held: false,
      trustLevel: "L0_OBSERVE",
      batteryV: null,
      batteryBelowFloor: false,
      hardGatesPassed: false,
      hardGateViolations: [],
      thermal: emptyThermal(msg),
      thermalHistoryPeakC: [],
      scenarioLabel: "Live Microduck (Unreachable)",
      note: "Check robot-gate on your local network or stay in Practice mode.",
      error: msg,
    };
  }
}

export async function proposeMicroduckMove(
  rawBaseUrl: string,
  preset: MicroduckMovePreset,
  bearerToken?: string
): Promise<MicroduckProposalResult> {
  const clamped = clampMicroduckTwist(preset.twist);
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      source: "live",
      ok: false,
      decision: "DENY",
      proposalId: null,
      code: "NO_BRIDGE_URL",
      reason: "Configure local robot-gate URL first (or preview in Practice mode).",
      presetLabel: preset.label,
      action: preset.action,
      clamped,
    };
  }
  assertAllowedGateRequest("POST", "/v1/microduck/propose");

  try {
    const body =
      preset.action === "stop"
        ? { action: "stop", source: "even_hub_g2" }
        : {
            action: "move",
            vx: clamped.vx,
            vy: clamped.vy,
            vyaw: clamped.vyaw,
            duration_s: clamped.duration_s,
            source: "even_hub_g2",
          };
    const res = await fetchJsonWithTimeout(
      `${baseUrl}/v1/microduck/propose`,
      {
        method: "POST",
        headers: authHeaders(bearerToken, true),
        body: JSON.stringify(body),
      },
      3000
    );
    const data =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const decision =
      readStringField(data, "decision") === "ALLOW" ? "ALLOW" : "DENY";
    const proposalId = readStringField(data, "proposal_id") ?? null;
    const code =
      readStringField(data, "code") ??
      (decision === "ALLOW" ? "MICRODUCK_PROPOSED" : `HTTP_${res.status}`);
    const reason =
      readStringField(data, "reason") ??
      (decision === "ALLOW"
        ? "Dry-run passed. Hold R1 Ring >=1s or nod to dispatch."
        : "Proposal denied by robot-gate.");
    const serverClamped =
      data.clamped && typeof data.clamped === "object"
        ? clampMicroduckTwist(data.clamped as Record<string, unknown>)
        : clamped;

    return {
      source: "live",
      ok: res.status >= 200 && res.status < 300 && decision === "ALLOW",
      decision,
      proposalId,
      code,
      reason,
      presetLabel: preset.label,
      action: preset.action,
      clamped: serverClamped,
    };
  } catch (err) {
    return {
      source: "live",
      ok: false,
      decision: "DENY",
      proposalId: null,
      code: "BRIDGE_ERROR",
      reason:
        err instanceof Error ? err.message : "Could not reach /v1/microduck/propose.",
      presetLabel: preset.label,
      action: preset.action,
      clamped,
    };
  }
}

/**
 * Step-2 Microduck execute after physical R1 Ring hold (>= 1.0 s) or verified
 * head nod. Server still enforces L1+, unheld, single-use proposal_id, and
 * monotonic bounds.
 */
export async function executeMicroduckProposal(
  rawBaseUrl: string,
  proposal: MicroduckProposalResult,
  guard: LiveExecutionGuardInput,
  bearerToken?: string
): Promise<ExecutionResponse> {
  assertLiveExecutionPreconditions({
    ...guard,
    proposalIdOrHash: proposal.proposalId,
  });
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: false,
      executed: false,
      code: "NO_BRIDGE_URL",
      message: "Configure local robot-gate URL before live execution.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/microduck/execute");

  try {
    const res = await fetchJsonWithTimeout(
      `${baseUrl}/v1/microduck/execute`,
      {
        method: "POST",
        headers: authHeaders(bearerToken, true),
        body: JSON.stringify({
          proposal_id: proposal.proposalId,
          action: proposal.action,
          confirmed_by: `even_g2_${guard.confirmationMethod}`,
        }),
      },
      3500
    );
    const data =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const executed = readBoolField(data, "executed") ?? (res.status >= 200 && res.status < 300);
    const code = readStringField(data, "code") ?? `HTTP_${res.status}`;
    const reason =
      readStringField(data, "reason") ??
      (executed ? "Microduck move dispatched via robot-gate (0 PL/SIL)." : "Gate refused execution.");
    return {
      ok: res.status >= 200 && res.status < 300 && executed,
      executed,
      code,
      message: `${executed ? "EXECUTED" : "REFUSED"} [${code}]: ${reason}`,
    };
  } catch (err) {
    return {
      ok: false,
      executed: false,
      code: "BRIDGE_ERROR",
      message: err instanceof Error ? err.message : "Execution request failed.",
    };
  }
}

export async function pollFleetBoard(
  rawBaseUrl: string,
  bearerToken?: string
): Promise<FleetBoardSnapshot> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      source: "live",
      reachable: false,
      scopeHeldUris: [],
      robots: [],
      tasks: [],
      hardGatesPassed: false,
      note: "Configure local robot-gate URL on Live Gate tab for live ShopSwarm.",
      error: "No local robot-gate URL configured.",
    };
  }
  assertAllowedGateRequest("GET", "/v1/swarm/board");
  assertAllowedGateRequest("GET", "/v1/interop/status");
  assertAllowedGateRequest("GET", "/v1/sensors/fabric");
  const headers = authHeaders(bearerToken);

  try {
    const boardRes = await fetchJsonWithTimeout(`${baseUrl}/v1/swarm/board`, {
      method: "GET",
      headers,
    });
    if (boardRes.status < 200 || boardRes.status >= 300) {
      throw new Error(`HTTP ${boardRes.status} from /v1/swarm/board`);
    }
    const board =
      boardRes.data && typeof boardRes.data === "object"
        ? (boardRes.data as Record<string, unknown>)
        : {};
    const rawTasks = Array.isArray(board.tasks) ? board.tasks : [];
    const tasks: SwarmTaskItem[] = rawTasks.slice(0, 10).map((t, i) => {
      const rec = t && typeof t === "object" ? (t as Record<string, unknown>) : {};
      return {
        id: readStringField(rec, "task_id", "id") ?? `task-${i + 1}`,
        title: readStringField(rec, "title", "summary") ?? "Fleet task",
        role: readStringField(rec, "role") ?? "any",
        scopeUri: readStringField(rec, "scope_uri") ?? "site://hall-a/all",
        status: readStringField(rec, "status") ?? "open",
        priority: readStringField(rec, "priority") ?? "normal",
      };
    });
    const rawHolds = Array.isArray(board.holds) ? board.holds : [];
    const scopeHeldUris = rawHolds
      .map((h) =>
        typeof h === "string"
          ? h
          : h && typeof h === "object"
            ? readStringField(h as Record<string, unknown>, "scope_uri")
            : undefined
      )
      .filter((s): s is string => Boolean(s));

    const robots: FleetRobotNode[] = [];
    try {
      const interopRes = await fetchJsonWithTimeout(`${baseUrl}/v1/interop/status`, {
        method: "GET",
        headers,
      });
      if (
        interopRes.status >= 200 &&
        interopRes.status < 300 &&
        interopRes.data &&
        typeof interopRes.data === "object"
      ) {
        const io = interopRes.data as Record<string, unknown>;
        const peers = Array.isArray(io.peers) ? io.peers : [];
        peers.slice(0, 8).forEach((p, idx) => {
          const rec = p && typeof p === "object" ? (p as Record<string, unknown>) : {};
          robots.push({
            id: readStringField(rec, "peer_id", "robot_id", "id") ?? `peer-${idx + 1}`,
            label: readStringField(rec, "name", "peer_id", "robot_id") ?? `Peer ${idx + 1}`,
            role: (readStringField(rec, "role") as FleetRobotNode["role"]) ?? "microduck",
            scopeUri: readStringField(rec, "scope_uri") ?? "site://hall-a/aisle-a",
            state: (readStringField(rec, "state") as FleetRobotNode["state"]) ?? "idle",
            trustTier: readStringField(rec, "trust_tier") ?? "L0_OBSERVE",
            zoneLease: readStringField(rec, "zone_id", "zone_lease") ?? "none",
            detail: readStringField(rec, "summary", "url") ?? "Connected peer",
          });
        });
      }
    } catch {
      // Interop peers optional.
    }

    let hardGatesPassed = true;
    try {
      const fabRes = await fetchJsonWithTimeout(`${baseUrl}/v1/sensors/fabric`, {
        method: "GET",
        headers,
      });
      if (
        fabRes.status >= 200 &&
        fabRes.status < 300 &&
        fabRes.data &&
        typeof fabRes.data === "object"
      ) {
        const fab = fabRes.data as Record<string, unknown>;
        hardGatesPassed = readBoolField(fab, "passed", "ok") ?? true;
      }
    } catch {
      // Optional SensorFabric check.
    }

    return {
      source: "live",
      reachable: true,
      scopeHeldUris,
      robots,
      tasks,
      hardGatesPassed,
      note: `Live ShopSwarm: ${tasks.length} task(s), ${robots.length} peer(s), ${scopeHeldUris.length} scoped HOLD(s).`,
    };
  } catch (err) {
    return {
      source: "live",
      reachable: false,
      scopeHeldUris: [],
      robots: [],
      tasks: [],
      hardGatesPassed: false,
      note: "Could not reach /v1/swarm/board.",
      error: err instanceof Error ? err.message : "Swarm board unreachable.",
    };
  }
}

export async function dispatchSwarmMission(
  rawBaseUrl: string,
  mission: FleetMissionPreset,
  bearerToken?: string
): Promise<{ ok: boolean; taskId: string | null; message: string }> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: false,
      taskId: null,
      message: "No local robot-gate URL set. Added to Practice fleet board.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/swarm/tasks");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/swarm/tasks`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({
        title: mission.title,
        role: mission.role,
        scope_uri: mission.scopeUri,
        priority: mission.priority,
        created_by: "even_hub_g2",
      }),
    });
    const data =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const taskId = readStringField(data, "task_id", "id") ?? null;
    if (res.status >= 200 && res.status < 300) {
      return {
        ok: true,
        taskId,
        message: `Mission queued on ShopSwarm (${taskId ?? "ok"}).`,
      };
    }
    return {
      ok: false,
      taskId: null,
      message: `Swarm dispatch refused (HTTP ${res.status}): ${readStringField(data, "reason") ?? "check scope HOLD"}`,
    };
  } catch (err) {
    return {
      ok: false,
      taskId: null,
      message: err instanceof Error ? err.message : "Swarm dispatch failed.",
    };
  }
}

export async function sendScopedFleetHold(
  rawBaseUrl: string,
  scopeUri: string,
  reason: string,
  bearerToken?: string
): Promise<HoldResponse> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: false,
      confirmedByGate: false,
      message: `Practice Fleet HOLD latched on ${scopeUri} (0 PL/SIL).`,
    };
  }
  assertAllowedGateRequest("POST", "/v1/swarm/hold");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/swarm/hold`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({
        scope_uri: scopeUri,
        reason,
        source: "even_hub_g2",
      }),
    });
    if (res.status >= 200 && res.status < 300) {
      return {
        ok: true,
        confirmedByGate: true,
        message: `FLEET HOLD CONFIRMED on ${scopeUri} (0 PL/SIL). Release at robot.`,
      };
    }
    return {
      ok: false,
      confirmedByGate: false,
      message: `FLEET HOLD FAILED (HTTP ${res.status}). Use hardwired E-stops.`,
    };
  } catch (err) {
    return {
      ok: false,
      confirmedByGate: false,
      message: `FLEET HOLD FAILED (${err instanceof Error ? err.message : "error"}). Use hardwired E-stops.`,
    };
  }
}

export async function pollAutonomyRunner(
  rawBaseUrl: string,
  bearerToken?: string
): Promise<AutonomyRunnerSnapshot> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      source: "live",
      running: false,
      dryRun: true,
      stage: "IDLE",
      leaseValid: false,
      heartbeatRemainingS: 0,
      cyclesCompleted: 0,
      wearingPaused: false,
      lastEvent: "No local robot-gate URL set.",
    };
  }
  assertAllowedGateRequest("GET", "/v1/autonomy/runner");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/autonomy/runner`, {
      method: "GET",
      headers: authHeaders(bearerToken),
    });
    if (res.status < 200 || res.status >= 300) {
      throw new Error(`HTTP ${res.status} from /v1/autonomy/runner`);
    }
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    return {
      source: "live",
      running: readBoolField(d, "running", "active") ?? false,
      dryRun: readBoolField(d, "dry_run") ?? true,
      stage: readStringField(d, "stage", "state") ?? "IDLE",
      leaseValid: readBoolField(d, "lease_valid") ?? false,
      heartbeatRemainingS: Math.round(
        readNumberField(d, "heartbeat_remaining_s", "heartbeat_ttl_s") ?? 0
      ),
      cyclesCompleted: Math.round(readNumberField(d, "cycles_completed", "cycles") ?? 0),
      wearingPaused: false,
      lastEvent: readStringField(d, "last_event", "reason", "status") ?? "Runner synced.",
    };
  } catch (err) {
    return {
      source: "live",
      running: false,
      dryRun: true,
      stage: "IDLE",
      leaseValid: false,
      heartbeatRemainingS: 0,
      cyclesCompleted: 0,
      wearingPaused: false,
      lastEvent: "Could not read /v1/autonomy/runner.",
      error: err instanceof Error ? err.message : "Runner unreachable.",
    };
  }
}

export async function controlAutonomyRunner(
  rawBaseUrl: string,
  action: "start" | "step" | "stop" | "heartbeat",
  dryRun: boolean,
  bearerToken?: string
): Promise<AutonomyRunnerSnapshot> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      source: "live",
      running: false,
      dryRun: true,
      stage: "IDLE",
      leaseValid: false,
      heartbeatRemainingS: 0,
      cyclesCompleted: 0,
      wearingPaused: false,
      lastEvent: "No local robot-gate URL set.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/autonomy/runner");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/autonomy/runner`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({
        action,
        dry_run: dryRun,
        source: "even_hub_g2",
      }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    return {
      source: "live",
      running: readBoolField(d, "running", "active") ?? action === "start",
      dryRun: readBoolField(d, "dry_run") ?? dryRun,
      stage: readStringField(d, "stage", "state") ?? (action === "stop" ? "IDLE" : "WATCHING_IDLE"),
      leaseValid: readBoolField(d, "lease_valid") ?? res.status < 300,
      heartbeatRemainingS: Math.round(
        readNumberField(d, "heartbeat_remaining_s", "heartbeat_ttl_s") ??
          (action === "stop" ? 0 : 30)
      ),
      cyclesCompleted: Math.round(readNumberField(d, "cycles_completed", "cycles") ?? 0),
      wearingPaused: false,
      lastEvent:
        readStringField(d, "reason", "last_event", "status") ??
        `Runner ${action} (HTTP ${res.status}).`,
      error: res.status >= 300 ? `HTTP ${res.status}` : undefined,
    };
  } catch (err) {
    return {
      source: "live",
      running: false,
      dryRun: true,
      stage: "HOLD_WATCHDOG",
      leaseValid: false,
      heartbeatRemainingS: 0,
      cyclesCompleted: 0,
      wearingPaused: false,
      lastEvent: `Runner ${action} failed (fail-closed).`,
      error: err instanceof Error ? err.message : "Runner error.",
    };
  }
}

export async function proposeArmPose(
  rawBaseUrl: string,
  pose: string,
  bearerToken?: string
): Promise<ArmProposalResult> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: true,
      decision: "ALLOW",
      planHash: `sim-arm-${pose}`,
      pose,
      summary: `Practice dry-run ALLOW for arm pose "${pose}" (0 PL/SIL).`,
    };
  }
  assertAllowedGateRequest("POST", "/v1/plan/dry-run");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/plan/dry-run`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({ kind: "bob.move", pose, source: "even_hub_g2" }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const decision =
      readStringField(d, "decision", "verdict") === "ALLOW" ? "ALLOW" : "DENY";
    const planHash = readStringField(d, "plan_hash", "planHash") ?? null;
    return {
      ok: res.status >= 200 && res.status < 300 && decision === "ALLOW",
      decision,
      planHash,
      pose,
      summary:
        readStringField(d, "reason", "summary") ??
        `${decision} for pose "${pose}" (hash=${planHash ?? "none"}).`,
    };
  } catch (err) {
    return {
      ok: false,
      decision: "DENY",
      planHash: null,
      pose,
      summary: err instanceof Error ? err.message : "Arm dry-run failed.",
    };
  }
}

export async function executeArmPlan(
  rawBaseUrl: string,
  planHash: string | null,
  guard: LiveExecutionGuardInput,
  bearerToken?: string
): Promise<ExecutionResponse> {
  assertLiveExecutionPreconditions({
    ...guard,
    proposalIdOrHash: planHash,
  });
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: false,
      executed: false,
      code: "NO_BRIDGE_URL",
      message: "Configure local robot-gate URL before live execution.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/plan/execute");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/plan/execute`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({
        plan_hash: planHash,
        human_confirmed: true,
        estop_verified: true,
        source: `even_g2_${guard.confirmationMethod}`,
      }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const executed = readBoolField(d, "executed", "ok") ?? (res.status >= 200 && res.status < 300);
    const code = readStringField(d, "code") ?? `HTTP_${res.status}`;
    return {
      ok: res.status >= 200 && res.status < 300 && executed,
      executed,
      code,
      message: `${executed ? "EXECUTED" : "REFUSED"} [${code}]: ${readStringField(d, "reason", "summary") ?? "done"}`,
    };
  } catch (err) {
    return {
      ok: false,
      executed: false,
      code: "BRIDGE_ERROR",
      message: err instanceof Error ? err.message : "Arm execute failed.",
    };
  }
}

export async function sendNaturalLanguageCommand(
  rawBaseUrl: string,
  message: string,
  bearerToken?: string
): Promise<{ ok: boolean; reply: string }> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: true,
      reply: `Offline planner noted: "${message}". Connect robot-gate for live chat planning.`,
    };
  }
  assertAllowedGateRequest("POST", "/v1/chat/command");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/chat/command`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({ message, source: "even_hub_g2" }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const reply =
      readStringField(d, "reply", "summary", "reason", "decision") ??
      `Gate responded HTTP ${res.status}.`;
    return { ok: res.status >= 200 && res.status < 300, reply };
  } catch (err) {
    return {
      ok: false,
      reply: err instanceof Error ? err.message : "Chat planner unreachable.",
    };
  }
}

export async function sendSoftwareHoldToGate(
  rawBaseUrl: string,
  reason = "even_g2_glasses_hold",
  bearerToken?: string
): Promise<HoldResponse> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return {
      ok: false,
      confirmedByGate: false,
      message: "No local robot-gate URL set. Practice HOLD latched locally.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/hold");

  try {
    const res = await fetchJsonWithTimeout(
      `${baseUrl}/v1/hold`,
      {
        method: "POST",
        headers: authHeaders(bearerToken, true),
        body: JSON.stringify({
          reason,
          source: "even_hub_g2",
        }),
      },
      2500
    );
    if (res.status >= 200 && res.status < 300) {
      return {
        ok: true,
        confirmedByGate: true,
        message: "CONFIRMED BY GATE: Software HOLD latched (0 PL/SIL). Release at robot.",
      };
    }
    return {
      ok: false,
      confirmedByGate: false,
      message: `HOLD FAILED (HTTP ${res.status}). Use the red E-stop for emergencies.`,
    };
  } catch (err) {
    const detail = err instanceof Error ? err.message : "network error";
    return {
      ok: false,
      confirmedByGate: false,
      message: `HOLD FAILED (${detail}). Use the red E-stop for emergencies.`,
    };
  }
}

export async function pollLocalCaptionFeed(
  rawCaptionUrl: string
): Promise<LocalCaptionSnapshot> {
  const url = normalizeLocalEndpointUrl(rawCaptionUrl);
  if (!url) {
    return { ok: false, lines: [], error: "No local caption URL set." };
  }
  try {
    const res = await fetchJsonWithTimeout(
      url,
      { method: "GET", headers: { Accept: "application/json" } },
      2500
    );
    if (res.status < 200 || res.status >= 300) {
      return {
        ok: false,
        lines: [],
        error: `Local caption host returned HTTP ${res.status}.`,
      };
    }
    const zCheck = validateZeroPixelPayload(res.data);
    if (!zCheck.ok) {
      return {
        ok: false,
        lines: [],
        error: zCheck.reason ?? "Rejected unsafe payload.",
      };
    }
    const rec = res.data as Record<string, unknown>;
    if (Array.isArray(rec.lines)) {
      const lines = rec.lines
        .filter((x): x is string => typeof x === "string" && x.trim().length > 0)
        .slice(-4)
        .map((s) => s.trim().slice(0, 140));
      return { ok: true, lines };
    }
    if (typeof rec.text === "string" && rec.text.trim()) {
      return { ok: true, lines: [rec.text.trim().slice(0, 220)] };
    }
    return { ok: true, lines: [] };
  } catch (err) {
    return {
      ok: false,
      lines: [],
      error: err instanceof Error ? err.message : "Could not reach local caption host.",
    };
  }
}
