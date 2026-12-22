/**
 * The lab pages' requests to the person's own robot-gate or LAN hosts: Microduck, fleet list,
 * autonomy runner, pose checks and captions. The Cell page and HOLD do not use this file: they are
 * in src/cell.ts.
 *
 * Words: a reply is shown as moved, started, stopped or held only when the gate's own reply says so.
 * No answer, a refusal and a check are three different things. Requests that can move something go
 * through assertLiveExecutionPreconditions() first. Releasing a HOLD and raising the trust level are
 * blocked here for good: a person does that at the robot.
 */

import { glanceOf, type Glance } from "../../scripts/glance.mjs";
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
  softwareHold: boolean | null;
  stopMeans: string;
  activitySummary: string;
  pendingPhoneApproval: boolean | null;
  thermalPeakC: number | null;
  thermalTrustworthy: boolean | null;
  error?: string;
}

/** What the lab pages show of the cell, from the glance of the last good read. */
export function liveGateFrom(baseUrl: string, glance: Glance | null, cellName: string, readAt: string): LiveGateSnapshot {
  const known = glance?.trust.tier && glance.trust.motors;
  return {
    reachable: Boolean(glance),
    baseUrl,
    checkedAtIso: readAt,
    cellName: cellName || "Robot cell",
    trustTier: known ? `${glance.trust.tier?.slice(0, 2)}, motors ${glance.trust.motors}` : "not known",
    softwareHold: glance ? glance.status === "hold" : null,
    stopMeans: glance?.stop_line ?? "not known",
    activitySummary: glance?.reason ?? "The gate does not answer.",
    pendingPhoneApproval: glance ? glance.code === "card_waiting" || Boolean(glance.also) : null,
    thermalPeakC: null,
    thermalTrustworthy: null,
  };
}

/** What to say when the gate gave no result: refused for want of a token, or some other error. */
function noResult(status: number, nothing: string): string {
  if (status === 401 || status === 403) return `The gate refused: it wants a token it knows. ${nothing}`;
  return `The gate did not do it (error ${status}). ${nothing}`;
}

const NO_ANSWER = "No answer from the gate.";
const REFUSED_FOR: Record<string, string> = {
  HITL_AUTHORIZATION_REQUIRED: "It needs approval on the phone first.",
  SOFTWARE_HOLD_LATCHED: "HOLD is on.",
  HOLD_ACTIVE: "HOLD is on.",
  NO_ACTIVE_LEASE: "No signed lease for running on its own. The gate locked the motors.",
  ERR_MICRODUCK_UNAVAILABLE: "This gate has no Microduck.",
  UNKNOWN_POSE: "The gate does not know this pose.",
};

/** The gate's reason in plain words: a code it knows becomes a sentence, any other code is left out. */
export function plainReason(code: string | undefined, reason: string | undefined): string {
  const lead = /^([A-Z][A-Z0-9_]{3,}):\s*/.exec(reason ?? "");
  const known = REFUSED_FOR[code ?? ""] ?? REFUSED_FOR[lead?.[1] ?? ""];
  if (known) return known;
  const text = (reason ?? "").slice(lead?.[0].length ?? 0).replace(/\s+/g, " ").trim();
  if (!text) return "The gate gave no reason.";
  const cut = text.length > 110 ? `${text.slice(0, 107).trimEnd()}...` : text;
  return cut[0].toUpperCase() + cut.slice(1);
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
  /** NO_ANSWER: nothing was checked, so nothing was refused either. */
  decision: "ALLOW" | "DENY" | "NO_ANSWER";
  planHash: string | null;
  /** The check put an approval card on the phone. */
  cardWaiting: boolean;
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
    return emptyThermal(zCheck.reason ?? "Refused a thermal reply with pictures in it");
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

/** The cell's state for the lab pages, from GET /v1/ready. What was not read is not filled in. */
export async function pollLocalRobotGate(
  rawBaseUrl: string,
  bearerToken?: string
): Promise<LiveGateSnapshot> {
  const readAt = new Date().toISOString();
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  if (!baseUrl) {
    return { ...liveGateFrom("", null, "No robot connected", readAt), error: "No gate address is saved." };
  }
  assertAllowedGateRequest("GET", "/v1/ready");
  try {
    const { status, data } = await fetchJsonWithTimeout(
      `${baseUrl}/v1/ready`,
      { method: "GET", headers: authHeaders(bearerToken) },
      4000
    );
    const ready = data && typeof data === "object" ? (data as Record<string, unknown>) : {};
    if (status !== 200 || !String(ready.schema).startsWith("robot-gate.ready/")) {
      return { ...liveGateFrom(baseUrl, null, "", readAt), error: noResult(status, "Nothing was read.") };
    }
    const robot = (ready.robot ?? {}) as Record<string, unknown>;
    return liveGateFrom(baseUrl, glanceOf(ready), readStringField(robot, "cell_id") ?? "", readAt);
  } catch {
    return { ...liveGateFrom(baseUrl, null, "", readAt), error: NO_ANSWER };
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
      trustLevel: "not known",
      batteryV: null,
      batteryBelowFloor: false,
      hardGatesPassed: false,
      hardGateViolations: [],
      thermal: emptyThermal("No gate address is saved"),
      thermalHistoryPeakC: [],
      scenarioLabel: "Microduck",
      note: "Save your gate's address on the phone page.",
      error: "No gate address is saved.",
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
      throw new Error(zStatus.reason ?? "Refused a Microduck reply with pictures in it.");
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
    const trustLevel = readStringField(statusDoc, "trust_level") ?? "not known";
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
      hardGatesPassed: readBoolField(hardGatesObj, "passed") ?? false,
      hardGateViolations: violations,
      thermal,
      thermalHistoryPeakC: historyPeaks,
      scenarioLabel: connected ? "Microduck, connected" : "Microduck, not connected to the gate",
      note:
        bridgeError ??
        "Microduck has no E-stop. Its gamepad cuts the power: hold Select.",
      error: bridgeError,
    };
  } catch (err) {
    const code = err instanceof Error ? /^HTTP (\d+)/.exec(err.message)?.[1] : undefined;
    const msg = code ? noResult(Number(code), "Nothing was read.") : NO_ANSWER;
    return {
      source: "live",
      reachable: false,
      connected: false,
      state: "disconnected",
      held: false,
      trustLevel: "not known",
      batteryV: null,
      batteryBelowFloor: false,
      hardGatesPassed: false,
      hardGateViolations: [],
      thermal: emptyThermal(msg),
      thermalHistoryPeakC: [],
      scenarioLabel: "Microduck",
      note: msg,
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
      reason: "No gate address is saved. Nothing was checked.",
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
      decision === "ALLOW"
        ? "The gate allows this move. Nothing moved."
        : readStringField(data, "decision")
          ? `The gate refused. ${plainReason(readStringField(data, "code"), readStringField(data, "reason"))}`
          : noResult(res.status, "Nothing was checked.");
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
  } catch {
    return {
      source: "live",
      ok: false,
      decision: "DENY",
      proposalId: null,
      code: "BRIDGE_ERROR",
      reason: `${NO_ANSWER} Nothing was checked.`,
      presetLabel: preset.label,
      action: preset.action,
      clamped,
    };
  }
}

/**
 * Runs a checked Microduck move after a person held the phone page's button for a second, or
 * nodded with the switch for it on. The gate still checks everything itself.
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
      message: "No gate address is saved. Nothing was sent.",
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
    // Only the reply's own word counts: a refusal can come with HTTP 200.
    const executed = readBoolField(data, "executed") === true;
    const code = readStringField(data, "code") ?? `HTTP_${res.status}`;
    return {
      ok: res.status >= 200 && res.status < 300 && executed,
      executed,
      code,
      message: executed
        ? "The gate sent the move to the duck."
        : readStringField(data, "decision")
          ? `The gate refused. Nothing was sent. ${plainReason(code, readStringField(data, "reason"))}`
          : noResult(res.status, "Nothing was confirmed."),
    };
  } catch (err) {
    return {
      ok: false,
      executed: false,
      code: "BRIDGE_ERROR",
      message: `${NO_ANSWER} Nothing was confirmed. The duck may move.`,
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
      note: "Save your gate's address on the phone page.",
      error: "No gate address is saved.",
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
    if (!Array.isArray(board.tasks)) throw new Error("The reply has no task list.");
    const rawTasks: unknown[] = board.tasks;
    const tasks: SwarmTaskItem[] = rawTasks.slice(0, 10).map((t, i) => {
      const rec = t && typeof t === "object" ? (t as Record<string, unknown>) : {};
      return {
        id: readStringField(rec, "task_id", "id") ?? `task-${i + 1}`,
        title: readStringField(rec, "title", "summary") ?? "Fleet task",
        role: readStringField(rec, "role") ?? "any",
        scopeUri: readStringField(rec, "scope_uri") ?? "not known",
        status: readStringField(rec, "status") ?? "not known",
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
            role: (readStringField(rec, "role") as FleetRobotNode["role"]) ?? "robot",
            scopeUri: readStringField(rec, "scope_uri") ?? "not known",
            state: (readStringField(rec, "state") as FleetRobotNode["state"]) ?? "not known",
            trustTier: readStringField(rec, "trust_tier") ?? "not known",
            zoneLease: readStringField(rec, "zone_id", "zone_lease") ?? "none",
            detail: readStringField(rec, "summary", "url") ?? "Connected peer",
          });
        });
      }
    } catch {
      // Interop peers optional.
    }

    let hardGatesPassed: boolean | null = null;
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
        hardGatesPassed = readBoolField(fab, "passed", "ok") ?? null;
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
      note: `Fleet list read. Open tasks: ${tasks.length}. Robots: ${robots.length}. Held areas: ${scopeHeldUris.length}.`,
    };
  } catch (err) {
    return {
      source: "live",
      reachable: false,
      scopeHeldUris: [],
      robots: [],
      tasks: [],
      hardGatesPassed: false,
      note: "The gate gave no fleet list.",
      error: err instanceof Error ? err.message : NO_ANSWER,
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
      message: "No gate address is saved. Nothing was sent.",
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
        message: taskId ? "The gate put the mission on its list." : "The gate took the mission, but gave no number for it.",
      };
    }
    return {
      ok: false,
      taskId: null,
      message: readStringField(data, "decision")
        ? `The gate refused the mission. ${plainReason(readStringField(data, "code"), readStringField(data, "reason"))}`
        : noResult(res.status, "The mission was not sent."),
    };
  } catch (err) {
    return {
      ok: false,
      taskId: null,
      message: `${NO_ANSWER} The mission may not be on its list.`,
    };
  }
}

/**
 * A HOLD for one area of a fleet. No page of this app sends it to a gate: nobody can release such an
 * entry before the gate restarts, and today's gates hold the whole cell anyway. HOLD goes to
 * POST /v1/hold (src/cell.ts). Kept, with its words true, for a gate that can do both.
 */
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
      message: "HOLD was not sent. No gate address is saved.",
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
    const data = res.data && typeof res.data === "object" ? (res.data as Record<string, unknown>) : {};
    const held = readBoolField(data, "hold_latched", "ok") === true;
    if (res.status >= 200 && res.status < 300 && held) {
      // The gate may hold more than it was asked to. Its own scope is what counts.
      const all = data.scope_uri === "*" || data.local_cell_latched === true;
      return {
        ok: true,
        confirmedByGate: true,
        message: all ? "HOLD is on for every robot of this gate." : `HOLD is on for ${readStringField(data, "scope_uri") ?? "one area"}.`,
      };
    }
    return { ok: false, confirmedByGate: false, message: "HOLD FAILED. The gate did not confirm it. The robots may still move." };
  } catch {
    return { ok: false, confirmedByGate: false, message: "HOLD FAILED. The gate did not confirm it. The robots may still move." };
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
      lastEvent: "No gate address is saved.",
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
      lastEvent: runnerWords(d) ?? "The gate gave no note.",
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
      lastEvent: "The gate gave no runner status.",
      error: err instanceof Error ? err.message : "Runner unreachable.",
    };
  }
}

const SAY_NOTHING: Record<string, string> = {
  start: "Nothing was started.", step: "No step was run.", stop: "Nothing was stopped.", heartbeat: "The heartbeat did not count.",
};

function runnerWords(d: Record<string, unknown>): string | undefined {
  const code = readStringField(d, "code");
  const said = readStringField(d, "reason", "last_event");
  if (code === "RUNNER_STARTED") return "The gate started the runner.";
  if (code === "RUNNER_STOPPED") return "The gate stopped the runner.";
  if (code === "L3_HEARTBEAT_OK") return "The gate got the heartbeat.";
  return said || code ? plainReason(code, said) : undefined;
}

/**
 * Start, step, stop or keep alive. When `error` is set the gate did nothing it told us about: keep
 * the last state that was read, and show `lastEvent`.
 */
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
      lastEvent: "No gate address is saved.",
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
      running: readBoolField(d, "running", "active") ?? false,
      dryRun: readBoolField(d, "dry_run") ?? dryRun,
      stage: readStringField(d, "stage", "state") ?? "not known",
      leaseValid: readBoolField(d, "lease_valid") ?? false,
      heartbeatRemainingS: Math.round(
        readNumberField(d, "heartbeat_remaining_s", "heartbeat_ttl_s") ?? 0
      ),
      cyclesCompleted: Math.round(readNumberField(d, "cycles_completed", "cycles") ?? 0),
      wearingPaused: false,
      lastEvent: res.status >= 300 ? noResult(res.status, SAY_NOTHING[action]) : runnerWords(d) ?? "The gate gave no note.",
      error: res.status >= 300 ? `HTTP ${res.status}` : undefined,
    };
  } catch (err) {
    return {
      source: "live",
      running: false,
      dryRun: true,
      stage: "not known",
      leaseValid: false,
      heartbeatRemainingS: 0,
      cyclesCompleted: 0,
      wearingPaused: false,
      lastEvent: `${NO_ANSWER} It is not known if the gate did it.`,
      error: err instanceof Error ? err.message : "Runner error.",
    };
  }
}

/**
 * Ask the gate to check one named pose. Nothing moves. With the motors on, the gate also puts an
 * approval card on the phone: say so before (the button) and after (the summary).
 */
export async function proposeArmPose(
  rawBaseUrl: string,
  pose: string,
  bearerToken?: string
): Promise<ArmProposalResult> {
  const baseUrl = normalizeLocalEndpointUrl(rawBaseUrl);
  const none = { ok: false, planHash: null, cardWaiting: false, pose } as const;
  if (!baseUrl) {
    return {
      ok: true,
      decision: "ALLOW",
      planHash: `sim-arm-${pose}`,
      cardWaiting: false,
      pose,
      summary: `Practice check of "${pose}": allowed. No robot is connected.`,
    };
  }
  assertAllowedGateRequest("POST", "/v1/plan/dry-run");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/plan/dry-run`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({ kind: "bob.move", args: { pose }, source: "even_hub_g2" }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    const verdict = (d.verdict && typeof d.verdict === "object" ? d.verdict : {}) as Record<string, unknown>;
    const said = readStringField(d, "decision");
    if (said !== "ALLOW" && said !== "DENY") {
      return { ...none, decision: "NO_ANSWER", summary: noResult(res.status, "Nothing was checked.") };
    }
    const checked = readStringField(verdict, "pose") ?? pose;
    const cardWaiting = Boolean(d.pending_auth);
    return {
      ok: said === "ALLOW",
      decision: said,
      planHash: readStringField(d, "plan_hash", "planHash") ?? null,
      cardWaiting,
      pose: checked,
      summary:
        said === "ALLOW"
          ? `The gate allows "${checked}". Nothing moved.${cardWaiting ? " A card is waiting on the phone." : ""}`
          : `The gate refused "${checked}". ${plainReason(readStringField(verdict, "code"), readStringField(verdict, "reason"))}`,
    };
  } catch {
    return { ...none, decision: "NO_ANSWER", summary: `${NO_ANSWER} Nothing was checked.` };
  }
}

/** "The arm moved." only when the reply says executed_on_hardware. A refusal comes with HTTP 200 too. */
export function armMoveWords(status: number, d: Record<string, unknown>): ExecutionResponse {
  const executed = d.executed_on_hardware === true;
  const decision = readStringField(d, "decision");
  const code = readStringField(d, "code") ?? `HTTP_${status}`;
  const message = executed
    ? "The arm moved."
    : decision === "DENY"
      ? `The gate refused. The arm did not move. ${plainReason(code, readStringField(d, "reason"))}`
      : decision === "ALLOW"
        ? "The plan passed its checks. The arm did not move."
        : noResult(status, "Nothing was confirmed.");
  return { ok: executed, executed, code, message };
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
      message: "No gate address is saved. Nothing was sent.",
    };
  }
  assertAllowedGateRequest("POST", "/v1/plan/execute");
  try {
    const res = await fetchJsonWithTimeout(`${baseUrl}/v1/plan/execute`, {
      method: "POST",
      headers: authHeaders(bearerToken, true),
      body: JSON.stringify({
        plan_hash: planHash,
        // Both were checked above: a person held the button, and ticked the box about the stop.
        human_confirmed: true,
        estop_verified: guard.stopMeansConfirmed,
        source: `even_g2_${guard.confirmationMethod}`,
      }),
    });
    const d =
      res.data && typeof res.data === "object"
        ? (res.data as Record<string, unknown>)
        : {};
    return armMoveWords(res.status, d);
  } catch (err) {
    return {
      ok: false,
      executed: false,
      code: "BRIDGE_ERROR",
      message: `${NO_ANSWER} Nothing was confirmed. The arm may move.`,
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
      reply: "Practice: no robot is connected, so nothing was planned.",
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
      res.status >= 300 ? noResult(res.status, "Nothing was planned.") : plainReason(undefined, readStringField(d, "reply", "summary", "reason"));
    return { ok: res.status >= 200 && res.status < 300, reply };
  } catch (err) {
    return {
      ok: false,
      reply: `${NO_ANSWER} Nothing was planned.`,
    };
  }
}

export async function pollLocalCaptionFeed(
  rawCaptionUrl: string
): Promise<LocalCaptionSnapshot> {
  const url = normalizeLocalEndpointUrl(rawCaptionUrl);
  if (!url) {
    return { ok: false, lines: [], error: "No caption address is saved." };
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
        error: `The caption page gave an error (${res.status}).`,
      };
    }
    const zCheck = validateZeroPixelPayload(res.data);
    if (!zCheck.ok) {
      return {
        ok: false,
        lines: [],
        error: zCheck.reason ?? "Refused a reply with pictures in it.",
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
      error: "The caption page does not answer.",
    };
  }
}
