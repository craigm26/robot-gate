/**
 * Read-only local robot-gate & Microduck bridge client + dry-run proposer +
 * Software HOLD (0 PL/SIL).
 *
 * Talks only to the user's own local robot-gate or local HearAura caption host.
 * Never invokes live actuation, arming, promotion, authorization, or HOLD release.
 */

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
  normalizeLocalEndpointUrl,
  validateZeroPixelPayload,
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
  rawBaseUrl: string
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
      activitySummary: "Enter your local robot-gate URL on the phone view.",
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

  try {
    const healthRes = await fetchJsonWithTimeout(`${baseUrl}/v1/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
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
        headers: { Accept: "application/json" },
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
      // /v1/status may require bearer auth on hardened cells; /v1/health remains available.
    }

    let activityObj: Record<string, unknown> = {};
    try {
      const actRes = await fetchJsonWithTimeout(`${baseUrl}/v1/activity`, {
        method: "GET",
        headers: { Accept: "application/json" },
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
        {
          method: "GET",
          headers: { Accept: "application/json" },
        }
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
          const peak = readNumberField(tObj, "max_temp_c", "max_c", "peak_c");
          const trust = readBoolField(tObj, "trustworthy");
          thermalPeakC = peak ?? null;
          thermalTrustworthy = trust ?? null;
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
      readBoolField(
        activityObj,
        "pending_approval",
        "awaiting_phone",
        "card_waiting"
      ) ?? false;
    const activitySummary =
      readStringField(activityObj, "summary", "state", "status") ??
      (softwareHold
        ? "Software HOLD latched. Release at robot."
        : "Idle. Approvals stay on phone Face ID.");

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
    const message =
      err instanceof Error ? err.message : "Could not reach local robot-gate.";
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
      error: message,
    };
  }
}

/**
 * Poll dedicated read-only Microduck telemetry from robot-gate:
 *   GET /v1/microduck/status
 *   GET /v1/microduck/thermal?include_grid=false (strictly zero-pixel summary)
 *   GET /v1/microduck/thermal/history?limit=6
 */
export async function pollMicroduckTelemetry(
  rawBaseUrl: string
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
      note: "Set your local robot-gate URL on Live Gate tab to inspect a real Microduck.",
      error: "No local robot-gate URL configured.",
    };
  }

  assertAllowedGateRequest("GET", "/v1/microduck/status");
  assertAllowedGateRequest("GET", "/v1/microduck/thermal");
  assertAllowedGateRequest("GET", "/v1/microduck/thermal/history");

  try {
    const stRes = await fetchJsonWithTimeout(`${baseUrl}/v1/microduck/status`, {
      method: "GET",
      headers: { Accept: "application/json" },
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
      readNumberField(healthObj, "battery_v", "voltage_v", "servo_rail_v") ??
      null;
    const batteryBelowFloor =
      batteryV !== null && batteryV < MICRODUCK_LIMITS.batteryFloorV;
    const violations = Array.isArray(hardGatesObj.violations)
      ? hardGatesObj.violations.filter((x): x is string => typeof x === "string")
      : [];

    let thermal = parseThermalSummary(statusDoc.thermal);
    try {
      const thRes = await fetchJsonWithTimeout(
        `${baseUrl}/v1/microduck/thermal?include_grid=false`,
        { method: "GET", headers: { Accept: "application/json" } }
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
        { method: "GET", headers: { Accept: "application/json" } }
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
      note: "Check robot-gate on your local network or switch to Practice Microduck.",
      error: msg,
    };
  }
}

/**
 * Dry-run a Microduck proposal against POST /v1/microduck/propose.
 * Zero actuation: robot-gate clamps and validates without moving hardware.
 * Never invokes live actuation endpoints.
 */
export async function proposeMicroduckMove(
  rawBaseUrl: string,
  preset: MicroduckMovePreset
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
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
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
        ? "Dry-run passed. Execute only from HearAura phone / operator terminal."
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
 * Send a 0 PL/SIL software HOLD request to POST /v1/hold.
 * On Microduck cells, robot-gate issues zeroed robot.move + robot.stop (keeps
 * the duck standing; never cuts torque on a standing duck).
 * Fails loud when unreachable so the operator immediately sees HOLD FAILED.
 */
export async function sendSoftwareHoldToGate(
  rawBaseUrl: string,
  reason = "even_g2_glasses_hold"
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
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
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

/**
 * Optional local-LAN caption feed reader (zero cloud servers).
 * Expects JSON like { "lines": ["..."] } or { "text": "..." } under 4 KB.
 */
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
