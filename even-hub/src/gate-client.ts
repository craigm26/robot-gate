/**
 * Read-only local robot-gate bridge client + Software HOLD (0 PL/SIL).
 *
 * Talks only to the user's own local robot-gate or local HearAura caption host.
 * Never invokes actuation, arming, promotion, authorization, or HOLD release.
 */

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
        `${baseUrl}/v1/microduck/thermal`,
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
          const peak = readNumberField(tObj, "max_c", "peak_c", "max_temp_c");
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
 * Send a 0 PL/SIL software HOLD request to POST /v1/hold.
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
