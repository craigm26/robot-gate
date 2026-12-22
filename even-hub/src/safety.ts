/**
 * What this app may ask of a gate, and what must be true before it asks for a move.
 *
 * Everything here is a software check (0 PL/SIL). It never replaces the robot's own stop.
 *
 *  - Only the routes listed below can be called. Releasing a HOLD, raising the trust level and
 *    unlocking motors are blocked for good: a person does that at the robot.
 *  - A move needs: the switch on the phone page, the box about the robot's stop, a plan the gate
 *    has checked, no HOLD, and a person's own confirmation (a button held for a second, or a nod
 *    with the switch for it on). A long press on the glasses or ring is always HOLD.
 *  - Replies with camera pictures in them are refused.
 */

export const SOFTWARE_HOLD_LABEL =
  "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.";

export const MAX_JEPA_OBSERVATION_BYTES = 4096;
export const MIN_HOLD_CONFIRM_MS = 1000;

export const FORBIDDEN_PIXEL_KEYS = new Set([
  "image",
  "image_base64",
  "jpeg",
  "png",
  "rgb",
  "raw_frame",
  "erp_image",
  "camera_frame",
  "pixels",
  "frame_b64",
]);

export const ALLOWED_GATE_GET_PATHS = new Set([
  "/v1/health",
  "/v1/status",
  "/v1/ready",
  "/v1/activity",
  "/v1/pending",
  "/v1/interop/status",
  "/v1/sensors/fabric",
  "/v1/swarm/board",
  "/v1/autonomy/runner",
  "/v1/autonomy/full-auto",
  "/v1/microduck/status",
  "/v1/microduck/thermal",
  "/v1/microduck/thermal/history",
  "/v1/gripper/status",
]);

export const ALLOWED_GATE_POST_PATHS = new Set([
  "/v1/hold",
  "/v1/swarm/hold",
  "/v1/swarm/tasks",
  "/v1/autonomy/runner",
  "/v1/autonomy/full-auto/heartbeat",
  "/v1/autonomy/full-auto/end",
  "/v1/microduck/propose",
  "/v1/microduck/execute",
  "/v1/plan/dry-run",
  "/v1/plan/execute",
  "/v1/chat/command",
  "/v1/pending/reject",
]);

/**
 * Never called from here: a person at the robot releases a HOLD, raises trust and unlocks motors.
 */
export const FORBIDDEN_GATE_PATHS = new Set([
  "/v1/release",
  "/v1/hold/release",
  "/v1/trust/promote",
  "/v1/arm",
]);

export function assertAllowedGateRequest(
  method: "GET" | "POST",
  path: string
): void {
  const cleanPath = path.split("?")[0];
  if (FORBIDDEN_GATE_PATHS.has(cleanPath)) {
    throw new Error(
      `${method} ${cleanPath} is blocked: only a person at the robot does that.`
    );
  }
  if (method === "GET" && ALLOWED_GATE_GET_PATHS.has(cleanPath)) {
    return;
  }
  if (method === "POST" && ALLOWED_GATE_POST_PATHS.has(cleanPath)) {
    return;
  }
  throw new Error(
    `${method} ${cleanPath} is blocked: it is not on the list of this app.`
  );
}

export interface LiveExecutionGuardInput {
  liveDispatchArmed: boolean;
  stopMeansConfirmed: boolean;
  softwareHoldLatched: boolean;
  proposalIdOrHash: string | null;
  confirmationMethod: "ring_hold" | "head_nod" | "phone_hold";
  holdDurationMs?: number;
}

export function assertLiveExecutionPreconditions(
  input: LiveExecutionGuardInput
): void {
  if (input.softwareHoldLatched) {
    throw new Error("Not sent. HOLD is on, or the gate was not read in the last 10 seconds.");
  }
  if (!input.liveDispatchArmed) {
    throw new Error("Not sent. Switch on \"Allow moves from this page\" first.");
  }
  if (!input.stopMeansConfirmed) {
    throw new Error("Not sent. Tick the box about the robot's own stop first.");
  }
  if (!input.proposalIdOrHash || !input.proposalIdOrHash.trim()) {
    throw new Error("Not sent. Check the move first.");
  }
  if (
    (input.confirmationMethod === "ring_hold" ||
      input.confirmationMethod === "phone_hold") &&
    (typeof input.holdDurationMs !== "number" ||
      input.holdDurationMs < MIN_HOLD_CONFIRM_MS)
  ) {
    throw new Error(
      "Not sent. Hold the button for one second."
    );
  }
}

/**
 * Normalize a user-provided local bridge URL. Rejects credentials in URLs and
 * non-http(s) schemes.
 */
export function normalizeLocalEndpointUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("Type the whole address, for example http://192.168.1.50:8785.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("The address must start with http:// or https://.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Leave the user name and password out of the address.");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

export interface ZeroPixelCheckResult {
  ok: boolean;
  bytes: number;
  reason?: string;
}

/**
 * No pictures in a reply: at most 4096 bytes, no picture fields, pixels_included not true.
 */
export function validateZeroPixelPayload(payload: unknown): ZeroPixelCheckResult {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, bytes: 0, reason: "Payload must be a JSON object." };
  }
  const serialized = JSON.stringify(payload);
  const bytes = new TextEncoder().encode(serialized).length;
  if (bytes > MAX_JEPA_OBSERVATION_BYTES) {
    return {
      ok: false,
      bytes,
      reason: `Payload size ${bytes} B exceeds ${MAX_JEPA_OBSERVATION_BYTES} B limit.`,
    };
  }
  const stack: unknown[] = [payload];
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const item of current) stack.push(item);
      continue;
    }
    const rec = current as Record<string, unknown>;
    if (rec.pixels_included === true) {
      return {
        ok: false,
        bytes,
        reason: "Rejected payload with pixels_included=true.",
      };
    }
    for (const [key, val] of Object.entries(rec)) {
      if (FORBIDDEN_PIXEL_KEYS.has(key.toLowerCase())) {
        return {
          ok: false,
          bytes,
          reason: `Rejected forbidden raw-pixel key "${key}".`,
        };
      }
      if (val && typeof val === "object") {
        stack.push(val);
      }
    }
  }
  return { ok: true, bytes };
}
