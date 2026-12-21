/**
 * Hard safety and privacy invariants for the Graft Assist v0.2.0 standalone
 * Even Realities G2 + R1 Ring + Voice Fleet Controller.
 *
 * Software checks, HUD readouts, voice intent parsing, IMU nod detection,
 * Watch Space autonomy heartbeats, and Software HOLD carry 0 PL/SIL credit.
 *
 * Binding boundaries enforced locally before any HTTP request leaves the app:
 *  - Default mode is L0_OBSERVE / dry-run (zero motor actuation).
 *  - Two-step execution (/v1/microduck/execute, /v1/plan/execute) requires:
 *      1) Explicit operator Live Dispatch toggle ON
 *      2) Explicit confirmation of the robot's declared physical stop means
 *      3) Valid single-use proposal_id / plan_hash from Step 1 dry-run
 *      4) Physical confirmation via >= 1000 ms R1 Ring / temple hold, verified
 *         IMU head nod, or phone Hold-to-Confirm button
 *  - HOLD release (/v1/release, /v1/hold/release) and trust promotion
 *    (/v1/trust/promote) are permanently blocked here: people release a HOLD
 *    at the robot terminal only.
 *  - Standing torque cuts are never issued: aborting Microduck always sends
 *    robot.stop via robot-gate so the duck stays standing.
 *  - Zero raw camera pixels or 2D thermal matrices cross the boundary (<= 4096 B).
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
 * Permanently forbidden routes from the glasses controller:
 *   - HOLD release (only a person at the robot releases a HOLD)
 *   - Trust tier escalation / hardware arming bypasses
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
      `Blocked route ${method} ${cleanPath}: HOLD release and trust promotion stay at the robot terminal.`
    );
  }
  if (method === "GET" && ALLOWED_GATE_GET_PATHS.has(cleanPath)) {
    return;
  }
  if (method === "POST" && ALLOWED_GATE_POST_PATHS.has(cleanPath)) {
    return;
  }
  throw new Error(
    `Blocked robot-gate route ${method} ${cleanPath}: not in Graft Assist v0.2.0 allowlist.`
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
    throw new Error("Software HOLD is latched. Release HOLD at the robot first.");
  }
  if (!input.liveDispatchArmed) {
    throw new Error("Live Dispatch is OFF (L0_OBSERVE dry-run mode). Enable Live Dispatch first.");
  }
  if (!input.stopMeansConfirmed) {
    throw new Error("Confirm the robot's physical stop means before dispatching live motion.");
  }
  if (!input.proposalIdOrHash || !input.proposalIdOrHash.trim()) {
    throw new Error("Two-step rule: run a dry-run proposal first before executing.");
  }
  if (
    (input.confirmationMethod === "ring_hold" ||
      input.confirmationMethod === "phone_hold") &&
    (typeof input.holdDurationMs !== "number" ||
      input.holdDurationMs < MIN_HOLD_CONFIRM_MS)
  ) {
    throw new Error(
      `Sustained hold of at least ${MIN_HOLD_CONFIRM_MS} ms is required to confirm live motion.`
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
    throw new Error("Enter a full http:// or https:// URL for your local bridge.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// bridge URLs are allowed.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Do not embed credentials in the bridge URL.");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

export interface ZeroPixelCheckResult {
  ok: boolean;
  bytes: number;
  reason?: string;
}

/**
 * Enforce the Graft Robotics JEPA zero-pixel boundary (<= 4096 B, no pixel
 * keys, pixels_included must not be true).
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
