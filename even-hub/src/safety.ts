/**
 * Hard safety and privacy invariants for the Graft Assist Even Hub plugin.
 *
 * Software checks, HUD readouts, JEPA/thermal summaries, Microduck dry-run
 * proposals, and software HOLD carry 0 PL/SIL credit. Only a signed Face ID
 * card on the HearAura phone app (or the local robot operator) executes live
 * robot motion; the glasses plugin never calls execution, arming, promotion,
 * authorization, HOLD-release, or standing torque-cut endpoints.
 */

export const SOFTWARE_HOLD_LABEL =
  "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.";

export const MAX_JEPA_OBSERVATION_BYTES = 4096;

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

/**
 * Only read-only observation routes plus POST /v1/hold and dry-run
 * POST /v1/microduck/propose are permitted from the glasses plugin.
 * Live actuation, arming, authorization, and HOLD release are permanently
 * blocked here.
 */
export const ALLOWED_GATE_GET_PATHS = new Set([
  "/v1/health",
  "/v1/status",
  "/v1/ready",
  "/v1/activity",
  "/v1/microduck/status",
  "/v1/microduck/thermal",
  "/v1/microduck/thermal/history",
]);

export const ALLOWED_GATE_POST_PATHS = new Set([
  "/v1/hold",
  "/v1/microduck/propose",
]);

export function assertAllowedGateRequest(
  method: "GET" | "POST",
  path: string
): void {
  const cleanPath = path.split("?")[0];
  if (method === "GET" && ALLOWED_GATE_GET_PATHS.has(cleanPath)) {
    return;
  }
  if (method === "POST" && ALLOWED_GATE_POST_PATHS.has(cleanPath)) {
    return;
  }
  throw new Error(
    `Blocked robot-gate route ${method} ${cleanPath}: glasses plugin allows read-only telemetry, dry-run proposals, and POST /v1/hold (0 PL/SIL) only.`
  );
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
