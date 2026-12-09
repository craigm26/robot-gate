/**
 * Graft Robotics - Tier 3 (L3_AUTONOMOUS) 2FA Challenge, Offline RFC 6238 TOTP &
 * pqc-hybrid-v1 Signed Autonomy Lease with 30-Second Dead-Man Heartbeat.
 *
 * Zero external dependencies (Node.js >=20 ESM).
 *
 * Hardware Safety Boundary: 0 PL/SIL software boundary only.
 * NEVER widens ROBOT.md / Envelope 0.2 bounds, NEVER overrides deterministic DENY,
 * and NEVER replaces physical guarding or a hardwired ISO 13850 emergency stop.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import {
  appendAuditEntry,
  ensureCellKeypair,
  resolveCellPublicKeys,
} from "./cell-scaffolder.mjs";
import { canonicalizeJcs, normalizeTrustLevel, sha256Hex } from "./geometry-kernel.mjs";
import {
  PROFILE_HYBRID,
  b64url,
  jwkThumbprint,
  loadSigningKey,
  signHybrid,
  tryLoadPublicKey,
  verifySignature,
} from "./pqsig.mjs";
import { renderQrSvg } from "./qr-svg.mjs";

export const AUTONOMY_LEASE_SCHEMA = "graft.autonomy_lease/0.1";
export const AUTONOMY_CHALLENGE_REL = ".robot-gate/autonomy_challenge.json";
export const AUTONOMY_TOTP_REL = ".robot-gate/autonomy_totp.key";
export const AUTONOMY_LEASE_REL = ".robot-gate/autonomy_lease.json";
export const AUTONOMY_AUTH_SESSION_REL = ".robot-gate/autonomy_auth_session.json";
export const PENDING_PROPOSAL_REL = ".robot-gate/pending_proposal.json";
const AUTH_SESSION_TTL_S = 120;

export const DEFAULT_L3_LEASE_MIN = 60;
export const MAX_L3_LEASE_MIN = 240; // 4 hours hard ceiling
export const DEFAULT_HEARTBEAT_TIMEOUT_S = 30;
export const CHALLENGE_TTL_S = 120;
export const MAX_FAILED_2FA_ATTEMPTS = 5;
export const LOCKOUT_DURATION_S = 300;

export const LEASE_SAFETY_NOTICE =
  "0 PL/SIL software autonomy lease only: NEVER widens signed ROBOT.md / Envelope 0.2 bounds, NEVER overrides deterministic DENY, and NEVER replaces physical guarding or a hardwired ISO 13850 emergency stop.";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const HOLD_WATCH_STATUSES = new Set([
  "HOLD_HAND_INTRUSION",
  "HOLD_STAND_DRIFT",
  "HOLD_SERVO_RESISTANCE",
  "HOLD_SW_HOLD",
]);

function utcIso(ms = Date.now()) {
  return new Date(ms).toISOString();
}

function safeReadText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function safeReadJson(filePath) {
  const txt = safeReadText(filePath);
  if (!txt) return null;
  try {
    return JSON.parse(txt);
  } catch {
    return null;
  }
}

function writeJsonAtomic(filePath, obj, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  fs.writeFileSync(tmp, `${JSON.stringify(obj, null, 2)}\n`, { encoding: "utf8", mode });
  try {
    fs.chmodSync(tmp, mode);
  } catch {
    // ignore on non-POSIX fs
  }
  fs.renameSync(tmp, filePath);
  try {
    fs.chmodSync(filePath, mode);
  } catch {
    // ignore on non-POSIX fs
  }
}

function constantTimeStrEqual(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function cleanSixDigitCode(raw) {
  const digits = String(raw ?? "").replace(/[\s-]+/g, "").trim();
  return /^\d{6}$/.test(digits) ? digits : null;
}

function hashFileSha256(filePath) {
  try {
    const buf = fs.readFileSync(filePath);
    return crypto.createHash("sha256").update(buf).digest("hex");
  } catch {
    return null;
  }
}

/* -------------------------------------------------------------------------- */
/*  Base32 (RFC 4648) & Offline RFC 6238 TOTP (HMAC-SHA1)                     */
/* -------------------------------------------------------------------------- */

export function base32Encode(buf) {
  const bytes = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(str) {
  const clean = String(str || "")
    .toUpperCase()
    .replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < clean.length; i += 1) {
    const idx = BASE32_ALPHABET.indexOf(clean[i]);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Compute RFC 6238 TOTP code (default HMAC-SHA1, 30s period, 6 digits).
 */
export function generateTotpCode(
  secretInput,
  { timestampMs = Date.now(), periodSeconds = 30, digits = 6, algorithm = "sha1" } = {},
) {
  const secretBuf = Buffer.isBuffer(secretInput) ? secretInput : base32Decode(String(secretInput || ""));
  if (secretBuf.length === 0) throw new Error("TOTP secret must not be empty");
  const counter = Math.floor(Math.floor(timestampMs / 1000) / periodSeconds);
  const counterBuf = Buffer.alloc(8);
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter >>> 0;
  counterBuf.writeUInt32BE(hi, 0);
  counterBuf.writeUInt32BE(lo, 4);
  const hmac = crypto.createHmac(algorithm, secretBuf).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binCode =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const mod = 10 ** digits;
  return String(binCode % mod).padStart(digits, "0");
}

/* -------------------------------------------------------------------------- */
/*  Stage 1: Local Out-of-Band One-Time 6-Digit Challenge                     */
/* -------------------------------------------------------------------------- */

export function createLocalChallenge(workspaceDir, { ttlSeconds = CHALLENGE_TTL_S, nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const filePath = path.join(absDir, AUTONOMY_CHALLENGE_REL);
  const ttl = Math.max(30, Math.min(600, Math.round(Number(ttlSeconds) || CHALLENGE_TTL_S)));
  const code = String(crypto.randomInt(0, 1_000_000)).padStart(6, "0");
  const salt = crypto.randomBytes(16).toString("hex");
  const codeDigest = sha256Hex(`${salt}:${code}`);
  const challengeId = `ch-${crypto.randomBytes(6).toString("hex")}`;
  const issuedAtUtc = utcIso(nowMs);
  const expiresAtUtc = utcIso(nowMs + ttl * 1000);

  const record = {
    schema: "graft.autonomy_challenge/0.1",
    challengeId,
    salt,
    codeDigest,
    issuedAtUtc,
    expiresAtUtc,
    ttlSeconds: ttl,
    consumed: false,
    consumedAtUtc: null,
    failedAttempts: 0,
    lockedUntilUtc: null,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };
  writeJsonAtomic(filePath, record, 0o600);
  try {
    appendAuditEntry(absDir, "L3_2FA_CHALLENGE_ISSUED", { challengeId, expiresAtUtc, ttlSeconds: ttl }, "autonomy-lease-cli");
  } catch {
    // workspace may not be initialized yet
  }
  return { ok: true, code, challengeId, issuedAtUtc, expiresAtUtc, ttlSeconds: ttl, path: filePath };
}

export function verifyLocalChallenge(workspaceDir, rawCode, { nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const filePath = path.join(absDir, AUTONOMY_CHALLENGE_REL);
  const rec = safeReadJson(filePath);
  if (!rec || !rec.codeDigest || !rec.salt) {
    return { ok: false, exists: false, code: "NO_ACTIVE_CHALLENGE", error: "No local 2FA challenge found. Run autonomy-lease-cli.mjs challenge in your terminal." };
  }
  if (rec.lockedUntilUtc && Date.parse(rec.lockedUntilUtc) > nowMs) {
    return {
      ok: false,
      exists: true,
      code: "CHALLENGE_LOCKED",
      lockedUntilUtc: rec.lockedUntilUtc,
      error: `2FA locked after repeated failures until ${rec.lockedUntilUtc}.`,
    };
  }
  if (rec.consumed) {
    return { ok: false, exists: true, code: "CHALLENGE_CONSUMED", error: "This 6-digit challenge code was already used. Generate a new code in your terminal." };
  }
  if (!rec.expiresAtUtc || Date.parse(rec.expiresAtUtc) <= nowMs) {
    return { ok: false, exists: true, code: "CHALLENGE_EXPIRED", error: "This 6-digit challenge code expired. Generate a fresh code in your terminal." };
  }

  const clean = cleanSixDigitCode(rawCode);
  const candidateDigest = clean ? sha256Hex(`${rec.salt}:${clean}`) : "";
  if (!clean || !constantTimeStrEqual(candidateDigest, rec.codeDigest)) {
    const failedAttempts = (Number(rec.failedAttempts) || 0) + 1;
    const locked = failedAttempts >= MAX_FAILED_2FA_ATTEMPTS;
    const lockedUntilUtc = locked ? utcIso(nowMs + LOCKOUT_DURATION_S * 1000) : null;
    writeJsonAtomic(filePath, { ...rec, failedAttempts, lockedUntilUtc }, 0o600);
    try {
      appendAuditEntry(absDir, "L3_2FA_FAILED", { factor: "local_challenge", challengeId: rec.challengeId, failedAttempts, locked }, "graft-workbench");
    } catch {
      // non-fatal
    }
    return {
      ok: false,
      exists: true,
      code: locked ? "CHALLENGE_LOCKED" : "INVALID_2FA_CODE",
      lockedUntilUtc,
      error: locked
        ? `Invalid 6-digit code (${failedAttempts}/${MAX_FAILED_2FA_ATTEMPTS}). Locked for ${LOCKOUT_DURATION_S / 60} minutes.`
        : `Invalid 6-digit code (${failedAttempts}/${MAX_FAILED_2FA_ATTEMPTS} attempts).`,
    };
  }

  writeJsonAtomic(filePath, { ...rec, consumed: true, consumedAtUtc: utcIso(nowMs) }, 0o600);
  return {
    ok: true,
    exists: true,
    factor: "local_challenge",
    challengeId: rec.challengeId,
    detail: `Verified single-use local 2FA challenge ${rec.challengeId}`,
  };
}

/* -------------------------------------------------------------------------- */
/*  Stage 2: Offline RFC 6238 TOTP Enrollment & Verification                  */
/* -------------------------------------------------------------------------- */

export function enrollTotp(
  workspaceDir,
  { issuer = "Graft-Robotics", accountName = null, forceRotate = false, nowMs = Date.now() } = {},
) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const filePath = path.join(absDir, AUTONOMY_TOTP_REL);
  const existing = safeReadJson(filePath);
  if (existing && existing.secretBase32 && forceRotate !== true) {
    return {
      ok: false,
      alreadyEnrolled: true,
      code: "TOTP_ALREADY_ENROLLED",
      issuer: existing.issuer || issuer,
      accountName: existing.accountName || accountName || path.basename(absDir) || "robot-cell",
      enrolledAtUtc: existing.enrolledAtUtc || null,
      error: "Authenticator device is already registered for this cell. Use your registered phone or Auth via QR to unlock, or pass forceRotate=true to rotate the key.",
    };
  }
  const acct = String(accountName || path.basename(absDir) || "robot-cell").trim();
  const secretBuf = crypto.randomBytes(20);
  const secretBase32 = base32Encode(secretBuf);
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(acct)}`;
  const otpauthUri = `otpauth://totp/${label}?secret=${secretBase32}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;

  const rec = {
    schema: "graft.autonomy_totp/0.1",
    issuer,
    accountName: acct,
    secretBase32,
    algorithm: "sha1",
    digits: 6,
    periodSeconds: 30,
    enrolledAtUtc: utcIso(nowMs),
    lastUsedCounter: null,
    failedAttempts: 0,
    lockedUntilUtc: null,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };
  writeJsonAtomic(filePath, rec, 0o600);
  try {
    appendAuditEntry(absDir, "L3_TOTP_ENROLLED", { issuer, accountName: acct, rotated: Boolean(existing?.secretBase32) }, "autonomy-lease-cli");
  } catch {
    // non-fatal
  }
  return {
    ok: true,
    rotated: Boolean(existing?.secretBase32),
    issuer,
    accountName: acct,
    enrolledAtUtc: rec.enrolledAtUtc,
    secretBase32,
    otpauthUri,
    currentCode: generateTotpCode(secretBuf, { timestampMs: nowMs }),
    path: filePath,
  };
}

export function enrollTotpWithQrSvg(workspaceDir, opts = {}) {
  const { moduleSize, quietZone, dark = "#000000", light = "#ffffff", ...enrollOpts } = opts && typeof opts === "object" ? opts : {};
  const res = enrollTotp(workspaceDir, enrollOpts);
  if (!res.ok) return res;
  const qrSvg = renderQrSvg(res.otpauthUri, { moduleSize, quietZone, dark, light });
  return {
    ...res,
    qrSvg,
  };
}

/**
 * Mint a short-lived (120s), single-use Auth QR session for an already-registered
 * authenticator device so the operator can scan with their iPhone and approve via
 * 1-tap Apple Passwords / TOTP auto-fill without re-enrolling or typing on desktop.
 */
export function createAuthQrSession(
  workspaceDir,
  { ttlMinutes = DEFAULT_L3_LEASE_MIN, approveBaseUrl = null, nowMs = Date.now() } = {},
) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const totpRec = safeReadJson(path.join(absDir, AUTONOMY_TOTP_REL));
  if (!totpRec || !totpRec.secretBase32) {
    return {
      ok: false,
      code: "TOTP_NOT_ENROLLED",
      error: "Register your authenticator device once via Setup Authenticator QR before using Auth via QR.",
    };
  }
  const base = String(approveBaseUrl || "").replace(/\/+$/, "");
  if (!base) {
    return { ok: false, code: "AUTH_QR_URL_MISSING", error: "Local LAN HTTPS bridge URL is required for Auth via QR." };
  }
  const sessionId = `auth-${crypto.randomBytes(12).toString("base64url")}`;
  const clampedTtlMin = Math.max(5, Math.min(MAX_L3_LEASE_MIN, Math.round(Number(ttlMinutes) || DEFAULT_L3_LEASE_MIN)));
  const createdAtUtc = utcIso(nowMs);
  const expiresAtUtc = utcIso(nowMs + AUTH_SESSION_TTL_S * 1000);
  const authUrl = `${base}/auth?session=${encodeURIComponent(sessionId)}`;
  const rec = {
    schema: "graft.autonomy_auth_session/0.1",
    sessionId,
    accountName: totpRec.accountName || path.basename(absDir),
    issuer: totpRec.issuer || "Graft-Robotics",
    ttlMinutes: clampedTtlMin,
    status: "pending",
    createdAtUtc,
    expiresAtUtc,
    approvedAtUtc: null,
    consumedAtUtc: null,
    factor: null,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };
  writeJsonAtomic(path.join(absDir, AUTONOMY_AUTH_SESSION_REL), rec, 0o600);
  const qrSvg = renderQrSvg(authUrl, { moduleSize: 4, quietZone: 4, dark: "#000000", light: "#ffffff" });
  return {
    ok: true,
    sessionId,
    authUrl,
    qrSvg,
    accountName: rec.accountName,
    issuer: rec.issuer,
    ttlMinutes: clampedTtlMin,
    createdAtUtc,
    expiresAtUtc,
    ttlSeconds: AUTH_SESSION_TTL_S,
  };
}

export function approveAuthQrSession(workspaceDir, { sessionId, totpCode, nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const sessPath = path.join(absDir, AUTONOMY_AUTH_SESSION_REL);
  const rec = safeReadJson(sessPath);
  const cleanId = String(sessionId || "").trim();
  if (!rec || !cleanId || !constantTimeStrEqual(cleanId, String(rec.sessionId || ""))) {
    return { ok: false, code: "AUTH_SESSION_NOT_FOUND", error: "Auth QR session not found. Generate a fresh Auth QR in Workbench." };
  }
  if (rec.status !== "pending") {
    return { ok: false, code: "AUTH_SESSION_USED", error: `Auth QR session already ${rec.status}. Generate a fresh Auth QR.` };
  }
  if (!rec.expiresAtUtc || Date.parse(rec.expiresAtUtc) <= nowMs) {
    writeJsonAtomic(sessPath, { ...rec, status: "expired" }, 0o600);
    return { ok: false, code: "AUTH_SESSION_EXPIRED", error: "Auth QR session expired (120s window). Click Auth via QR again." };
  }
  const ver = verifyTotp(absDir, totpCode, { nowMs });
  if (!ver.ok) return ver;
  const approvedAtUtc = utcIso(nowMs);
  writeJsonAtomic(sessPath, { ...rec, status: "approved", approvedAtUtc, factor: ver.factor }, 0o600);
  try {
    appendAuditEntry(absDir, "L3_AUTH_QR_APPROVED", { sessionId: rec.sessionId, factor: ver.factor, ttlMinutes: rec.ttlMinutes }, "operator-phone");
  } catch {
    // non-fatal
  }
  return { ok: true, status: "approved", sessionId: rec.sessionId, approvedAtUtc, factor: ver.factor, ttlMinutes: rec.ttlMinutes };
}

export function consumeAuthQrSession(workspaceDir, sessionId, { nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const sessPath = path.join(absDir, AUTONOMY_AUTH_SESSION_REL);
  const rec = safeReadJson(sessPath);
  const cleanId = String(sessionId || "").trim();
  if (!rec || !cleanId || !constantTimeStrEqual(cleanId, String(rec.sessionId || ""))) {
    return { ok: false, status: "missing", code: "AUTH_SESSION_NOT_FOUND", error: "Auth QR session not found." };
  }
  if (rec.status === "consumed") {
    return { ok: false, status: "consumed", code: "AUTH_SESSION_USED", error: "Auth QR session already consumed." };
  }
  if (!rec.expiresAtUtc || Date.parse(rec.expiresAtUtc) <= nowMs) {
    writeJsonAtomic(sessPath, { ...rec, status: "expired" }, 0o600);
    return { ok: false, status: "expired", code: "AUTH_SESSION_EXPIRED", error: "Auth QR session expired." };
  }
  if (rec.status === "pending") {
    return { ok: true, status: "pending", sessionId: rec.sessionId, expiresAtUtc: rec.expiresAtUtc };
  }
  if (rec.status === "approved") {
    writeJsonAtomic(sessPath, { ...rec, status: "consumed", consumedAtUtc: utcIso(nowMs) }, 0o600);
    return {
      ok: true,
      status: "approved",
      sessionId: rec.sessionId,
      factor: rec.factor || "totp_rfc6238",
      ttlMinutes: rec.ttlMinutes || DEFAULT_L3_LEASE_MIN,
      approvedAtUtc: rec.approvedAtUtc,
    };
  }
  return { ok: false, status: String(rec.status || "invalid"), code: "AUTH_SESSION_INVALID", error: "Auth QR session is no longer valid." };
}

export function verifyTotp(workspaceDir, rawCode, { nowMs = Date.now(), windowSteps = 1 } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const filePath = path.join(absDir, AUTONOMY_TOTP_REL);
  const rec = safeReadJson(filePath);
  if (!rec || !rec.secretBase32) {
    return { ok: false, exists: false, code: "TOTP_NOT_ENROLLED", error: "Offline TOTP authenticator is not enrolled for this cell." };
  }
  if (rec.lockedUntilUtc && Date.parse(rec.lockedUntilUtc) > nowMs) {
    return {
      ok: false,
      exists: true,
      code: "TOTP_LOCKED",
      lockedUntilUtc: rec.lockedUntilUtc,
      error: `TOTP locked after repeated failures until ${rec.lockedUntilUtc}.`,
    };
  }
  const clean = cleanSixDigitCode(rawCode);
  const period = Number(rec.periodSeconds) || 30;
  const digits = Number(rec.digits) || 6;
  const alg = rec.algorithm || "sha1";
  const secretBuf = base32Decode(rec.secretBase32);
  const curCounter = Math.floor(Math.floor(nowMs / 1000) / period);

  let matchedCounter = null;
  if (clean) {
    for (let step = -windowSteps; step <= windowSteps; step += 1) {
      const checkCounter = curCounter + step;
      const expected = generateTotpCode(secretBuf, {
        timestampMs: checkCounter * period * 1000,
        periodSeconds: period,
        digits,
        algorithm: alg,
      });
      if (constantTimeStrEqual(clean, expected)) {
        matchedCounter = checkCounter;
        break;
      }
    }
  }

  if (matchedCounter === null) {
    const failedAttempts = (Number(rec.failedAttempts) || 0) + 1;
    const locked = failedAttempts >= MAX_FAILED_2FA_ATTEMPTS;
    const lockedUntilUtc = locked ? utcIso(nowMs + LOCKOUT_DURATION_S * 1000) : null;
    writeJsonAtomic(filePath, { ...rec, failedAttempts, lockedUntilUtc }, 0o600);
    try {
      appendAuditEntry(absDir, "L3_2FA_FAILED", { factor: "totp_rfc6238", failedAttempts, locked }, "graft-workbench");
    } catch {
      // non-fatal
    }
    return {
      ok: false,
      exists: true,
      code: locked ? "TOTP_LOCKED" : "INVALID_2FA_CODE",
      lockedUntilUtc,
      error: locked
        ? `Invalid TOTP code (${failedAttempts}/${MAX_FAILED_2FA_ATTEMPTS}). Locked for ${LOCKOUT_DURATION_S / 60} minutes.`
        : `Invalid 6-digit TOTP code (${failedAttempts}/${MAX_FAILED_2FA_ATTEMPTS} attempts).`,
    };
  }

  if (rec.lastUsedCounter !== null && rec.lastUsedCounter !== undefined && matchedCounter <= Number(rec.lastUsedCounter)) {
    return {
      ok: false,
      exists: true,
      code: "TOTP_REPLAYED",
      error: "This 6-digit TOTP code was already used in the current 30-second window. Wait for the next code.",
    };
  }

  writeJsonAtomic(filePath, { ...rec, lastUsedCounter: matchedCounter, failedAttempts: 0, lockedUntilUtc: null }, 0o600);
  return {
    ok: true,
    exists: true,
    factor: "totp_rfc6238",
    counter: matchedCounter,
    detail: "Verified offline RFC 6238 TOTP authenticator code",
  };
}

export function verify2faCode(workspaceDir, rawCode, { nowMs = Date.now() } = {}) {
  const clean = cleanSixDigitCode(rawCode);
  if (!clean) {
    return { ok: false, code: "MISSING_2FA_CODE", error: "Enter the 6-digit 2FA code from your terminal challenge or Authenticator app." };
  }
  const absDir = path.resolve(workspaceDir || process.cwd());
  const chRec = safeReadJson(path.join(absDir, AUTONOMY_CHALLENGE_REL));
  const totpRec = safeReadJson(path.join(absDir, AUTONOMY_TOTP_REL));
  const hasUsableChallenge = Boolean(
    chRec && !chRec.consumed && chRec.expiresAtUtc && Date.parse(chRec.expiresAtUtc) > nowMs,
  );

  // If both exist, check an active unconsumed challenge first; if that fails and TOTP is enrolled, try TOTP without double-penalizing if TOTP matches.
  if (hasUsableChallenge) {
    if (totpRec?.secretBase32) {
      // Check TOTP first only if challenge doesn't match its digest, so valid TOTP doesn't burn challenge attempts
      const candDigest = sha256Hex(`${chRec.salt}:${clean}`);
      if (constantTimeStrEqual(candDigest, chRec.codeDigest)) {
        return verifyLocalChallenge(absDir, clean, { nowMs });
      }
      const totpRes = verifyTotp(absDir, clean, { nowMs });
      if (totpRes.ok) return totpRes;
      return verifyLocalChallenge(absDir, clean, { nowMs });
    }
    return verifyLocalChallenge(absDir, clean, { nowMs });
  }

  if (totpRec?.secretBase32) {
    return verifyTotp(absDir, clean, { nowMs });
  }
  if (chRec) {
    return verifyLocalChallenge(absDir, clean, { nowMs });
  }
  return {
    ok: false,
    code: "NO_2FA_FACTOR_READY",
    error: "No active 6-digit challenge or enrolled TOTP authenticator. Run `node scripts/autonomy-lease-cli.mjs challenge --workspace <dir>` in your local terminal first.",
  };
}

export function get2faStatus(workspaceDir, { nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const chRec = safeReadJson(path.join(absDir, AUTONOMY_CHALLENGE_REL));
  const totpRec = safeReadJson(path.join(absDir, AUTONOMY_TOTP_REL));
  const hasActiveChallenge = Boolean(
    chRec && !chRec.consumed && chRec.expiresAtUtc && Date.parse(chRec.expiresAtUtc) > nowMs,
  );
  const totpEnrolled = Boolean(totpRec && totpRec.secretBase32);
  const lockedUntilUtc =
    (chRec?.lockedUntilUtc && Date.parse(chRec.lockedUntilUtc) > nowMs && chRec.lockedUntilUtc) ||
    (totpRec?.lockedUntilUtc && Date.parse(totpRec.lockedUntilUtc) > nowMs && totpRec.lockedUntilUtc) ||
    null;
  return {
    totpEnrolled,
    totpEnrolledAtUtc: totpEnrolled ? (totpRec.enrolledAtUtc || null) : null,
    totpAccountName: totpEnrolled ? (totpRec.accountName || null) : null,
    totpIssuer: totpEnrolled ? (totpRec.issuer || "Graft-Robotics") : null,
    hasActiveChallenge,
    challengeExpiresAtUtc: hasActiveChallenge ? chRec.expiresAtUtc : null,
    lockedUntilUtc,
    preferredMode: totpEnrolled ? "totp_rfc6238" : "local_challenge",
    challengeCmd: `node scripts/autonomy-lease-cli.mjs challenge --workspace "${absDir}"`,
    totpEnrollCmd: `node scripts/autonomy-lease-cli.mjs enroll-totp --workspace "${absDir}"`,
  };
}

/* -------------------------------------------------------------------------- */
/*  pqc-hybrid-v1 Signed L3 Autonomy Lease + 30s Dead-Man Heartbeat           */
/* -------------------------------------------------------------------------- */

function signLeaseDoc(unsignedBody, workspaceDir) {
  const kp = ensureCellKeypair(workspaceDir);
  const key = loadSigningKey(kp.privateKeyText);
  if (!key.isHybrid) {
    throw new Error("pqc-hybrid-v1 keypair (ML-DSA-65 + Ed25519) required to sign autonomy lease");
  }
  const canonical = canonicalizeJcs(unsignedBody);
  const digest = sha256Hex(canonical);
  const sig = signHybrid(Buffer.from(canonical, "utf8"), key);
  const kid = kp.kid || jwkThumbprint(b64url(key.edRaw));
  return {
    ...unsignedBody,
    signature: {
      alg: PROFILE_HYBRID,
      canonicalization: "RFC8785-JCS",
      kid,
      pq_kid: key.pqKid,
      sha256: digest,
      sig,
      signedAtUtc: utcIso(),
    },
  };
}

function verifyLeaseSignature(leaseDoc, workspaceDir) {
  if (!leaseDoc || typeof leaseDoc !== "object" || !leaseDoc.signature) {
    return { ok: false, error: "Autonomy lease missing pqc-hybrid-v1 signature" };
  }
  const { signature, ...unsigned } = leaseDoc;
  if (signature.alg !== PROFILE_HYBRID || typeof signature.sig !== "string" || !signature.sig.startsWith("pqc-hybrid-v1.")) {
    return { ok: false, error: "Autonomy lease signature must use pqc-hybrid-v1 (ML-DSA-65 + Ed25519; no downgrade)" };
  }
  const canonical = canonicalizeJcs(unsigned);
  const digest = sha256Hex(canonical);
  if (signature.sha256 && signature.sha256 !== digest) {
    return { ok: false, error: "Autonomy lease canonical digest mismatch (tampered)" };
  }
  const pubKeys = resolveCellPublicKeys(workspaceDir, { kid: signature.kid });
  const payloadBuf = Buffer.from(canonical, "utf8");
  for (const item of pubKeys) {
    const text = typeof item === "string" ? item : item?.text || item?.pem;
    const loaded = tryLoadPublicKey(text);
    if (!loaded || !loaded.isHybrid) continue;
    const vr = verifySignature(payloadBuf, signature.sig, loaded, { requirePq: true });
    if (vr && vr.ok) {
      return { ok: true, profile: PROFILE_HYBRID, kid: signature.kid || null, pq_kid: signature.pq_kid || loaded.pqKid || null };
    }
  }
  return { ok: false, error: "Autonomy lease pqc-hybrid-v1 signature verification failed against cell public key" };
}

export function mintAutonomyLease(
  workspaceDir,
  {
    authFactor = "local_challenge",
    operator = "graft-workbench",
    leaseMinutes = DEFAULT_L3_LEASE_MIN,
    heartbeatTimeoutS = DEFAULT_HEARTBEAT_TIMEOUT_S,
    standingOrderHash = null,
    reason = "operator_2fa_l3_unlock",
    nowMs = Date.now(),
  } = {},
) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const clampedMin = Math.max(1, Math.min(MAX_L3_LEASE_MIN, Math.round(Number(leaseMinutes) || DEFAULT_L3_LEASE_MIN)));
  const clampedHb = Math.max(10, Math.min(60, Math.round(Number(heartbeatTimeoutS) || DEFAULT_HEARTBEAT_TIMEOUT_S)));
  const robotMdSha256 = hashFileSha256(path.join(absDir, "ROBOT.md"));
  const envelopeSha256 = hashFileSha256(path.join(absDir, "envelope.json"));
  const leaseId = `lease-${crypto.randomBytes(6).toString("hex")}`;
  const issuedAtUtc = utcIso(nowMs);
  const expiresAtUtc = utcIso(nowMs + clampedMin * 60_000);

  const unsigned = {
    schema: AUTONOMY_LEASE_SCHEMA,
    leaseId,
    workspaceDir: absDir,
    tier: "L3_FROZEN",
    authFactor: String(authFactor || "local_challenge"),
    operator: String(operator || "graft-workbench"),
    reason: String(reason || "operator_2fa_l3_unlock"),
    robotMdSha256,
    envelopeSha256,
    standingOrderHash: standingOrderHash || null,
    leaseMinutes: clampedMin,
    heartbeatTimeoutS: clampedHb,
    issuedAtUtc,
    expiresAtUtc,
    lastHeartbeatAtUtc: issuedAtUtc,
    revoked: false,
    revokedAtUtc: null,
    revokeReason: null,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };

  const signed = signLeaseDoc(unsigned, absDir);
  writeJsonAtomic(path.join(absDir, AUTONOMY_LEASE_REL), signed, 0o644);
  try {
    appendAuditEntry(
      absDir,
      "L3_AUTONOMY_LEASE_MINTED",
      { leaseId, authFactor, leaseMinutes: clampedMin, heartbeatTimeoutS: clampedHb, expiresAtUtc, robotMdSha256 },
      operator,
    );
  } catch {
    // non-fatal
  }
  return signed;
}

export function revokeAutonomyLease(workspaceDir, reason = "operator_revoked", { nowMs = Date.now() } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const leasePath = path.join(absDir, AUTONOMY_LEASE_REL);
  const existing = safeReadJson(leasePath);
  if (!existing) return { ok: true, existed: false, revoked: true };
  if (existing.revoked) return { ok: true, existed: true, revoked: true, lease: existing };

  const { signature: _oldSig, ...rest } = existing;
  const unsigned = {
    ...rest,
    revoked: true,
    revokedAtUtc: utcIso(nowMs),
    revokeReason: String(reason || "operator_revoked"),
  };
  let nextDoc = unsigned;
  try {
    nextDoc = signLeaseDoc(unsigned, absDir);
  } catch {
    // still persist revoked=true fail-closed even if key unavailable
  }
  writeJsonAtomic(leasePath, nextDoc, 0o644);
  try {
    appendAuditEntry(absDir, "L3_AUTONOMY_LEASE_REVOKED", { leaseId: existing.leaseId, reason }, "graft-workbench");
  } catch {
    // non-fatal
  }
  return { ok: true, existed: true, revoked: true, lease: nextDoc };
}

export function verifyAutonomyLease(
  workspaceDir,
  {
    nowMs = Date.now(),
    requireTrustTier3 = true,
    checkWatchdogs = true,
    pendingPlanHash = null,
    softwareHoldOverride = null,
  } = {},
) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const leasePath = path.join(absDir, AUTONOMY_LEASE_REL);
  const lease = safeReadJson(leasePath);
  const fail = (code, reason, extra = {}) => ({
    valid: false,
    ok: false,
    exists: Boolean(lease),
    code,
    reason,
    leaseId: lease?.leaseId || null,
    authFactor: lease?.authFactor || null,
    expiresAtUtc: lease?.expiresAtUtc || null,
    lastHeartbeatAtUtc: lease?.lastHeartbeatAtUtc || null,
    heartbeatTimeoutS: lease?.heartbeatTimeoutS || DEFAULT_HEARTBEAT_TIMEOUT_S,
    remainingSeconds: 0,
    heartbeatAgeSeconds: null,
    heartbeatRemainingSeconds: 0,
    revoked: Boolean(lease?.revoked),
    safetyNotice: LEASE_SAFETY_NOTICE,
    ...extra,
  });

  if (!lease) {
    return fail("NO_ACTIVE_LEASE", "No signed L3 autonomy lease present for this workspace.");
  }
  if (lease.schema !== AUTONOMY_LEASE_SCHEMA) {
    return fail("INVALID_LEASE_SCHEMA", `Unexpected lease schema '${String(lease.schema || "")}'.`);
  }
  if (lease.revoked === true) {
    return fail("L3_LEASE_REVOKED", `L3 autonomy lease ${lease.leaseId} was revoked (${lease.revokeReason || "revoked"}).`);
  }

  const sigCheck = verifyLeaseSignature(lease, absDir);
  if (!sigCheck.ok) {
    return fail("L3_LEASE_INVALID_SIGNATURE", sigCheck.error);
  }

  const expMs = Date.parse(lease.expiresAtUtc || "");
  if (!Number.isFinite(expMs) || nowMs >= expMs) {
    return fail("L3_LEASE_EXPIRED", `L3 autonomy lease ${lease.leaseId} expired at ${lease.expiresAtUtc}.`);
  }

  const hbTimeoutS = Math.max(10, Math.min(60, Number(lease.heartbeatTimeoutS) || DEFAULT_HEARTBEAT_TIMEOUT_S));
  const hbMs = Date.parse(lease.lastHeartbeatAtUtc || "");
  if (!Number.isFinite(hbMs)) {
    return fail("L3_HEARTBEAT_EXPIRED", "L3 autonomy lease has no valid dead-man heartbeat timestamp.");
  }
  const hbAgeMs = Math.max(0, nowMs - hbMs);
  if (hbAgeMs > hbTimeoutS * 1000) {
    return fail(
      "L3_HEARTBEAT_EXPIRED",
      `L3 dead-man heartbeat expired (${(hbAgeMs / 1000).toFixed(1)}s > ${hbTimeoutS}s limit). Auto-demote to L0_OBSERVE required.`,
      { heartbeatAgeSeconds: Number((hbAgeMs / 1000).toFixed(1)) },
    );
  }

  // Charter & envelope binding: any edit or widening invalidates lease immediately
  const curRobotMdSha = hashFileSha256(path.join(absDir, "ROBOT.md"));
  const curEnvSha = hashFileSha256(path.join(absDir, "envelope.json"));
  if (lease.robotMdSha256 && curRobotMdSha !== lease.robotMdSha256) {
    return fail("L3_CHARTER_CHANGED", "ROBOT.md changed after L3 lease was minted; re-verify and unlock with fresh 2FA.");
  }
  if (lease.envelopeSha256 && curEnvSha !== lease.envelopeSha256) {
    return fail("L3_CHARTER_CHANGED", "envelope.json changed after L3 lease was minted; re-verify and unlock with fresh 2FA.");
  }

  // Trust ladder check
  if (requireTrustTier3) {
    const ladder = safeReadJson(path.join(absDir, ".robot-gate", "trust_ladder.json"));
    const norm = normalizeTrustLevel(ladder?.level);
    if (norm !== "L3_FROZEN") {
      return fail("L3_TIER_NOT_ACTIVE", `Cell trust tier is '${ladder?.level || "L0_OBSERVE"}', not L3_FROZEN/L3_AUTONOMOUS.`);
    }
  }

  // Software HOLD check (override or on-disk runtime state)
  if (softwareHoldOverride === true) {
    return fail("SOFTWARE_ESTOP_LATCHED", "Software HOLD is latched; L3 lease suspended.");
  }
  const rtCandidates = [
    path.join(absDir, ".robot-gate", "workbench_state.json"),
    path.join(absDir, ".robot-gate", "state.json"),
  ];
  for (const rtPath of rtCandidates) {
    const rt = safeReadJson(rtPath);
    if (rt?.estop?.softwareHold === true || rt?.softwareHold === true) {
      return fail("SOFTWARE_ESTOP_LATCHED", "Software HOLD is latched on disk; L3 lease suspended.");
    }
  }

  // Watch Space watchdogs (hand intrusion, stand drift, arm load resistance, HOLD_WATCHDOG)
  if (checkWatchdogs) {
    const ws = safeReadJson(path.join(absDir, ".robot-gate", "watch_space.json"));
    if (ws) {
      if (ws.handIntrusion === true || HOLD_WATCH_STATUSES.has(ws.status)) {
        return fail("L3_WATCHDOG_HOLD", `Watch Space watchdog active (${ws.status || "HOLD_HAND_INTRUSION"}); L3 lease blocked.`);
      }
      if (ws.autonomy?.stage === "HOLD_WATCHDOG") {
        return fail("L3_WATCHDOG_HOLD", `Watch Space autonomy HOLD_WATCHDOG active (${ws.autonomy.watchdogReason || "fault"}); L3 lease blocked.`);
      }
    }
  }

  // Optional pending proposal verification (used by safety-gate.mjs for execute_verified_motion)
  if (pendingPlanHash) {
    const pending = safeReadJson(path.join(absDir, PENDING_PROPOSAL_REL));
    const want = String(pendingPlanHash).trim();
    if (!pending || pending.approved !== true || String(pending.planHash || "").trim() !== want) {
      return fail(
        "L3_PLAN_NOT_PREVERIFIED",
        `Plan hash '${want.slice(0, 12)}' does not match an Envelope 0.2 APPROVED pending proposal in .robot-gate/pending_proposal.json.`,
      );
    }
  }

  const remainingSeconds = Math.max(0, Math.round((expMs - nowMs) / 1000));
  const heartbeatAgeSeconds = Number((hbAgeMs / 1000).toFixed(1));
  const heartbeatRemainingSeconds = Math.max(0, Number((hbTimeoutS - hbAgeMs / 1000).toFixed(1)));
  return {
    valid: true,
    ok: true,
    exists: true,
    code: "L3_LEASE_VALID",
    reason: `Signed L3 autonomy lease ${lease.leaseId} active (${Math.ceil(remainingSeconds / 60)}m left, HB ${heartbeatRemainingSeconds}s remaining; 0 PL/SIL).`,
    leaseId: lease.leaseId,
    authFactor: lease.authFactor,
    expiresAtUtc: lease.expiresAtUtc,
    lastHeartbeatAtUtc: lease.lastHeartbeatAtUtc,
    heartbeatTimeoutS: hbTimeoutS,
    remainingSeconds,
    heartbeatAgeSeconds,
    heartbeatRemainingSeconds,
    revoked: false,
    profile: sigCheck.profile,
    kid: sigCheck.kid,
    pq_kid: sigCheck.pq_kid,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };
}

export function heartbeatAutonomyLease(workspaceDir, { nowMs = Date.now(), softwareHoldOverride = null } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const check = verifyAutonomyLease(absDir, { nowMs, requireTrustTier3: true, checkWatchdogs: true, softwareHoldOverride });
  if (!check.valid) {
    if (check.exists && !check.revoked) {
      revokeAutonomyLease(absDir, `heartbeat_failed:${check.code}`, { nowMs });
    }
    return { ok: false, expired: true, ...check };
  }

  const leasePath = path.join(absDir, AUTONOMY_LEASE_REL);
  const existing = safeReadJson(leasePath);
  const { signature: _oldSig, ...rest } = existing;
  const unsigned = {
    ...rest,
    lastHeartbeatAtUtc: utcIso(nowMs),
  };
  const signed = signLeaseDoc(unsigned, absDir);
  writeJsonAtomic(leasePath, signed, 0o644);
  const expMs = Date.parse(signed.expiresAtUtc);
  return {
    ok: true,
    valid: true,
    expired: false,
    leaseId: signed.leaseId,
    authFactor: signed.authFactor,
    expiresAtUtc: signed.expiresAtUtc,
    lastHeartbeatAtUtc: signed.lastHeartbeatAtUtc,
    heartbeatTimeoutS: signed.heartbeatTimeoutS,
    remainingSeconds: Math.max(0, Math.round((expMs - nowMs) / 1000)),
    heartbeatAgeSeconds: 0,
    heartbeatRemainingSeconds: signed.heartbeatTimeoutS,
    lease: signed,
    safetyNotice: LEASE_SAFETY_NOTICE,
  };
}

export function readAutonomyLeaseSummary(workspaceDir, { nowMs = Date.now(), softwareHoldOverride = null } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const status = verifyAutonomyLease(absDir, { nowMs, requireTrustTier3: true, checkWatchdogs: true, softwareHoldOverride });
  const twoFa = get2faStatus(absDir, { nowMs });
  return {
    ...status,
    twoFa,
  };
}
