/**
 * Graft Robotics Signed Cell Swap Memory & 4-Tier Latency Cascade - Zero-Dependency Node.js ESM (>=20)
 *
 * Implements schema `graft.cell_memory/0.1`:
 * - Active pack:    .robot-gate/memory/cell_memory.graftmem.json
 * - Swappable packs: .robot-gate/memory/packs/<pack_id>.graftmem.json
 * - Adapters dir:   .robot-gate/memory/adapters/
 * - Live stats:     .robot-gate/memory/cascade_stats.json
 *
 * Cryptographic Parity (JS <-> Python robot-gate <-> Rust graft-verify):
 * - Canonicalization: RFC 8785 JCS (`canonicalizeJcs`)
 * - `pack_sha256`: 64-char lowercase hex SHA-256 of `JCS(doc without ["pack_sha256", "signature"])`
 *   (verifiers also tolerate optional `"sha256:"` prefix).
 * - `signature`: `pqc-hybrid-v1` (ML-DSA-65 + Ed25519; both halves required, no downgrade)
 *   over UTF-8 `JCS(doc without ["signature"])` so `pack_sha256` is covered by the signature.
 *
 * Hardware Safety Boundary: 0 PL/SIL software perception and memory cache only.
 * NEVER widens ROBOT.md / Envelope 0.2 bounds, NEVER overrides deterministic DENY or
 * hand-intrusion holds, and NEVER replaces hardwired ISO 13850 emergency stops.
 */

import fs from "node:fs";
import path from "node:path";

import {
  CELL_PRIVATE_KEY_REL,
  CELL_PUBLIC_KEY_REL,
  appendAuditEntry,
  ensureCellKeypair,
  resolveCellPublicKeys,
} from "./cell-scaffolder.mjs";
import { canonicalizeJcs, sha256Hex } from "./geometry-kernel.mjs";
import {
  PROFILE_HYBRID,
  b64url,
  describeProfile,
  jwkThumbprint,
  loadPublicKey,
  loadSigningKey,
  signHybrid,
  tryLoadPublicKey,
  verifySignature,
} from "./pqsig.mjs";

export const CELL_MEMORY_SCHEMA = "graft.cell_memory/0.1";
export const CELL_MEMORY_SAFETY_NOTICE =
  "0 PL/SIL software memory and perception cache only: NEVER replaces hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, or deterministic graft-core Envelope 0.2 bounds. Memory and adapters NEVER widen ROBOT.md limits or override deterministic DENY.";
export const MONOTONIC_INVARIANT =
  "Monotonic safety invariant: Cell Swap Memory and adjustable adapters NEVER widen ROBOT.md/Envelope 0.2 bounds and NEVER override deterministic DENY or hand-intrusion holds.";

export const EMBEDDING_DIM = 32;
export const EMBEDDING_SPEC = Object.freeze({
  method: "graft_det_v1",
  dim: EMBEDDING_DIM,
  metric: "cosine+size_mm+load_pct",
  onnx_embedder_active: false,
});

export const VALID_POLICIES = Object.freeze(["allow", "escalate_l1", "veto_hazard"]);
export const VALID_ADAPTER_KINDS = Object.freeze([
  "lora_vlm",
  "onnx_grasp_head",
  "onnx_embedder",
  "micro_vla",
  "jepa_world_model",
  "jepa_360_encoder",
]);
export const VALID_ADAPTER_BACKENDS = Object.freeze([
  "ollama",
  "vllm",
  "llama_cpp",
  "onnxruntime",
  "jepa_sidecar",
]);
export const VALID_VLM_BACKENDS = Object.freeze(["ollama", "vllm", "llama_cpp"]);
export const DEFAULT_T2_MODEL = "gemma4:e2b";
export const DEFAULT_T2_ENDPOINTS = Object.freeze({
  ollama: "http://127.0.0.1:11434",
  vllm: "http://127.0.0.1:8000",
  llama_cpp: "http://127.0.0.1:8081",
});

const SHA256_RE = /^[0-9a-f]{64}$/;
const PACK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

const round3 = (v) => Math.round(Number(v) * 1000) / 1000;
const round4 = (v) => Math.round(Number(v) * 10000) / 10000;
const round6 = (v) => Math.round(Number(v) * 1000000) / 1000000;
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const utcNowIso = () => new Date().toISOString().replace(/\.\d{3}Z$/, "Z");

/* In-memory hot cache for sub-millisecond T1 recall (mtime + size validated) */
const PACK_CACHE = new Map();

function safeReadText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function safeReadJson(filePath) {
  const txt = safeReadText(filePath);
  if (txt === null) return null;
  try {
    const parsed = JSON.parse(txt);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function writeAtomic(filePath, content, mode = 0o644) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 6)}`;
  fs.writeFileSync(tmp, content, { mode });
  fs.renameSync(tmp, filePath);
}

function writeJsonAtomic(filePath, obj, mode = 0o644) {
  writeAtomic(filePath, `${JSON.stringify(obj, null, 2)}\n`, mode);
}

function invalidatePackCache(filePath) {
  if (filePath) PACK_CACHE.delete(path.resolve(filePath));
}

function readPackCached(filePath) {
  const abs = path.resolve(filePath);
  let st;
  try {
    st = fs.statSync(abs);
  } catch {
    PACK_CACHE.delete(abs);
    return null;
  }
  const hit = PACK_CACHE.get(abs);
  if (hit && hit.mtimeMs === st.mtimeMs && hit.size === st.size) {
    return hit.doc;
  }
  const doc = safeReadJson(abs);
  if (!doc) {
    PACK_CACHE.delete(abs);
    return null;
  }
  PACK_CACHE.set(abs, { mtimeMs: st.mtimeMs, size: st.size, doc });
  return doc;
}

/* -------------------------------------------------------------------------- */
/*  Path & Validation Helpers                                                 */
/* -------------------------------------------------------------------------- */

export function sanitizePackId(packId) {
  const clean = String(packId ?? "default").trim();
  if (!PACK_ID_RE.test(clean) || clean.includes("..")) {
    throw new Error(`Invalid pack_id '${clean}': expected 1-64 chars matching [A-Za-z0-9._-] with no path traversal`);
  }
  return clean;
}

export function getMemoryDir(workspaceDir) {
  return path.join(path.resolve(workspaceDir || process.cwd()), ".robot-gate", "memory");
}

export function getActiveMemoryPath(workspaceDir) {
  return path.join(getMemoryDir(workspaceDir), "cell_memory.graftmem.json");
}

export function getMemoryPacksDir(workspaceDir) {
  return path.join(getMemoryDir(workspaceDir), "packs");
}

export function getMemoryPackPath(workspaceDir, packId) {
  return path.join(getMemoryPacksDir(workspaceDir), `${sanitizePackId(packId)}.graftmem.json`);
}

export function getAdaptersDir(workspaceDir) {
  return path.join(getMemoryDir(workspaceDir), "adapters");
}

export function getExportsDir(workspaceDir) {
  return path.join(getMemoryDir(workspaceDir), "exports");
}

export function getCascadeStatsPath(workspaceDir) {
  return path.join(getMemoryDir(workspaceDir), "cascade_stats.json");
}

export function normalizeSha256Hex(value) {
  if (typeof value !== "string") return null;
  let clean = value.trim().toLowerCase();
  if (clean.startsWith("sha256:")) clean = clean.slice(7);
  return SHA256_RE.test(clean) ? clean : null;
}

export function validateLoopbackEndpoint(rawUrl, fallbackBackend = "ollama") {
  const fallback = DEFAULT_T2_ENDPOINTS[fallbackBackend] || DEFAULT_T2_ENDPOINTS.ollama;
  if (!rawUrl || typeof rawUrl !== "string" || !rawUrl.trim()) return fallback;
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid local VLM endpoint URL '${rawUrl}'`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Local VLM endpoint must use http:// or https://, got '${parsed.protocol}'`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!LOOPBACK_HOSTS.has(host)) {
    throw new Error(`Local VLM endpoint must be loopback-only (127.0.0.1, localhost, or ::1); refused host '${host}'`);
  }
  return parsed.origin + (parsed.pathname && parsed.pathname !== "/" ? parsed.pathname.replace(/\/+$/, "") : "");
}

function extractYamlScalar(text, key) {
  if (!text) return null;
  const m = new RegExp(`^\\s*${key}:\\s*["']?([^"'\\n#]+)["']?`, "m").exec(text);
  return m ? m[1].trim() : null;
}

function readCellMetadata(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateYaml = safeReadText(path.join(absDir, "gate.yaml"));
  const robotMd = safeReadText(path.join(absDir, "ROBOT.md"));
  const envDoc =
    safeReadJson(path.join(absDir, ".robot-gate", "envelope.json")) ||
    safeReadJson(path.join(absDir, "envelope.json"));
  const cellId =
    envDoc?.cell_name ||
    extractYamlScalar(robotMd, "cell_name") ||
    extractYamlScalar(gateYaml, "cell_name") ||
    path.basename(absDir) ||
    "cell-default";
  const presetId =
    envDoc?.preset ||
    extractYamlScalar(robotMd, "preset") ||
    extractYamlScalar(gateYaml, "preset") ||
    "so-arm101";
  const robotMdSha256 = robotMd ? sha256Hex(robotMd) : null;
  return { cellId: String(cellId), presetId: String(presetId), robotMdSha256 };
}

/* -------------------------------------------------------------------------- */
/*  Key Discovery & RFC 8785 JCS + pqc-hybrid-v1 Signing / Verification       */
/* -------------------------------------------------------------------------- */

function resolveMemorySigningKey(workspaceDir, { ensureIfMissing = true } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const gateYaml = safeReadText(path.join(absDir, "gate.yaml"));
  const candidates = [];
  const cfgPriv = extractYamlScalar(gateYaml, "private_key_path");
  if (cfgPriv && cfgPriv !== "null" && cfgPriv !== "~") {
    candidates.push(path.resolve(absDir, cfgPriv));
  }
  candidates.push(path.join(absDir, CELL_PRIVATE_KEY_REL));
  candidates.push(path.join(absDir, ".robot-gate", "keys", "cell.key.json"));
  candidates.push(path.join(absDir, ".robot-gate", "keys", "cell.key"));

  for (const p of candidates) {
    const txt = safeReadText(p);
    if (!txt) continue;
    try {
      const loaded = loadSigningKey(txt);
      if (loaded.isHybrid) {
        return { privateKeyText: txt, key: loaded, path: p };
      }
    } catch {
      // keep searching
    }
  }
  if (!ensureIfMissing) return null;
  const kp = ensureCellKeypair(absDir);
  return { privateKeyText: kp.privateKeyText, key: loadSigningKey(kp.privateKeyText), path: kp.privPath };
}

export function resolveMemoryPublicKeys(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const resolved = resolveCellPublicKeys(absDir);
  const seen = new Set(resolved.map((k) => k.text));
  const extraPaths = [
    path.join(absDir, ".robot-gate", "keys", "cell.pub.json"),
    path.join(absDir, ".robot-gate", "keys", "cell.pub"),
  ];
  const out = resolved.map((k) => k.text);
  for (const p of extraPaths) {
    const txt = safeReadText(p);
    if (!txt || seen.has(txt)) continue;
    if (tryLoadPublicKey(txt)) {
      seen.add(txt);
      out.push(txt);
    }
  }
  return out;
}

export function computePackSha256(packDoc) {
  if (!packDoc || typeof packDoc !== "object" || Array.isArray(packDoc)) {
    throw new Error("Cell memory pack must be a JSON object");
  }
  const { pack_sha256: _hash, signature: _sig, ...body } = packDoc;
  return sha256Hex(canonicalizeJcs(body));
}

export function signCellMemoryPack(packDoc, privateKeyText, { kid = null } = {}) {
  if (!packDoc || typeof packDoc !== "object" || Array.isArray(packDoc)) {
    throw new Error("Cell memory pack must be a JSON object");
  }
  const key = privateKeyText && privateKeyText.edPriv ? privateKeyText : loadSigningKey(privateKeyText);
  if (!key.isHybrid) {
    throw new Error("pqc-hybrid-v1 signing key (ML-DSA-65 + Ed25519) is required to sign graft.cell_memory/0.1");
  }
  const { pack_sha256: _oldHash, signature: _oldSig, ...rest } = packDoc;
  const normalizedNotice =
    typeof rest.safety_notice === "string" &&
    rest.safety_notice.includes("0 PL/SIL") &&
    rest.safety_notice.includes("ISO 13850")
      ? rest.safety_notice
      : CELL_MEMORY_SAFETY_NOTICE;
  const body = {
    ...rest,
    schema: CELL_MEMORY_SCHEMA,
    safety_notice: normalizedNotice,
    updated_at: utcNowIso(),
  };
  const packSha256 = sha256Hex(canonicalizeJcs(body));
  const withHash = { ...body, pack_sha256: packSha256 };
  const signedCanonical = canonicalizeJcs(withHash);
  const signedSha256 = sha256Hex(signedCanonical);
  const sig = signHybrid(Buffer.from(signedCanonical, "utf8"), key);
  const resolvedKid = kid || jwkThumbprint(b64url(key.edRaw));
  return {
    ...withHash,
    signature: {
      alg: PROFILE_HYBRID,
      canonicalization: "RFC8785-JCS",
      kid: resolvedKid,
      pq_kid: key.pqKid,
      sha256: signedSha256,
      sig,
      signed_at: utcNowIso(),
    },
  };
}

function normalizePublicKeysInput(publicKeyOrList, workspaceDir = null) {
  const raw = [];
  if (Array.isArray(publicKeyOrList)) raw.push(...publicKeyOrList);
  else if (publicKeyOrList) raw.push(publicKeyOrList);
  if (workspaceDir) raw.push(...resolveMemoryPublicKeys(workspaceDir));
  const out = [];
  const seen = new Set();
  for (const item of raw) {
    if (!item) continue;
    if (typeof item === "string") {
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    } else if (typeof item === "object") {
      if (item.edPub) {
        out.push(item);
      } else if (typeof item.text === "string" && !seen.has(item.text)) {
        seen.add(item.text);
        out.push(item.text);
      } else if (typeof item.pem === "string" && !seen.has(item.pem)) {
        seen.add(item.pem);
        out.push(item.pem);
      } else {
        out.push(item);
      }
    }
  }
  return out;
}

export function verifyCellMemoryPack(
  packDoc,
  publicKeyOrList = null,
  { requirePq = false, workspaceDir = null, checkAdapterFiles = false } = {},
) {
  const errors = [];
  const fail = (extra = {}) => ({
    ok: false,
    valid: false,
    signed: false,
    profile: null,
    profileLabel: "invalid",
    kid: null,
    pq_kid: null,
    pack_sha256: null,
    errors,
    reason: errors[0] || "verification failed",
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    ...extra,
  });

  if (!packDoc || typeof packDoc !== "object" || Array.isArray(packDoc)) {
    errors.push("Cell memory pack must be a JSON object");
    return fail();
  }
  if (packDoc.schema !== CELL_MEMORY_SCHEMA) {
    errors.push(`Expected schema '${CELL_MEMORY_SCHEMA}', got '${packDoc.schema}'`);
  }
  if (typeof packDoc.safety_notice !== "string" || !packDoc.safety_notice.includes("0 PL/SIL") || !packDoc.safety_notice.includes("ISO 13850")) {
    errors.push("safety_notice must explicitly state '0 PL/SIL' and 'ISO 13850'");
  }

  let computedPackSha = null;
  try {
    computedPackSha = computePackSha256(packDoc);
  } catch (err) {
    errors.push(`Cannot canonicalize pack body: ${err.message}`);
    return fail();
  }

  const declaredPackSha = normalizeSha256Hex(packDoc.pack_sha256);
  if (!declaredPackSha) {
    errors.push("pack_sha256 missing or not a valid 64-char SHA-256 hex digest");
  } else if (declaredPackSha !== computedPackSha) {
    errors.push(`pack_sha256 mismatch (expected ${computedPackSha}, got ${declaredPackSha})`);
  }

  const adapters = Array.isArray(packDoc.adapters) ? packDoc.adapters : [];
  for (const ad of adapters) {
    if (!ad || typeof ad !== "object") {
      errors.push("Malformed adapter entry in adapters[]");
      continue;
    }
    if (ad.safety_credit !== "0_PL_SIL") {
      errors.push(`Adapter '${ad.id || "unknown"}' must declare safety_credit === '0_PL_SIL'`);
    }
    const adSha = normalizeSha256Hex(ad.sha256);
    if (!adSha) {
      errors.push(`Adapter '${ad.id || "unknown"}' missing valid 64-hex sha256 digest`);
    } else if (checkAdapterFiles && workspaceDir && typeof ad.path_or_ref === "string" && ad.path_or_ref.trim()) {
      const ref = ad.path_or_ref.trim();
      if (!/^[a-z]+:\/\//i.test(ref)) {
        const candidate = path.isAbsolute(ref) ? ref : path.resolve(workspaceDir, ref);
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          const diskSha = sha256Hex(fs.readFileSync(candidate));
          if (diskSha !== adSha) {
            errors.push(`Adapter '${ad.id || "unknown"}' file sha256 mismatch on disk (${diskSha} !== ${adSha})`);
          }
        }
      }
    }
  }

  const sigSlot = packDoc.signature;
  const sigEntries = Array.isArray(sigSlot)
    ? sigSlot
    : sigSlot && typeof sigSlot === "object"
      ? [sigSlot]
      : [];
  if (sigEntries.length === 0) {
    errors.push("signature missing");
    return fail({ pack_sha256: computedPackSha });
  }

  const { signature: _ignored, ...unsignedWithHash } = packDoc;
  let signedCanonical;
  let signedSha256;
  try {
    signedCanonical = canonicalizeJcs(unsignedWithHash);
    signedSha256 = sha256Hex(signedCanonical);
  } catch (err) {
    errors.push(`Cannot canonicalize signed document: ${err.message}`);
    return fail({ pack_sha256: computedPackSha });
  }

  const keys = normalizePublicKeysInput(publicKeyOrList, workspaceDir);
  if (keys.length === 0) {
    errors.push("No cell public key available to verify cell memory pack");
    return fail({ pack_sha256: computedPackSha });
  }

  let verifiedProfile = PROFILE_HYBRID;
  let verifiedKid = null;
  let verifiedPqKid = null;
  const msgBytes = Buffer.from(signedCanonical, "utf8");

  for (const entry of sigEntries) {
    if (!entry || typeof entry !== "object" || typeof entry.sig !== "string" || !entry.sig.trim()) {
      errors.push("Malformed signature entry (missing sig)");
      continue;
    }
    if (entry.sha256 !== undefined && entry.sha256 !== null) {
      const declaredSignedSha = normalizeSha256Hex(String(entry.sha256));
      if (!declaredSignedSha || declaredSignedSha !== signedSha256) {
        errors.push("signature.sha256 does not match canonical signed bytes (tampering detected)");
        continue;
      }
    }
    let matched = null;
    let firstFail = null;
    for (const key of keys) {
      const r = verifySignature(msgBytes, entry.sig, key, {
        alg: typeof entry.alg === "string" ? entry.alg : null,
        requirePq,
        pqKid: typeof entry.pq_kid === "string" ? entry.pq_kid : null,
      });
      if (r.ok) {
        matched = r;
        break;
      }
      firstFail = firstFail || r;
    }
    if (!matched) {
      errors.push(firstFail ? firstFail.reason : "signature verification failed");
      continue;
    }
    if (matched.profile !== PROFILE_HYBRID) verifiedProfile = matched.profile;
    if (!verifiedKid && typeof entry.kid === "string") verifiedKid = entry.kid;
    if (!verifiedPqKid && typeof entry.pq_kid === "string") verifiedPqKid = entry.pq_kid;
  }

  if (errors.length > 0) {
    return fail({ pack_sha256: computedPackSha, kid: verifiedKid, pq_kid: verifiedPqKid });
  }

  return {
    ok: true,
    valid: true,
    signed: true,
    profile: verifiedProfile,
    profileLabel: describeProfile(verifiedProfile),
    kid: verifiedKid,
    pq_kid: verifiedPqKid,
    pack_sha256: computedPackSha,
    errors: [],
    reason: `ok (${describeProfile(verifiedProfile)})`,
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
  };
}

/* -------------------------------------------------------------------------- */
/*  Deterministic <1ms T1 Visual/Spatial Feature Extractor & Matcher          */
/* -------------------------------------------------------------------------- */

function fnv1a32(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i += 1) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function normalizeLabelTokens(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function normalizeSizeMm(raw) {
  if (!Array.isArray(raw) || raw.length !== 3) return null;
  const nums = raw.map(Number);
  if (!nums.every((n) => Number.isFinite(n) && n > 0)) return null;
  return nums.map((n) => Math.round(n * 10) / 10);
}

function normalizeXyzM(raw) {
  if (!Array.isArray(raw) || raw.length !== 3) return null;
  const nums = raw.map(Number);
  if (!nums.every(Number.isFinite)) return null;
  return nums.map(round4);
}

export function computeVisualSpatialEmbedding(input = {}) {
  const existing = input.visual_embedding || input.visualEmbedding;
  if (Array.isArray(existing) && existing.length === EMBEDDING_DIM && existing.every((n) => Number.isFinite(Number(n)))) {
    const vec = existing.map(Number);
    const norm = Math.hypot(...vec);
    if (norm > 1e-9) return vec.map((v) => round6(v / norm));
  }

  const v = new Float64Array(EMBEDDING_DIM);

  // Channels 0..15: deterministic token + character 3-gram projection (label, role, hazard tags, note)
  const labelTokens = normalizeLabelTokens(input.label || input.name || "");
  const roleTokens = normalizeLabelTokens(input.role || "object");
  const hazardTokens = (Array.isArray(input.hazard_tags || input.hazardTags) ? input.hazard_tags || input.hazardTags : [])
    .flatMap((t) => normalizeLabelTokens(t));
  const noteTokens = normalizeLabelTokens(input.note || "").slice(0, 8);

  const projectFeature = (feat, weight) => {
    const h = fnv1a32(feat);
    const idx = h & 15;
    const sign = (h & 16) ? 1 : -1;
    v[idx] += sign * weight;
  };

  for (const tok of labelTokens) {
    projectFeature(`lbl:${tok}`, 2.4);
    for (let i = 0; i <= tok.length - 3; i += 1) {
      projectFeature(`tri:${tok.slice(i, i + 3)}`, 0.9);
    }
  }
  for (const tok of roleTokens) projectFeature(`role:${tok}`, 1.1);
  for (const tok of hazardTokens) projectFeature(`haz:${tok}`, 1.5);
  for (const tok of noteTokens) projectFeature(`note:${tok}`, 0.35);

  // Channels 16..21: metric 3D geometry invariants (rotation-invariant horizontal footprint + height)
  const sizeMm = normalizeSizeMm(input.size_mm || input.sizeMm);
  if (sizeMm) {
    const sShort = Math.min(sizeMm[0], sizeMm[1]);
    const sLong = Math.max(sizeMm[0], sizeMm[1]);
    const sH = sizeMm[2];
    const cbrtVol = Math.cbrt(Math.max(1, sShort * sLong * sH));
    v[16] = clamp(sShort / 150, 0, 2) * 1.4;
    v[17] = clamp(sLong / 150, 0, 2) * 1.4;
    v[18] = clamp(sH / 150, 0, 2) * 1.2;
    v[19] = clamp(sShort / Math.max(1, sLong), 0, 1) * 0.9;
    v[20] = clamp(sH / Math.max(1, sLong), 0, 2) * 0.8;
    v[21] = clamp(cbrtVol / 150, 0, 2) * 1.2;
  }

  // Channels 22..25: gentle spatial anchor (weighted lightly so moved objects still match)
  const xyz = normalizeXyzM(input.xyz_m || input.xyzM);
  if (xyz) {
    v[22] = clamp(xyz[0] / 0.5, -1, 1) * 0.25;
    v[23] = clamp(xyz[1] / 0.5, -1, 1) * 0.25;
    v[24] = clamp(xyz[2] / 0.5, -1, 1) * 0.25;
    v[25] = clamp(Math.hypot(xyz[0], xyz[1]) / 0.5, 0, 1) * 0.2;
  }

  // Channels 26..31: optional raw image patch spectral fingerprint or servo load prior
  const patch = input.framePatchBytes || input.frame_patch_bytes;
  if (patch && (Buffer.isBuffer(patch) || patch instanceof Uint8Array) && patch.length > 0) {
    const stride = Math.max(1, Math.floor(patch.length / 64));
    for (let i = 0; i < patch.length; i += stride) {
      const bin = 26 + (Math.floor((patch[i] / 256) * 6) % 6);
      v[bin] += 0.15;
    }
  } else {
    const loadPct = Number(input.servoLoadPct ?? input.servo_load_pct ?? input.grasp_prior?.expected_load_pct ?? input.graspPrior?.expected_load_pct);
    if (Number.isFinite(loadPct)) v[26] = clamp(loadPct / 100, 0, 1) * 0.5;
    const roleStr = String(input.role || "object").toLowerCase();
    v[27] = roleStr === "object" ? 0.5 : 0;
    v[28] = roleStr === "target" ? 0.5 : 0;
    v[29] = roleStr === "keep-out" || roleStr === "keepout" ? 0.5 : 0;
    v[30] = roleStr === "hazard" || roleStr === "intrusion" ? 0.8 : 0;
    v[31] = 0.2;
  }

  let sumSq = 0;
  for (let i = 0; i < EMBEDDING_DIM; i += 1) sumSq += v[i] * v[i];
  const norm = Math.sqrt(sumSq) || 1;
  const out = new Array(EMBEDDING_DIM);
  for (let i = 0; i < EMBEDDING_DIM; i += 1) out[i] = round6(v[i] / norm);
  return out;
}

export function cosineSimilarity(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length === 0 || a.length !== b.length) return 0;
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i += 1) {
    const av = Number(a[i]) || 0;
    const bv = Number(b[i]) || 0;
    dot += av * bv;
    na += av * av;
    nb += bv * bv;
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom > 1e-12 ? clamp(dot / denom, -1, 1) : 0;
}

export function metricSizeSimilarity(sizeA, sizeB) {
  const a = normalizeSizeMm(sizeA);
  const b = normalizeSizeMm(sizeB);
  if (!a || !b) return null;
  const aSorted = [Math.min(a[0], a[1]), Math.max(a[0], a[1]), a[2]];
  const bSorted = [Math.min(b[0], b[1]), Math.max(b[0], b[1]), b[2]];
  let relErr = 0;
  for (let i = 0; i < 3; i += 1) {
    relErr += Math.abs(aSorted[i] - bSorted[i]) / Math.max(5, Math.max(aSorted[i], bSorted[i]));
  }
  relErr /= 3;
  return clamp(Math.exp(-relErr * 2.5), 0, 1);
}

export function servoLoadSimilarity(obsLoadPct, expectedLoadPct) {
  const obs = Number(obsLoadPct);
  const exp = Number(expectedLoadPct);
  if (!Number.isFinite(obs) || !Number.isFinite(exp)) return null;
  return clamp(Math.exp(-Math.abs(obs - exp) / 35), 0, 1);
}

function tokenJaccard(aText, bText) {
  const aSet = new Set(normalizeLabelTokens(aText));
  const bSet = new Set(normalizeLabelTokens(bText));
  if (aSet.size === 0 || bSet.size === 0) return 0;
  let inter = 0;
  for (const t of aSet) if (bSet.has(t)) inter += 1;
  return inter / (aSet.size + bSet.size - inter);
}

/* -------------------------------------------------------------------------- */
/*  Default Pack Structure & Cascade Telemetry                                */
/* -------------------------------------------------------------------------- */

export function defaultCascadePolicy() {
  return {
    t1_enabled: true,
    t1_confidence_threshold: 0.82,
    auto_ratchet: true,
    t2_local_vlm: {
      enabled: false,
      backend: "ollama",
      endpoint: DEFAULT_T2_ENDPOINTS.ollama,
      model: DEFAULT_T2_MODEL,
      adapter: null,
    },
    t3_escalation_enabled: true,
  };
}

export function defaultCascadeStats() {
  return {
    counts: { T0: 0, T1: 0, T2: 0, T3: 0 },
    avg_latency_ms: { T0: 0, T1: 0, T2: 0, T3: 0 },
    last_latency_ms: { T0: null, T1: null, T2: null, T3: null },
    last_tier: null,
    t1_lookups: 0,
    t1_hits: 0,
    t1_hit_rate_pct: 0,
  };
}

function normalizeTierKey(tier) {
  const raw = String(tier || "").trim().toUpperCase();
  if (raw === "T0" || raw === "T0_GATE" || raw === "T0_POLICY") return "T0";
  if (raw === "T1" || raw === "T1_MEMORY" || raw === "T1_MICRO_HEAD") return "T1";
  if (raw === "T2" || raw === "T2_LOCAL_VLM" || raw === "T2_VLM") return "T2";
  if (raw === "T3" || raw === "T3_FRONTIER" || raw === "T3_CLOUD") return "T3";
  return null;
}

function normalizeCascadeStats(raw) {
  const base = defaultCascadeStats();
  if (!raw || typeof raw !== "object") return base;
  const counts = { ...base.counts };
  const avg = { ...base.avg_latency_ms };
  const last = { ...base.last_latency_ms };
  for (const k of ["T0", "T1", "T2", "T3"]) {
    if (Number.isFinite(Number(raw.counts?.[k]))) counts[k] = Math.max(0, Math.round(Number(raw.counts[k])));
    if (Number.isFinite(Number(raw.avg_latency_ms?.[k]))) avg[k] = round3(Math.max(0, Number(raw.avg_latency_ms[k])));
    if (raw.last_latency_ms?.[k] !== null && raw.last_latency_ms?.[k] !== undefined && Number.isFinite(Number(raw.last_latency_ms[k]))) {
      last[k] = round3(Math.max(0, Number(raw.last_latency_ms[k])));
    }
  }
  const t1Lookups = Number.isFinite(Number(raw.t1_lookups)) ? Math.max(0, Math.round(Number(raw.t1_lookups))) : counts.T1;
  const t1Hits = Number.isFinite(Number(raw.t1_hits)) ? Math.max(0, Math.round(Number(raw.t1_hits))) : counts.T1;
  const t1HitRatePct = t1Lookups > 0 ? round3((t1Hits / t1Lookups) * 100) : 0;
  return {
    counts,
    avg_latency_ms: avg,
    last_latency_ms: last,
    last_tier: typeof raw.last_tier === "string" ? raw.last_tier : null,
    t1_lookups: t1Lookups,
    t1_hits: t1Hits,
    t1_hit_rate_pct: t1HitRatePct,
  };
}

export function readCascadeStats(workspaceDir, packDoc = null) {
  const diskStats = safeReadJson(getCascadeStatsPath(workspaceDir));
  const packStats = packDoc?.cascade_stats || null;
  if (!diskStats && !packStats) return defaultCascadeStats();
  if (!diskStats) return normalizeCascadeStats(packStats);
  if (!packStats) return normalizeCascadeStats(diskStats);
  const a = normalizeCascadeStats(diskStats);
  const b = normalizeCascadeStats(packStats);
  const sumA = a.counts.T0 + a.counts.T1 + a.counts.T2 + a.counts.T3 + a.t1_lookups;
  const sumB = b.counts.T0 + b.counts.T1 + b.counts.T2 + b.counts.T3 + b.t1_lookups;
  return sumA >= sumB ? a : b;
}

export function recordCascadeLatency(workspaceDir, { tier, latencyMs, hit = null } = {}) {
  const key = normalizeTierKey(tier);
  const ms = Number.isFinite(Number(latencyMs)) ? round3(Math.max(0, Number(latencyMs))) : 0;
  const stats = readCascadeStats(workspaceDir);
  if (key) {
    const prevCount = stats.counts[key] || 0;
    const prevAvg = stats.avg_latency_ms[key] || 0;
    const nextCount = prevCount + 1;
    stats.counts[key] = nextCount;
    stats.avg_latency_ms[key] = round3((prevAvg * prevCount + ms) / nextCount);
    stats.last_latency_ms[key] = ms;
    stats.last_tier =
      key === "T0" ? "T0_GATE" : key === "T1" ? "T1_MEMORY" : key === "T2" ? "T2_LOCAL_VLM" : "T3_FRONTIER";
  }
  if (typeof hit === "boolean") {
    stats.t1_lookups = (stats.t1_lookups || 0) + 1;
    if (hit) stats.t1_hits = (stats.t1_hits || 0) + 1;
    stats.t1_hit_rate_pct = stats.t1_lookups > 0 ? round3((stats.t1_hits / stats.t1_lookups) * 100) : 0;
  }
  try {
    writeJsonAtomic(getCascadeStatsPath(workspaceDir), stats, 0o644);
  } catch {
    // non-fatal on read-only workspace
  }
  return stats;
}

function formatCascadeTelemetry(stats) {
  const s = normalizeCascadeStats(stats);
  const lastTier = s.last_tier;
  const lastKey = normalizeTierKey(lastTier);
  return {
    tierCounts: {
      T0_GATE: s.counts.T0,
      T1_MEMORY: s.counts.T1,
      T2_LOCAL_VLM: s.counts.T2,
      T3_FRONTIER: s.counts.T3,
    },
    avgLatencyMs: {
      T0_GATE: s.avg_latency_ms.T0,
      T1_MEMORY: s.avg_latency_ms.T1,
      T2_LOCAL_VLM: s.avg_latency_ms.T2,
      T3_FRONTIER: s.avg_latency_ms.T3,
    },
    lastLatencyMs: {
      T0_GATE: s.last_latency_ms.T0,
      T1_MEMORY: s.last_latency_ms.T1,
      T2_LOCAL_VLM: s.last_latency_ms.T2,
      T3_FRONTIER: s.last_latency_ms.T3,
    },
    lastTierUsed: lastTier,
    lastTickLatencyMs: lastKey ? s.last_latency_ms[lastKey] : null,
    t1HitRatePct: s.t1_hit_rate_pct,
    totalLookups: s.t1_lookups,
    t1Hits: s.t1_hits,
    raw: s,
  };
}

function buildUnsignedPack({ packId = "default", cellId, presetId, robotMdSha256 = null, cascadePolicy = null, cascadeStats = null }) {
  return {
    schema: CELL_MEMORY_SCHEMA,
    pack_id: sanitizePackId(packId),
    cell_id: String(cellId || "cell-default"),
    preset_id: String(presetId || "so-arm101"),
    robot_md_sha256: robotMdSha256 || null,
    updated_at: utcNowIso(),
    safety_notice: CELL_MEMORY_SAFETY_NOTICE,
    embedding_spec: { ...EMBEDDING_SPEC },
    entries: [],
    adapters: [],
    cascade_policy: cascadePolicy ? normalizeCascadePolicy(cascadePolicy) : defaultCascadePolicy(),
    cascade_stats: cascadeStats ? normalizeCascadeStats(cascadeStats) : defaultCascadeStats(),
  };
}

function normalizeCascadePolicy(raw = {}) {
  const def = defaultCascadePolicy();
  const src = raw && typeof raw === "object" ? raw : {};
  const vlmRaw = src.t2_local_vlm && typeof src.t2_local_vlm === "object" ? src.t2_local_vlm : {};
  const backendCandidate = String(vlmRaw.backend || src.localVlmBackend || def.t2_local_vlm.backend).trim().toLowerCase();
  const backend = VALID_VLM_BACKENDS.includes(backendCandidate) ? backendCandidate : "ollama";
  const endpoint = validateLoopbackEndpoint(
    vlmRaw.endpoint || src.localVlmEndpoint || DEFAULT_T2_ENDPOINTS[backend],
    backend,
  );
  const model = String(vlmRaw.model || src.localVlmModel || DEFAULT_T2_MODEL).trim().slice(0, 120) || DEFAULT_T2_MODEL;
  const adapterRaw = vlmRaw.adapter !== undefined ? vlmRaw.adapter : src.localVlmAdapter;
  const adapter = adapterRaw && String(adapterRaw).trim() ? String(adapterRaw).trim().slice(0, 160) : null;
  const thrRaw = Number(src.t1_confidence_threshold ?? src.t1ConfidenceThreshold ?? def.t1_confidence_threshold);
  return {
    t1_enabled: src.t1_enabled !== undefined ? Boolean(src.t1_enabled) : src.t1Enabled !== undefined ? Boolean(src.t1Enabled) : def.t1_enabled,
    t1_confidence_threshold: Number.isFinite(thrRaw) ? round3(clamp(thrRaw, 0.3, 0.99)) : def.t1_confidence_threshold,
    auto_ratchet: src.auto_ratchet !== undefined ? Boolean(src.auto_ratchet) : src.autoRatchet !== undefined ? Boolean(src.autoRatchet) : def.auto_ratchet,
    t2_local_vlm: {
      enabled: vlmRaw.enabled !== undefined ? Boolean(vlmRaw.enabled) : src.useLocalVlm !== undefined ? Boolean(src.useLocalVlm) : def.t2_local_vlm.enabled,
      backend,
      endpoint,
      model,
      adapter,
    },
    t3_escalation_enabled:
      src.t3_escalation_enabled !== undefined
        ? Boolean(src.t3_escalation_enabled)
        : src.t3EscalationEnabled !== undefined
          ? Boolean(src.t3EscalationEnabled)
          : def.t3_escalation_enabled,
  };
}

/* -------------------------------------------------------------------------- */
/*  Core Public API: Init, Load, Save/Sign, Verify                            */
/* -------------------------------------------------------------------------- */

export function initCellMemory(workspaceDir, { packId = "default", cellId = null, presetId = null, force = false } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const activePath = getActiveMemoryPath(absDir);
  if (!force && fs.existsSync(activePath)) {
    const existing = loadCellMemory(absDir);
    if (existing) return existing;
  }
  fs.mkdirSync(getMemoryPacksDir(absDir), { recursive: true });
  fs.mkdirSync(getAdaptersDir(absDir), { recursive: true });
  const meta = readCellMetadata(absDir);
  const unsigned = buildUnsignedPack({
    packId,
    cellId: cellId || meta.cellId,
    presetId: presetId || meta.presetId,
    robotMdSha256: meta.robotMdSha256,
  });
  return saveAndSignCellMemory(absDir, unsigned, { savePackCopy: true });
}

export function loadCellMemory(workspaceDir, { packId = null, autoCreate = false } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const targetPath = packId ? getMemoryPackPath(absDir, packId) : getActiveMemoryPath(absDir);
  const doc = readPackCached(targetPath);
  if (doc) return doc;
  if (autoCreate) return initCellMemory(absDir, { packId: packId || "default" });
  return null;
}

export function saveAndSignCellMemory(workspaceDir, packDoc, { savePackCopy = true } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const signing = resolveMemorySigningKey(absDir, { ensureIfMissing: true });
  const mergedStats = readCascadeStats(absDir, packDoc);
  const meta = readCellMetadata(absDir);
  const toSign = {
    ...packDoc,
    schema: CELL_MEMORY_SCHEMA,
    pack_id: sanitizePackId(packDoc.pack_id || "default"),
    cell_id: packDoc.cell_id || meta.cellId,
    preset_id: packDoc.preset_id || meta.presetId,
    robot_md_sha256: packDoc.robot_md_sha256 ?? meta.robotMdSha256,
    safety_notice: CELL_MEMORY_SAFETY_NOTICE,
    embedding_spec: { ...EMBEDDING_SPEC, ...(packDoc.embedding_spec || {}) },
    entries: Array.isArray(packDoc.entries) ? packDoc.entries : [],
    adapters: Array.isArray(packDoc.adapters) ? packDoc.adapters : [],
    cascade_policy: normalizeCascadePolicy(packDoc.cascade_policy),
    cascade_stats: mergedStats,
  };
  const signed = signCellMemoryPack(toSign, signing.key);
  const activePath = getActiveMemoryPath(absDir);
  writeJsonAtomic(activePath, signed, 0o644);
  invalidatePackCache(activePath);
  if (savePackCopy) {
    const copyPath = getMemoryPackPath(absDir, signed.pack_id);
    writeJsonAtomic(copyPath, signed, 0o644);
    invalidatePackCache(copyPath);
  }
  return signed;
}

export function verifyCellMemory(workspaceDir, { packId = null, requirePq = false, checkAdapterFiles = true } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const targetPath = packId ? getMemoryPackPath(absDir, packId) : getActiveMemoryPath(absDir);
  if (!fs.existsSync(targetPath)) {
    return {
      ok: false,
      valid: false,
      signed: false,
      present: false,
      path: targetPath,
      profile: null,
      profileLabel: "missing",
      kid: null,
      pq_kid: null,
      pack_sha256: null,
      errors: [`Cell memory pack not found at ${targetPath}`],
      reason: "cell memory pack not initialized",
      safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    };
  }
  const doc = safeReadJson(targetPath);
  if (!doc) {
    return {
      ok: false,
      valid: false,
      signed: false,
      present: true,
      path: targetPath,
      profile: null,
      profileLabel: "corrupt",
      kid: null,
      pq_kid: null,
      pack_sha256: null,
      errors: ["Cell memory file is not valid JSON"],
      reason: "corrupt JSON",
      safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    };
  }
  const res = verifyCellMemoryPack(doc, null, { requirePq, workspaceDir: absDir, checkAdapterFiles });
  return { ...res, present: true, path: targetPath, pack_id: doc.pack_id || null };
}

/* -------------------------------------------------------------------------- */
/*  Entries: Remember, Forget, Recall (<5ms T1 Lookup)                        */
/* -------------------------------------------------------------------------- */

function normalizeGraspPrior(raw = null) {
  if (!raw || typeof raw !== "object") return null;
  const numOr = (v, fb) => (Number.isFinite(Number(v)) ? round4(Number(v)) : fb);
  return {
    dx_m: numOr(raw.dx_m ?? raw.dxM, 0),
    dy_m: numOr(raw.dy_m ?? raw.dyM, 0),
    dz_m: numOr(raw.dz_m ?? raw.dzM, 0),
    yaw_deg: numOr(raw.yaw_deg ?? raw.yawDeg, 0),
    gripper_pct: clamp(Number.isFinite(Number(raw.gripper_pct ?? raw.gripperPct)) ? Number(raw.gripper_pct ?? raw.gripperPct) : 45, 0, 100),
    expected_load_pct: Number.isFinite(Number(raw.expected_load_pct ?? raw.expectedLoadPct))
      ? round3(clamp(Number(raw.expected_load_pct ?? raw.expectedLoadPct), 0, 100))
      : null,
    success_count: Math.max(0, Math.round(Number(raw.success_count ?? raw.successCount ?? 0) || 0)),
    failure_count: Math.max(0, Math.round(Number(raw.failure_count ?? raw.failureCount ?? 0) || 0)),
  };
}

function tryAudit(workspaceDir, event, details) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  if (!fs.existsSync(path.join(absDir, "ROBOT.md")) && !fs.existsSync(path.join(absDir, ".robot-gate", "audit_log.jsonl"))) {
    return;
  }
  try {
    appendAuditEntry(absDir, event, details, "cell-memory");
  } catch {
    // non-fatal
  }
}

export function rememberEntry(workspaceDir, input = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const label = String(input.label || input.name || "").trim();
  if (!label) throw new Error("rememberEntry requires a non-empty 'label'");

  const pack = loadCellMemory(absDir, { autoCreate: true });
  const role = String(input.role || "object").trim().toLowerCase().slice(0, 32) || "object";
  const rawPolicy = String(input.policy || (role === "hazard" || role === "intrusion" ? "veto_hazard" : "allow"))
    .trim()
    .toLowerCase();
  const policy = VALID_POLICIES.includes(rawPolicy) ? rawPolicy : "escalate_l1";
  const hazardTags = Array.from(
    new Set(
      (Array.isArray(input.hazard_tags || input.hazardTags) ? input.hazard_tags || input.hazardTags : [])
        .map((t) => String(t || "").trim().toLowerCase())
        .filter(Boolean),
    ),
  ).slice(0, 24);
  const sizeMm = normalizeSizeMm(input.size_mm || input.sizeMm);
  const xyzM = normalizeXyzM(input.xyz_m || input.xyzM);
  const note = typeof input.note === "string" ? input.note.trim().slice(0, 240) : "";

  const entries = Array.isArray(pack.entries) ? pack.entries.map((e) => ({ ...e })) : [];
  const normLabel = label.toLowerCase().replace(/[^a-z0-9]+/g, "_");
  const explicitId = typeof (input.id || input.entryId) === "string" && (input.id || input.entryId).trim()
    ? String(input.id || input.entryId).trim().slice(0, 64)
    : null;
  const existingIdx = entries.findIndex((e) =>
    explicitId ? e.id === explicitId : String(e.label || "").toLowerCase().replace(/[^a-z0-9]+/g, "_") === normLabel && String(e.role || "object").toLowerCase() === role,
  );
  const prev = existingIdx >= 0 ? entries[existingIdx] : null;

  const mergedGraspPrior = normalizeGraspPrior(input.grasp_prior || input.graspPrior || prev?.grasp_prior || null);
  const embedding = computeVisualSpatialEmbedding({
    label,
    role,
    hazard_tags: hazardTags,
    size_mm: sizeMm || prev?.size_mm || null,
    xyz_m: xyzM || prev?.xyz_m || null,
    note,
    grasp_prior: mergedGraspPrior,
    visual_embedding: input.visual_embedding || input.visualEmbedding || null,
    framePatchBytes: input.framePatchBytes || null,
  });

  const entryId = explicitId || prev?.id || `mem-${normLabel.slice(0, 20) || "item"}-${sha256Hex(`${pack.pack_id}:${normLabel}:${role}`).slice(0, 8)}`;
  const confRaw = Number(input.confidence ?? input.provenance?.confidence ?? 0.92);
  const entry = {
    id: entryId,
    label: label.slice(0, 64),
    role,
    policy,
    hazard_tags: hazardTags,
    size_mm: sizeMm || prev?.size_mm || null,
    xyz_m: xyzM || prev?.xyz_m || null,
    visual_embedding: embedding,
    grasp_prior: mergedGraspPrior,
    note,
    hit_count: Number(prev?.hit_count || 0),
    provenance: {
      source_tier: String(input.source_tier || input.sourceTier || input.provenance?.source_tier || "operator").slice(0, 32),
      ratcheted_at: utcNowIso(),
      confidence: Number.isFinite(confRaw) ? round4(clamp(confRaw, 0, 1)) : 0.92,
      receipt_sha256: normalizeSha256Hex(input.receipt_sha256 || input.receiptSha256 || input.provenance?.receipt_sha256 || "") || null,
    },
  };

  if (existingIdx >= 0) entries[existingIdx] = entry;
  else entries.push(entry);

  const signed = saveAndSignCellMemory(absDir, { ...pack, entries }, { savePackCopy: true });
  tryAudit(absDir, "CELL_MEMORY_REMEMBER", {
    pack_id: signed.pack_id,
    pack_sha256: signed.pack_sha256,
    entry_id: entry.id,
    label: entry.label,
    policy: entry.policy,
    source_tier: entry.provenance.source_tier,
  });
  return { ok: true, updated: existingIdx >= 0, entry, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
}

export function forgetEntry(workspaceDir, idOrLabel) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const needle = String(idOrLabel || "").trim().toLowerCase();
  if (!needle) throw new Error("forgetEntry requires an entry id or label");
  const pack = loadCellMemory(absDir, { autoCreate: false });
  if (!pack) return { ok: false, removed: false, error: "Cell memory not initialized" };
  const before = Array.isArray(pack.entries) ? pack.entries : [];
  const next = before.filter((e) => String(e.id || "").toLowerCase() !== needle && String(e.label || "").toLowerCase() !== needle);
  if (next.length === before.length) {
    return { ok: false, removed: false, error: `No entry matching '${idOrLabel}'` };
  }
  const signed = saveAndSignCellMemory(absDir, { ...pack, entries: next }, { savePackCopy: true });
  tryAudit(absDir, "CELL_MEMORY_FORGET", { pack_id: signed.pack_id, pack_sha256: signed.pack_sha256, removed: idOrLabel });
  return { ok: true, removed: true, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
}

export function recallEntry(workspaceDir, query = {}, { threshold = null, recordStats = true } = {}) {
  const startNs = process.hrtime.bigint();
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: false });
  const elapsedMs = () => round3(Number(process.hrtime.bigint() - startNs) / 1e6);

  if (!pack || !Array.isArray(pack.entries) || pack.entries.length === 0) {
    const latencyMs = elapsedMs();
    if (recordStats && pack) recordCascadeLatency(absDir, { tier: "T1", latencyMs, hit: false });
    return {
      ok: true,
      hit: false,
      tierUsed: "T1_MISS",
      matchedEntry: null,
      bestCandidate: null,
      confidence: 0,
      threshold: Number(threshold ?? pack?.cascade_policy?.t1_confidence_threshold ?? 0.82),
      latencyMs,
      graspPrior: null,
      policy: null,
      hazardTags: [],
      packId: pack?.pack_id || null,
      packSha256: pack?.pack_sha256 || null,
      safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    };
  }

  const effectiveThreshold = Number.isFinite(Number(threshold))
    ? clamp(Number(threshold), 0.3, 0.99)
    : Number(pack.cascade_policy?.t1_confidence_threshold ?? 0.82);

  const qEmb = computeVisualSpatialEmbedding(query);
  const qSizeMm = normalizeSizeMm(query.size_mm || query.sizeMm);
  const qLoadPct = Number(query.servoLoadPct ?? query.servo_load_pct);
  const qLabel = String(query.label || query.name || "").trim();
  const qRole = query.role ? String(query.role).trim().toLowerCase() : null;

  let bestEntry = null;
  let bestScore = 0;

  for (const entry of pack.entries) {
    if (!entry || typeof entry !== "object") continue;
    const eEmb =
      Array.isArray(entry.visual_embedding) && entry.visual_embedding.length === EMBEDDING_DIM
        ? entry.visual_embedding
        : computeVisualSpatialEmbedding(entry);
    const visSim = Math.max(0, cosineSimilarity(qEmb, eEmb));
    const sizeSim = metricSizeSimilarity(qSizeMm, entry.size_mm);
    const loadSim = servoLoadSimilarity(qLoadPct, entry.grasp_prior?.expected_load_pct);
    const tokSim = qLabel ? tokenJaccard(qLabel, entry.label) : null;

    let wSum = 0.65;
    let total = visSim * 0.65;
    if (sizeSim !== null) {
      total += sizeSim * 0.25;
      wSum += 0.25;
    }
    if (loadSim !== null) {
      total += loadSim * 0.1;
      wSum += 0.1;
    }
    let score = total / wSum;

    // Role compatibility check & exact-label precision bonus
    if (qRole && entry.role && qRole !== String(entry.role).toLowerCase() && entry.policy !== "veto_hazard") {
      score *= 0.88;
    }
    if (tokSim !== null) {
      if (tokSim >= 0.999) score = Math.min(1, score + 0.08);
      else if (tokSim === 0 && !query.visual_embedding && !query.visualEmbedding && !query.framePatchBytes) {
        // Distinct semantic label with no visual embedding override should not false-match purely on size
        score *= 0.6;
      }
    }

    if (score > bestScore) {
      bestScore = score;
      bestEntry = entry;
    }
  }

  const hit = Boolean(bestEntry && bestScore >= effectiveThreshold);
  const latencyMs = elapsedMs();
  if (recordStats) {
    recordCascadeLatency(absDir, { tier: hit ? "T1" : null, latencyMs, hit });
  }

  return {
    ok: true,
    hit,
    tierUsed: hit ? "T1_MEMORY" : "T1_MISS",
    matchedEntry: hit ? bestEntry : null,
    bestCandidate: bestEntry
      ? { id: bestEntry.id, label: bestEntry.label, role: bestEntry.role, policy: bestEntry.policy, confidence: round4(bestScore) }
      : null,
    confidence: round4(bestScore),
    threshold: effectiveThreshold,
    latencyMs,
    graspPrior: hit ? bestEntry.grasp_prior || null : null,
    policy: hit ? bestEntry.policy : null,
    hazardTags: hit && Array.isArray(bestEntry.hazard_tags) ? bestEntry.hazard_tags : [],
    packId: pack.pack_id,
    packSha256: pack.pack_sha256 || null,
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
  };
}

/* -------------------------------------------------------------------------- */
/*  Swappable Memory Packs                                                    */
/* -------------------------------------------------------------------------- */

export function listMemoryPacks(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const active = loadCellMemory(absDir, { autoCreate: false });
  const activeId = active?.pack_id || null;
  const packsDir = getMemoryPacksDir(absDir);
  const byId = new Map();

  const inspectDoc = (doc, filePath, isActive) => {
    const ver = verifyCellMemoryPack(doc, null, { workspaceDir: absDir, checkAdapterFiles: false });
    return {
      pack_id: doc.pack_id || path.basename(filePath, ".graftmem.json"),
      path: path.relative(absDir, filePath),
      cell_id: doc.cell_id || null,
      preset_id: doc.preset_id || null,
      entryCount: Array.isArray(doc.entries) ? doc.entries.length : 0,
      adapterCount: Array.isArray(doc.adapters) ? doc.adapters.length : 0,
      activeAdapterId: (Array.isArray(doc.adapters) ? doc.adapters.find((a) => a && a.active)?.id : null) || null,
      pack_sha256: doc.pack_sha256 || null,
      signatureValid: ver.valid,
      signatureProfile: ver.profile,
      updated_at: doc.updated_at || null,
      active: isActive,
    };
  };

  if (fs.existsSync(packsDir)) {
    for (const fname of fs.readdirSync(packsDir).sort()) {
      if (!fname.endsWith(".graftmem.json")) continue;
      const full = path.join(packsDir, fname);
      const doc = safeReadJson(full);
      if (!doc) continue;
      const pid = doc.pack_id || fname.replace(/\.graftmem\.json$/, "");
      byId.set(pid, inspectDoc(doc, full, pid === activeId));
    }
  }
  if (active && !byId.has(active.pack_id)) {
    byId.set(active.pack_id, inspectDoc(active, getActiveMemoryPath(absDir), true));
  }

  return Array.from(byId.values()).sort((a, b) => (a.active === b.active ? a.pack_id.localeCompare(b.pack_id) : a.active ? -1 : 1));
}

export function swapMemoryPack(workspaceDir, targetPackId, { createIfMissing = false, cellId = null, presetId = null, requirePq = false } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const cleanId = sanitizePackId(targetPackId);
  fs.mkdirSync(getMemoryPacksDir(absDir), { recursive: true });

  // Archive currently active pack into packs/<active.pack_id>.graftmem.json before swapping
  const current = loadCellMemory(absDir, { autoCreate: false });
  if (current && current.pack_id && current.pack_id !== cleanId) {
    const archivePath = getMemoryPackPath(absDir, current.pack_id);
    writeJsonAtomic(archivePath, current, 0o644);
    invalidatePackCache(archivePath);
  }

  const targetPath = getMemoryPackPath(absDir, cleanId);
  let targetDoc;
  let created = false;
  if (fs.existsSync(targetPath)) {
    targetDoc = safeReadJson(targetPath);
    if (!targetDoc) {
      return { ok: false, error: `Pack '${cleanId}' at ${targetPath} is corrupt JSON`, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
    }
    const ver = verifyCellMemoryPack(targetDoc, null, { workspaceDir: absDir, requirePq, checkAdapterFiles: true });
    if (!ver.valid) {
      return {
        ok: false,
        error: `Refused to swap to pack '${cleanId}': signature/integrity check failed (${ver.reason})`,
        verification: ver,
        safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
      };
    }
    const activePath = getActiveMemoryPath(absDir);
    writeJsonAtomic(activePath, targetDoc, 0o644);
    invalidatePackCache(activePath);
  } else if (createIfMissing) {
    const meta = readCellMetadata(absDir);
    const unsigned = buildUnsignedPack({
      packId: cleanId,
      cellId: cellId || meta.cellId,
      presetId: presetId || meta.presetId,
      robotMdSha256: meta.robotMdSha256,
    });
    targetDoc = saveAndSignCellMemory(absDir, unsigned, { savePackCopy: true });
    created = true;
  } else {
    return {
      ok: false,
      error: `Memory pack '${cleanId}' not found in .robot-gate/memory/packs/ (pass createIfMissing=true to create a signed pack)`,
      safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    };
  }

  tryAudit(absDir, "CELL_MEMORY_PACK_SWAPPED", {
    from_pack_id: current?.pack_id || null,
    to_pack_id: targetDoc.pack_id,
    pack_sha256: targetDoc.pack_sha256,
    created,
  });

  return {
    ok: true,
    created,
    previousPackId: current?.pack_id || null,
    pack: targetDoc,
    packs: listMemoryPacks(absDir),
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
  };
}

/* -------------------------------------------------------------------------- */
/*  Adjustable Weights: LoRA / ONNX Micro-Head / Embedder / Micro-VLA         */
/* -------------------------------------------------------------------------- */

export function registerAdapter(workspaceDir, input = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const id = String(input.id || input.adapterId || "").trim();
  if (!id || !/^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,95}$/.test(id) || id.includes("..")) {
    throw new Error("registerAdapter requires a valid 'id' / 'adapterId'");
  }
  const kind = String(input.kind || "lora_vlm").trim().toLowerCase();
  if (!VALID_ADAPTER_KINDS.includes(kind)) {
    throw new Error(`Invalid adapter kind '${kind}' (expected one of ${VALID_ADAPTER_KINDS.join(", ")})`);
  }
  const defaultBackend = kind.startsWith("onnx_") ? "onnxruntime" : "ollama";
  const backend = String(input.backend || defaultBackend).trim().toLowerCase();
  if (!VALID_ADAPTER_BACKENDS.includes(backend)) {
    throw new Error(`Invalid adapter backend '${backend}' (expected one of ${VALID_ADAPTER_BACKENDS.join(", ")})`);
  }
  const pathOrRef = String(input.path_or_ref || input.pathOrRef || "").trim();
  if (!pathOrRef) throw new Error("registerAdapter requires 'path_or_ref' / 'pathOrRef'");

  let resolvedSha = normalizeSha256Hex(input.sha256 || "");
  let sizeMb = Number.isFinite(Number(input.size_mb ?? input.sizeMb)) ? round3(Math.max(0, Number(input.size_mb ?? input.sizeMb))) : null;

  if (!/^[a-z]+:\/\//i.test(pathOrRef)) {
    const candidate = path.isAbsolute(pathOrRef) ? pathOrRef : path.resolve(absDir, pathOrRef);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      const buf = fs.readFileSync(candidate);
      const diskSha = sha256Hex(buf);
      if (resolvedSha && resolvedSha !== diskSha) {
        throw new Error(`Adapter file sha256 mismatch for '${id}': provided ${resolvedSha} !== disk ${diskSha}`);
      }
      resolvedSha = diskSha;
      if (sizeMb === null) sizeMb = round3(buf.length / (1024 * 1024));
    }
  }
  if (!resolvedSha) {
    throw new Error(`Adapter '${id}' requires a 64-char SHA-256 digest (or an existing local file at path_or_ref to hash)`);
  }

  const pack = loadCellMemory(absDir, { autoCreate: true });
  const adapters = Array.isArray(pack.adapters) ? pack.adapters.map((a) => ({ ...a })) : [];
  const wantActive = Boolean(input.active);
  if (wantActive) {
    for (const a of adapters) {
      if (a.kind === kind) a.active = false;
    }
  }

  const evalMetrics =
    input.eval_metrics && typeof input.eval_metrics === "object"
      ? input.eval_metrics
      : input.evalMetrics && typeof input.evalMetrics === "object"
        ? input.evalMetrics
        : {};

  const record = {
    id,
    kind,
    base_model: String(input.base_model || input.baseModel || DEFAULT_T2_MODEL).trim().slice(0, 120),
    backend,
    path_or_ref: pathOrRef.slice(0, 260),
    sha256: resolvedSha,
    size_mb: sizeMb ?? 0,
    eval_metrics: evalMetrics,
    active: wantActive,
    registered_at: utcNowIso(),
    safety_credit: "0_PL_SIL",
  };

  const idx = adapters.findIndex((a) => a.id === id);
  if (idx >= 0) adapters[idx] = record;
  else adapters.push(record);

  const cascadePolicy = normalizeCascadePolicy(pack.cascade_policy);
  if (wantActive && kind === "lora_vlm") {
    cascadePolicy.t2_local_vlm.adapter = record.id;
    if (VALID_VLM_BACKENDS.includes(record.backend)) {
      cascadePolicy.t2_local_vlm.backend = record.backend;
    }
  }

  const signed = saveAndSignCellMemory(absDir, { ...pack, adapters, cascade_policy: cascadePolicy }, { savePackCopy: true });
  tryAudit(absDir, "CELL_MEMORY_ADAPTER_REGISTERED", {
    pack_id: signed.pack_id,
    adapter_id: record.id,
    kind: record.kind,
    backend: record.backend,
    sha256: record.sha256,
    active: record.active,
  });

  return { ok: true, adapter: record, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
}

export function activateAdapter(workspaceDir, adapterId, { active = true } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: false });
  if (!pack) {
    return { ok: false, error: "Cell memory not initialized", safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
  }
  const adapters = Array.isArray(pack.adapters) ? pack.adapters.map((a) => ({ ...a })) : [];
  const cascadePolicy = normalizeCascadePolicy(pack.cascade_policy);

  if (!adapterId && active === false) {
    for (const a of adapters) a.active = false;
    cascadePolicy.t2_local_vlm.adapter = null;
    const signed = saveAndSignCellMemory(absDir, { ...pack, adapters, cascade_policy: cascadePolicy }, { savePackCopy: true });
    return { ok: true, adapter: null, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
  }

  const target = adapters.find((a) => a.id === String(adapterId || "").trim());
  if (!target) {
    return { ok: false, error: `Adapter '${adapterId}' not registered in pack '${pack.pack_id}'`, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
  }

  // Fail closed if local adapter file was tampered after registration
  if (active && typeof target.path_or_ref === "string" && !/^[a-z]+:\/\//i.test(target.path_or_ref)) {
    const candidate = path.isAbsolute(target.path_or_ref) ? target.path_or_ref : path.resolve(absDir, target.path_or_ref);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      const diskSha = sha256Hex(fs.readFileSync(candidate));
      if (diskSha !== normalizeSha256Hex(target.sha256)) {
        return {
          ok: false,
          error: `Refused to activate adapter '${target.id}': on-disk SHA-256 mismatch (${diskSha} !== ${target.sha256})`,
          safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
        };
      }
    }
  }

  if (active) {
    for (const a of adapters) {
      if (a.kind === target.kind) a.active = a.id === target.id;
    }
    if (target.kind === "lora_vlm") {
      cascadePolicy.t2_local_vlm.adapter = target.id;
      if (VALID_VLM_BACKENDS.includes(target.backend)) {
        cascadePolicy.t2_local_vlm.backend = target.backend;
        if (!cascadePolicy.t2_local_vlm.endpoint) {
          cascadePolicy.t2_local_vlm.endpoint = DEFAULT_T2_ENDPOINTS[target.backend];
        }
      }
    }
  } else {
    target.active = false;
    if (target.kind === "lora_vlm" && cascadePolicy.t2_local_vlm.adapter === target.id) {
      cascadePolicy.t2_local_vlm.adapter = null;
    }
  }

  const signed = saveAndSignCellMemory(absDir, { ...pack, adapters, cascade_policy: cascadePolicy }, { savePackCopy: true });
  tryAudit(absDir, active ? "CELL_MEMORY_ADAPTER_ACTIVATED" : "CELL_MEMORY_ADAPTER_DEACTIVATED", {
    pack_id: signed.pack_id,
    adapter_id: target.id,
    sha256: target.sha256,
    active,
  });

  return { ok: true, adapter: target, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
}

export function setCascadePolicy(workspaceDir, patch = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: true });
  const cur = normalizeCascadePolicy(pack.cascade_policy);
  const nextVlm = { ...cur.t2_local_vlm };

  const srcVlm = patch.t2_local_vlm || patch.t2LocalVlm || {};
  if (patch.useLocalVlm !== undefined) nextVlm.enabled = Boolean(patch.useLocalVlm);
  if (srcVlm.enabled !== undefined) nextVlm.enabled = Boolean(srcVlm.enabled);

  const rawBackend = srcVlm.backend ?? patch.localVlmBackend ?? patch.backend;
  if (typeof rawBackend === "string" && rawBackend.trim()) {
    const b = rawBackend.trim().toLowerCase();
    if (!VALID_VLM_BACKENDS.includes(b)) {
      throw new Error(`Invalid localVlmBackend '${rawBackend}' (expected ollama, vllm, or llama_cpp)`);
    }
    const prevBackend = nextVlm.backend;
    nextVlm.backend = b;
    if (!srcVlm.endpoint && !patch.localVlmEndpoint && nextVlm.endpoint === DEFAULT_T2_ENDPOINTS[prevBackend]) {
      nextVlm.endpoint = DEFAULT_T2_ENDPOINTS[b];
    }
  }
  const rawEndpoint = srcVlm.endpoint ?? patch.localVlmEndpoint;
  if (typeof rawEndpoint === "string" && rawEndpoint.trim()) {
    nextVlm.endpoint = validateLoopbackEndpoint(rawEndpoint, nextVlm.backend);
  }
  const rawModel = srcVlm.model ?? patch.localVlmModel;
  if (typeof rawModel === "string" && rawModel.trim()) {
    nextVlm.model = rawModel.trim().slice(0, 120);
  }
  const rawAdapter = srcVlm.adapter !== undefined ? srcVlm.adapter : patch.localVlmAdapter;
  if (rawAdapter !== undefined) {
    nextVlm.adapter = rawAdapter && String(rawAdapter).trim() ? String(rawAdapter).trim().slice(0, 160) : null;
  }

  const nextPolicy = normalizeCascadePolicy({
    ...cur,
    ...(patch.t1Enabled !== undefined ? { t1_enabled: Boolean(patch.t1Enabled) } : {}),
    ...(patch.t1_enabled !== undefined ? { t1_enabled: Boolean(patch.t1_enabled) } : {}),
    ...(patch.t1ConfidenceThreshold !== undefined ? { t1_confidence_threshold: Number(patch.t1ConfidenceThreshold) } : {}),
    ...(patch.t1_confidence_threshold !== undefined ? { t1_confidence_threshold: Number(patch.t1_confidence_threshold) } : {}),
    ...(patch.autoRatchet !== undefined ? { auto_ratchet: Boolean(patch.autoRatchet) } : {}),
    ...(patch.auto_ratchet !== undefined ? { auto_ratchet: Boolean(patch.auto_ratchet) } : {}),
    ...(patch.t3EscalationEnabled !== undefined ? { t3_escalation_enabled: Boolean(patch.t3EscalationEnabled) } : {}),
    ...(patch.t3_escalation_enabled !== undefined ? { t3_escalation_enabled: Boolean(patch.t3_escalation_enabled) } : {}),
    t2_local_vlm: nextVlm,
  });

  const signed = saveAndSignCellMemory(absDir, { ...pack, cascade_policy: nextPolicy }, { savePackCopy: true });
  tryAudit(absDir, "CELL_MEMORY_CASCADE_UPDATED", {
    pack_id: signed.pack_id,
    t1_enabled: nextPolicy.t1_enabled,
    t1_confidence_threshold: nextPolicy.t1_confidence_threshold,
    t2_backend: nextPolicy.t2_local_vlm.backend,
    t2_enabled: nextPolicy.t2_local_vlm.enabled,
    t2_model: nextPolicy.t2_local_vlm.model,
    t2_adapter: nextPolicy.t2_local_vlm.adapter,
  });

  return { ok: true, cascadePolicy: nextPolicy, pack: signed, safetyNotice: CELL_MEMORY_SAFETY_NOTICE };
}

/* -------------------------------------------------------------------------- */
/*  Training Dataset Export for Colab Consolidation                           */
/* -------------------------------------------------------------------------- */

export function buildColabConsolidateCommand(relExportPath = ".robot-gate/memory/exports/training_export.jsonl", gpu = "L4") {
  return `bash trainer/colab_consolidate.sh --gpu ${gpu} --mode all --dataset ${relExportPath}`;
}

export function exportTrainingJsonl(workspaceDir, { outPath = null, format = "all" } = {}) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: true });
  const rawFmt = String(format || "all").toLowerCase();
  const fmt = ["vlm_sft", "micro_head", "all"].includes(rawFmt) ? rawFmt : "all";

  const resolvedOut = outPath
    ? path.isAbsolute(outPath)
      ? outPath
      : path.resolve(absDir, outPath)
    : path.join(getExportsDir(absDir), "training_export.jsonl");

  const lines = [];
  const entries = Array.isArray(pack.entries) ? pack.entries : [];

  for (const e of entries) {
    if (fmt === "vlm_sft" || fmt === "all") {
      lines.push(
        JSON.stringify({
          record_type: "vlm_sft",
          schema: "graft.training_sample/0.1",
          pack_id: pack.pack_id,
          pack_sha256: pack.pack_sha256,
          cell_id: pack.cell_id,
          preset_id: pack.preset_id,
          entry_id: e.id,
          prompt: `Classify tabletop item '${e.label}' (role=${e.role}, size_mm=${JSON.stringify(e.size_mm)}) under Graft Robotics standing-order policy. Reply strict JSON.`,
          response: {
            allow: e.policy === "allow",
            policy: e.policy,
            label: e.label,
            role: e.role,
            hazard_tags: e.hazard_tags || [],
            size_mm: e.size_mm || null,
            reason: e.note || `Ratcheted from ${e.provenance?.source_tier || "cell_memory"}`,
          },
          provenance: e.provenance || null,
          safety_credit: "0_PL_SIL",
        }),
      );
    }
    if (fmt === "micro_head" || fmt === "all") {
      lines.push(
        JSON.stringify({
          record_type: "micro_head",
          schema: "graft.training_sample/0.1",
          pack_id: pack.pack_id,
          cell_id: pack.cell_id,
          preset_id: pack.preset_id,
          entry_id: e.id,
          label: e.label,
          policy: e.policy,
          features: {
            visual_embedding: e.visual_embedding || computeVisualSpatialEmbedding(e),
            size_mm: e.size_mm || [0, 0, 0],
            xyz_m: e.xyz_m || [0, 0, 0],
            expected_load_pct: e.grasp_prior?.expected_load_pct ?? null,
          },
          targets: {
            grasp_ok: e.policy === "allow" ? 1 : 0,
            hazard_veto: e.policy === "veto_hazard" ? 1 : 0,
            grasp_prior: e.grasp_prior || null,
          },
          safety_credit: "0_PL_SIL",
        }),
      );
    }
  }

  // Also include recent verified scene marks as candidate VLM supervision samples
  const marksDoc = safeReadJson(path.join(absDir, ".robot-gate", "scene_marks.json"));
  const marks = Array.isArray(marksDoc?.marks) ? marksDoc.marks : [];
  for (const mk of marks) {
    if (!mk || !mk.label) continue;
    if (fmt === "vlm_sft" || fmt === "all") {
      lines.push(
        JSON.stringify({
          record_type: "scene_mark_sft",
          schema: "graft.training_sample/0.1",
          pack_id: pack.pack_id,
          cell_id: pack.cell_id,
          preset_id: pack.preset_id,
          mark_id: mk.id || null,
          label: mk.label,
          role: mk.role || "object",
          bbox_norm: { x: mk.x, y: mk.y, w: mk.w ?? 0, h: mk.h ?? 0 },
          depth: mk.depth || null,
          safety_credit: "0_PL_SIL",
        }),
      );
    }
  }

  const payload = lines.length > 0 ? `${lines.join("\n")}\n` : "";
  writeAtomic(resolvedOut, payload, 0o644);
  const digest = sha256Hex(payload);
  const relPath = path.relative(absDir, resolvedOut) || resolvedOut;
  const colabCommand = buildColabConsolidateCommand(relPath);

  tryAudit(absDir, "CELL_MEMORY_DATASET_EXPORTED", {
    pack_id: pack.pack_id,
    out_path: relPath,
    record_count: lines.length,
    sha256: digest,
    format: fmt,
  });

  return {
    ok: true,
    outPath: resolvedOut,
    relativePath: relPath,
    recordCount: lines.length,
    sha256: digest,
    format: fmt,
    colabCommand,
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
  };
}

/* -------------------------------------------------------------------------- */
/*  Compact Status Summary & Full Workbench Memory State                      */
/* -------------------------------------------------------------------------- */

export function getCellMemorySummary(workspaceDir) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: false });
  const stats = readCascadeStats(absDir, pack);
  const telemetry = formatCascadeTelemetry(stats);
  if (!pack) {
    return {
      initialized: false,
      activePackId: null,
      activePackSha256: null,
      entryCount: 0,
      adapterCount: 0,
      signatureValid: false,
      signatureProfile: null,
      activeAdapterId: null,
      activeAdapterSha256: null,
      t1HitRatePct: telemetry.t1HitRatePct,
      lastTierUsed: telemetry.lastTierUsed,
      lastLatencyMs: telemetry.lastTickLatencyMs,
    };
  }
  const ver = verifyCellMemoryPack(pack, null, { workspaceDir: absDir, checkAdapterFiles: false });
  const activeAdapter = (Array.isArray(pack.adapters) ? pack.adapters : []).find((a) => a && a.active) || null;
  return {
    initialized: true,
    activePackId: pack.pack_id || "default",
    activePackSha256: pack.pack_sha256 || null,
    entryCount: Array.isArray(pack.entries) ? pack.entries.length : 0,
    adapterCount: Array.isArray(pack.adapters) ? pack.adapters.length : 0,
    signatureValid: ver.valid,
    signatureProfile: ver.profile,
    activeAdapterId: activeAdapter?.id || null,
    activeAdapterSha256: activeAdapter?.sha256 || null,
    t1HitRatePct: telemetry.t1HitRatePct,
    lastTierUsed: telemetry.lastTierUsed,
    lastLatencyMs: telemetry.lastTickLatencyMs,
  };
}

function buildCascadePolicyView(policy) {
  const p = normalizeCascadePolicy(policy);
  return {
    ...p,
    t1Enabled: p.t1_enabled,
    t1ConfidenceThreshold: p.t1_confidence_threshold,
    autoRatchet: p.auto_ratchet,
    useLocalVlm: p.t2_local_vlm.enabled,
    localVlmBackend: p.t2_local_vlm.backend,
    localVlmEndpoint: p.t2_local_vlm.endpoint,
    localVlmModel: p.t2_local_vlm.model,
    localVlmAdapter: p.t2_local_vlm.adapter,
    t3EscalationEnabled: p.t3_escalation_enabled,
  };
}

export function getWorkbenchMemoryState(
  workspaceDir,
  { includeEntries = true, includePacks = true, includeAdapters = true, verify = true } = {},
) {
  const absDir = path.resolve(workspaceDir || process.cwd());
  const pack = loadCellMemory(absDir, { autoCreate: false });
  const stats = readCascadeStats(absDir, pack);
  const telemetry = formatCascadeTelemetry(stats);
  const packs = includePacks ? listMemoryPacks(absDir) : [];
  const colabCommand = buildColabConsolidateCommand();

  if (!pack) {
    const policy = buildCascadePolicyView(defaultCascadePolicy());
    return {
      ok: true,
      schema: CELL_MEMORY_SCHEMA,
      workspaceDir: absDir,
      safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
      monotonicInvariant: MONOTONIC_INVARIANT,
      memoryPath: path.relative(absDir, getActiveMemoryPath(absDir)),
      initialized: false,
      activePack: null,
      signature: {
        signed: false,
        valid: false,
        profile: null,
        profileLabel: "uninitialized",
        kid: null,
        pq_kid: null,
        reason: "Cell memory not yet initialized (strictly opt-in)",
      },
      entries: [],
      adapters: [],
      activeAdapter: null,
      packs,
      cascadePolicy: policy,
      cascadeStats: telemetry,
      colabCommand,
      summary: getCellMemorySummary(absDir),
    };
  }

  const ver = verify
    ? verifyCellMemoryPack(pack, null, { workspaceDir: absDir, checkAdapterFiles: true })
    : { valid: Boolean(pack.signature), signed: Boolean(pack.signature), profile: pack.signature?.alg || null, profileLabel: describeProfile(pack.signature?.alg), kid: pack.signature?.kid || null, pq_kid: pack.signature?.pq_kid || null, reason: "verification skipped" };

  const adapters = Array.isArray(pack.adapters) ? pack.adapters : [];
  const activeAdapter = adapters.find((a) => a && a.active) || null;
  const entries = Array.isArray(pack.entries) ? pack.entries : [];
  const policy = buildCascadePolicyView(pack.cascade_policy);

  return {
    ok: true,
    schema: CELL_MEMORY_SCHEMA,
    workspaceDir: absDir,
    safetyNotice: CELL_MEMORY_SAFETY_NOTICE,
    monotonicInvariant: MONOTONIC_INVARIANT,
    memoryPath: path.relative(absDir, getActiveMemoryPath(absDir)),
    initialized: true,
    activePack: {
      pack_id: pack.pack_id,
      cell_id: pack.cell_id,
      preset_id: pack.preset_id,
      robot_md_sha256: pack.robot_md_sha256 || null,
      pack_sha256: pack.pack_sha256 || null,
      entryCount: entries.length,
      adapterCount: adapters.length,
      updated_at: pack.updated_at || null,
    },
    signature: {
      signed: ver.signed,
      valid: ver.valid,
      profile: ver.profile,
      profileLabel: ver.profileLabel,
      kid: ver.kid,
      pq_kid: ver.pq_kid,
      reason: ver.reason,
      errors: ver.errors || [],
    },
    entries: includeEntries
      ? entries.map((e) => ({
          id: e.id,
          label: e.label,
          role: e.role,
          policy: e.policy,
          hazard_tags: e.hazard_tags || [],
          size_mm: e.size_mm || null,
          xyz_m: e.xyz_m || null,
          grasp_prior: e.grasp_prior || null,
          note: e.note || "",
          hit_count: e.hit_count || 0,
          provenance: e.provenance || null,
        }))
      : [],
    adapters: includeAdapters ? adapters : [],
    activeAdapter,
    packs,
    cascadePolicy: policy,
    cascadeStats: telemetry,
    colabCommand,
    summary: {
      initialized: true,
      activePackId: pack.pack_id,
      activePackSha256: pack.pack_sha256 || null,
      entryCount: entries.length,
      adapterCount: adapters.length,
      signatureValid: ver.valid,
      signatureProfile: ver.profile,
      activeAdapterId: activeAdapter?.id || null,
      activeAdapterSha256: activeAdapter?.sha256 || null,
      t1HitRatePct: telemetry.t1HitRatePct,
      lastTierUsed: telemetry.lastTierUsed,
      lastLatencyMs: telemetry.lastTickLatencyMs,
    },
  };
}
