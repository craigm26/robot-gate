/**
 * Hybrid signing for the Graft Robotics plugin: profile `pqc-hybrid-v1`
 * (Ed25519 + ML-DSA-65), the same profile and formats as robot-gate's Python
 * `robot_gate/pqsig.py` and graft-verify (Rust).
 *
 * - Value: `pqc-hybrid-v1.<ed25519 b64url nopad>.<ml-dsa-65 b64url nopad>`, both halves
 *   over the SAME bytes; ML-DSA-65 is FIPS 204 pure mode with an empty context.
 * - Key file JSON (private, mode 0600):
 *   {"kind":"robot-gate-signing-key","profile":"pqc-hybrid-v1","pq_kid",
 *    "ed25519":{"pub","sec"},"ml_dsa":{"pub","seed"},"created_at"} (standard base64).
 *   The public file drops `sec` and `seed`. Legacy Ed25519 PEM keys still load
 *   (classical only); they verify old records but cannot sign new ones.
 * - Verification (no downgrade): a hybrid value needs both halves to verify; an
 *   Ed25519-only value verifies as profile "ed25519" ("classical signature only");
 *   `requirePq` rejects it; and if the signer's key has an ML-DSA-65 half, an
 *   Ed25519-only value from it is rejected.
 *
 * A valid signature shows a record is intact and signed by the key given. It is a
 * software check with 0 PL/SIL credit.
 */

import crypto from "node:crypto";
import { ml_dsa65 } from "./vendor/noble-ml-dsa65.mjs";

export const PROFILE_HYBRID = "pqc-hybrid-v1";
export const PROFILE_ED25519 = "ed25519";
export const HYBRID_PREFIX = `${PROFILE_HYBRID}.`;
export const KEY_KIND_PRIVATE = "robot-gate-signing-key";
export const KEY_KIND_PUBLIC = "robot-gate-public-key";
export const HYBRID_NOTE = "signed with ML-DSA-65 (FIPS 204) and Ed25519; both verified";
export const CLASSICAL_NOTE = "classical signature only (Ed25519); no ML-DSA-65 half";

const LEGACY_ALGS = new Set(["ed25519", "Ed25519", "EdDSA"]);
const ED_SIG_BYTES = 64;
const ML_SIG_BYTES = 3309;
const ML_PUB_BYTES = 1952;
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_ED25519_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

export function decodeB64Any(text) {
  const raw = String(text ?? "").trim();
  if (!raw) throw new Error("empty base64");
  if (!/^[A-Za-z0-9+/=_-]+$/.test(raw)) throw new Error("malformed base64");
  return raw.includes("-") || raw.includes("_") ? Buffer.from(raw, "base64url") : Buffer.from(raw, "base64");
}

export function pqKidFromPub(mlPub) {
  return crypto.createHash("sha256").update(Buffer.from(mlPub)).digest("hex").slice(0, 8);
}

export function isHybridValue(value) {
  return typeof value === "string" && value.startsWith(HYBRID_PREFIX);
}

export function encodeHybrid(edSig, mlSig) {
  return `${HYBRID_PREFIX}${b64url(edSig)}.${b64url(mlSig)}`;
}

export function splitHybrid(value) {
  const parts = String(value ?? "").trim().split(".");
  if (parts.length !== 3 || parts[0] !== PROFILE_HYBRID) {
    throw new Error("not a pqc-hybrid-v1 signature (expected pqc-hybrid-v1.<ed25519>.<ml_dsa>)");
  }
  if (!parts[1] || !parts[2]) throw new Error("pqc-hybrid-v1 signature is missing a half; both halves are required");
  const ed = decodeB64Any(parts[1]);
  const ml = decodeB64Any(parts[2]);
  if (ed.length !== ED_SIG_BYTES) throw new Error(`Ed25519 half is ${ed.length} bytes, expected ${ED_SIG_BYTES}`);
  if (ml.length !== ML_SIG_BYTES) throw new Error(`ML-DSA-65 half is ${ml.length} bytes, expected ${ML_SIG_BYTES}`);
  return { ed, ml };
}

function edPrivFromRaw(seed32) {
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed32]), format: "der", type: "pkcs8" });
}

function edPubFromRaw(raw32) {
  return crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, raw32]), format: "der", type: "spki" });
}

function edRawPub(keyObj) {
  return Buffer.from(keyObj.export({ format: "jwk" }).x, "base64url");
}

function toBuf(payload) {
  if (Buffer.isBuffer(payload)) return payload;
  if (payload instanceof Uint8Array) return Buffer.from(payload);
  return Buffer.from(String(payload), "utf8");
}

function parseMaybeJson(src) {
  if (src && typeof src === "object" && !Buffer.isBuffer(src)) return src;
  const text = Buffer.isBuffer(src) ? src.toString("utf8") : String(src ?? "");
  if (text.trimStart().startsWith("{")) return JSON.parse(text);
  return text;
}

function mlPubFromDoc(doc) {
  const ml = doc.ml_dsa;
  if (!ml || typeof ml !== "object" || !ml.pub) return null;
  const pub = decodeB64Any(ml.pub);
  if (pub.length !== ML_PUB_BYTES) throw new Error(`ml_dsa.pub is ${pub.length} bytes, expected ${ML_PUB_BYTES} (ML-DSA-65)`);
  if (doc.pq_kid && String(doc.pq_kid) !== pqKidFromPub(pub)) {
    throw new Error(`pq_kid ${doc.pq_kid} does not match the ML-DSA-65 public key (${pqKidFromPub(pub)})`);
  }
  return pub;
}

/**
 * Load a signing key from key-file JSON text/object or a legacy Ed25519 PEM.
 * Returns { edPriv, edPub, edRaw, mlSecret, mlPub, pqKid, isHybrid, publicPem }.
 */
export function loadSigningKey(src) {
  const parsed = parseMaybeJson(src);
  let edPriv;
  let mlSecret = null;
  let mlPub = null;
  if (typeof parsed === "string") {
    edPriv = crypto.createPrivateKey(parsed);
    if (edPriv.asymmetricKeyType !== "ed25519") throw new Error("private key must be Ed25519 (or a pqc-hybrid-v1 JSON key file)");
  } else {
    const ed = parsed.ed25519;
    if (!ed || !ed.sec) throw new Error("key file has no ed25519.sec; this is a public key file, not a signing key");
    let sec = decodeB64Any(ed.sec);
    if (sec.length === 64) sec = sec.subarray(0, 32);
    edPriv = edPrivFromRaw(sec);
    if (ed.pub && !decodeB64Any(ed.pub).equals(edRawPub(crypto.createPublicKey(edPriv)))) {
      throw new Error("ed25519.pub does not match ed25519.sec");
    }
    const declaredPub = mlPubFromDoc(parsed);
    if (parsed.ml_dsa && parsed.ml_dsa.seed) {
      const seed = decodeB64Any(parsed.ml_dsa.seed);
      if (seed.length !== 32) throw new Error("ml_dsa.seed must be the 32-byte FIPS 204 seed");
      const kp = ml_dsa65.keygen(new Uint8Array(seed));
      mlSecret = kp.secretKey;
      mlPub = Buffer.from(kp.publicKey);
      if (declaredPub && !declaredPub.equals(mlPub)) throw new Error("ml_dsa.pub does not match ml_dsa.seed");
    } else if (parsed.ml_dsa && parsed.ml_dsa.sec) {
      const sec4032 = decodeB64Any(parsed.ml_dsa.sec);
      if (sec4032.length !== 4032 || !declaredPub) throw new Error("ml_dsa.sec must be a 4032-byte ML-DSA-65 secret key with ml_dsa.pub");
      mlSecret = new Uint8Array(sec4032);
      mlPub = declaredPub;
    }
  }
  const edPub = crypto.createPublicKey(edPriv);
  const edRaw = edRawPub(edPub);
  return {
    edPriv,
    edPub,
    edRaw,
    mlSecret,
    mlPub,
    pqKid: mlPub ? pqKidFromPub(mlPub) : null,
    isHybrid: Boolean(mlSecret && mlPub),
    publicPem: edPub.export({ type: "spki", format: "pem" }).toString(),
  };
}

/**
 * Load a public key: key-file JSON (public or private), Ed25519 PEM (public or private),
 * or an Ed25519 OKP JWK optionally carrying `pqc_public_key`.
 * Returns { edPub, edRaw, mlPub, pqKid, isHybrid, publicPem }.
 */
export function loadPublicKey(src) {
  const parsed = parseMaybeJson(src);
  let edPub;
  let mlPub = null;
  if (typeof parsed === "string") {
    edPub = crypto.createPublicKey(parsed);
    if (edPub.asymmetricKeyType !== "ed25519") throw new Error("public key is not Ed25519");
  } else if (parsed.kty === "OKP") {
    if (parsed.crv !== "Ed25519" || !parsed.x) throw new Error("JWK must be an Ed25519 OKP key");
    edPub = edPubFromRaw(decodeB64Any(parsed.x));
    if (parsed.pqc_public_key) {
      mlPub = decodeB64Any(parsed.pqc_public_key);
      if (mlPub.length !== ML_PUB_BYTES) throw new Error("pqc_public_key is not an ML-DSA-65 public key");
      if (parsed.pq_kid && String(parsed.pq_kid) !== pqKidFromPub(mlPub)) throw new Error("pq_kid does not match pqc_public_key");
    }
  } else {
    const ed = parsed.ed25519;
    if (!ed || typeof ed !== "object") throw new Error("key file has no ed25519 member");
    if (ed.pub) edPub = edPubFromRaw(decodeB64Any(ed.pub));
    else if (ed.sec) edPub = loadSigningKey(parsed).edPub;
    else throw new Error("key file has no ed25519.pub");
    mlPub = mlPubFromDoc(parsed);
    if (!mlPub && parsed.ml_dsa && parsed.ml_dsa.seed) mlPub = loadSigningKey(parsed).mlPub;
  }
  return {
    edPub,
    edRaw: edRawPub(edPub),
    mlPub,
    pqKid: mlPub ? pqKidFromPub(mlPub) : null,
    isHybrid: Boolean(mlPub),
    publicPem: edPub.export({ type: "spki", format: "pem" }).toString(),
  };
}

export function tryLoadPublicKey(src) {
  try {
    return loadPublicKey(src);
  } catch {
    return null;
  }
}

/**
 * Mint a hybrid key. Returns { privateKeyJson, publicKeyJson, publicPem, pqKid, key }.
 * `existingEd25519Pem` (optional) keeps an existing Ed25519 key as the classical half, so a
 * legacy key gains an ML-DSA-65 half without changing its Ed25519 identity.
 */
export function generateHybridKeypair(existingEd25519Pem = null) {
  const privateKey = existingEd25519Pem
    ? crypto.createPrivateKey(existingEd25519Pem)
    : crypto.generateKeyPairSync("ed25519").privateKey;
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("existing key is not Ed25519");
  const edSec = Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url");
  const edPub = Buffer.from(privateKey.export({ format: "jwk" }).x, "base64url");
  const seed = crypto.randomBytes(32);
  const kp = ml_dsa65.keygen(new Uint8Array(seed));
  const mlPub = Buffer.from(kp.publicKey);
  const pqKid = pqKidFromPub(mlPub);
  const created = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  const priv = {
    kind: KEY_KIND_PRIVATE,
    profile: PROFILE_HYBRID,
    pq_kid: pqKid,
    ed25519: { pub: edPub.toString("base64"), sec: edSec.toString("base64") },
    ml_dsa: { pub: mlPub.toString("base64"), seed: seed.toString("base64") },
    created_at: created,
  };
  const pub = {
    kind: KEY_KIND_PUBLIC,
    profile: PROFILE_HYBRID,
    ed25519: { pub: edPub.toString("base64") },
    pq_kid: pqKid,
    ml_dsa: { pub: mlPub.toString("base64") },
  };
  const key = loadSigningKey(priv);
  return {
    privateKeyJson: `${JSON.stringify(priv, null, 2)}\n`,
    publicKeyJson: `${JSON.stringify(pub, null, 2)}\n`,
    publicPem: key.publicPem,
    pqKid,
    key,
  };
}

/** Sign `payload` with a hybrid key (key object from loadSigningKey, or key text). */
export function signHybrid(payload, keySrc) {
  const key = keySrc && keySrc.edPriv ? keySrc : loadSigningKey(keySrc);
  if (!key.isHybrid) {
    throw new Error(
      "signing key is Ed25519 only; new records are signed with pqc-hybrid-v1 (Ed25519 + ML-DSA-65). " +
        "Run `robot-gate keys upgrade --key <path>` or re-scaffold the cell to mint a hybrid key.",
    );
  }
  const msg = toBuf(payload);
  const edSig = crypto.sign(null, msg, key.edPriv);
  const mlSig = ml_dsa65.sign(new Uint8Array(msg), key.mlSecret);
  return encodeHybrid(edSig, mlSig);
}

/** Raw Ed25519 signature for producing legacy test vectors only. Never for records. */
export function signEd25519OnlyForTests(payload, keySrc) {
  const key = keySrc && keySrc.edPriv ? keySrc : loadSigningKey(keySrc);
  return crypto.sign(null, toBuf(payload), key.edPriv);
}

/**
 * Verify `value` over `payload` against a public key (object from loadPublicKey, or key text/JWK).
 * opts: { alg, requirePq, pqKid }. Returns { ok, profile, reason }.
 */
export function verifySignature(payload, value, pubSrc, opts = {}) {
  const { alg = null, requirePq = false, pqKid = null } = opts;
  if (!value || typeof value !== "string") return { ok: false, profile: null, reason: "signature missing" };
  let pub;
  try {
    pub = pubSrc && pubSrc.edPub ? pubSrc : loadPublicKey(pubSrc);
  } catch (err) {
    return { ok: false, profile: null, reason: `public key unreadable: ${err.message}` };
  }
  const msg = toBuf(payload);
  const declaredHybrid = alg === PROFILE_HYBRID;
  if (declaredHybrid || isHybridValue(value)) {
    if (declaredHybrid && !isHybridValue(value)) {
      return { ok: false, profile: PROFILE_HYBRID, reason: "alg is pqc-hybrid-v1 but the value is not a pqc-hybrid-v1 string" };
    }
    if (alg !== null && !declaredHybrid) {
      return { ok: false, profile: PROFILE_HYBRID, reason: `alg ${alg} does not match a pqc-hybrid-v1 value` };
    }
    let halves;
    try {
      halves = splitHybrid(value);
    } catch (err) {
      return { ok: false, profile: PROFILE_HYBRID, reason: `pqc-hybrid-v1 signature malformed: ${err.message}` };
    }
    if (!pub.mlPub) {
      return {
        ok: false,
        profile: PROFILE_HYBRID,
        reason: "pqc-hybrid-v1 signature needs the signer's ML-DSA-65 public key; the key given is Ed25519 only",
      };
    }
    if (pqKid !== null && pqKid !== pub.pqKid) {
      return { ok: false, profile: PROFILE_HYBRID, reason: `pq_kid ${pqKid} does not match the key (${pub.pqKid})` };
    }
    if (!crypto.verify(null, msg, pub.edPub, halves.ed)) {
      return { ok: false, profile: PROFILE_HYBRID, reason: "Ed25519 half invalid (tampering detected)" };
    }
    let mlOk = false;
    try {
      mlOk = ml_dsa65.verify(new Uint8Array(halves.ml), new Uint8Array(msg), new Uint8Array(pub.mlPub));
    } catch {
      mlOk = false;
    }
    if (!mlOk) return { ok: false, profile: PROFILE_HYBRID, reason: "ML-DSA-65 half invalid (tampering detected)" };
    return { ok: true, profile: PROFILE_HYBRID, reason: `ok (${PROFILE_HYBRID}: ${HYBRID_NOTE})` };
  }
  if (alg !== null && !LEGACY_ALGS.has(alg)) return { ok: false, profile: null, reason: `unsupported signature alg ${alg}` };
  if (requirePq) {
    return {
      ok: false,
      profile: PROFILE_ED25519,
      reason: "Ed25519-only signature rejected: --require-pq needs pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
    };
  }
  if (pub.isHybrid) {
    return {
      ok: false,
      profile: PROFILE_ED25519,
      reason: "downgrade rejected: the signer's key has an ML-DSA-65 half, so an Ed25519-only signature from it is not accepted",
    };
  }
  let sig;
  try {
    sig = decodeB64Any(value);
  } catch {
    return { ok: false, profile: PROFILE_ED25519, reason: "Ed25519 signature malformed base64 (tampering detected)" };
  }
  if (sig.length !== ED_SIG_BYTES) return { ok: false, profile: PROFILE_ED25519, reason: `Ed25519 signature is ${sig.length} bytes, expected 64` };
  if (!crypto.verify(null, msg, pub.edPub, sig)) {
    return { ok: false, profile: PROFILE_ED25519, reason: "Ed25519 signature invalid (tampering detected)" };
  }
  return { ok: true, profile: PROFILE_ED25519, reason: `ok (${PROFILE_ED25519}: ${CLASSICAL_NOTE})` };
}

/** Try several candidate payloads; first success wins, else the first failure. */
export function verifyAny(payloads, value, pubSrc, opts = {}) {
  let first = null;
  for (const p of payloads) {
    const r = verifySignature(p, value, pubSrc, opts);
    if (r.ok) return r;
    first = first || r;
  }
  return first || { ok: false, profile: null, reason: "no message to verify" };
}

/** RFC 7638 thumbprint of an Ed25519 OKP JWK (base64url, no padding). */
export function jwkThumbprint(xB64url) {
  return crypto.createHash("sha256").update(`{"crv":"Ed25519","kty":"OKP","x":"${xB64url}"}`, "utf8").digest("base64url");
}

/** Ed25519 public JWK; hybrid keys carry `pq_kid` and RCAN's `pqc_public_key`. */
export function publicJwk(pubSrc) {
  const pub = pubSrc && pubSrc.edRaw ? pubSrc : loadPublicKey(pubSrc);
  const jwk = { kty: "OKP", crv: "Ed25519", x: b64url(pub.edRaw) };
  if (pub.mlPub) {
    jwk.pq_kid = pub.pqKid;
    jwk.pqc_public_key = b64url(pub.mlPub);
  }
  return jwk;
}

export function describeProfile(profile) {
  if (profile === PROFILE_HYBRID) return "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)";
  if (profile === PROFILE_ED25519) return "ed25519 (classical signature only)";
  return "unsigned";
}
