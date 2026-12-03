// Write graft-verify/tests/data/pq/js_vectors.json: pqc-hybrid-v1 vectors signed by the plugin's
// JS signer (node:crypto Ed25519 + vendored @noble/post-quantum ML-DSA-65). Same schema and case
// names as python_vectors.json (robot-gate/scripts/make_pq_vectors.py). Throwaway test keys.
// Run: node scripts/tests/make-js-pq-vectors.mjs

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { generateHybridKeypair, loadPublicKey, loadSigningKey, publicJwk, signHybrid } from "../pqsig.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.resolve(HERE, "..", "..", "graft-verify", "tests", "data", "pq", "js_vectors.json");

const hybrid = generateHybridKeypair();
const key = loadSigningKey(hybrid.privateKeyJson);
const other = loadSigningKey(generateHybridKeypair().privateKeyJson);
const legacy = crypto.generateKeyPairSync("ed25519");
const legacyRaw = Buffer.from(legacy.publicKey.export({ format: "jwk" }).x, "base64url");

const msg = Buffer.from('{"graft":"pqc-hybrid-v1 cross-implementation vector","n":2,"signer":"js"}');
const sig = signHybrid(msg, key);
const [, edPart, mlPart] = sig.split(".");
const otherSig = signHybrid(msg, other).split(".");
const stripped = crypto.sign(null, msg, key.edPriv).toString("base64");
const legacySig = crypto.sign(null, msg, legacy.privateKey).toString("base64");

const doc = {
  profile: "pqc-hybrid-v1",
  signer: "js scripts/pqsig.mjs (node:crypto Ed25519 + @noble/post-quantum 0.7.1 ML-DSA-65)",
  msg_b64: msg.toString("base64"),
  hybrid_public_key: JSON.parse(hybrid.publicKeyJson),
  hybrid_public_jwk: publicJwk(loadPublicKey(hybrid.publicKeyJson)),
  legacy_public_key: { kind: "robot-gate-public-key", profile: "ed25519", ed25519: { pub: legacyRaw.toString("base64") } },
  cases: [
    { name: "hybrid_ok", key: "hybrid", alg: "pqc-hybrid-v1", sig, expect: "ok", profile: "pqc-hybrid-v1" },
    { name: "hybrid_tampered_ml_dsa_half", key: "hybrid", alg: "pqc-hybrid-v1", sig: `pqc-hybrid-v1.${edPart}.${otherSig[2]}`, expect: "reject" },
    { name: "hybrid_tampered_ed25519_half", key: "hybrid", alg: "pqc-hybrid-v1", sig: `pqc-hybrid-v1.${otherSig[1]}.${mlPart}`, expect: "reject" },
    { name: "hybrid_missing_ml_dsa_half", key: "hybrid", alg: "pqc-hybrid-v1", sig: `pqc-hybrid-v1.${edPart}.`, expect: "reject" },
    { name: "stripped_to_ed25519_from_hybrid_key", key: "hybrid", alg: "ed25519", sig: stripped, expect: "reject" },
    { name: "legacy_ed25519_ok", key: "legacy", alg: "ed25519", sig: legacySig, expect: "ok", profile: "ed25519", require_pq_expect: "reject" },
    { name: "hybrid_sig_with_legacy_key", key: "legacy", alg: "pqc-hybrid-v1", sig, expect: "reject" },
  ],
};
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, `${JSON.stringify(doc, null, 2)}\n`);
console.log(OUT);
