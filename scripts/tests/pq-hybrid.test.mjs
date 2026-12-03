// pqc-hybrid-v1 cross-implementation tests for the plugin's JS signer/verifier.
// Run: node --test scripts/tests/pq-hybrid.test.mjs
// Verifies the vectors Python (robot_gate.pqsig, OpenSSL ML-DSA-65) signed, and checks that
// the JS-signed vectors in js_vectors.json still verify here.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  PROFILE_ED25519,
  PROFILE_HYBRID,
  generateHybridKeypair,
  loadPublicKey,
  loadSigningKey,
  publicJwk,
  signHybrid,
  verifySignature,
} from "../pqsig.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DATA = path.resolve(HERE, "..", "..", "graft-verify", "tests", "data", "pq");

function runVectors(file) {
  const doc = JSON.parse(fs.readFileSync(path.join(DATA, file), "utf8"));
  const msg = Buffer.from(doc.msg_b64, "base64");
  const keys = { hybrid: doc.hybrid_public_key, legacy: doc.legacy_public_key };
  assert.equal(doc.cases.length, 7, `${file}: expected 7 cases`);
  for (const c of doc.cases) {
    const r = verifySignature(msg, c.sig, keys[c.key], { alg: c.alg });
    assert.equal(r.ok, c.expect === "ok", `${file} ${c.name}: ${r.reason}`);
    if (c.expect === "ok") assert.equal(r.profile, c.profile, `${file} ${c.name}: profile`);
    if (c.require_pq_expect) {
      const strict = verifySignature(msg, c.sig, keys[c.key], { alg: c.alg, requirePq: true });
      assert.equal(strict.ok, c.require_pq_expect === "ok", `${file} ${c.name} with requirePq: ${strict.reason}`);
    }
  }
  // The same hybrid key expressed as an OKP JWK with pqc_public_key verifies the same way.
  const ok = doc.cases.find((c) => c.name === "hybrid_ok");
  assert.equal(verifySignature(msg, ok.sig, doc.hybrid_public_jwk, { alg: ok.alg }).ok, true, `${file}: JWK form`);
  return doc;
}

test("Python-signed pqc-hybrid-v1 vectors verify in JS with the expected verdicts", () => {
  const doc = runVectors("python_vectors.json");
  assert.match(doc.signer, /python/);
});

test("JS-signed pqc-hybrid-v1 vectors verify in JS (Python and Rust verify the same file)", () => {
  const doc = runVectors("js_vectors.json");
  assert.match(doc.signer, /noble/);
});

test("hybrid sign/verify round trip, tamper and downgrade", () => {
  const kp = generateHybridKeypair();
  const key = loadSigningKey(kp.privateKeyJson);
  const pub = loadPublicKey(kp.publicKeyJson);
  const msg = Buffer.from("graft robot-gate receipt body");
  const sig = signHybrid(msg, key);
  const r = verifySignature(msg, sig, pub);
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.profile, PROFILE_HYBRID);

  // Tampered ML-DSA half (Ed25519 half still valid) must reject.
  const parts = sig.split(".");
  const ml = Buffer.from(parts[2], "base64url");
  ml[100] ^= 0x01;
  const tampered = `${parts[0]}.${parts[1]}.${ml.toString("base64url")}`;
  const t = verifySignature(msg, tampered, pub);
  assert.equal(t.ok, false);
  assert.match(t.reason, /ML-DSA-65 half invalid/);

  // Stripping the ML-DSA half: the bare Ed25519 half from a hybrid key is a downgrade.
  const stripped = Buffer.from(parts[1], "base64url").toString("base64");
  const d = verifySignature(msg, stripped, pub, { alg: "ed25519" });
  assert.equal(d.ok, false);
  assert.match(d.reason, /downgrade rejected/);
  assert.equal(verifySignature(msg, `${parts[0]}.${parts[1]}.`, pub).ok, false, "missing half rejected");

  // pq_kid mismatch rejects.
  assert.equal(verifySignature(msg, sig, pub, { pqKid: "00000000" }).ok, false);

  // JWK form and key-file form agree.
  assert.equal(verifySignature(msg, sig, publicJwk(pub)).ok, true);
  assert.equal(pub.pqKid, kp.pqKid);
});

test("legacy Ed25519 PEM key: verifies as classical only, cannot sign, rejected under requirePq", async () => {
  const crypto = await import("node:crypto");
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const msg = Buffer.from("old record");
  const legacySig = crypto.sign(null, msg, privateKey).toString("base64");
  const r = verifySignature(msg, legacySig, publicKey, { alg: "ed25519" });
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.profile, PROFILE_ED25519);
  assert.match(r.reason, /classical signature only/);
  assert.equal(verifySignature(msg, legacySig, publicKey, { requirePq: true }).ok, false);
  assert.throws(() => signHybrid(msg, privateKey), /Ed25519 only/);

  // Upgrading keeps the Ed25519 half and adds ML-DSA-65; old signature then counts as a downgrade.
  const up = generateHybridKeypair(privateKey);
  const upPub = loadPublicKey(up.publicKeyJson);
  assert.equal(upPub.publicPem.trim(), publicKey.trim());
  assert.equal(verifySignature(msg, legacySig, upPub).ok, false);
});

test("Envelope 0.2 two-entry hybrid (Ed25519 + ML-DSA-65, Python-signed): both entries required", async () => {
  const { verifyEnvelopeSignature } = await import("../cell-scaffolder.mjs");
  const fx = JSON.parse(fs.readFileSync(path.join(DATA, "envelope_split_hybrid.json"), "utf8"));
  const pub = JSON.stringify(fx.public_key);
  const ok = verifyEnvelopeSignature(fx.doc, pub);
  assert.equal(ok.valid, true, ok.reason);
  assert.equal(ok.profile, PROFILE_HYBRID);
  assert.equal(verifyEnvelopeSignature(fx.doc, pub, { requirePq: true }).valid, true);
  const edOnly = { ...fx.doc, signature: fx.doc.signature.slice(0, 1) };
  assert.equal(verifyEnvelopeSignature(edOnly, pub).valid, false, "stripping the ML-DSA-65 entry must not verify");
  const mlOnly = { ...fx.doc, signature: fx.doc.signature.slice(1) };
  assert.equal(verifyEnvelopeSignature(mlOnly, pub).valid, false, "an ML-DSA-65 entry alone must not verify");
  const tampered = { ...fx.doc, robot: "other-cell" };
  assert.equal(verifyEnvelopeSignature(tampered, pub).valid, false);
});
