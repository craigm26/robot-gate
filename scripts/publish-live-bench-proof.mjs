#!/usr/bin/env node
/**
 * Graft Robotics - Post-Run Live Bench Proof Publisher (Offline Verifier + Artifact Emitter)
 *
 * Usage:
 *   node scripts/publish-live-bench-proof.mjs \
 *     --record <run-dir>/bench-record.json \
 *     --video <path.mp4> \
 *     --out-dir <site/public/benchmarks/bob-l3> \
 *     [--trusted-key <signer.pub.json|signer.pub.pem>] \
 *     [--require-pq] \
 *     [--copy-video] \
 *     [--allow-extra-files] \
 *     [--json]
 *
 * Strictly offline, fail-closed post-run publisher for real hardware bench captures:
 * 1. Refuses simulated or demo runs (NEVER fabricates a live run).
 * 2. Offline-verifies the pqc-hybrid-v1 (ML-DSA-65 + Ed25519) or legacy Ed25519 signature
 *    over RFC 8785 canonical JSON of bench-record.json (no downgrade when key has ML-DSA-65).
 * 3. Streaming SHA-256 verifies every file listed in bench-record.json, rejects extra
 *    post-signing files unless --allow-extra-files is set, verifies --video exists and is
 *    backed by signed media, and rejects any private key leakage.
 * 4. Enforces mandatory 0 PL/SIL and hardwired ISO 13850 emergency stop notices.
 * 5. Writes ready-to-drop verified-proof.json, bench-record.json, signer-public-key.json,
 *    and proof-snippet.html into --out-dir only after every check passes.
 *
 * Zero external dependencies (Node.js >= 20 ESM).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { canonicalizeJcs, sha256Hex } from "./geometry-kernel.mjs";
import {
  KEY_KIND_PUBLIC,
  PROFILE_ED25519,
  PROFILE_HYBRID,
  describeProfile,
  loadPublicKey,
  verifySignature,
} from "./pqsig.mjs";

export const PROOF_SCHEMA = "graft.live_bench_proof/0.1";
export const BENCH_RECORD_KIND = "graft.bench-record";
export const BENCH_RECORD_NAME = "bench-record.json";

export const BOUNDARY_NOTICE =
  "Software evidence record only with 0 PL/SIL functional-safety credit. " +
  "robot-gate is not an emergency stop and never replaces a hardwired ISO 13850 emergency stop, " +
  "ISO 13849-1 hardware safety relays, physical guarding, or an ISO 12100 application risk assessment.";

const EM_DASH = "\u2014";
const VIDEO_EXT_RE = /\.(?:mp4|webm|mkv|mov|m4v)$/i;
const PRIVATE_KEY_FILENAME_RE =
  /(?:^|\/)(?:[^/]+\.key(?:\.json)?|[^/]*private[^/]*\.(?:pem|json|key)|autonomy_totp\.key|autonomy_challenge\.json)$/i;
const PRIVATE_KEY_HEADER_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

function printUsage(stream = process.stdout) {
  stream.write(
    [
      "Graft Robotics - Post-Run Live Bench Proof Publisher",
      "",
      "Usage:",
      "  node scripts/publish-live-bench-proof.mjs \\",
      "    --record <dir>/bench-record.json \\",
      "    --video <path.mp4> \\",
      "    --out-dir <site/public/benchmarks/bob-l3> \\",
      "    [--trusted-key <key.pub.json|key.pub.pem>] \\",
      "    [--require-pq] [--copy-video] [--allow-extra-files] [--json]",
      "",
      "Guarantees:",
      "  - Strictly offline; never fabricates a live run (refuses simulated/demo records).",
      "  - Verifies pqc-hybrid-v1 (ML-DSA-65 + Ed25519) or legacy Ed25519 signature over RFC 8785 JCS.",
      "  - Verifies SHA-256 and byte sizes of all recorded media and files before writing output.",
      "  - Rejects private key material and enforces 0 PL/SIL + ISO 13850 boundary notices.",
      "",
    ].join("\n"),
  );
}

export function parseCliArgs(argv) {
  const opts = {
    record: null,
    video: null,
    outDir: null,
    trustedKey: null,
    requirePq: false,
    copyVideo: false,
    allowExtraFiles: false,
    json: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "--record") {
      opts.record = argv[++i] ?? null;
    } else if (arg.startsWith("--record=")) {
      opts.record = arg.slice("--record=".length);
    } else if (arg === "--video") {
      opts.video = argv[++i] ?? null;
    } else if (arg.startsWith("--video=")) {
      opts.video = arg.slice("--video=".length);
    } else if (arg === "--out-dir") {
      opts.outDir = argv[++i] ?? null;
    } else if (arg.startsWith("--out-dir=")) {
      opts.outDir = arg.slice("--out-dir=".length);
    } else if (arg === "--trusted-key") {
      opts.trustedKey = argv[++i] ?? null;
    } else if (arg.startsWith("--trusted-key=")) {
      opts.trustedKey = arg.slice("--trusted-key=".length);
    } else if (arg === "--require-pq") {
      opts.requirePq = true;
    } else if (arg === "--copy-video") {
      opts.copyVideo = true;
    } else if (arg === "--allow-extra-files") {
      opts.allowExtraFiles = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(1 << 20);
  let totalBytes = 0;
  try {
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      totalBytes += n;
      hash.update(n === buf.length ? buf : buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return { sha256: hash.digest("hex"), bytes: totalBytes };
}

function ed25519KeyId(pub) {
  return crypto.createHash("sha256").update(pub.edRaw).digest("hex").slice(0, 16);
}

function walkRegularFiles(rootDir, baseDir = rootDir, acc = []) {
  const entries = fs.readdirSync(baseDir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const ent of entries) {
    const full = path.join(baseDir, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) {
      walkRegularFiles(rootDir, full, acc);
    } else if (ent.isFile()) {
      const rel = path.relative(rootDir, full).split(path.sep).join("/");
      if (rel !== BENCH_RECORD_NAME) acc.push(rel);
    }
  }
  return acc;
}

function hasEmbeddedPrivateKey(obj) {
  if (!obj || typeof obj !== "object") return false;
  if (obj.ed25519 && typeof obj.ed25519 === "object" && obj.ed25519.sec) return true;
  if (obj.ml_dsa && typeof obj.ml_dsa === "object" && (obj.ml_dsa.seed || obj.ml_dsa.sec)) return true;
  for (const val of Object.values(obj)) {
    if (typeof val === "string" && PRIVATE_KEY_HEADER_RE.test(val)) return true;
    if (val && typeof val === "object" && hasEmbeddedPrivateKey(val)) return true;
  }
  return false;
}

function fileLooksLikePrivateKey(filePath, relPath) {
  if (PRIVATE_KEY_FILENAME_RE.test(relPath)) return true;
  const stat = fs.statSync(filePath);
  if (stat.size === 0 || stat.size > 256 * 1024) return false;
  const head = fs.readFileSync(filePath, "utf8");
  if (PRIVATE_KEY_HEADER_RE.test(head)) return true;
  if (relPath.endsWith(".json") && head.trimStart().startsWith("{")) {
    try {
      const parsed = JSON.parse(head);
      if (hasEmbeddedPrivateKey(parsed)) return true;
    } catch {
      // ignore non-JSON
    }
  }
  return false;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${bytes} B`;
}

function buildPublicKeyExport(pub, keyId) {
  const doc = {
    kind: KEY_KIND_PUBLIC,
    profile: pub.isHybrid ? PROFILE_HYBRID : PROFILE_ED25519,
    key_id: keyId,
    ed25519: { pub: pub.edRaw.toString("base64") },
  };
  if (pub.isHybrid && pub.mlPub) {
    doc.pq_kid = pub.pqKid;
    doc.ml_dsa = { pub: pub.mlPub.toString("base64") };
  }
  return doc;
}

function assertCleanOutputText(label, text) {
  if (text.includes(EM_DASH)) {
    throw new Error(`${label} failed hygiene check: contains em-dash (U+2014)`);
  }
  if (!text.includes("0 PL/SIL")) {
    throw new Error(`${label} failed boundary check: missing 0 PL/SIL notice`);
  }
  if (!text.includes("ISO 13850")) {
    throw new Error(`${label} failed boundary check: missing ISO 13850 notice`);
  }
}

/**
 * Offline-verify a live bench-record.json and its associated video/media files.
 * Never mutates the source run directory and never fabricates data.
 */
export function verifyBenchRecord({
  recordPath,
  videoPath,
  trustedKeyPath = null,
  requirePq = false,
  allowExtraFiles = false,
}) {
  const findings = [];
  if (!recordPath) {
    return { ok: false, findings: ["Missing required --record <dir>/bench-record.json"] };
  }
  if (!videoPath) {
    return { ok: false, findings: ["Missing required --video <path.mp4>"] };
  }

  let resolvedRecordPath = path.resolve(recordPath);
  if (fs.existsSync(resolvedRecordPath) && fs.statSync(resolvedRecordPath).isDirectory()) {
    resolvedRecordPath = path.join(resolvedRecordPath, BENCH_RECORD_NAME);
  }
  if (!fs.existsSync(resolvedRecordPath) || !fs.statSync(resolvedRecordPath).isFile()) {
    return { ok: false, findings: [`Record file not found: ${resolvedRecordPath}`] };
  }
  const recordDir = path.dirname(resolvedRecordPath);

  const rawRecordText = fs.readFileSync(resolvedRecordPath, "utf8");
  const recordSha256 = sha256Hex(rawRecordText);
  let record;
  try {
    record = JSON.parse(rawRecordText);
  } catch (err) {
    return { ok: false, findings: [`bench-record.json is not valid JSON: ${err.message}`] };
  }
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return { ok: false, findings: ["bench-record.json must be a JSON object"] };
  }

  // 1. Refuse fabricated, simulated, or demo records
  if (record.kind !== BENCH_RECORD_KIND) {
    findings.push(`Unexpected record kind '${String(record.kind)}' (expected '${BENCH_RECORD_KIND}')`);
  }
  if (record.simulated !== false) {
    findings.push(
      `Refused: bench-record.json has simulated=${JSON.stringify(record.simulated)} (expected false; simulated runs cannot be published as live bench proof)`,
    );
  }
  if (String(record.mode || "").toLowerCase() === "demo") {
    findings.push("Refused: bench-record.json has mode='demo' (live hardware command-mode run required)");
  }

  // 2. Enforce 0 PL/SIL + emergency stop notice in signed record
  const rawNotice = String(record.notice || record.safety_boundary_statement || "");
  if (!rawNotice.includes("0 PL/SIL")) {
    findings.push("Signed record notice is missing required '0 PL/SIL' boundary statement");
  }
  if (!/ISO\s*13850|emergency stop/i.test(rawNotice)) {
    findings.push("Signed record notice is missing required hardwired emergency stop / ISO 13850 boundary");
  }

  // 3. Reject private key leakage inside bench-record.json
  if (hasEmbeddedPrivateKey(record)) {
    findings.push("Refused: private key material detected inside bench-record.json");
  }

  // 4. Verify cryptographic signature (pqc-hybrid-v1 or Ed25519; no downgrade)
  const sig = record.signature;
  const { signature: _omitted, ...body } = record;
  let verifyPub = null;
  let keyId = null;
  let sigResult = { ok: false, profile: null, reason: "signature missing" };

  if (!sig || typeof sig !== "object") {
    findings.push("bench-record.json missing signature block");
  } else {
    try {
      const embeddedKeySrc =
        sig.public_key && typeof sig.public_key === "object" ? sig.public_key : sig.public_key_pem;
      if (!embeddedKeySrc) {
        throw new Error("signature missing both public_key and public_key_pem");
      }
      const embeddedPub = loadPublicKey(embeddedKeySrc);
      if (sig.public_key && typeof sig.public_key === "object" && sig.public_key_pem) {
        const pemPub = loadPublicKey(String(sig.public_key_pem));
        if (!pemPub.edRaw.equals(embeddedPub.edRaw)) {
          throw new Error("signature.public_key_pem and signature.public_key Ed25519 keys disagree");
        }
      }
      const embeddedKeyId = ed25519KeyId(embeddedPub);
      if (sig.key_id && String(sig.key_id) !== embeddedKeyId) {
        findings.push(`signature.key_id (${sig.key_id}) does not match public key (${embeddedKeyId})`);
      }

      verifyPub = embeddedPub;
      keyId = embeddedKeyId;

      if (trustedKeyPath) {
        const resolvedTrusted = path.resolve(trustedKeyPath);
        if (!fs.existsSync(resolvedTrusted) || !fs.statSync(resolvedTrusted).isFile()) {
          throw new Error(`--trusted-key file not found: ${resolvedTrusted}`);
        }
        const trustedPub = loadPublicKey(fs.readFileSync(resolvedTrusted, "utf8"));
        const trustedKeyId = ed25519KeyId(trustedPub);
        if (trustedKeyId !== embeddedKeyId) {
          findings.push(
            `Signed with a different key (${embeddedKeyId}) than --trusted-key (${trustedKeyId})`,
          );
        }
        if (trustedPub.isHybrid && embeddedPub.isHybrid && trustedPub.pqKid !== embeddedPub.pqKid) {
          findings.push(
            `ML-DSA-65 pq_kid (${embeddedPub.pqKid}) does not match --trusted-key (${trustedPub.pqKid})`,
          );
        }
        verifyPub = trustedPub;
        keyId = trustedKeyId;
      }

      const canonical = canonicalizeJcs(body);
      sigResult = verifySignature(canonical, sig.value_b64, verifyPub, {
        alg: sig.alg ? String(sig.alg) : null,
        requirePq,
        pqKid: sig.pq_kid ? String(sig.pq_kid) : null,
      });
      if (!sigResult.ok) {
        findings.push(`Signature verification failed: ${sigResult.reason}`);
      }
    } catch (err) {
      findings.push(`Signature verification failed: ${err.message}`);
    }
  }

  // 5. Verify SHA-256 and byte length of every listed file in record.files
  const listed = body.files;
  const verifiedFiles = {};
  let signedMediaCount = 0;

  if (!listed || typeof listed !== "object" || Array.isArray(listed) || Object.keys(listed).length === 0) {
    findings.push("bench-record.json has no listed files to verify");
  } else {
    const sortedRelPaths = Object.keys(listed).sort();
    for (const rel of sortedRelPaths) {
      const meta = listed[rel];
      if (!rel || path.isAbsolute(rel) || rel.includes("..")) {
        findings.push(`Invalid relative file path in record.files: ${rel}`);
        continue;
      }
      const abs = path.resolve(recordDir, rel);
      const relCheck = path.relative(recordDir, abs);
      if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
        findings.push(`Path escape rejected for record.files entry: ${rel}`);
        continue;
      }
      if (!fs.existsSync(abs)) {
        findings.push(`Missing signed file: ${rel}`);
        continue;
      }
      const lstat = fs.lstatSync(abs);
      if (lstat.isSymbolicLink() || !lstat.isFile()) {
        findings.push(`Signed file is not a regular file: ${rel}`);
        continue;
      }
      if (fileLooksLikePrivateKey(abs, rel)) {
        findings.push(`Refused: private key material detected in run file: ${rel}`);
        continue;
      }
      const actual = sha256File(abs);
      const expectedSha = String(meta?.sha256 || "");
      if (!expectedSha || actual.sha256 !== expectedSha) {
        findings.push(`SHA-256 mismatch for ${rel} (expected ${expectedSha || "missing"}, got ${actual.sha256})`);
        continue;
      }
      if (typeof meta?.bytes === "number" && actual.bytes !== meta.bytes) {
        findings.push(`Byte size mismatch for ${rel} (expected ${meta.bytes}, got ${actual.bytes})`);
        continue;
      }
      verifiedFiles[rel] = { bytes: actual.bytes, sha256: actual.sha256 };
      if (VIDEO_EXT_RE.test(rel)) {
        signedMediaCount += 1;
      }
    }

    if (!allowExtraFiles) {
      for (const rel of walkRegularFiles(recordDir)) {
        if (!(rel in listed)) {
          findings.push(`Unrecorded file added after signing: ${rel}`);
        }
      }
    }
  }

  // 6. Verify --video exists, is non-empty, and connects cleanly to signed media
  const resolvedVideoPath = path.resolve(videoPath);
  let videoInfo = null;
  if (!fs.existsSync(resolvedVideoPath) || !fs.statSync(resolvedVideoPath).isFile()) {
    findings.push(`Video file not found: ${resolvedVideoPath}`);
  } else {
    const vidLstat = fs.lstatSync(resolvedVideoPath);
    if (vidLstat.isSymbolicLink()) {
      findings.push(`Refused: video path must be a regular file, not a symlink: ${resolvedVideoPath}`);
    } else if (vidLstat.size <= 0) {
      findings.push(`Refused: video file is empty (0 bytes): ${resolvedVideoPath}`);
    } else {
      const actualVid = sha256File(resolvedVideoPath);
      const relToRecord = path.relative(recordDir, resolvedVideoPath).split(path.sep).join("/");
      const insideRecordDir = !relToRecord.startsWith("..") && !path.isAbsolute(relToRecord);

      let matchedRecordFile = null;
      if (insideRecordDir) {
        if (!(relToRecord in verifiedFiles)) {
          findings.push(`Video inside run directory is not signed in bench-record.json: ${relToRecord}`);
        } else if (verifiedFiles[relToRecord].sha256 !== actualVid.sha256) {
          findings.push(`Video SHA-256 does not match bench-record.json entry: ${relToRecord}`);
        } else {
          matchedRecordFile = relToRecord;
        }
      } else {
        for (const [rel, meta] of Object.entries(verifiedFiles)) {
          if (meta.sha256 === actualVid.sha256) {
            matchedRecordFile = rel;
            break;
          }
        }
        if (!matchedRecordFile && signedMediaCount === 0) {
          findings.push(
            "Refused: --video is outside the run directory and bench-record.json contains 0 signed camera/video recordings",
          );
        }
      }

      videoInfo = {
        source_path: resolvedVideoPath,
        filename: path.basename(resolvedVideoPath),
        bytes: actualVid.bytes,
        sha256: actualVid.sha256,
        in_signed_record: matchedRecordFile !== null,
        matched_record_file: matchedRecordFile,
      };
    }
  }

  return {
    ok: findings.length === 0,
    findings,
    recordPath: resolvedRecordPath,
    recordDir,
    recordSha256,
    record,
    rawRecordText,
    signatureProfile: sigResult.profile,
    signatureReason: sigResult.reason,
    keyId,
    pqKid: verifyPub?.pqKid || null,
    publicKey: verifyPub,
    verifiedFiles,
    video: videoInfo,
  };
}

function summarizeRun(record) {
  const moves = Array.isArray(record.moves) ? record.moves : [];
  const allowedFromMoves = moves.filter((m) => m && m.allowed === true).length;
  const deniedFromMoves = moves.filter((m) => m && m.allowed === false).length;
  const summary = record.summary && typeof record.summary === "object" ? record.summary : {};
  const result = record.result && typeof record.result === "object" ? record.result : {};
  const cameras = Array.isArray(record.cameras)
    ? record.cameras.map((c) => ({
        id: c?.id ?? null,
        name: c?.name ?? null,
        source: c?.source ?? null,
        file: c?.file ?? null,
        started_at: c?.started_at ?? null,
        stopped_at: c?.stopped_at ?? null,
      }))
    : [];

  return {
    robot: record.robot || record.cell?.name || "Unnamed robot cell",
    mode: record.mode || "command",
    created_at: record.created_at || null,
    robot_gate_version: record.robot_gate_version || null,
    moves_checked:
      typeof result.moves_checked === "number"
        ? result.moves_checked
        : moves.length > 0
          ? moves.length
          : (summary.allowed || 0) + (summary.denied || 0),
    allowed:
      typeof summary.allowed === "number"
        ? summary.allowed
        : typeof result.allowed === "number"
          ? result.allowed
          : allowedFromMoves,
    denied:
      typeof summary.denied === "number"
        ? summary.denied
        : typeof result.denied === "number"
          ? result.denied
          : deniedFromMoves,
    cameras,
    telemetry: record.telemetry && typeof record.telemetry === "object" ? record.telemetry : null,
  };
}

export function renderProofHtmlSnippet(proof) {
  const profileBadge =
    proof.signature_profile === PROFILE_HYBRID
      ? "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)"
      : "ed25519 (classical signature only)";
  const fileRows = Object.entries(proof.files)
    .map(
      ([rel, meta]) =>
        `          <tr><td><code>${escapeHtml(rel)}</code></td><td>${escapeHtml(formatBytes(meta.bytes))}</td><td><code>${escapeHtml(meta.sha256)}</code></td></tr>`,
    )
    .join("\n");

  const videoNote = proof.video.in_signed_record
    ? `Exact SHA-256 match with signed file <code>${escapeHtml(proof.video.matched_record_file)}</code>.`
    : "Rendered publish cut hashed below; all source camera files inside <code>bench-record.json</code> verified offline.";

  const html = [
    `<!-- Generated by scripts/publish-live-bench-proof.mjs from verified ${escapeHtml(proof.record_filename)} -->`,
    `<section class="card" id="bob-l3-live-proof">`,
    `  <div class="sim-badge-row">`,
    `    <span class="pill moss">Offline-verified live bench proof</span>`,
    `    <span class="pill">${escapeHtml(profileBadge)}</span>`,
    `    <span class="pill">0 PL/SIL · Hardwired ISO 13850 required</span>`,
    `  </div>`,
    `  <h2>Live bench capture: ${escapeHtml(proof.run_summary.robot)}</h2>`,
    `  <p>Captured on <code>${escapeHtml(proof.run_summary.created_at || "unknown timestamp")}</code> in <code>${escapeHtml(proof.run_summary.mode)}</code> mode (<code>simulated: false</code>). Moves checked: <strong>${escapeHtml(String(proof.run_summary.moves_checked))}</strong> (allowed: <strong>${escapeHtml(String(proof.run_summary.allowed))}</strong>, refused: <strong>${escapeHtml(String(proof.run_summary.denied))}</strong>). Key ID: <code>${escapeHtml(proof.key_id)}</code>${proof.pq_kid ? ` · PQ Key ID: <code>${escapeHtml(proof.pq_kid)}</code>` : ""}.</p>`,
    `  <figure class="gr-art-frame">`,
    `    <video controls preload="metadata" playsinline style="width:100%;display:block;border-radius:10px">`,
    `      <source src="./${escapeHtml(proof.video.filename)}" type="video/mp4"/>`,
    `    </video>`,
    `    <figcaption class="gr-art-caption">`,
    `      <span>Video SHA-256: <code>${escapeHtml(proof.video.sha256)}</code> (${escapeHtml(formatBytes(proof.video.bytes))})</span>`,
    `      <span class="gr-art-badge">${escapeHtml(proof.signature_profile)}</span>`,
    `    </figcaption>`,
    `  </figure>`,
    `  <p class="small muted">${videoNote}</p>`,
    `  <h3>Verified files in <code>bench-record.json</code></h3>`,
    `  <div class="table-wrap">`,
    `    <table>`,
    `      <thead><tr><th>File</th><th>Size</th><th>SHA-256</th></tr></thead>`,
    `      <tbody>`,
    fileRows,
    `      </tbody>`,
    `    </table>`,
    `  </div>`,
    `  <h3>Verify offline yourself</h3>`,
    `  <pre><code>${escapeHtml(proof.verify_commands.join("\n"))}</code></pre>`,
    `  <div class="artifacts">`,
    `    <a class="art-link cta-moss" href="./verified-proof.json" target="_blank" rel="noopener">verified-proof.json</a>`,
    `    <a class="art-link" href="./bench-record.json" target="_blank" rel="noopener">bench-record.json</a>`,
    `    <a class="art-link" href="./signer-public-key.json" target="_blank" rel="noopener">signer-public-key.json</a>`,
    `  </div>`,
    `  <div class="note"><strong>0 PL/SIL software boundary:</strong> ${escapeHtml(proof.boundary_notice)}</div>`,
    `</section>`,
    "",
  ].join("\n");

  assertCleanOutputText("proof-snippet.html", html);
  return html;
}

/**
 * Offline-verify a live run and write verified-proof.json, bench-record.json,
 * signer-public-key.json, and proof-snippet.html into outDir.
 */
export function publishLiveBenchProof({
  recordPath,
  videoPath,
  outDir,
  trustedKeyPath = null,
  requirePq = false,
  copyVideo = false,
  allowExtraFiles = false,
}) {
  if (!outDir) {
    return { ok: false, findings: ["Missing required --out-dir <directory>"] };
  }

  const verification = verifyBenchRecord({
    recordPath,
    videoPath,
    trustedKeyPath,
    requirePq,
    allowExtraFiles,
  });
  if (!verification.ok) {
    return { ok: false, findings: verification.findings };
  }

  const resolvedOutDir = path.resolve(outDir);
  const runSummary = summarizeRun(verification.record);
  const verifyCommands = [
    `robot-gate bench --verify . --trusted-key ./signer-public-key.json${verification.signatureProfile === PROFILE_HYBRID ? " --require-pq" : ""}`,
    `sha256sum ./${verification.video.filename}`,
  ];

  const proof = {
    schema: PROOF_SCHEMA,
    verified: true,
    verified_offline: true,
    simulated: false,
    pl_sil_credit: "0 PL/SIL",
    iso_13850_hardwired_estop_required: true,
    boundary_notice: BOUNDARY_NOTICE,
    published_at_utc: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    signature_profile: verification.signatureProfile,
    signature_profile_description: describeProfile(verification.signatureProfile),
    key_id: verification.keyId,
    pq_kid: verification.pqKid,
    trusted_key_pinned: Boolean(trustedKeyPath),
    record_filename: BENCH_RECORD_NAME,
    record_sha256: verification.recordSha256,
    run_summary: runSummary,
    video: {
      filename: verification.video.filename,
      bytes: verification.video.bytes,
      sha256: verification.video.sha256,
      in_signed_record: verification.video.in_signed_record,
      matched_record_file: verification.video.matched_record_file,
      copied: Boolean(copyVideo),
    },
    files_verified_count: Object.keys(verification.verifiedFiles).length,
    files: verification.verifiedFiles,
    verify_commands: verifyCommands,
  };

  const proofJsonText = `${JSON.stringify(proof, null, 2)}\n`;
  assertCleanOutputText("verified-proof.json", proofJsonText);

  const pubKeyDoc = buildPublicKeyExport(verification.publicKey, verification.keyId);
  const pubKeyText = `${JSON.stringify(pubKeyDoc, null, 2)}\n`;
  if (hasEmbeddedPrivateKey(pubKeyDoc)) {
    throw new Error("Internal error: refusing to emit private key material");
  }

  const snippetHtml = renderProofHtmlSnippet(proof);

  fs.mkdirSync(resolvedOutDir, { recursive: true });

  const outProofPath = path.join(resolvedOutDir, "verified-proof.json");
  const outSnippetPath = path.join(resolvedOutDir, "proof-snippet.html");
  const outPubKeyPath = path.join(resolvedOutDir, "signer-public-key.json");
  const outRecordPath = path.join(resolvedOutDir, BENCH_RECORD_NAME);

  fs.writeFileSync(outProofPath, proofJsonText, "utf8");
  fs.writeFileSync(outSnippetPath, snippetHtml, "utf8");
  fs.writeFileSync(outPubKeyPath, pubKeyText, "utf8");
  if (path.resolve(outRecordPath) !== path.resolve(verification.recordPath)) {
    fs.writeFileSync(outRecordPath, verification.rawRecordText, "utf8");
  }

  let outVideoPath = null;
  if (copyVideo) {
    outVideoPath = path.join(resolvedOutDir, verification.video.filename);
    if (path.resolve(outVideoPath) !== path.resolve(verification.video.source_path)) {
      fs.copyFileSync(verification.video.source_path, outVideoPath);
    }
    const copiedHash = sha256File(outVideoPath);
    if (copiedHash.sha256 !== verification.video.sha256) {
      throw new Error(`Copied video SHA-256 mismatch at ${outVideoPath}`);
    }
  }

  return {
    ok: true,
    findings: [],
    outDir: resolvedOutDir,
    outputs: {
      verifiedProofJson: outProofPath,
      proofSnippetHtml: outSnippetPath,
      signerPublicKeyJson: outPubKeyPath,
      benchRecordJson: outRecordPath,
      video: outVideoPath,
    },
    proof,
  };
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseCliArgs(argv);
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    printUsage(process.stderr);
    process.exitCode = 2;
    return;
  }

  if (opts.help) {
    printUsage(process.stdout);
    return;
  }

  if (!opts.record || !opts.video || !opts.outDir) {
    process.stderr.write("Error: --record, --video, and --out-dir are all required.\n");
    printUsage(process.stderr);
    process.exitCode = 2;
    return;
  }

  const res = publishLiveBenchProof({
    recordPath: opts.record,
    videoPath: opts.video,
    outDir: opts.outDir,
    trustedKeyPath: opts.trustedKey,
    requirePq: opts.requirePq,
    copyVideo: opts.copyVideo,
    allowExtraFiles: opts.allowExtraFiles,
  });

  if (!res.ok) {
    if (opts.json) {
      process.stdout.write(`${JSON.stringify({ ok: false, findings: res.findings }, null, 2)}\n`);
    } else {
      process.stderr.write("VERIFICATION FAILED (no output written):\n");
      for (const f of res.findings) {
        process.stderr.write(`  - ${f}\n`);
      }
    }
    process.exitCode = 1;
    return;
  }

  if (opts.json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          ok: true,
          outDir: res.outDir,
          outputs: res.outputs,
          signature_profile: res.proof.signature_profile,
          key_id: res.proof.key_id,
          pq_kid: res.proof.pq_kid,
          files_verified_count: res.proof.files_verified_count,
          video_sha256: res.proof.video.sha256,
        },
        null,
        2,
      )}\n`,
    );
  } else {
    process.stdout.write(
      [
        `Verified live bench record offline (${res.proof.signature_profile_description})`,
        `  Key ID:         ${res.proof.key_id}${res.proof.pq_kid ? ` (pq_kid=${res.proof.pq_kid})` : ""}`,
        `  Files verified: ${res.proof.files_verified_count} (all SHA-256 matched)`,
        `  Video SHA-256:  ${res.proof.video.sha256} (${res.proof.video.in_signed_record ? `signed as ${res.proof.video.matched_record_file}` : "derived cut; raw bench media verified"})`,
        `  Output dir:     ${res.outDir}`,
        `    - ${path.basename(res.outputs.verifiedProofJson)}`,
        `    - ${path.basename(res.outputs.proofSnippetHtml)}`,
        `    - ${path.basename(res.outputs.benchRecordJson)}`,
        `    - ${path.basename(res.outputs.signerPublicKeyJson)}`,
        ...(res.outputs.video ? [`    - ${path.basename(res.outputs.video)} (copied + SHA-256 checked)`] : []),
        `  Boundary:       0 PL/SIL software record only; pair with hardwired ISO 13850 E-stop.`,
        "",
      ].join("\n"),
    );
  }
}

const isCliEntry =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isCliEntry) {
  main();
}
