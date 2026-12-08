// Unit & integration tests for Graft Robotics 4-tier Latency Cascade & Signed Cell Swap Memory
// Run: node --test scripts/tests/cell-memory.test.mjs

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  CELL_MEMORY_SAFETY_NOTICE,
  CELL_MEMORY_SCHEMA,
  EMBEDDING_DIM,
  activateAdapter,
  computePackSha256,
  computeVisualSpatialEmbedding,
  cosineSimilarity,
  exportTrainingJsonl,
  forgetEntry,
  getActiveMemoryPath,
  getCellMemorySummary,
  getMemoryPackPath,
  getWorkbenchMemoryState,
  initCellMemory,
  listMemoryPacks,
  loadCellMemory,
  recallEntry,
  recordCascadeLatency,
  registerAdapter,
  rememberEntry,
  setCascadePolicy,
  signCellMemoryPack,
  swapMemoryPack,
  validateLoopbackEndpoint,
  verifyCellMemory,
  verifyCellMemoryPack,
} from "../cell-memory.mjs";
import {
  loadCellState,
  parseGateIntegrations,
  readOssStackStatus,
  scaffoldCell,
} from "../cell-scaffolder.mjs";
import { canonicalizeJcs, sha256Hex } from "../geometry-kernel.mjs";
import { PROFILE_HYBRID, generateHybridKeypair, loadPublicKey, loadSigningKey, signEd25519OnlyForTests, signHybrid } from "../pqsig.mjs";
import { configureWatchSpace, queryLocalVlmFit, runWatchSpaceTick } from "../watch-space.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(HERE, "..", "..");

function makeTmpDir(prefix = "graft-cell-mem-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function withMockServer(handler) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(handler);
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((r) => srv.close(r)),
      });
    });
  });
}

function readReqBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

test("graft.cell_memory/0.1 RFC 8785 JCS + pqc-hybrid-v1 sign, verify, tamper & downgrade protection", () => {
  const dir = makeTmpDir();
  try {
    scaffoldCell({ workspaceDir: dir, preset: "so-arm101", cellName: "mem-qa-cell" });
    const pack = initCellMemory(dir, { packId: "default" });

    assert.equal(pack.schema, CELL_MEMORY_SCHEMA);
    assert.equal(pack.pack_id, "default");
    assert.match(pack.pack_sha256, /^[0-9a-f]{64}$/);
    assert.equal(pack.pack_sha256, computePackSha256(pack));
    assert.equal(pack.signature.alg, PROFILE_HYBRID);
    assert.equal(pack.signature.canonicalization, "RFC8785-JCS");
    assert.match(pack.signature.pq_kid, /^[0-9a-f]{8}$/);
    assert.match(pack.signature.sig, /^pqc-hybrid-v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    assert(pack.safety_notice.includes("0 PL/SIL"));
    assert(pack.safety_notice.includes("ISO 13850"));

    // Verify clean pack (including strict requirePq)
    const ver = verifyCellMemory(dir, { requirePq: true });
    assert.equal(ver.valid, true, ver.reason);
    assert.equal(ver.profile, PROFILE_HYBRID);

    // 1-byte tamper on pack body MUST fail closed
    const tampered = structuredClone(pack);
    tampered.cell_id = "mem-qa-celL";
    const tVer = verifyCellMemoryPack(tampered, null, { workspaceDir: dir });
    assert.equal(tVer.valid, false, "tampered body must fail closed");

    // Tampering pack_sha256 MUST fail closed
    const badHash = structuredClone(pack);
    badHash.pack_sha256 = "0".repeat(64);
    assert.equal(verifyCellMemoryPack(badHash, null, { workspaceDir: dir }).valid, false);

    // Stripping ML-DSA half (Ed25519-only downgrade from hybrid key) MUST fail closed
    const kp = generateHybridKeypair();
    const key = loadSigningKey(kp.privateKeyJson);
    const pub = loadPublicKey(kp.publicKeyJson);
    const signedByKp = signCellMemoryPack(pack, key);
    assert.equal(verifyCellMemoryPack(signedByKp, pub, { requirePq: true }).valid, true);

    const { signature: _s, ...unsignedWithHash } = signedByKp;
    const edOnlySig = signEd25519OnlyForTests(Buffer.from(canonicalizeJcs(unsignedWithHash), "utf8"), key).toString("base64");
    const downgraded = {
      ...unsignedWithHash,
      signature: { alg: "ed25519", kid: signedByKp.signature.kid, sig: edOnlySig },
    };
    const dgVer = verifyCellMemoryPack(downgraded, pub);
    assert.equal(dgVer.valid, false, "downgrade from hybrid key must reject");
    assert.match(dgVer.reason, /downgrade rejected/);

    // Verifier accepts BOTH single-object signature AND array signature + sha256: prefix tolerance
    const arraySigPack = {
      ...signedByKp,
      signature: [signedByKp.signature],
    };
    assert.equal(verifyCellMemoryPack(arraySigPack, pub, { requirePq: true }).valid, true);

    // Re-sign with "sha256:" prefix in pack_sha256 to prove cross-engine prefix tolerance
    const { pack_sha256: rawHex, signature: _s2, ...bodyOnly } = signedByKp;
    const prefixedDoc = { ...bodyOnly, pack_sha256: `sha256:${rawHex}` };
    const preCanon = canonicalizeJcs(prefixedDoc);
    const preSig = signHybrid(Buffer.from(preCanon, "utf8"), key);
    const preSigned = {
      ...prefixedDoc,
      signature: [{
        alg: PROFILE_HYBRID,
        kid: signedByKp.signature.kid,
        pq_kid: key.pqKid,
        sig: preSig,
      }],
    };
    assert.equal(verifyCellMemoryPack(preSigned, pub, { requirePq: true }).valid, true);
    // Missing 0 PL/SIL safety notice fails closed
    const noNotice = { ...signedByKp, safety_notice: "some notice without safety credit" };
    assert.equal(verifyCellMemoryPack(noNotice, pub).valid, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("deterministic T1 visual/spatial embedder and <10ms recall matcher (cosine + size_mm + STS3215 load)", () => {
  const dir = makeTmpDir();
  try {
    scaffoldCell({ workspaceDir: dir, preset: "so-arm101", cellName: "t1-speed-cell" });
    const emb1 = computeVisualSpatialEmbedding({ label: "red_lego_brick", role: "object", sizeMm: [16, 32, 10], xyz_m: [0.1, -0.1, 0.06] });
    const emb2 = computeVisualSpatialEmbedding({ label: "red lego brick", role: "object", sizeMm: [16, 32, 10], xyz_m: [0.12, -0.09, 0.06] });
    const embOther = computeVisualSpatialEmbedding({ label: "ceramic_coffee_mug", role: "hazard", sizeMm: [85, 85, 95], xyz_m: [0.1, -0.1, 0.06] });
    assert.equal(emb1.length, EMBEDDING_DIM);
    assert(cosineSimilarity(emb1, emb2) > 0.96, "equivalent object labels/sizes must have high cosine similarity");
    assert(cosineSimilarity(emb1, embOther) < 0.65, "distinct objects must separate cleanly");

    // Populate 40 entries to benchmark realistic pack size on Pi 5 CPU
    rememberEntry(dir, {
      label: "red_lego_brick",
      role: "object",
      policy: "allow",
      sizeMm: [16, 32, 10],
      xyz_m: [0.10, -0.10, 0.06],
      graspPrior: { dx_m: 0, dy_m: 0, dz_m: -0.004, yaw_deg: 0, gripper_pct: 32, expected_load_pct: 18, success_count: 4, failure_count: 0 },
      sourceTier: "T2_LOCAL_VLM",
    });
    rememberEntry(dir, {
      label: "glass_beaker",
      role: "hazard",
      policy: "veto_hazard",
      hazardTags: ["fragile", "glass"],
      sizeMm: [55, 55, 90],
      xyz_m: [0.14, 0.04, 0.06],
      sourceTier: "T2_LOCAL_VLM",
    });

    // Warm cache + time T1 recall
    const warm = recallEntry(dir, { label: "red_lego_brick", role: "object", sizeMm: [16, 31, 10], servoLoadPct: 19 });
    assert.equal(warm.hit, true);
    assert.equal(warm.tierUsed, "T1_MEMORY");
    assert(warm.confidence >= 0.9, `expected high confidence, got ${warm.confidence}`);
    assert.equal(warm.graspPrior?.gripper_pct, 32);
    assert(warm.latencyMs < 10, `expected <10ms T1 recall, got ${warm.latencyMs}ms`);

    // Second cached lookup must be sub-5ms on Pi 5 CPU
    const fast = recallEntry(dir, { label: "red_lego_brick", role: "object", sizeMm: [16, 32, 10], servoLoadPct: 18 });
    assert.equal(fast.hit, true);
    assert(fast.latencyMs < 5, `expected <5ms cached T1 recall, got ${fast.latencyMs}ms`);

    // Hazard recall hits veto_hazard
    const haz = recallEntry(dir, { label: "glass_beaker", role: "hazard", sizeMm: [54, 56, 88] });
    assert.equal(haz.hit, true);
    assert.equal(haz.policy, "veto_hazard");
    assert(haz.hazardTags.includes("fragile"));

    // Novel distinct object misses cleanly
    const miss = recallEntry(dir, { label: "titanium_gear_housing", role: "object", sizeMm: [45, 45, 25] });
    assert.equal(miss.hit, false);
    assert.equal(miss.tierUsed, "T1_MISS");

    // Forget removes entry and re-signs
    const fg = forgetEntry(dir, "glass_beaker");
    assert.equal(fg.ok, true);
    assert.equal(verifyCellMemory(dir, { requirePq: true }).valid, true);
    assert.equal(recallEntry(dir, { label: "glass_beaker", role: "hazard", sizeMm: [55, 55, 90] }).hit, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("swappable .graftmem packs, adjustable LoRA/ONNX adapters, SHA-256 pinning & loopback validation", () => {
  const dir = makeTmpDir();
  try {
    scaffoldCell({ workspaceDir: dir, preset: "so-arm101", cellName: "swap-cell" });
    rememberEntry(dir, { label: "brick_pack_a", role: "object", policy: "allow", sizeMm: [16, 32, 10] });

    // Create & swap to a second pack ("kitting_v2")
    const sw = swapMemoryPack(dir, "kitting_v2", { createIfMissing: true });
    assert.equal(sw.ok, true);
    assert.equal(sw.created, true);
    assert.equal(sw.previousPackId, "default");
    assert.equal(sw.pack.pack_id, "kitting_v2");
    assert.equal(sw.pack.entries.length, 0);

    rememberEntry(dir, { label: "pcb_tray_clip", role: "object", policy: "allow", sizeMm: [20, 24, 12] });
    const packs = listMemoryPacks(dir);
    assert.equal(packs.length, 2);
    assert(packs.some((p) => p.pack_id === "kitting_v2" && p.active === true && p.signatureValid === true));
    assert(packs.some((p) => p.pack_id === "default" && p.active === false && p.entryCount === 1));

    // Swap back to default and confirm original entry is intact
    const swBack = swapMemoryPack(dir, "default");
    assert.equal(swBack.ok, true);
    assert.equal(recallEntry(dir, { label: "brick_pack_a", sizeMm: [16, 32, 10] }).hit, true);

    // Tamper kitting_v2 on disk -> swap MUST fail closed
    const kitPath = getMemoryPackPath(dir, "kitting_v2");
    const kitDoc = JSON.parse(fs.readFileSync(kitPath, "utf8"));
    kitDoc.entries[0].label = "tampered_label";
    fs.writeFileSync(kitPath, JSON.stringify(kitDoc, null, 2));
    const badSwap = swapMemoryPack(dir, "kitting_v2");
    assert.equal(badSwap.ok, false, "swap to tampered pack must fail closed");

    // Register local ONNX micro-head adapter (auto-hashes file on disk)
    const adFile = path.join(dir, ".robot-gate", "memory", "adapters", "grasp_micro_head.onnx");
    fs.mkdirSync(path.dirname(adFile), { recursive: true });
    fs.writeFileSync(adFile, Buffer.from("synthetic-onnx-weights-v1"));
    const expectedSha = sha256Hex(fs.readFileSync(adFile));

    const reg = registerAdapter(dir, {
      id: "grasp-head-v1",
      kind: "onnx_grasp_head",
      baseModel: "graft_det_v1",
      backend: "onnxruntime",
      pathOrRef: ".robot-gate/memory/adapters/grasp_micro_head.onnx",
      active: true,
    });
    assert.equal(reg.ok, true);
    assert.equal(reg.adapter.sha256, expectedSha);
    assert.equal(reg.adapter.safety_credit, "0_PL_SIL");
    assert.equal(verifyCellMemory(dir, { requirePq: true, checkAdapterFiles: true }).valid, true);

    // Tamper adapter file on disk -> verifyCellMemory AND activateAdapter MUST fail closed
    fs.writeFileSync(adFile, Buffer.from("tampered-weights"));
    assert.equal(verifyCellMemory(dir, { checkAdapterFiles: true }).valid, false);
    const badAct = activateAdapter(dir, "grasp-head-v1", { active: true });
    assert.equal(badAct.ok, false, "activating tampered local adapter must fail closed");

    // Restore adapter file and register a vLLM LoRA adapter with explicit SHA-256
    fs.writeFileSync(adFile, Buffer.from("synthetic-onnx-weights-v1"));
    const loraSha = sha256Hex("gemma4-e2b-cell-lora-v1");
    const regLora = registerAdapter(dir, {
      id: "cell_lora_v1",
      kind: "lora_vlm",
      baseModel: "gemma4:e2b",
      backend: "vllm",
      pathOrRef: "lora://cell_lora_v1",
      sha256: loraSha,
      active: true,
    });
    assert.equal(regLora.ok, true);
    assert.equal(loadCellMemory(dir).cascade_policy.t2_local_vlm.adapter, "cell_lora_v1");

    // Loopback-only validation
    assert.equal(validateLoopbackEndpoint("http://127.0.0.1:8000", "vllm"), "http://127.0.0.1:8000");
    assert.equal(validateLoopbackEndpoint("http://localhost:11434", "ollama"), "http://localhost:11434");
    assert.throws(() => validateLoopbackEndpoint("https://remote.example.com:8000", "vllm"), /loopback-only/);
    assert.throws(() => setCascadePolicy(dir, { localVlmEndpoint: "http://192.168.1.99:8000" }), /loopback-only/);

    // Dataset export
    const exp = exportTrainingJsonl(dir, { format: "all" });
    assert.equal(exp.ok, true);
    assert(exp.recordCount >= 2);
    assert.match(exp.sha256, /^[0-9a-f]{64}$/);
    assert(fs.existsSync(exp.outPath));
    assert(exp.colabCommand.includes("trainer/colab_consolidate.sh"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Watch Space 4-tier Latency Cascade: T0 monotonic guard, T1 <10ms skip-VLM, T2 ollama/vllm/llama_cpp & auto-ratchet", async () => {
  const dir = makeTmpDir();
  const calls = [];
  let nextAllow = true;
  let nextReason = "Small safe plastic block";

  const mockSrv = await withMockServer(async (req, res) => {
    const raw = await readReqBody(req);
    const body = raw ? JSON.parse(raw) : {};
    calls.push({ url: req.url, body });
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/api/generate") {
      res.end(JSON.stringify({ response: JSON.stringify({ allow: nextAllow, hazard_tags: nextAllow ? [] : ["sharp_edge"], reason: nextReason }) }));
      return;
    }
    if (req.url === "/v1/chat/completions") {
      res.end(
        JSON.stringify({
          choices: [
            {
              message: {
                content: JSON.stringify({ allow: nextAllow, hazard_tags: nextAllow ? [] : ["fragile_glass"], reason: nextReason }),
              },
            },
          ],
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end("{}");
  });

  try {
    scaffoldCell({ workspaceDir: dir, preset: "so-arm101", cellName: "cascade-cell" });
    const cellState = loadCellState(dir);
    initCellMemory(dir, { packId: "default" });

    // 1. Direct queryLocalVlmFit across all 3 loopback backends (ollama, vllm multi-LoRA, llama_cpp)
    const testObj = { label: "blue_block", sizeMm: [18, 28, 12] };
    const rOllama = await queryLocalVlmFit(testObj, { localVlmBackend: "ollama", localVlmEndpoint: mockSrv.url, localVlmModel: "gemma4:e2b" }, { timeoutMs: 8000 });
    assert.equal(rOllama.used, true);
    assert.equal(rOllama.backend, "ollama");
    assert.equal(calls[calls.length - 1].url, "/api/generate");

    const rVllm = await queryLocalVlmFit(testObj, {
      localVlmBackend: "vllm",
      localVlmEndpoint: mockSrv.url,
      localVlmModel: "gemma4:e2b",
      localVlmAdapter: "cell_lora_v1",
    }, { timeoutMs: 8000 });
    assert.equal(rVllm.used, true);
    assert.equal(rVllm.backend, "vllm");
    assert.equal(calls[calls.length - 1].url, "/v1/chat/completions");
    assert.equal(calls[calls.length - 1].body.model, "cell_lora_v1", "vLLM multi-LoRA must route adapter via model field");

    const rLlama = await queryLocalVlmFit(testObj, {
      localVlmBackend: "llama_cpp",
      localVlmEndpoint: mockSrv.url,
      localVlmModel: "gemma4:e2b",
      localVlmAdapter: "adapters/cell.gguf",
    }, { timeoutMs: 8000 });
    assert.equal(rLlama.used, true);
    assert.equal(rLlama.backend, "llama_cpp");
    assert.equal(calls[calls.length - 1].body.lora?.[0]?.path, "adapters/cell.gguf");

    // 2. Auto-ratchet flow: Tick 1 (novel object) misses T1 -> calls T2 vLLM -> auto-ratchets into T1 -> Tick 2 hits T1 (<10ms) with 0 VLM calls!
    calls.length = 0;
    configureWatchSpace(dir, {
      enabled: true,
      mode: "shadow_l0",
      useCellMemory: true,
      autoRatchetMemory: true,
      useLocalVlm: true,
      localVlmBackend: "vllm",
      localVlmEndpoint: mockSrv.url,
      localVlmModel: "gemma4:e2b",
      localVlmAdapter: "cell_lora_v1",
      targetContainer: { label: "open_box", interiorMm: [120, 80, 60], clearanceMarginMm: 8 },
      gripperMaxWidthMm: 42,
    }, "so-arm101");

    const novelObj = [{ id: "obj-green-1", label: "green_token", role: "object", source: "scene_mark", xyz_m: [0.10, -0.10, 0.06], sizeMm: [18, 28, 12], settledS: 2.5 }];
    const tick1 = await runWatchSpaceTick({ workspaceDir: dir, cellState, observedObjects: novelObj, liveMode: true });
    assert.equal(calls.length, 1, "Tick 1 must call T2 local VLM on T1 miss");
    assert.equal(tick1.decisions[0]?.tierUsed, "T2_LOCAL_VLM");
    assert.equal(tick1.decisions[0]?.ratcheted, true, "Tick 1 verified T2 decision must auto-ratchet into T1 memory");
    assert.equal(tick1.decisions[0]?.gateApproved, true);

    const tick2 = await runWatchSpaceTick({ workspaceDir: dir, cellState, observedObjects: novelObj, liveMode: true });
    assert.equal(calls.length, 1, "Tick 2 MUST skip T2 local VLM completely on T1 Swap Memory hit!");
    assert.equal(tick2.decisions[0]?.tierUsed, "T1_MEMORY");
    assert(tick2.decisions[0]?.latencyMs < 10, `Tick 2 T1 hit latency must be <10ms, got ${tick2.decisions[0]?.latencyMs}ms`);
    assert.equal(tick2.lastTierUsed, "T1_MEMORY");
    assert(tick2.t1HitRatePct > 0);
    assert.equal(tick2.activePackId, "default");
    assert.match(tick2.activePackSha256, /^[0-9a-f]{64}$/);
    assert.equal(tick2.lastPlan?.cascadeProvenance?.tierUsed, "T1_MEMORY");

    // 3. Auto-ratchet T2 hazard veto -> Tick 2 catches hazard at T1 (<10ms, 0 VLM calls)
    nextAllow = false;
    nextReason = "Fragile glass vial detected";
    const vialObj = [{ id: "obj-vial-1", label: "sample_vial", role: "object", source: "scene_mark", xyz_m: [0.12, -0.08, 0.06], sizeMm: [20, 20, 45], settledS: 2.5 }];
    const hazTick1 = await runWatchSpaceTick({ workspaceDir: dir, cellState, observedObjects: vialObj, liveMode: true });
    assert.equal(calls.length, 2, "Novel hazard must hit T2 local VLM once");
    assert.equal(hazTick1.decisions[0]?.verdict, "SKIP_LOCAL_VLM_REJECTED");
    assert.equal(hazTick1.decisions[0]?.ratcheted, true);

    const hazTick2 = await runWatchSpaceTick({ workspaceDir: dir, cellState, observedObjects: vialObj, liveMode: true });
    assert.equal(calls.length, 2, "Ratcheted hazard veto MUST hit T1 memory and skip T2 VLM!");
    assert.equal(hazTick2.decisions[0]?.verdict, "SKIP_MEMORY_HAZARD_VETO");
    assert.equal(hazTick2.decisions[0]?.tierUsed, "T1_MEMORY");
    assert(hazTick2.decisions[0]?.latencyMs < 10);

    // 4. Monotonic safety invariant: even if memory has allow for "human_hand" or out-of-bounds target, T0 ALWAYS wins!
    rememberEntry(dir, { label: "human_hand", role: "object", policy: "allow", sizeMm: [20, 20, 20] });
    const handTick = await runWatchSpaceTick({
      workspaceDir: dir,
      cellState,
      observedObjects: [{ id: "hand-1", label: "human_hand", role: "object", source: "scene_mark", xyz_m: [0.10, -0.10, 0.06], sizeMm: [20, 20, 20], settledS: 2.5 }],
      liveMode: true,
    });
    assert.equal(handTick.status, "HOLD_HAND_INTRUSION", "T0 hand intrusion MUST override any memory allow entry");
    assert.equal(handTick.lastPlan, null);

    // Out-of-bounds target even with T1 allow hit MUST fail T0 swept-path gate
    const oobTick = await runWatchSpaceTick({
      workspaceDir: dir,
      cellState,
      observedObjects: [{ id: "oob-1", label: "green_token", role: "object", source: "scene_mark", xyz_m: [0.95, 0.0, 0.06], sizeMm: [18, 28, 12], settledS: 2.5 }],
      liveMode: true,
    });
    assert.equal(oobTick.decisions[0]?.verdict, "GATE_DENY", "T1 memory hit MUST NEVER widen Envelope 0.2 bounds");
    assert.equal(oobTick.decisions[0]?.gateApproved, false);
  } finally {
    await mockSrv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("cell-scaffolder opt-in integrations default strictly OFF and enable cleanly on optIn", () => {
  const dirDef = makeTmpDir("graft-scaf-def-");
  const dirOpt = makeTmpDir("graft-scaf-opt-");
  try {
    scaffoldCell({ workspaceDir: dirDef, preset: "so-arm101", cellName: "default-cell" });
    const defInt = parseGateIntegrations(fs.readFileSync(path.join(dirDef, "gate.yaml"), "utf8"));
    assert.equal(defInt.cell_memory.enabled, false);
    assert.equal(defInt.local_vlm.enabled, false);
    assert.equal(defInt.micro_head.enabled, false);
    const defStack = readOssStackStatus(dirDef);
    assert.equal(defStack.optIn.cell_memory.enabled, false);
    assert.equal(defStack.optIn.local_vlm.enabled, false);
    assert.equal(defStack.optIn.micro_head.enabled, false);

    scaffoldCell({
      workspaceDir: dirOpt,
      preset: "so-arm101",
      cellName: "optin-cell",
      optIn: { cellMemory: true, localVlm: true, microHead: true },
    });
    const optInt = parseGateIntegrations(fs.readFileSync(path.join(dirOpt, "gate.yaml"), "utf8"));
    assert.equal(optInt.cell_memory.enabled, true);
    assert.equal(optInt.local_vlm.enabled, true);
    assert.equal(optInt.micro_head.enabled, true);
    const optStack = readOssStackStatus(dirOpt);
    assert.equal(optStack.optIn.cell_memory.enabled, true);
    assert.equal(optStack.optIn.local_vlm.enabled, true);
    assert.equal(optStack.optIn.micro_head.enabled, true);
  } finally {
    fs.rmSync(dirDef, { recursive: true, force: true });
    fs.rmSync(dirOpt, { recursive: true, force: true });
  }
});

test("live MCP workbench-mcp exposes cell_memory, workbench_memory_state, workbench_memory_action & cascadeProvenance", async () => {
  const dir = makeTmpDir("graft-mcp-mem-");
  const dataDir = makeTmpDir("graft-mcp-data-");
  scaffoldCell({ workspaceDir: dir, preset: "so-arm101", cellName: "mcp-mem-cell" });

  const proc = spawn(process.execPath, [path.join(PLUGIN_ROOT, "scripts/workbench-mcp.mjs")], {
    cwd: dir,
    env: {
      ...process.env,
      GRAFT_WORKSPACE_DIR: dir,
      GRAFT_DATA_DIR: dataDir,
      GRAFT_CELL_URL: "http://127.0.0.1:19875",
      GRAFT_GATEWAY_URL: "http://127.0.0.1:19880",
      GRAFT_DEPTH_URL: "http://127.0.0.1:19887",
      GRAFT_LIDAR_URL: "http://127.0.0.1:19888",
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let nextId = 1;
  const pending = new Map();
  const rl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const t = line.trim();
    if (!t) return;
    const msg = JSON.parse(t);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(msg.error.message));
      else p.resolve(msg.result);
    }
  });
  const req = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      pending.set(id, { resolve, reject });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  const call = (name, args = {}) => req("tools/call", { name, arguments: { workspaceDir: dir, ...args } });

  try {
    await req("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "mem-test", version: "1.0" } });

    const listed = await req("tools/list", {});
    const names = listed.tools.map((t) => t.name);
    assert(names.includes("cell_memory"));
    assert(names.includes("workbench_memory_state"));
    assert(names.includes("workbench_memory_action"));

    // Remember via model tool cell_memory
    const rem = await call("cell_memory", {
      action: "remember",
      label: "yellow_cube",
      role: "object",
      policy: "allow",
      sizeMm: [20, 20, 20],
      xyz_m: [0.14, 0.02, 0.08],
    });
    assert(!rem.isError);
    assert.equal(rem.structuredContent.ok, true);
    assert.equal(rem.structuredContent.summary.entryCount, 1);
    assert.equal(rem.structuredContent.summary.signatureValid, true);

    // Recall via model tool cell_memory
    const rec = await call("cell_memory", {
      action: "recall",
      label: "yellow_cube",
      role: "object",
      sizeMm: [20, 20, 20],
    });
    assert(!rec.isError);
    assert.equal(rec.structuredContent.result.hit, true);
    assert.equal(rec.structuredContent.result.tierUsed, "T1_MEMORY");

    // Read via app-only workbench_memory_state
    const st = await call("workbench_memory_state", { verify: true });
    assert(!st.isError);
    assert.equal(st.structuredContent.initialized, true);
    assert.equal(st.structuredContent.signature.valid, true);
    assert.equal(st.structuredContent.entries.length, 1);

    // Pin & activate adapter via workbench_memory_action
    const sha = sha256Hex("adapter-test-v1");
    const reg = await call("workbench_memory_action", {
      action: "register_adapter",
      adapterId: "gemma4-cell-lora",
      kind: "lora_vlm",
      baseModel: "gemma4:e2b",
      backend: "vllm",
      pathOrRef: "lora://gemma4-cell-lora",
      sha256: sha,
      active: false,
    });
    assert(!reg.isError && reg.structuredContent.ok === true);

    const act = await call("workbench_memory_action", { action: "activate_adapter", adapterId: "gemma4-cell-lora" });
    assert(!act.isError && act.structuredContent.summary.activeAdapterId === "gemma4-cell-lora");

    // Verify get_cell_status exposes compact cellMemory summary
    const status = await call("get_cell_status", {});
    assert(!status.isError);
    const cm = status.structuredContent.cellMemory;
    assert.equal(cm.activePackId, "default");
    assert.equal(cm.entryCount, 1);
    assert.equal(cm.signatureValid, true);
    assert.equal(cm.activeAdapterId, "gemma4-cell-lora");
    assert.equal(typeof cm.t1HitRatePct, "number");

    // Export dataset via workbench_memory_action (format: "jsonl" matching UI)
    const exp = await call("workbench_memory_action", { action: "export_dataset", format: "jsonl" });
    assert(!exp.isError && exp.structuredContent.result.recordCount >= 2);

    // Annotate scene mark + propose_motion auto-attaches T1 cascadeProvenance
    await call("annotate_scene", { label: "yellow_cube", role: "object", kind: "point", x: 0.5, y: 0.5 });
    const prop = await call("propose_motion", {
      goal: "Hover over yellow_cube",
      target_mark: "yellow_cube",
      action: "hover",
    });
    assert(!prop.isError);
    assert.equal(prop.structuredContent.cascadeProvenance?.tierUsed, "T1_MEMORY");
    assert.equal(prop.structuredContent.cascadeProvenance?.packId, "default");
    assert.equal(prop.structuredContent.cascadeProvenance?.adapterId, "gemma4-cell-lora");

    // Verify signature via workbench_memory_action
    const ver = await call("workbench_memory_action", { action: "verify", requirePq: true });
    assert(!ver.isError && ver.structuredContent.result.valid === true);
    assert(String(ver.structuredContent.safetyNotice).includes("0 PL/SIL"));
  } finally {
    proc.stdin.end();
    await new Promise((r) => {
      const t = setTimeout(() => { try { proc.kill("SIGKILL"); } catch {} r(); }, 1000);
      proc.once("exit", () => { clearTimeout(t); r(); });
    });
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});
