import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildLearningSweepSteps } from "../geometry-kernel.mjs";
import { buildWorldModelSweepBundle } from "../world-model-sweep.mjs";
import { buildMujocoSceneFromSweep } from "../world-model-sim.mjs";
import {
  WORLD_MODEL_BLENDER_SCHEMA,
  buildBlenderGltfFromSweep,
  exportBlenderScene,
  matrixToQuaternion,
  parseObj,
} from "../world-model-blender.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.resolve(HERE, "../world-model-blender.mjs");

// The same fixture and MJCF reader as world-model-sim.test.mjs, so the two exports are compared
// on one scene.
function parseGeomTags(xml) {
  const geoms = [];
  const re = /<geom\b([^<>]*?)\/>/g;
  let m;
  while ((m = re.exec(xml)) !== null) {
    const attrs = {};
    const attrRe = /([a-zA-Z0-9_:-]+)="([^"]*)"/g;
    let am;
    while ((am = attrRe.exec(m[1])) !== null) {
      attrs[am[1]] = am[2];
    }
    geoms.push(attrs);
  }
  return geoms;
}

function makeRichSweepFixture() {
  const cellState = {
    cellName: "bob-bench",
    preset: "so-arm101",
    embodiment: "so-arm101",
    initialized: true,
    tcp_m: [0.16, 0.0, 0.14],
    gripperPct: 80,
    joints: [
      { name: "shoulder_pan", deg: 0 },
      { name: "shoulder_lift", deg: -30 },
      { name: "elbow_flex", deg: 45 },
      { name: "wrist_flex", deg: 15 },
      { name: "wrist_roll", deg: 0 },
      { name: "gripper", deg: 80 },
    ],
    trust: { level: "L0_OBSERVE" },
    charter: { signed: true, kid: "graft-ed25519-real2sim", signatureProfile: "pqc-hybrid-v1" },
    workbenchContext: {
      sensorRig: {
        oakd: { pos_m: [-0.08, 0.0, 0.44], aim_m: [0.16, 0.0, 0.0], calibrated: true },
        helper: { pos_m: [0.14, -0.32, 0.16], aim_m: [0.14, 0.0, 0.04], calibrated: true },
      },
    },
    envelope: {
      workspace: { min_m: [-0.2, -0.34, 0.0], max_m: [0.34, 0.34, 0.25] },
      keepOuts: [
        { id: "table_surface_keepout", label: "Table Surface", min_m: [-0.5, -0.5, -0.2], max_m: [0.5, 0.5, 0.0] },
        { id: "operator_front", label: "Operator Front", min_m: [-0.3, -0.4, 0.0], max_m: [-0.18, 0.4, 0.28] },
        { id: "laptop_zone", label: "Operator Laptop", min_m: [-0.16, 0.22, 0.0], max_m: [0.04, 0.34, 0.22] },
      ],
    },
    limits: { maxVelocityMps: 0.35, maxForceN: 25.0 },
    cameras: {
      overhead: { available: true, live: true },
      wrist: { available: true, live: true },
    },
    iphoneParticipant: {
      connected: true,
      active: true,
      hasLidar: true,
      mode: "lidar",
      rgbSize: [640, 480],
      intrinsics: [500, 500, 320, 240],
      centerDepthMm: 410.0,
      standStable: true,
      standMovedMm: 0.8,
      cameraPose4x4: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
      lastTsUtc: "2026-12-09T17:30:00.000Z",
    },
  };

  const correlatedEntities = [
    {
      entityId: "red_block",
      label: "red_block",
      role: "object",
      isCommonReference: true,
      cameraCount: 2,
      cameras: ["oakd-lite", "usb-webcam"],
      robot_base_xyz_m: [0.18, -0.06, 0.012],
      position_provenance: "CAL",
      fusedDepth: { primaryDepthM: 0.41, primarySource: "oakd-lite", size_m: [0.032, 0.016] },
    },
    {
      entityId: "open_box",
      label: "open_box",
      role: "container",
      isCommonReference: true,
      cameraCount: 2,
      cameras: ["oakd-lite", "iphone-lidar"],
      robot_base_xyz_m: [0.16, 0.10, 0.03],
      position_provenance: "CAL",
      interiorMm: [120, 80, 60],
    },
    {
      entityId: "build_hat_box",
      label: "build_hat_box",
      role: "obstacle",
      isCommonReference: false,
      cameraCount: 1,
      cameras: ["oakd-lite"],
      // Intentionally omit robot_base_xyz_m and size_m to test honest fallback dimensions and placement
      robot_base_xyz_m: null,
      position_provenance: null,
    },
  ];

  const sweepSteps = buildLearningSweepSteps({ presetId: "so-arm101", panSweepDeg: [-24, 0, 24] });
  return buildWorldModelSweepBundle({
    workspaceDir: "/tmp/bob-bench-fixture",
    cellState,
    correlatedEntities,
    envelope: cellState.envelope,
    sweepMetadata: {
      exportedAt: "2026-12-09T17:30:00.000Z",
      trigger: "unit_test_real2sim",
      learningSweepSteps: sweepSteps,
    },
  });
}


/** Structural glTF checks: every index in range, every accessor inside its view, buffer decodes. */
function checkGltf(doc) {
  assert.equal(doc.asset.version, "2.0");
  const bin = Buffer.from(doc.buffers[0].uri.split(",")[1], "base64");
  assert.equal(bin.length, doc.buffers[0].byteLength);
  for (const v of doc.bufferViews) {
    assert(v.byteOffset % 4 === 0, "bufferView aligned to 4 bytes");
    assert(v.byteOffset + v.byteLength <= bin.length, "bufferView inside the buffer");
  }
  for (const a of doc.accessors) {
    const v = doc.bufferViews[a.bufferView];
    const width = a.type === "VEC3" ? 3 : 1;
    assert.equal(a.count * width * 4, v.byteLength, "accessor fills its view");
    if (a.min) {
      const f = new Float32Array(bin.buffer.slice(bin.byteOffset + v.byteOffset, bin.byteOffset + v.byteOffset + v.byteLength));
      for (let k = 0; k < f.length; k += 1) {
        assert(Number.isFinite(f[k]));
        assert(f[k] >= a.min[k % 3] - 1e-6 && f[k] <= a.max[k % 3] + 1e-6, "POSITION inside min/max");
      }
    }
  }
  for (const m of doc.meshes) {
    for (const p of m.primitives) {
      assert(p.attributes.POSITION < doc.accessors.length);
      assert(p.attributes.NORMAL < doc.accessors.length);
      assert(p.material < doc.materials.length);
    }
  }
  const seen = new Set();
  const walk = (i) => {
    assert(i < doc.nodes.length, "node index in range");
    assert(!seen.has(i), "each node has one parent");
    seen.add(i);
    const n = doc.nodes[i];
    if (n.mesh !== undefined) assert(n.mesh < doc.meshes.length);
    if (n.camera !== undefined) assert(n.camera < doc.cameras.length);
    for (const v of [...(n.translation || []), ...(n.rotation || []), ...(n.scale || [])]) assert(Number.isFinite(v));
    if (n.rotation) assert(Math.abs(Math.hypot(...n.rotation) - 1) < 1e-4, "unit quaternion");
    (n.children || []).forEach(walk);
  };
  doc.scenes[0].nodes.forEach(walk);
  assert.equal(seen.size, doc.nodes.length, "every node is in the scene");
}

const byKind = (doc, kind) => doc.nodes.filter((n) => n.extras?.graft_kind === kind && !n.extras?.graft_part);

test("the glTF is well formed, deterministic, and says it is a view with 0 PL/SIL", () => {
  const bundle = makeRichSweepFixture();
  const a = buildBlenderGltfFromSweep(bundle);
  const b = buildBlenderGltfFromSweep(bundle.sweep);
  assert.equal(JSON.stringify(a), JSON.stringify(b), "same scene from the bundle or the raw sweep");
  checkGltf(a);
  const root = a.nodes[a.scenes[0].nodes[0]];
  assert.equal(root.name, "graft_robot_base_frame");
  assert.deepEqual(root.rotation.map((v) => Math.round(v * 1e6) / 1e6), [-0.707107, 0, 0, 0.707107]);
  assert.equal(root.extras.graft_schema, WORLD_MODEL_BLENDER_SCHEMA);
  assert.match(root.extras.graft_notice, /changes no signed bound/);
  assert.match(root.extras.graft_notice, /0 PL\/SIL/);
  assert.match(root.extras.graft_notice, /ISO 13850/);
  const text = JSON.stringify(a);
  assert(!text.includes("\u2014") && !text.includes("\u2014"), "no em-dashes");
});

test("keep-outs are exactly the MuJoCo keep-out boxes", () => {
  const bundle = makeRichSweepFixture();
  const doc = buildBlenderGltfFromSweep(bundle);
  const xml = buildMujocoSceneFromSweep(bundle);
  const bodies = [...xml.matchAll(/<body name="(keepout_[^"]+)" pos="([^"]+)">\s*<geom name="[^"]+" type="box" size="([^"]+)"/g)];
  const keepOuts = byKind(doc, "keep_out");
  assert.equal(keepOuts.length, 3);
  assert.equal(bodies.length, keepOuts.length);
  for (const [, , pos, size] of bodies) {
    const p = pos.split(" ").map(Number);
    const s = size.split(" ").map((v) => Number(v) * 2);
    const match = keepOuts.find((n) => n.translation.every((v, k) => Math.abs(v - p[k]) < 2e-4));
    assert(match, `a glTF keep-out at ${pos}`);
    match.scale.forEach((v, k) => assert(Math.abs(v - s[k]) < 3e-4, `size ${k}: ${v} vs ${s[k]}`));
    assert.equal(match.extras.graft_collision, true);
    assert.equal(match.extras.graft_guessed, false);
  }
});

test("an entity with no measurement is marked guessed, gets the guessed material, and says why", () => {
  const doc = buildBlenderGltfFromSweep(makeRichSweepFixture());
  const hat = doc.nodes.find((n) => n.extras?.graft_id === "build_hat_box");
  assert(hat, "build_hat_box is in the scene");
  assert.equal(hat.extras.graft_guessed, true);
  assert.match(hat.name, /\(guessed\)$/);
  assert.match(hat.extras.graft_position_source, /fallback/);
  assert.equal(doc.materials[doc.meshes[hat.mesh].primitives[0].material].name, "graft_guessed");

  const box = doc.nodes.find((n) => n.extras?.graft_id === "open_box" && !n.extras.graft_part);
  assert(box, "open_box is in the scene");
  assert.equal(box.extras.graft_guessed, false);
  assert.equal(box.children.length, 5, "the open box is a floor and four walls, as in MuJoCo");
  assert(!/guessed/.test(box.name));
});

test("cameras face the way the MuJoCo cameras face", () => {
  const bundle = makeRichSweepFixture();
  const doc = buildBlenderGltfFromSweep(bundle);
  const cams = byKind(doc, "camera");
  assert(cams.length >= 1);
  assert.equal(doc.cameras.length, cams.length);
  const xml = buildMujocoSceneFromSweep(bundle);
  for (const cam of cams) {
    const id = cam.extras.graft_id;
    const m = xml.match(new RegExp(`<body name="cam_rig_${id.replace(/[^A-Za-z0-9_]/g, "_")}[^"]*" pos="([^"]+)" xyaxes="([^"]+)"`));
    if (!m) continue;
    const pos = m[1].split(" ").map(Number);
    cam.translation.forEach((v, k) => assert(Math.abs(v - pos[k]) < 1e-4));
    // Rotate the camera's local x axis by the quaternion: it must be MuJoCo's xyaxes x.
    const [x, y, z, w] = cam.rotation;
    const ax = [1 - 2 * (y * y + z * z), 2 * (x * y + w * z), 2 * (x * z - w * y)];
    const want = m[2].split(" ").map(Number).slice(0, 3);
    ax.forEach((v, k) => assert(Math.abs(v - want[k]) < 1e-3, `x axis ${k}`));
  }
});

test("matrixToQuaternion round-trips every branch", () => {
  const rotations = [
    [[1, 0, 0], [0, 1, 0], [0, 0, 1]],
    [[1, 0, 0], [0, -1, 0], [0, 0, -1]],
    [[-1, 0, 0], [0, 1, 0], [0, 0, -1]],
    [[-1, 0, 0], [0, -1, 0], [0, 0, 1]],
    [[0, -1, 0], [1, 0, 0], [0, 0, 1]],
  ];
  for (const R of rotations) {
    const [x, y, z, w] = matrixToQuaternion(R);
    const back = [
      [1 - 2 * (y * y + z * z), 2 * (x * y - w * z), 2 * (x * z + w * y)],
      [2 * (x * y + w * z), 1 - 2 * (x * x + z * z), 2 * (y * z - w * x)],
      [2 * (x * z - w * y), 2 * (y * z + w * x), 1 - 2 * (x * x + y * y)],
    ];
    R.forEach((row, r) => row.forEach((v, c) => assert(Math.abs(v - back[r][c]) < 1e-4)));
  }
});

test("a live .obj mesh is carried, and a broken one is skipped", () => {
  const obj = "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\nf 1 2 3 4\nf 1 2 99\n";
  assert.equal(parseObj(obj).triangles.length, 2, "quad fanned to two; out-of-range face dropped");
  const doc = buildBlenderGltfFromSweep(makeRichSweepFixture(), {
    liveMeshes: [{ meshId: "live_env_obstacles", objText: obj, sourceSensors: ["oakd"] }, { meshId: "empty", objText: "" }],
  });
  checkGltf(doc);
  const live = byKind(doc, "live_mesh");
  assert.equal(live.length, 1);
  assert.deepEqual(live[0].extras.graft_source_sensors, ["oakd"]);
  assert.equal(live[0].extras.graft_triangles, 2);
});

test("exporting writes scene.gltf and nothing else in the cell", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-blender-"));
  try {
    const sweepPath = path.join(dir, "sweep.json");
    fs.writeFileSync(sweepPath, JSON.stringify(makeRichSweepFixture().sweep));
    const before = fs.readdirSync(dir).sort();
    const res = exportBlenderScene(dir, { sweepPath });
    assert.equal(res.path, path.join(dir, ".robot-gate", "world_model_sweep", "scene.gltf"));
    assert(res.guessed >= 1);
    checkGltf(JSON.parse(fs.readFileSync(res.path, "utf8")));
    assert.deepEqual(fs.readdirSync(dir).sort(), [...before, ".robot-gate"].sort());
    assert.deepEqual(fs.readdirSync(path.join(dir, ".robot-gate")), ["world_model_sweep"]);
    assert.deepEqual(fs.readdirSync(path.join(dir, ".robot-gate", "world_model_sweep")), ["scene.gltf"]);
    assert.equal(fs.statSync(res.path).mode & 0o777, 0o600);

    const cli = spawnSync(process.execPath, [SCRIPT, "--dir", dir, "--sweep", sweepPath, "--json"], { encoding: "utf8" });
    assert.equal(cli.status, 0, cli.stderr);
    assert.equal(JSON.parse(cli.stdout).schema, WORLD_MODEL_BLENDER_SCHEMA);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
