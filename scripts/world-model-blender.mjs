/**
 * Graft Robotics - World-Model Sweep -> glTF 2.0 scene for Blender (and any glTF viewer)
 * Schema: graft.world_model_blender/0.1 (consumes graft.world_model_sweep/0.1)
 *
 * A VIEW, NOT A SOURCE OF TRUTH. This writes the same scene the MuJoCo bridge builds
 * (world-model-sim.mjs) as a glTF file Blender opens with File > Import > glTF, or that
 * Blender MCP loads with `bpy.ops.import_scene.gltf`. It uses the MuJoCo bridge's own
 * resolvers, so every box here is the box MuJoCo collides with. Nothing read back from Blender
 * changes a signed bound, a keep-out or a plan: editing this scene in Blender edits a picture.
 *
 * GUESSES ARE LABELLED. Every object carries glTF `extras` (Blender shows them as custom
 * properties): what it is, where its position and size came from, and `graft_guessed: true`
 * when the sweep had no measurement and a fallback filled it in. Guessed objects get their own
 * material and a "(guessed)" name, so they are never mistaken for scanned geometry.
 *
 * Read-only: no motors, no network, no write to sim_handoff.json or any signed file.
 * 0 PL/SIL; never replaces a hardwired ISO 13850 emergency stop or an ISO 12100 risk assessment.
 *
 * Zero external dependencies - Node.js >= 20 ESM only.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  HARDWARE_ESTOP_REQUIRED,
  ROBOT_BASE_FRAME,
  SAFETY_CREDIT,
  WORLD_MODEL_SWEEP_SCHEMA,
  buildLookAtCameraToBaseMatrix,
  normalizeProvenanceTag,
  opencvToOpenglMatrix,
  orthonormalizeSe3,
  validateSe3Matrix,
} from "./world-model-sweep.mjs";
import {
  classifyCorrelatedEntity,
  loadOrBuildSweepForWorkspace,
  normalizeSweepInput,
  resolveEnvelopeAndLimits,
  resolveSweepCameras,
  resolveTabletopZ,
} from "./world-model-sim.mjs";

export const WORLD_MODEL_BLENDER_SCHEMA = "graft.world_model_blender/0.1";
export const WORLD_MODEL_BLENDER_SCENE_REL = ".robot-gate/world_model_sweep/scene.gltf";
export const WORLD_MODEL_BLENDER_NOTICE =
  "View only: a picture of the robot-gate world model for Blender. Editing it changes no signed bound, keep-out or plan. 0 PL/SIL; never replaces a hardwired ISO 13850 emergency stop or an ISO 12100 risk assessment.";

/** z-up robot base frame -> glTF's y-up: -90 degrees about X. Blender's importer undoes it. */
const Z_UP_TO_Y_UP = [-Math.SQRT1_2, 0, 0, Math.SQRT1_2];

const MATERIALS = Object.freeze({
  tabletop: { rgba: [0.2, 0.24, 0.3, 1], blend: false },
  base: { rgba: [0.25, 0.3, 0.38, 1], blend: false },
  keep_in: { rgba: [0.14, 0.78, 0.48, 0.08], blend: true },
  keep_out: { rgba: [0.88, 0.18, 0.18, 0.45], blend: true },
  open_container: { rgba: [0.72, 0.56, 0.36, 0.95], blend: true },
  dynamic_object: { rgba: [0.45, 0.54, 0.64, 1], blend: false },
  red_block: { rgba: [0.86, 0.16, 0.14, 1], blend: false },
  static_obstacle: { rgba: [0.88, 0.18, 0.18, 0.9], blend: true },
  generic_rigid: { rgba: [0.45, 0.54, 0.64, 0.92], blend: true },
  camera_housing: { rgba: [0.4, 0.65, 0.85, 0.9], blend: true },
  // Magenta, translucent: nobody reads this as scanned geometry.
  guessed: { rgba: [0.85, 0.2, 0.85, 0.35], blend: true },
  live_mesh: { rgba: [0.55, 0.6, 0.65, 0.6], blend: true },
});

function r5(v) {
  return Math.round(Number(v) * 1e5) / 1e5;
}

/** Rotation matrix (3x3, rows) to a unit quaternion [x, y, z, w]. */
export function matrixToQuaternion(m) {
  const [[a, b, c], [d, e, f], [g, h, i]] = m;
  const trace = a + e + i;
  let x;
  let y;
  let z;
  let w;
  if (trace > 0) {
    const s = Math.sqrt(trace + 1) * 2;
    w = 0.25 * s;
    x = (h - f) / s;
    y = (c - g) / s;
    z = (d - b) / s;
  } else if (a > e && a > i) {
    const s = Math.sqrt(1 + a - e - i) * 2;
    w = (h - f) / s;
    x = 0.25 * s;
    y = (b + d) / s;
    z = (c + g) / s;
  } else if (e > i) {
    const s = Math.sqrt(1 + e - a - i) * 2;
    w = (c - g) / s;
    x = (b + d) / s;
    y = 0.25 * s;
    z = (f + h) / s;
  } else {
    const s = Math.sqrt(1 + i - a - e) * 2;
    w = (d - b) / s;
    x = (c + g) / s;
    y = (f + h) / s;
    z = 0.25 * s;
  }
  const n = Math.hypot(x, y, z, w) || 1;
  return [r5(x / n), r5(y / n), r5(z / n), r5(w / n)];
}

/** Minimal OBJ reader: `v x y z` and `f a b c ...` (fan-triangulated, 1-based, `a/b/c` ok). */
export function parseObj(objText) {
  const positions = [];
  const triangles = [];
  for (const raw of String(objText || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("v ")) {
      const p = line.split(/\s+/).slice(1, 4).map(Number);
      if (p.length === 3 && p.every(Number.isFinite)) positions.push(p);
      else positions.push(null);
    } else if (line.startsWith("f ")) {
      const idx = line
        .split(/\s+/)
        .slice(1)
        .map((tok) => Number.parseInt(tok.split("/")[0], 10))
        .map((k) => (k < 0 ? positions.length + k : k - 1));
      for (let t = 1; t + 1 < idx.length; t += 1) {
        triangles.push([idx[0], idx[t], idx[t + 1]]);
      }
    }
  }
  const valid = triangles.filter((tri) =>
    tri.every((k) => Number.isInteger(k) && k >= 0 && k < positions.length && positions[k] !== null),
  );
  return { positions: positions.map((p) => p || [0, 0, 0]), triangles: valid };
}

/** Collects binary data, accessors and meshes into one glTF document. */
class GltfWriter {
  constructor() {
    this.chunks = [];
    this.byteLength = 0;
    this.doc = {
      asset: { version: "2.0", generator: `Graft Robotics ${WORLD_MODEL_BLENDER_SCHEMA}` },
      scene: 0,
      scenes: [{ name: "graft_world_model", nodes: [] }],
      nodes: [],
      meshes: [],
      materials: [],
      accessors: [],
      bufferViews: [],
      buffers: [],
      cameras: [],
    };
    this.materialIndex = new Map();
  }

  view(typed, target) {
    const pad = (4 - (this.byteLength % 4)) % 4;
    if (pad) {
      this.chunks.push(Buffer.alloc(pad));
      this.byteLength += pad;
    }
    const bytes = Buffer.from(typed.buffer, typed.byteOffset, typed.byteLength);
    this.chunks.push(bytes);
    this.doc.bufferViews.push({ buffer: 0, byteOffset: this.byteLength, byteLength: bytes.length, target });
    this.byteLength += bytes.length;
    return this.doc.bufferViews.length - 1;
  }

  accessor(typed, { type, componentType, target, minMax = false }) {
    const bufferView = this.view(typed, target);
    const width = type === "VEC3" ? 3 : 1;
    const acc = { bufferView, componentType, count: typed.length / width, type };
    if (minMax) {
      const min = [Infinity, Infinity, Infinity];
      const max = [-Infinity, -Infinity, -Infinity];
      for (let k = 0; k < typed.length; k += 3) {
        for (let j = 0; j < 3; j += 1) {
          min[j] = Math.min(min[j], typed[k + j]);
          max[j] = Math.max(max[j], typed[k + j]);
        }
      }
      acc.min = min;
      acc.max = max;
    }
    this.doc.accessors.push(acc);
    return this.doc.accessors.length - 1;
  }

  material(key) {
    if (this.materialIndex.has(key)) return this.materialIndex.get(key);
    const m = MATERIALS[key] || MATERIALS.generic_rigid;
    this.doc.materials.push({
      name: `graft_${key}`,
      pbrMetallicRoughness: { baseColorFactor: m.rgba, metallicFactor: 0, roughnessFactor: 0.8 },
      alphaMode: m.blend ? "BLEND" : "OPAQUE",
      doubleSided: m.blend,
    });
    this.materialIndex.set(key, this.doc.materials.length - 1);
    return this.doc.materials.length - 1;
  }

  /** A triangle mesh with flat normals (each triangle gets its own three vertices). */
  mesh(name, positions, triangles, materialKey) {
    const pos = new Float32Array(triangles.length * 9);
    const nrm = new Float32Array(triangles.length * 9);
    triangles.forEach((tri, t) => {
      const [p0, p1, p2] = tri.map((k) => positions[k]);
      const u = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
      const v = [p2[0] - p0[0], p2[1] - p0[1], p2[2] - p0[2]];
      let n = [u[1] * v[2] - u[2] * v[1], u[2] * v[0] - u[0] * v[2], u[0] * v[1] - u[1] * v[0]];
      const len = Math.hypot(...n);
      n = len > 0 ? n.map((c) => c / len) : [0, 0, 1];
      [p0, p1, p2].forEach((p, j) => {
        pos.set(p, t * 9 + j * 3);
        nrm.set(n, t * 9 + j * 3);
      });
    });
    const POSITION = this.accessor(pos, { type: "VEC3", componentType: 5126, target: 34962, minMax: true });
    const NORMAL = this.accessor(nrm, { type: "VEC3", componentType: 5126, target: 34962 });
    this.doc.meshes.push({
      name,
      primitives: [{ attributes: { POSITION, NORMAL }, material: this.material(materialKey), mode: 4 }],
    });
    return this.doc.meshes.length - 1;
  }

  /** A unit cube mesh per material, shared by every box node that uses it. */
  cube(materialKey) {
    const key = `cube:${materialKey}`;
    if (!this.cubes) this.cubes = new Map();
    if (this.cubes.has(key)) return this.cubes.get(key);
    const h = 0.5;
    const p = [
      [-h, -h, -h], [h, -h, -h], [h, h, -h], [-h, h, -h],
      [-h, -h, h], [h, -h, h], [h, h, h], [-h, h, h],
    ];
    const tris = [
      [0, 2, 1], [0, 3, 2], [4, 5, 6], [4, 6, 7], [0, 1, 5], [0, 5, 4],
      [1, 2, 6], [1, 6, 5], [2, 3, 7], [2, 7, 6], [3, 0, 4], [3, 4, 7],
    ];
    const idx = this.mesh(`unit_box_${materialKey}`, p, tris, materialKey);
    this.cubes.set(key, idx);
    return idx;
  }

  node(spec) {
    this.doc.nodes.push(spec);
    return this.doc.nodes.length - 1;
  }

  finish(rootChildren, rootExtras) {
    const root = this.node({ name: "graft_robot_base_frame", rotation: Z_UP_TO_Y_UP, children: rootChildren, extras: rootExtras });
    this.doc.scenes[0].nodes = [root];
    const all = Buffer.concat(this.chunks);
    this.doc.buffers.push({ byteLength: all.length, uri: `data:application/octet-stream;base64,${all.toString("base64")}` });
    if (this.doc.cameras.length === 0) delete this.doc.cameras;
    return this.doc;
  }
}

function boxNode(w, name, center, size, materialKey, extras) {
  return w.node({
    name,
    mesh: w.cube(materialKey),
    translation: center.map(r5),
    scale: size.map((s) => r5(Math.max(0.001, s))),
    extras,
  });
}

/**
 * Pure, deterministic: a sweep bundle (or raw sweep) to a glTF 2.0 document object.
 * Options: `envelope`, `limits`, `presetId`, `tabletopZ` (as the MuJoCo bridge takes them), and
 * `liveMeshes: [{ meshId, objText, sourceSensors }]` for robot-gate's sensor-fused `.obj` meshes.
 */
export function buildBlenderGltfFromSweep(sweepBundle, options = {}) {
  const sweep = normalizeSweepInput(sweepBundle);
  const resolved = resolveEnvelopeAndLimits(sweep, options.envelope || null, options.limits || null, options.presetId || null);
  const tabletopZ = resolveTabletopZ(resolved.workspace, resolved.keepOuts, options);
  const cameras = resolveSweepCameras(sweep);
  const entities = Array.isArray(sweep?.correlated_entities) ? sweep.correlated_entities : [];

  const w = new GltfWriter();
  const children = [];
  const common = { graft_schema: WORLD_MODEL_BLENDER_SCHEMA, graft_frame: ROBOT_BASE_FRAME };

  // Tabletop: a 2 m square slab whose top is the MuJoCo tabletop plane.
  children.push(boxNode(w, "tabletop", [0, 0, tabletopZ - 0.005], [2, 2, 0.01], "tabletop", {
    ...common, graft_kind: "tabletop", graft_collision: true, graft_guessed: false,
  }));
  children.push(boxNode(w, "robot_base_origin", [0, 0, tabletopZ + 0.005], [0.084, 0.084, 0.01], "base", {
    ...common, graft_kind: "robot_base", graft_collision: false, graft_guessed: false,
  }));

  const ws = resolved.workspace;
  children.push(boxNode(
    w,
    "workspace_keep_in",
    [0, 1, 2].map((k) => (ws.min_m[k] + ws.max_m[k]) / 2),
    [0, 1, 2].map((k) => ws.max_m[k] - ws.min_m[k]),
    "keep_in",
    { ...common, graft_kind: "keep_in", graft_collision: false, graft_guessed: false, graft_signed: resolved.signed,
      graft_min_m: ws.min_m, graft_max_m: ws.max_m },
  ));

  resolved.keepOuts.forEach((ko) => {
    children.push(boxNode(
      w,
      `keep_out_${ko.id}`,
      [0, 1, 2].map((k) => (ko.min_m[k] + ko.max_m[k]) / 2),
      [0, 1, 2].map((k) => ko.max_m[k] - ko.min_m[k]),
      "keep_out",
      { ...common, graft_kind: "keep_out", graft_id: ko.id, graft_label: ko.label, graft_collision: true,
        graft_guessed: false, graft_signed: resolved.signed, graft_min_m: ko.min_m, graft_max_m: ko.max_m },
    ));
  });

  entities.forEach((ent, i) => {
    const info = classifyCorrelatedEntity(ent, i, { workspace: ws, keepOuts: resolved.keepOuts, tabletopZ });
    const guessed = Boolean(info.usedFallbackPosition || info.usedFallbackDimensions);
    const token = `${info.entityId} ${info.label}`.toLowerCase();
    const materialKey = guessed
      ? "guessed"
      : info.kind === "dynamic_object" && /red_block/.test(token)
        ? "red_block"
        : info.kind;
    const extras = {
      ...common,
      graft_kind: info.kind,
      graft_id: info.entityId,
      graft_label: info.label,
      graft_role: info.role,
      graft_collision: true,
      graft_guessed: guessed,
      graft_position_source: info.positionSource,
      graft_dimensions_source: info.dimensionsSource,
      graft_provenance: info.provenance,
      graft_size_m: info.dimsM,
    };
    const name = `entity_${info.entityId}${guessed ? " (guessed)" : ""}`;
    if (info.kind === "open_container") {
      // The same five parts as the MuJoCo open box: floor and four walls.
      const [ix, iy, iz] = info.dimsM;
      const wallT = 0.008;
      const floorT = 0.006;
      const wallH = Math.max(0.02, iz);
      const baseZ = Math.max(tabletopZ, info.centerM[2] - wallH * 0.5);
      const outer = [ix + 2 * wallT, iy + 2 * wallT];
      const wallZ = floorT + wallH / 2;
      const parts = [
        boxNode(w, `${name} floor`, [0, 0, floorT / 2], [outer[0], outer[1], floorT], materialKey, { ...extras, graft_part: "floor" }),
        boxNode(w, `${name} wall +x`, [ix / 2 + wallT / 2, 0, wallZ], [wallT, outer[1], wallH], materialKey, { ...extras, graft_part: "wall_px" }),
        boxNode(w, `${name} wall -x`, [-(ix / 2 + wallT / 2), 0, wallZ], [wallT, outer[1], wallH], materialKey, { ...extras, graft_part: "wall_nx" }),
        boxNode(w, `${name} wall +y`, [0, iy / 2 + wallT / 2, wallZ], [ix, wallT, wallH], materialKey, { ...extras, graft_part: "wall_py" }),
        boxNode(w, `${name} wall -y`, [0, -(iy / 2 + wallT / 2), wallZ], [ix, wallT, wallH], materialKey, { ...extras, graft_part: "wall_ny" }),
      ];
      children.push(w.node({ name, translation: [info.centerM[0], info.centerM[1], baseZ].map(r5), children: parts, extras }));
    } else {
      children.push(boxNode(w, name, info.centerM, info.dimsM, materialKey, extras));
    }
  });

  cameras.forEach((cam, i) => {
    const camId = String(cam?.camera_id || `camera_${i + 1}`);
    let Tcv = cam?.extrinsics?.transform_matrix ? orthonormalizeSe3(cam.extrinsics.transform_matrix) : null;
    const placed = Boolean(Tcv);
    if (!Tcv) {
      Tcv = buildLookAtCameraToBaseMatrix(
        Array.isArray(cam?.extrinsics?.pos_m) ? cam.extrinsics.pos_m : [-0.08, 0, 0.42],
        Array.isArray(cam?.extrinsics?.aim_m) ? cam.extrinsics.aim_m : [0.16, 0, 0],
      );
    }
    // OpenGL camera axes (x right, y up, looking down -z) are glTF's camera axes.
    const Tgl = opencvToOpenglMatrix(Tcv);
    const ok = validateSe3Matrix(Tgl, { tol: 1e-4 }).valid;
    const rot = ok ? [0, 1, 2].map((r) => [0, 1, 2].map((c) => Tgl[r][c])) : [[1, 0, 0], [0, 1, 0], [0, 0, 1]];
    const angleY = Number(cam?.intrinsics?.camera_angle_y);
    w.doc.cameras.push({
      name: `cam_${camId}`,
      type: "perspective",
      perspective: {
        yfov: Number.isFinite(angleY) && angleY > 0.05 && angleY < 2.9 ? r5(angleY) : r5((52 * Math.PI) / 180),
        znear: 0.01,
        zfar: 10,
      },
    });
    const provenance = normalizeProvenanceTag(cam?.extrinsics?.provenance, "EST");
    const housing = boxNode(w, `cam_${camId} housing`, [0, 0, 0.014], [0.06, 0.032, 0.024], "camera_housing", {
      ...common, graft_kind: "camera_housing", graft_collision: false, graft_guessed: !placed,
    });
    children.push(w.node({
      name: `cam_${camId}`,
      camera: w.doc.cameras.length - 1,
      translation: [Tgl[0][3], Tgl[1][3], Tgl[2][3]].map(r5),
      rotation: matrixToQuaternion(rot),
      children: [housing],
      extras: {
        ...common,
        graft_kind: "camera",
        graft_id: camId,
        graft_mount: cam?.mount || "unknown",
        graft_provenance: provenance,
        graft_online: Boolean(cam?.online),
        graft_guessed: !placed,
      },
    }));
  });

  for (const live of Array.isArray(options.liveMeshes) ? options.liveMeshes : []) {
    const { positions, triangles } = parseObj(live?.objText);
    if (triangles.length === 0) continue;
    const meshId = String(live.meshId || "live_env_obstacles");
    children.push(w.node({
      name: `live_mesh_${meshId}`,
      mesh: w.mesh(`live_mesh_${meshId}`, positions, triangles, "live_mesh"),
      extras: {
        ...common,
        graft_kind: "live_mesh",
        graft_id: meshId,
        graft_collision: true,
        graft_guessed: false,
        graft_source_sensors: Array.isArray(live.sourceSensors) ? live.sourceSensors : [],
        graft_triangles: triangles.length,
      },
    }));
  }

  return w.finish(children, {
    graft_schema: WORLD_MODEL_BLENDER_SCHEMA,
    graft_source_schema: sweep?.schema || WORLD_MODEL_SWEEP_SCHEMA,
    graft_sweep_id: sweep?.sweep_metadata?.sweep_id || null,
    graft_exported_at: sweep?.exportedAt || null,
    graft_cell: sweep?.cell?.cellName || null,
    graft_preset: resolved.presetId,
    graft_envelope_signed: resolved.signed,
    graft_safety_credit: SAFETY_CREDIT,
    graft_hardware_estop_required: HARDWARE_ESTOP_REQUIRED,
    graft_notice: WORLD_MODEL_BLENDER_NOTICE,
  });
}

/** Write `.robot-gate/world_model_sweep/scene.gltf` for a workspace. Touches no other file. */
export function exportBlenderScene(workspaceDir, { sweepBundle = null, sweepPath = null, meshPaths = [], outPath = null } = {}) {
  const sweep = loadOrBuildSweepForWorkspace(workspaceDir, { sweepBundle, sweepPath });
  const liveMeshes = meshPaths.map((p) => ({
    meshId: path.basename(p, path.extname(p)),
    objText: fs.readFileSync(p, "utf8"),
    sourceSensors: [],
  }));
  const doc = buildBlenderGltfFromSweep(sweep, { liveMeshes });
  const text = `${JSON.stringify(doc)}\n`;
  if (text.includes("BEGIN PRIVATE KEY")) throw new Error("Refusing to write private key material into a scene file");
  const target = outPath ? path.resolve(outPath) : path.join(path.resolve(workspaceDir), WORLD_MODEL_BLENDER_SCENE_REL);
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const tmp = `${target}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, text, { mode: 0o600 });
  fs.renameSync(tmp, target);
  const guessed = doc.nodes.filter((n) => n.extras?.graft_guessed && n.extras?.graft_kind !== "camera_housing" && !n.extras?.graft_part).length;
  return {
    schema: WORLD_MODEL_BLENDER_SCHEMA,
    path: target,
    nodes: doc.nodes.length,
    guessed,
    bytes: Buffer.byteLength(text),
    blenderImport: `bpy.ops.import_scene.gltf(filepath=${JSON.stringify(target)})`,
  };
}

function runCli(argv = process.argv.slice(2)) {
  const args = { dir: ".", sweep: null, meshes: [], out: null, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--dir") args.dir = argv[++i];
    else if (a === "--sweep") args.sweep = argv[++i];
    else if (a === "--mesh") args.meshes.push(argv[++i]);
    else if (a === "--out") args.out = argv[++i];
    else if (a === "--json") args.json = true;
    else if (a === "--help" || a === "-h") {
      process.stdout.write(
        "Usage: node scripts/world-model-blender.mjs [--dir <cell>] [--sweep <world_model_sweep.json>] [--mesh <live.obj>]... [--out <scene.gltf>] [--json]\n",
      );
      return;
    }
  }
  const res = exportBlenderScene(args.dir, { sweepPath: args.sweep, meshPaths: args.meshes, outPath: args.out });
  if (args.json) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stdout.write(
      `World-model scene for Blender (${res.schema})\n  ${res.path}\n  ${res.nodes} objects, ${res.guessed} guessed, ${res.bytes} bytes\n  In Blender: ${res.blenderImport}\n  ${WORLD_MODEL_BLENDER_NOTICE}\n`,
    );
  }
}

const IS_DIRECT_MAIN = (() => {
  try {
    return Boolean(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (IS_DIRECT_MAIN) {
  runCli();
}
