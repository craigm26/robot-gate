import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { buildLearningSweepSteps } from "../geometry-kernel.mjs";
import { scaffoldCell } from "../cell-scaffolder.mjs";
import {
  resolveSensorRig3D,
  transformCameraPointToRobotBase,
} from "../watch-space.mjs";
import {
  HARDWARE_ESTOP_REQUIRED,
  SAFETY_CREDIT,
  TARGET_CONSUMERS,
  WORLD_MODEL_SWEEP_SCHEMA,
  WORLD_MODEL_TRANSFORMS_SCHEMA,
  buildLookAtCameraToBaseMatrix,
  buildWorldModelSweepBundle,
  combineProvenance,
  computeRelativeSe3,
  invertSe3,
  multiplySe3,
  opencvToOpenglMatrix,
  orthonormalizeSe3,
  readWorldModelSweepSummary,
  transformPointSe3,
  validateSe3Matrix,
  writeWorldModelSweep,
} from "../world-model-sweep.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WORKBENCH_MCP_PATH = path.resolve(HERE, "../workbench-mcp.mjs");

function assertMatrixClose(A, B, tol = 1e-5, label = "matrix") {
  for (let i = 0; i < 4; i += 1) {
    for (let j = 0; j < 4; j += 1) {
      assert(
        Math.abs(A[i][j] - B[i][j]) <= tol,
        `${label}[${i}][${j}] mismatch: ${A[i][j]} vs ${B[i][j]} (tol=${tol})`,
      );
    }
  }
}

function makeFixtureCellState(overrides = {}) {
  return {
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
    charter: { signed: true, kid: "graft-ed25519-testkid", signatureProfile: "pqc-hybrid-v1" },
    envelope: {
      workspace: { min_m: [-0.25, -0.25, -0.2], max_m: [0.36, 0.36, 0.35] },
      keepOuts: [
        { id: "laptop_zone", label: "Operator Laptop", min_m: [-0.24, 0.18, 0.0], max_m: [0.05, 0.35, 0.25] },
      ],
    },
    limits: { maxVelocityMps: 0.25, maxForceN: 15 },
    cameras: {
      overhead: { available: true, live: true },
      wrist: { available: true, live: true },
    },
    iphoneParticipant: {
      connected: true,
      active: true,
      hasLidar: true,
      mode: "lidar",
      deviceName: "iPhone 16 Pro LiDAR",
      rgbSize: [640, 480],
      intrinsics: [500, 500, 320, 240],
      centerDepthMm: 412.5,
      standStable: true,
      standMovedMm: 1.2,
      cameraPose4x4: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1],
      lastTsUtc: "2026-12-09T17:00:00.000Z",
    },
    ...overrides,
  };
}

test("SE(3) builders produce right-handed orthonormal matrices (det=+1) matching transformCameraPointToRobotBase", () => {
  const cases = [
    { pos: [-0.08, 0.0, 0.42], aim: [0.16, 0.0, 0.0] },
    { pos: [0.14, -0.34, 0.16], aim: [0.14, 0.0, 0.04] },
    { pos: [0.0, 0.0, 0.5], aim: [0.0, 0.0, 0.0] }, // nadir singularity guard
    { pos: [0.2, 0.1, 0.3], aim: [0.2, 0.1, 0.3] }, // degenerate coincident aim fallback
  ];

  for (const c of cases) {
    const Tcv = buildLookAtCameraToBaseMatrix(c.pos, c.aim);
    const checkCv = validateSe3Matrix(Tcv, { tol: 1e-6 });
    assert.equal(checkCv.valid, true, `OpenCV SE(3) invalid: ${checkCv.reason}`);
    assert(Math.abs(checkCv.det - 1) < 1e-6, `Expected det=+1, got ${checkCv.det}`);
    assert(checkCv.maxOrthoErr < 1e-6, `Expected R^T R = I, got err=${checkCv.maxOrthoErr}`);

    // OpenGL / NeRF transforms.json matrix must also be right-handed SE(3) with identical camera center
    const Tgl = opencvToOpenglMatrix(Tcv);
    const checkGl = validateSe3Matrix(Tgl, { tol: 1e-6 });
    assert.equal(checkGl.valid, true, `OpenGL SE(3) invalid: ${checkGl.reason}`);
    assert(Math.abs(checkGl.det - 1) < 1e-6, `Expected OpenGL det=+1, got ${checkGl.det}`);
    assert.deepEqual(
      [Tgl[0][3], Tgl[1][3], Tgl[2][3]],
      [Tcv[0][3], Tcv[1][3], Tcv[2][3]],
      "OpenCV->OpenGL conversion must preserve camera position in robot_base",
    );

    // T * T^-1 = I
    const prod = multiplySe3(Tcv, invertSe3(Tcv));
    assertMatrixClose(prod, [
      [1, 0, 0, 0],
      [0, 1, 0, 0],
      [0, 0, 1, 0],
      [0, 0, 0, 1],
    ], 1e-6, "T * inv(T)");
  }

  // Verify exact parity with watch-space.mjs transformCameraPointToRobotBase
  const oakdPos = [-0.08, 0.0, 0.42];
  const oakdAim = [0.16, 0.0, 0.0];
  const camPt = [0.075, -0.042, 0.395];
  const T = buildLookAtCameraToBaseMatrix(oakdPos, oakdAim);
  const viaSe3 = transformPointSe3(T, camPt);
  const viaWatchSpace = transformCameraPointToRobotBase(oakdPos, oakdAim, camPt);
  for (let i = 0; i < 3; i += 1) {
    assert(Math.abs(viaSe3[i] - viaWatchSpace[i]) <= 2e-4, `Axis ${i} mismatch: ${viaSe3[i]} vs ${viaWatchSpace[i]}`);
  }

  // Orthonormalize a noisy/reflected 4x4 matrix -> valid right-handed det=+1 SE(3)
  const reflected = [
    [1.01, 0.02, 0, 0.1],
    [-0.01, 0.99, 0, -0.2],
    [0, 0, -1.02, 0.3],
    [0, 0, 0, 1],
  ];
  const fixed = orthonormalizeSe3(reflected);
  const fixedCheck = validateSe3Matrix(fixed, { tol: 1e-6 });
  assert.equal(fixedCheck.valid, true, `orthonormalizeSe3 failed: ${fixedCheck.reason}`);
  assert(Math.abs(fixedCheck.det - 1) < 1e-6);
});

test("buildWorldModelSweepBundle produces valid Learning Sweep SE(3) frames, pairwise RICE relative transforms, and transforms.json", () => {
  const cellState = makeFixtureCellState({
    workbenchContext: {
      sensorRig: {
        oakd: { pos_m: [-0.08, 0.0, 0.44], aim_m: [0.16, 0.0, 0.0], calibrated: true },
        helper: { pos_m: [0.14, -0.32, 0.16], aim_m: [0.14, 0.0, 0.04], calibrated: true },
      },
    },
  });
  const sweepSteps = buildLearningSweepSteps({
    presetId: "so-arm101",
    panSweepDeg: [-24, 0, 24],
  });
  const sceneMarks = [
    {
      id: "m1",
      label: "red_block",
      entityId: "red_block",
      cameraSource: "oakd-lite",
      role: "object",
      kind: "box",
      x: 0.5,
      y: 0.55,
      w: 0.06,
      h: 0.08,
      depth: { source: "oakd-lite", median_m: 0.41, valid_pct: 94, cam_xyz_m: [0.02, 0.03, 0.41], size_m: [0.032, 0.016] },
    },
    {
      id: "m2",
      label: "red_block",
      entityId: "red_block",
      cameraSource: "usb-webcam",
      role: "object",
      kind: "box",
      x: 0.45,
      y: 0.45,
      w: 0.14,
      h: 0.14,
    },
  ];
  const fixedTs = "2026-12-09T17:15:00.000Z";
  const bundleA = buildWorldModelSweepBundle({
    workspaceDir: "/tmp/example-cell",
    cellState,
    sceneMarks,
    envelope: cellState.envelope,
    sweepMetadata: {
      exportedAt: fixedTs,
      trigger: "unit_test_learning_sweep",
      planHash: "a".repeat(64),
      learningSweepSteps: sweepSteps,
    },
  });
  const bundleB = buildWorldModelSweepBundle({
    workspaceDir: "/tmp/example-cell",
    cellState,
    sceneMarks,
    envelope: cellState.envelope,
    sweepMetadata: {
      exportedAt: fixedTs,
      trigger: "unit_test_learning_sweep",
      planHash: "a".repeat(64),
      learningSweepSteps: sweepSteps,
    },
  });

  // Strictly deterministic serialization
  assert.equal(JSON.stringify(bundleA), JSON.stringify(bundleB), "Bundle must be strictly deterministic");

  const { sweep, transforms } = bundleA;
  assert.equal(sweep.schema, WORLD_MODEL_SWEEP_SCHEMA);
  assert.equal(sweep.safetyCredit, SAFETY_CREDIT);
  assert.equal(sweep.hardwareEstopRequired, HARDWARE_ESTOP_REQUIRED);
  assert.equal(sweep.safetyBoundary.softwarePlSilCredit, 0);
  assert.equal(sweep.safetyBoundary.iso13850EstopRequired, true);
  assert(sweep.safetyNotice.includes("0 PL/SIL") && sweep.safetyNotice.includes("ISO 13850"));
  assert.deepEqual(sweep.target_consumers, ["3dgs", "mujoco", "robotec_ai", "world_labs_atlas_3d"]);
  assert.equal(sweep.robot_base_frame, "robot_base_xyz_m");

  // 3 camera definitions with complete pinhole intrinsics
  assert.deepEqual(sweep.cameras.map((c) => c.camera_id), ["oakd_overhead", "wrist_fk", "iphone_lidar"]);
  for (const cam of sweep.cameras) {
    assert(cam.intrinsics.fl_x > 100 && cam.intrinsics.fl_y > 100);
    assert(cam.intrinsics.w > 0 && cam.intrinsics.h > 0);
    assert(Number.isFinite(cam.intrinsics.cx) && Number.isFinite(cam.intrinsics.cy));
    assert.equal(cam.extrinsics.provenance, "CAL");
    assert.equal(validateSe3Matrix(cam.extrinsics.transform_matrix, { tol: 1e-6 }).valid, true);
  }
  const ipCam = sweep.cameras.find((c) => c.camera_id === "iphone_lidar");
  assert.equal(ipCam.intrinsics.fl_x, 500);
  assert.equal(ipCam.intrinsics.provenance, "CAL");

  // 1 OAK-D + 4 Learning Sweep wrist poses ([-24, 0, +24, home]) + 1 iPhone LiDAR = 6 posed frames
  assert.equal(sweep.frames.length, 6);
  const frameById = new Map(sweep.frames.map((f) => [f.frame_id, f]));
  for (const f of sweep.frames) {
    const check = validateSe3Matrix(f.transform_matrix, { tol: 1e-6 });
    assert.equal(check.valid, true, `Frame ${f.frame_id} SE(3) invalid: ${check.reason}`);
    assert(f.joint_deg && Number.isFinite(f.joint_deg.shoulder_pan));
    assert.equal(typeof f.timestamp, "string");
  }

  // Pairwise RICE relative transforms: C(6, 2) = 15 pairs
  assert.equal(sweep.relative_transforms.length, 15);
  for (const rel of sweep.relative_transforms) {
    const check = validateSe3Matrix(rel.transform_matrix, { tol: 1e-6 });
    assert.equal(check.valid, true, `Relative transform ${rel.from_frame_id}->${rel.to_frame_id} invalid: ${check.reason}`);
    const fFrom = frameById.get(rel.from_frame_id);
    const fTo = frameById.get(rel.to_frame_id);
    // T_base_from * T_from_to === T_base_to
    const reconstructed = multiplySe3(fFrom.transform_matrix, rel.transform_matrix);
    assertMatrixClose(reconstructed, fTo.transform_matrix, 1e-5, `compose ${rel.from_frame_id}->${rel.to_frame_id}`);
    // Baseline equals exact Euclidean distance between camera positions
    const dx = fTo.transform_matrix[0][3] - fFrom.transform_matrix[0][3];
    const dy = fTo.transform_matrix[1][3] - fFrom.transform_matrix[1][3];
    const dz = fTo.transform_matrix[2][3] - fFrom.transform_matrix[2][3];
    const expectedBaseline = Math.hypot(dx, dy, dz);
    assert(Math.abs(rel.baseline_m - expectedBaseline) <= 2e-4, `Baseline mismatch: ${rel.baseline_m} vs ${expectedBaseline}`);
    assert.equal(rel.provenance, "CAL");
  }

  // Check exact pan rotation difference between Learning Sweep pose -24 deg and +24 deg -> 48 deg
  const wristFrames = sweep.frames.filter((f) => f.camera_id === "wrist_fk");
  assert.equal(wristFrames.length, 4);
  const panPair = sweep.relative_transforms.find(
    (r) => r.from_frame_id === wristFrames[0].frame_id && r.to_frame_id === wristFrames[2].frame_id,
  );
  assert(panPair, "Missing relative transform between pan=-24 and pan=+24 wrist frames");
  assert(Math.abs(panPair.rotation_deg - 48) < 0.25, `Expected ~48 deg rotation across -24/+24 pan, got ${panPair.rotation_deg}`);

  // Composition consistency: T_{0<-2} === T_{0<-1} * T_{1<-2}
  const rel01 = computeRelativeSe3(sweep.frames[0].transform_matrix, sweep.frames[1].transform_matrix).transform_matrix;
  const rel12 = computeRelativeSe3(sweep.frames[1].transform_matrix, sweep.frames[2].transform_matrix).transform_matrix;
  const rel02 = computeRelativeSe3(sweep.frames[0].transform_matrix, sweep.frames[2].transform_matrix).transform_matrix;
  assertMatrixClose(multiplySe3(rel01, rel12), rel02, 1e-5, "RICE composition T_01 * T_12 == T_02");

  // Correlated 3D entity projected into robot_base coordinates
  assert.equal(sweep.correlated_entities.length, 1);
  assert.equal(sweep.correlated_entities[0].entityId, "red_block");
  assert.equal(sweep.correlated_entities[0].isCommonReference, true);
  assert.deepEqual(
    sweep.correlated_entities[0].robot_base_xyz_m,
    transformCameraPointToRobotBase([-0.08, 0.0, 0.44], [0.16, 0.0, 0.0], [0.02, 0.03, 0.41]),
  );

  // Signed keep-in / keep-out AABBs
  assert.equal(sweep.envelope.signed, true);
  assert.deepEqual(sweep.envelope.keep_in_aabb.min_m, [-0.25, -0.25, -0.2]);
  assert.equal(sweep.envelope.keep_out_aabbs.length, 1);
  assert.equal(sweep.envelope.keep_out_aabbs[0].id, "laptop_zone");

  // NeRF / 3DGS / COLMAP transforms.json schema
  assert.equal(transforms.schema, WORLD_MODEL_TRANSFORMS_SCHEMA);
  assert.equal(transforms.safetyCredit, "0 PL/SIL");
  assert.equal(transforms.hardwareEstopRequired, "ISO 13850");
  const expectedAngleX = 2 * Math.atan(transforms.w / (2 * transforms.fl_x));
  assert(Math.abs(transforms.camera_angle_x - expectedAngleX) < 1e-6);
  assert.equal(transforms.frames.length, 6);
  for (const tf of transforms.frames) {
    assert.equal(typeof tf.file_path, "string");
    assert.equal(typeof tf.camera_id, "string");
    assert(["CAL", "OAK-D LOC", "EST"].includes(tf.provenance));
    assert("depth_file_path" in tf && "depth_m" in tf);
    const check = validateSe3Matrix(tf.transform_matrix, { tol: 1e-6 });
    assert.equal(check.valid, true, `transforms.json frame ${tf.frame_id} SE(3) invalid: ${check.reason}`);
  }
});

test("honest extrinsics provenance distinguishes CAL, OAK-D LOC, and EST across rig and relative transforms", () => {
  // 1. Uncalibrated default rig -> OAK-D EST, Wrist CAL (robot_fk), Helper EST
  const uncalState = makeFixtureCellState({
    workbenchContext: {},
    iphoneParticipant: { connected: true, active: true, hasLidar: true, mode: "lidar", cameraPose4x4: [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1] },
  });
  const uncalBundle = buildWorldModelSweepBundle({
    cellState: uncalState,
    sweepMetadata: { exportedAt: "2026-12-09T17:16:00.000Z" },
  });
  const byCamUncal = Object.fromEntries(uncalBundle.sweep.cameras.map((c) => [c.camera_id, c]));
  assert.equal(byCamUncal.oakd_overhead.extrinsics.provenance, "EST");
  assert.equal(byCamUncal.wrist_fk.extrinsics.provenance, "CAL");
  assert.equal(byCamUncal.iphone_lidar.extrinsics.provenance, "EST");
  // Never mistakes raw ARKit [0,0,0] for robot base
  assert.notDeepEqual(byCamUncal.iphone_lidar.extrinsics.pos_m, [0, 0, 0]);
  assert.equal(byCamUncal.iphone_lidar.extrinsics.arkit_pose_4x4.length, 16);
  // Relative pair between CAL wrist and EST helper must be conservative "EST"
  const wristHelperUncal = uncalBundle.sweep.relative_transforms.find(
    (r) => r.from_camera_id === "wrist_fk" && r.to_camera_id === "iphone_lidar",
  );
  assert.equal(wristHelperUncal.provenance, "EST");
  assert.deepEqual(wristHelperUncal.endpoint_provenances, ["CAL", "EST"]);

  // 2. OAK-D observed iPhone mark -> Helper gets honest "OAK-D LOC"
  const oakdLocatedMarks = [
    {
      id: "mark_iphone_stand",
      label: "iPhone Pro Side LiDAR",
      role: "tool",
      kind: "box",
      x: 0.8,
      y: 0.35,
      w: 0.08,
      h: 0.14,
      depth: { source: "oakd-lite", median_m: 0.45, cam_xyz_m: [0.22, -0.05, 0.45] },
    },
  ];
  const locRig = resolveSensorRig3D({
    sensorRig: { oakd: { pos_m: [-0.08, 0.0, 0.42], aim_m: [0.16, 0.0, 0.0], calibrated: true } },
    sceneMarks: oakdLocatedMarks,
    iphoneParticipant: uncalState.iphoneParticipant,
    cellState: uncalState,
  });
  const locBundle = buildWorldModelSweepBundle({
    cellState: uncalState,
    sensorRig3D: locRig,
    sceneMarks: oakdLocatedMarks,
    sweepMetadata: { exportedAt: "2026-12-09T17:17:00.000Z" },
  });
  const byCamLoc = Object.fromEntries(locBundle.sweep.cameras.map((c) => [c.camera_id, c]));
  assert.equal(byCamLoc.oakd_overhead.extrinsics.provenance, "CAL");
  assert.equal(byCamLoc.wrist_fk.extrinsics.provenance, "CAL");
  assert.equal(byCamLoc.iphone_lidar.extrinsics.provenance, "OAK-D LOC");
  assert.equal(byCamLoc.iphone_lidar.extrinsics.observed_mark_id, "mark_iphone_stand");
  const oakdHelperLoc = locBundle.sweep.relative_transforms.find(
    (r) => r.from_camera_id === "oakd_overhead" && r.to_camera_id === "iphone_lidar",
  );
  assert.equal(oakdHelperLoc.provenance, "OAK-D LOC");
  assert.deepEqual(oakdHelperLoc.endpoint_provenances, ["CAL", "OAK-D LOC"]);

  assert.equal(combineProvenance("CAL", "CAL"), "CAL");
  assert.equal(combineProvenance("CAL", "OAK-D LOC"), "OAK-D LOC");
  assert.equal(combineProvenance("OAK-D LOC", "EST"), "EST");
  assert.equal(combineProvenance("EST", "CAL"), "EST");
});

test("writeWorldModelSweep writes sweep + transforms.json and updates existing sim_handoff.json non-destructively", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wms-disk-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "sweep-disk-test", preset: "so-arm101" });
    const simHandoffPath = path.join(wsDir, ".robot-gate", "sim_handoff.json");
    const preExisting = {
      schema: "graft.sim_handoff/0.1",
      exportedAt: "2026-12-09T16:00:00.000Z",
      safetyBoundary: { softwarePlSilCredit: 0, iso13850EstopRequired: true, singleBusOwner: "robot-gate (:8785)" },
      cell: { workspaceDir: wsDir, cellName: "sweep-disk-test", preset: "so-arm101" },
      envelope: { workspace: { min_m: [-0.25, -0.25, -0.2], max_m: [0.35, 0.35, 0.35] }, keepOuts: [] },
      currentPose: { tcp_m: [0.16, 0, 0.14], gripperPct: 50 },
      mujocoRehearsalHints: { sidecarUrl: "sidecar://robotics/mujoco_studio/" },
      customIntegratorField: "must-be-preserved-verbatim",
    };
    fs.writeFileSync(simHandoffPath, `${JSON.stringify(preExisting, null, 2)}\n`, { mode: 0o600 });

    const bundle = buildWorldModelSweepBundle({
      workspaceDir: wsDir,
      cellState: makeFixtureCellState(),
      sweepMetadata: { exportedAt: "2026-12-09T17:20:00.000Z", trigger: "disk_test" },
    });
    const res = writeWorldModelSweep(wsDir, bundle);
    assert.equal(res.ok, true);
    assert.equal(res.simHandoffLinked, true);
    assert.equal(res.simHandoffCreated, false);
    assert(fs.existsSync(res.sweepPath));
    assert(fs.existsSync(res.transformsPath));

    const sweepRaw = fs.readFileSync(res.sweepPath, "utf8");
    const transformsRaw = fs.readFileSync(res.transformsPath, "utf8");
    const handoffRaw = fs.readFileSync(simHandoffPath, "utf8");
    for (const raw of [sweepRaw, transformsRaw, handoffRaw]) {
      assert(!raw.includes("BEGIN PRIVATE KEY"), "Exported world-model files must never contain private keys");
      assert(!raw.includes("\u2014"), "Exported world-model files must contain zero em-dashes");
    }

    const updatedHandoff = JSON.parse(handoffRaw);
    assert.equal(updatedHandoff.schema, "graft.sim_handoff/0.1");
    assert.equal(updatedHandoff.exportedAt, preExisting.exportedAt);
    assert.equal(updatedHandoff.customIntegratorField, "must-be-preserved-verbatim");
    assert.deepEqual(updatedHandoff.mujocoRehearsalHints, preExisting.mujocoRehearsalHints);
    assert.equal(updatedHandoff.worldModelSweep.schema, WORLD_MODEL_SWEEP_SCHEMA);
    assert.equal(updatedHandoff.worldModelSweep.safetyCredit, "0 PL/SIL");
    assert.equal(updatedHandoff.worldModelSweep.hardwareEstopRequired, "ISO 13850");
    assert.equal(updatedHandoff.worldModelSweep.sweepPath, ".robot-gate/world_model_sweep.json");
    assert.equal(updatedHandoff.worldModelSweep.transformsPath, ".robot-gate/world_model_sweep/transforms.json");
    assert.deepEqual(updatedHandoff.worldModelSweep.target_consumers, [...TARGET_CONSUMERS]);

    const readSummary = readWorldModelSweepSummary(wsDir);
    assert.equal(readSummary.present, true);
    assert.equal(readSummary.transformsPresent, true);
    assert.equal(readSummary.frameCount, 3);
    assert.equal(readSummary.relativeTransformCount, 3);
    assert.equal(readSummary.safetyCredit, "0 PL/SIL");
    assert.equal(readSummary.hardwareEstopRequired, "ISO 13850");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("workbench-mcp exposes worldModelSweep metadata and exports sweeps via existing MCP tools without changing 36-tool count", async () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wms-mcp-"));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wms-state-"));
  scaffoldCell({ workspaceDir: wsDir, cellName: "mcp-sweep-cell", preset: "so-arm101" });

  const proc = spawn(process.execPath, [WORKBENCH_MCP_PATH], {
    cwd: wsDir,
    env: { ...process.env, GRAFT_STATE_DIR: stateDir, GRAFT_DATA_DIR: stateDir },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const rl = readline.createInterface({ input: proc.stdout });
  const pending = new Map();
  let nextId = 1;
  rl.on("line", (line) => {
    if (!line.trim()) return;
    const msg = JSON.parse(line);
    if (msg.id !== undefined && pending.has(msg.id)) {
      const { resolve } = pending.get(msg.id);
      pending.delete(msg.id);
      resolve(msg);
    }
  });
  const rpc = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => reject(new Error(`MCP timeout for ${method}`)), 15000);
      pending.set(id, {
        resolve: (msg) => {
          clearTimeout(timer);
          if (msg.error) reject(new Error(JSON.stringify(msg.error)));
          else resolve(msg.result);
        },
      });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });

  try {
    await rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "wms-test", version: "1.0" } });
    const listed = await rpc("tools/list", {});
    const modelTools = listed.tools.filter((t) => !(Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app"));
    const appTools = listed.tools.filter((t) => Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app");
    assert.equal(modelTools.length, 15, `Expected 15 model tools, got ${modelTools.length}`);
    assert.equal(appTools.length, 21, `Expected 21 app-only tools, got ${appTools.length}`);

    // Read-only CellState starts with worldModelSweep.present === false
    const st0 = await rpc("tools/call", { name: "get_cell_status", arguments: { workspaceDir: wsDir } });
    assert(!st0.isError);
    assert.equal(st0.structuredContent.worldModelSweep.present, false);
    assert.equal(st0.structuredContent.worldModelSweep.safetyCredit, "0 PL/SIL");
    assert.equal(st0.structuredContent.worldModelSweep.hardwareEstopRequired, "ISO 13850");

    // watch_space learning_sweep_plan exports Learning Sweep poses
    const ls = await rpc("tools/call", {
      name: "watch_space",
      arguments: { action: "learning_sweep_plan", workspaceDir: wsDir, exportWorldModelSweep: true },
    });
    assert(!ls.isError, `watch_space learning_sweep_plan failed: ${ls.content?.[0]?.text}`);
    assert.equal(ls.structuredContent.worldModelSweep.present, true);
    assert.equal(ls.structuredContent.worldModelSweep.frameCount, 6);
    assert.equal(ls.structuredContent.worldModelSweep.relativeTransformCount, 15);
    assert(fs.existsSync(path.join(wsDir, ".robot-gate", "world_model_sweep.json")));
    assert(fs.existsSync(path.join(wsDir, ".robot-gate", "world_model_sweep", "transforms.json")));
    assert(fs.existsSync(path.join(wsDir, ".robot-gate", "sim_handoff.json")));

    // app_probe_hardware opt-in exportWorldModelSweep refreshes export cleanly
    const probe = await rpc("tools/call", {
      name: "app_probe_hardware",
      arguments: { workspaceDir: wsDir, exportWorldModelSweep: true },
    });
    assert(!probe.isError);
    assert.equal(probe.structuredContent.worldModelSweep.present, true);
    assert.equal(probe.structuredContent.worldModelSweepExport.ok, true);

    // app_export_sim_handoff preserves full sim_handoff.json contract and links worldModelSweep
    const handoffRes = await rpc("tools/call", {
      name: "app_export_sim_handoff",
      arguments: { workspaceDir: wsDir, includeSceneMarks: true },
    });
    assert(!handoffRes.isError);
    assert.equal(handoffRes.structuredContent.schema, "graft.sim_handoff/0.1");
    assert.equal(handoffRes.structuredContent.handoff.worldModelSweep.schema, WORLD_MODEL_SWEEP_SCHEMA);
    assert.equal(handoffRes.structuredContent.handoff.worldModelSweep.safetyCredit, "0 PL/SIL");
    assert.equal(handoffRes.structuredContent.handoff.worldModelSweep.hardwareEstopRequired, "ISO 13850");

    // get_scene_marks with exportWorldModelSweep=true refreshes bundle and exposes metadata
    const marksRes = await rpc("tools/call", {
      name: "get_scene_marks",
      arguments: { workspaceDir: wsDir, exportWorldModelSweep: true },
    });
    assert(!marksRes.isError);
    assert.equal(marksRes.structuredContent.worldModelSweep.present, true);
    assert.equal(marksRes.structuredContent.worldModelSweep.safetyCredit, "0 PL/SIL");

    // get_cell_status now surfaces present=true read-only metadata
    const st1 = await rpc("tools/call", { name: "get_cell_status", arguments: { workspaceDir: wsDir } });
    assert(!st1.isError);
    assert.equal(st1.structuredContent.worldModelSweep.present, true);
    assert.equal(st1.structuredContent.worldModelSweep.transformsPresent, true);
  } finally {
    try {
      proc.stdin.end();
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
    fs.rmSync(wsDir, { recursive: true, force: true });
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
});
