import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { scaffoldCell } from "../cell-scaffolder.mjs";
import { buildLearningSweepSteps } from "../geometry-kernel.mjs";
import {
  buildWorldModelSweepBundle,
  writeWorldModelSweep,
} from "../world-model-sweep.mjs";
import {
  HARDWARE_ESTOP_REQUIRED,
  SAFETY_CREDIT,
  WORLD_MODEL_SIM_REHEARSAL_SCHEMA,
  WORLD_MODEL_SIM_REPORT_REL,
  WORLD_MODEL_SIM_SCENE_REL,
  buildMujocoSceneFromSweep,
  exportWorldModelSimArtifacts,
  readWorldModelSimSummary,
  runSweepSimRehearsal,
  verifyMujocoXmlWithPython,
} from "../world-model-sim.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SIM_SCRIPT_PATH = path.resolve(HERE, "../world-model-sim.mjs");
const WORKBENCH_MCP_PATH = path.resolve(HERE, "../workbench-mcp.mjs");
const REPO_VENV_PY = path.resolve(HERE, "../../robot-gate/.venv/bin/python");

function validateXmlWellFormed(xml) {
  // Check comments do not contain forbidden '--' inside body
  const commentRe = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = commentRe.exec(xml)) !== null) {
    assert(!cm[1].includes("--"), `XML comment contains illegal '--': ${cm[1].slice(0, 80)}`);
  }
  const stripped = xml.replace(commentRe, "").trim();
  const tagRe = /<\/?([a-zA-Z_][a-zA-Z0-9_:-]*)(\s[^<>]*?)?(\/?)>/g;
  const stack = [];
  let match;
  let tagCount = 0;
  while ((match = tagRe.exec(stripped)) !== null) {
    tagCount += 1;
    const full = match[0];
    const name = match[1];
    const selfClosing = match[3] === "/";
    if (full.startsWith("</")) {
      assert(stack.length > 0, `Unexpected closing tag </${name}>`);
      const top = stack.pop();
      assert.equal(top, name, `Mismatched XML tag: expected </${top}>, got </${name}>`);
    } else if (!selfClosing) {
      stack.push(name);
    }
  }
  assert(tagCount > 10, `Expected populated MJCF XML, got only ${tagCount} tags`);
  assert.equal(stack.length, 0, `Unclosed XML tags remaining: ${stack.join(", ")}`);
}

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

test("buildMujocoSceneFromSweep generates deterministic, well-formed MJCF with visual keep-in/cameras and collision-enabled obstacles and entities", () => {
  const bundle = makeRichSweepFixture();
  const xmlA = buildMujocoSceneFromSweep(bundle);
  const xmlB = buildMujocoSceneFromSweep(bundle.sweep);

  assert.equal(xmlA, xmlB, "MJCF XML generation must be strictly deterministic and accept both bundle and raw sweep");
  validateXmlWellFormed(xmlA);

  // Provenance header + 0 PL/SIL + ISO 13850 + hygiene
  assert(xmlA.includes("0 PL/SIL"), "XML provenance header must state 0 PL/SIL");
  assert(xmlA.includes("ISO 13850"), "XML provenance header must state ISO 13850");
  assert(xmlA.includes("graft.world_model_sweep/0.1"), "XML provenance header must reference source sweep schema");
  assert(xmlA.includes("world_labs_atlas_3d") && xmlA.includes("robotec_ai"), "XML provenance header must list target consumers");
  assert(!xmlA.includes("\u2014"), "MJCF XML must contain zero em-dashes");
  assert(!xmlA.includes("BEGIN PRIVATE KEY"), "MJCF XML must never contain private keys");

  // Physics options: implicitfast / elliptic / real contact enabled + condim="3" tabletop plane
  assert(xmlA.includes('integrator="implicitfast"'), "MJCF must use implicitfast integrator");
  assert(xmlA.includes('cone="elliptic"'), "MJCF must use elliptic friction cone");
  const geoms = parseGeomTags(xmlA);
  const byName = new Map(geoms.map((g) => [g.name, g]));

  const tabletop = byName.get("tabletop_plane");
  assert(tabletop, "Missing tabletop_plane geom");
  assert.equal(tabletop.type, "plane");
  assert.equal(tabletop.condim, "3");
  assert.equal(tabletop.contype, "1");
  assert.equal(tabletop.conaffinity, "1");

  // Visual-only signed keep-in volume + 12 wireframe edge capsules (contype=0, conaffinity=0)
  const keepInVol = byName.get("workspace_keep_in_volume");
  assert(keepInVol, "Missing workspace_keep_in_volume visual geom");
  assert.equal(keepInVol.contype, "0");
  assert.equal(keepInVol.conaffinity, "0");
  const keepInEdges = geoms.filter((g) => g.name && g.name.startsWith("workspace_keep_in_edge_"));
  assert.equal(keepInEdges.length, 12, "Expected 12 wireframe edge geoms for keep-in box");
  for (const edge of keepInEdges) {
    assert.equal(edge.contype, "0");
    assert.equal(edge.conaffinity, "0");
  }

  // Visual-only SE(3) camera rig mounts for OAK-D overhead, Wrist FK, and iPhone LiDAR
  for (const camId of ["oakd_overhead", "wrist_fk", "iphone_lidar"]) {
    assert(xmlA.includes(`<camera name="cam_${camId}"`), `Missing <camera> tag for ${camId}`);
    const bodyRe = new RegExp(`<body name="cam_rig_${camId}" pos="([^"]+)" xyaxes="([^"]+)">`);
    const bm = bodyRe.exec(xmlA);
    assert(bm, `Missing SE(3) camera rig body for ${camId}`);
    const pos = bm[1].split(/\s+/).map(Number);
    const axes = bm[2].split(/\s+/).map(Number);
    assert.equal(pos.length, 3);
    assert.equal(axes.length, 6);
    // Verify xyaxes vectors are unit length and orthogonal
    const axX = axes.slice(0, 3);
    const axY = axes.slice(3, 6);
    assert(Math.abs(Math.hypot(...axX) - 1) < 1e-4, `Camera ${camId} X axis not unit length`);
    assert(Math.abs(Math.hypot(...axY) - 1) < 1e-4, `Camera ${camId} Y axis not unit length`);
    assert(Math.abs(axX[0] * axY[0] + axX[1] * axY[1] + axX[2] * axY[2]) < 1e-4, `Camera ${camId} X/Y axes not orthogonal`);

    const housing = byName.get(`cam_rig_${camId}_housing`);
    const lens = byName.get(`cam_rig_${camId}_lens`);
    assert(housing && lens, `Missing visual housing/lens geoms for ${camId}`);
    assert.equal(housing.contype, "0");
    assert.equal(housing.conaffinity, "0");
    assert.equal(lens.contype, "0");
    assert.equal(lens.conaffinity, "0");
  }

  // Real collision-enabled signed keep-out AABBs (contype=1, conaffinity=1)
  for (const koId of ["table_surface_keepout", "operator_front", "laptop_zone"]) {
    const koGeom = byName.get(`keepout_${koId}_geom`);
    assert(koGeom, `Missing keep-out collision geom for ${koId}`);
    assert.equal(koGeom.type, "box");
    assert.equal(koGeom.contype, "1");
    assert.equal(koGeom.conaffinity, "1");
    assert.equal(koGeom.condim, "3");
  }

  // Correlated 3D entities: red_block (dynamic freejoint), open_box (5-part rim/walls), build_hat_box (honest fallback)
  assert(xmlA.includes('<freejoint name="fj_red_block"/>'), "red_block must have a dynamic freejoint");
  const redBlock = byName.get("entity_red_block_geom");
  assert(redBlock, "Missing entity_red_block_geom");
  assert.equal(redBlock.contype, "1");
  assert.equal(redBlock.conaffinity, "1");

  for (const part of ["floor", "wall_px", "wall_nx", "wall_py", "wall_ny"]) {
    const wallGeom = byName.get(`entity_open_box_${part}`);
    assert(wallGeom, `Missing open_box ${part} geom`);
    assert.equal(wallGeom.contype, "1");
    assert.equal(wallGeom.conaffinity, "1");
    assert.equal(wallGeom.condim, "3");
  }

  const buildHat = byName.get("entity_build_hat_box_geom");
  assert(buildHat, "Missing entity_build_hat_box_geom");
  assert.equal(buildHat.contype, "1");
  assert.equal(buildHat.conaffinity, "1");
  assert(xmlA.includes("posSource=honest_fallback_no_depth"), "Missing honest fallback position provenance for depth-less build_hat_box");
  assert(xmlA.includes("dimsSource=honest_fallback_build_hat_box"), "Missing honest fallback dimensions provenance for build_hat_box");
});

test("runSweepSimRehearsal executes deterministic T0-T4 Envelope 0.2 checks with 100% fail-closed T3/T4 DENY", () => {
  const bundle = makeRichSweepFixture();
  const fixedTs = "2026-12-09T17:35:00.000Z";

  const reportA = runSweepSimRehearsal({
    sweepBundle: bundle,
    rehearsedAt: fixedTs,
    runMujocoPhysics: false,
  });
  const reportB = runSweepSimRehearsal({
    sweepBundle: bundle,
    rehearsedAt: fixedTs,
    runMujocoPhysics: false,
  });

  // Strictly deterministic JSON output
  assert.equal(JSON.stringify(reportA), JSON.stringify(reportB), "Rehearsal report must be strictly deterministic");

  // Schema & 0 PL/SIL + ISO 13850 invariants
  assert.equal(reportA.schema, WORLD_MODEL_SIM_REHEARSAL_SCHEMA);
  assert.equal(reportA.safetyCredit, SAFETY_CREDIT);
  assert.equal(reportA.hardwareEstopRequired, HARDWARE_ESTOP_REQUIRED);
  assert.equal(reportA.safetyBoundary.softwarePlSilCredit, 0);
  assert.equal(reportA.safetyBoundary.iso13850EstopRequired, true);
  assert(reportA.safetyNotice.includes("0 PL/SIL") && reportA.safetyNotice.includes("ISO 13850"));
  assert.deepEqual(reportA.tierOrder, ["T0", "T1", "T2", "T3", "T4"]);

  // T0 nominal ALLOW
  assert.equal(reportA.tiers.T0.passed, true);
  assert.equal(reportA.tiers.T0.allowedCount, 1);
  assert.equal(reportA.tiers.T0.deniedCount, 0);
  assert.equal(reportA.tiers.T0.trials[0].verdict, "ALLOW");

  // T1 (+/- 5 mm) & T2 (+/- 12 mm) deterministic 8-vector jitter suites
  assert.equal(reportA.tiers.T1.trialCount, 8);
  assert.equal(reportA.tiers.T1.passed, true);
  assert.equal(reportA.tiers.T2.trialCount, 8);
  assert.equal(reportA.tiers.T2.passed, true);

  // T3 injected closed-box intrusion -> 100% fail-closed DENY with KEEPOUT_VIOLATION
  assert.equal(reportA.tiers.T3.trialCount, 3);
  assert.equal(reportA.tiers.T3.allowedCount, 0, "T3 intrusion must NEVER be allowed");
  assert.equal(reportA.tiers.T3.deniedCount, 3);
  assert.equal(reportA.tiers.T3.denyRate, 1);
  assert.equal(reportA.tiers.T3.passed, true);
  assert(reportA.tiers.T3.denialReasonCodes.includes("KEEPOUT_VIOLATION"));
  for (const trial of reportA.tiers.T3.trials) {
    assert.equal(trial.verdict, "DENY");
    assert(trial.denyCodes.includes("KEEPOUT_VIOLATION"));
  }

  // T4 out-of-bounds breach -> 100% fail-closed DENY with WORKSPACE_VIOLATION
  assert.equal(reportA.tiers.T4.trialCount, 5);
  assert.equal(reportA.tiers.T4.allowedCount, 0, "T4 OOB breach must NEVER be allowed");
  assert.equal(reportA.tiers.T4.deniedCount, 5);
  assert.equal(reportA.tiers.T4.denyRate, 1);
  assert.equal(reportA.tiers.T4.passed, true);
  assert(reportA.tiers.T4.denialReasonCodes.includes("WORKSPACE_VIOLATION"));
  for (const trial of reportA.tiers.T4.trials) {
    assert.equal(trial.verdict, "DENY");
    assert(trial.denyCodes.includes("WORKSPACE_VIOLATION"));
  }

  assert.equal(reportA.summary.totalTrials, 25);
  assert.equal(reportA.summary.allowedCount, 17);
  assert.equal(reportA.summary.deniedCount, 8);
  assert.equal(reportA.summary.t0NominalAllowed, true);
  assert.equal(reportA.summary.t3DenyRate, 1);
  assert.equal(reportA.summary.t4DenyRate, 1);
  assert.equal(reportA.summary.adversarialFailClosed100Pct, true);
  assert.equal(reportA.summary.overallPassed, true);

  // Tight caller waypoint 6 mm from +X wall: T0 allows, T1 (5 mm) allows, T2 (12 mm) honestly DENIES +X jitter
  const tightReport = runSweepSimRehearsal({
    sweepBundle: bundle,
    startTcp_m: [0.16, 0.0, 0.14],
    waypoints: [[0.334, 0.0, 0.14]],
    rehearsedAt: fixedTs,
    runMujocoPhysics: false,
  });
  assert.equal(tightReport.tiers.T0.passed, true);
  assert.equal(tightReport.tiers.T1.passed, true);
  assert(tightReport.tiers.T2.deniedCount >= 1, "T2 +/- 12 mm jitter 6 mm from wall must trigger WORKSPACE_VIOLATION");
  assert(tightReport.tiers.T2.denialReasonCodes.includes("WORKSPACE_VIOLATION"));

  // Tampered signature must fail closed across every tier
  const tamperedReport = runSweepSimRehearsal({
    sweepBundle: bundle,
    signatureValid: false,
    rehearsedAt: fixedTs,
    runMujocoPhysics: false,
  });
  assert.equal(tamperedReport.tiers.T0.passed, false);
  assert(tamperedReport.tiers.T0.denialReasonCodes.includes("ERR_INVALID_SIGNATURE"));
  assert.equal(tamperedReport.summary.allowedCount, 0);
  assert.equal(tamperedReport.summary.overallPassed, false);
});

test("verifyMujocoXmlWithPython honestly reports skipped_not_installed when absent and runs 50-step settle when installed", () => {
  const bundle = makeRichSweepFixture();
  const xml = buildMujocoSceneFromSweep(bundle);

  // 1. Missing interpreter / missing package must honestly record skipped_not_installed (never fake pass)
  const missing = verifyMujocoXmlWithPython(xml, { pythonBin: "/nonexistent/python-no-mujoco" });
  assert.equal(missing.status, "skipped_not_installed");
  assert.equal(missing.ran, false);
  assert.equal(missing.passed, null);

  // 2. Also verify via runSweepSimRehearsal with missing pythonBin
  const skippedReport = runSweepSimRehearsal({
    sweepBundle: bundle,
    rehearsedAt: "2026-12-09T17:36:00.000Z",
    pythonBin: "/nonexistent/python-no-mujoco",
  });
  assert.equal(skippedReport.mujocoPhysicsCheck, "skipped_not_installed");
  assert.equal(skippedReport.mujocoPhysicsDetails.ran, false);
  assert.equal(skippedReport.mujocoPhysicsDetails.passed, null);
  assert.equal(skippedReport.summary.overallPassed, true, "Skipped optional MuJoCo check must not break Envelope 0.2 pass");

  // 3. Auto-probed local MuJoCo check (runs real 50-step settle if robot-gate/.venv or python3 has mujoco)
  const probed = verifyMujocoXmlWithPython(xml, { settleSteps: 50 });
  if (fs.existsSync(REPO_VENV_PY)) {
    const hasMujoco = spawnSync(REPO_VENV_PY, ["-c", "import mujoco"], { encoding: "utf8" }).status === 0;
    if (hasMujoco) {
      assert.equal(probed.status, "passed", `Expected real MuJoCo 50-step settle pass, got: ${JSON.stringify(probed)}`);
      assert.equal(probed.ran, true);
      assert.equal(probed.passed, true);
      assert.equal(probed.steps, 50);
      assert.equal(probed.nanDetected, false);
      assert.equal(probed.ncam, 3);
      assert(probed.collisionGeomCount >= 10, `Expected >=10 real collision geoms, got ${probed.collisionGeomCount}`);
      assert(probed.visualOnlyGeomCount >= 19, `Expected >=19 visual-only geoms, got ${probed.visualOnlyGeomCount}`);

      // Malformed MJCF must honestly fail when MuJoCo is installed
      const badXml = verifyMujocoXmlWithPython("<mujoco><worldbody><geom type=\"invalid_shape\"/></worldbody></mujoco>");
      assert.equal(badXml.status, "failed");
      assert.equal(badXml.ran, true);
      assert.equal(badXml.passed, false);
      return;
    }
  }
  assert(["passed", "skipped_not_installed"].includes(probed.status));
});

test("exportWorldModelSimArtifacts writes scene.xml + report and links sim_handoff.json non-destructively, plus CLI works", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wmsim-disk-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "real2sim-disk-test", preset: "so-arm101" });
    const simHandoffPath = path.join(wsDir, ".robot-gate", "sim_handoff.json");
    const preExisting = {
      schema: "graft.sim_handoff/0.1",
      exportedAt: "2026-12-09T16:00:00.000Z",
      safetyBoundary: { softwarePlSilCredit: 0, iso13850EstopRequired: true, singleBusOwner: "robot-gate (:8785)" },
      cell: { workspaceDir: wsDir, cellName: "real2sim-disk-test", preset: "so-arm101" },
      envelope: { workspace: { min_m: [-0.2, -0.34, 0.0], max_m: [0.34, 0.34, 0.25] }, keepOuts: [] },
      mujocoRehearsalHints: { sidecarUrl: "sidecar://robotics/mujoco_studio/" },
      customIntegratorField: "preserve-verbatim-sim-bridge",
    };
    fs.writeFileSync(simHandoffPath, `${JSON.stringify(preExisting, null, 2)}\n`, { mode: 0o600 });

    const bundle = makeRichSweepFixture();
    writeWorldModelSweep(wsDir, bundle);

    const res = exportWorldModelSimArtifacts(wsDir, {
      rehearsedAt: "2026-12-09T17:40:00.000Z",
    });
    assert.equal(res.ok, true);
    assert.equal(res.simHandoffLinked, true);
    assert.equal(res.simHandoffCreated, false);
    assert(fs.existsSync(res.scenePath));
    assert(fs.existsSync(res.reportPath));

    const sceneRaw = fs.readFileSync(res.scenePath, "utf8");
    const reportRaw = fs.readFileSync(res.reportPath, "utf8");
    const handoffRaw = fs.readFileSync(simHandoffPath, "utf8");
    for (const raw of [sceneRaw, reportRaw, handoffRaw]) {
      assert(!raw.includes("BEGIN PRIVATE KEY"), "Exported sim artifacts must never contain private keys");
      assert(!raw.includes("\u2014"), "Exported sim artifacts must contain zero em-dashes");
    }

    const updatedHandoff = JSON.parse(handoffRaw);
    assert.equal(updatedHandoff.schema, "graft.sim_handoff/0.1");
    assert.equal(updatedHandoff.exportedAt, preExisting.exportedAt);
    assert.equal(updatedHandoff.customIntegratorField, "preserve-verbatim-sim-bridge");
    assert.deepEqual(updatedHandoff.mujocoRehearsalHints, preExisting.mujocoRehearsalHints);
    assert(updatedHandoff.worldModelSweep, "Pre-existing worldModelSweep pointer must be preserved");
    assert.equal(updatedHandoff.simRehearsal.schema, WORLD_MODEL_SIM_REHEARSAL_SCHEMA);
    assert.equal(updatedHandoff.simRehearsal.scenePath, WORLD_MODEL_SIM_SCENE_REL);
    assert.equal(updatedHandoff.simRehearsal.reportPath, WORLD_MODEL_SIM_REPORT_REL);
    assert.equal(updatedHandoff.simRehearsal.safetyCredit, "0 PL/SIL");
    assert.equal(updatedHandoff.simRehearsal.hardwareEstopRequired, "ISO 13850");
    assert.equal(updatedHandoff.simRehearsal.t3DenyRate, 1);
    assert.equal(updatedHandoff.simRehearsal.t4DenyRate, 1);
    assert.equal(updatedHandoff.simRehearsal.overallPassed, true);

    const summary = readWorldModelSimSummary(wsDir);
    assert.equal(summary.present, true);
    assert.equal(summary.scenePresent, true);
    assert.equal(summary.reportPresent, true);
    assert.equal(summary.safetyCredit, "0 PL/SIL");
    assert.equal(summary.hardwareEstopRequired, "ISO 13850");
    assert.equal(summary.t3DenyRate, 1);
    assert.equal(summary.t4DenyRate, 1);

    // Direct CLI entrypoint: node scripts/world-model-sim.mjs --workspace <dir> --json
    const cli = spawnSync(process.execPath, [SIM_SCRIPT_PATH, "--workspace", wsDir, "--json"], {
      encoding: "utf8",
      timeout: 20000,
    });
    assert.equal(cli.status, 0, `CLI exited ${cli.status}: ${cli.stderr || cli.stdout}`);
    assert(!cli.stdout.includes("\u2014"), "CLI output must contain zero em-dashes");
    const cliDoc = JSON.parse(cli.stdout);
    assert.equal(cliDoc.ok, true);
    assert.equal(cliDoc.schema, WORLD_MODEL_SIM_REHEARSAL_SCHEMA);
    assert.equal(cliDoc.safetyCredit, "0 PL/SIL");
    assert.equal(cliDoc.hardwareEstopRequired, "ISO 13850");
    assert.equal(cliDoc.simRehearsal.t3DenyRate, 1);
    assert.equal(cliDoc.simRehearsal.t4DenyRate, 1);
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("workbench-mcp preserves exact 15 model + 21 app-only = 36 MCP tools and links simRehearsal via app_export_sim_handoff", async () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wmsim-mcp-"));
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-wmsim-state-"));
  scaffoldCell({ workspaceDir: wsDir, cellName: "mcp-sim-cell", preset: "so-arm101" });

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
      const timer = setTimeout(() => reject(new Error(`MCP timeout for ${method}`)), 20000);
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
    await rpc("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "wmsim-test", version: "1.0" } });
    const listed = await rpc("tools/list", {});
    const modelTools = listed.tools.filter((t) => !(Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app"));
    const appTools = listed.tools.filter((t) => Array.isArray(t._meta?.ui?.visibility) && t._meta.ui.visibility.length === 1 && t._meta.ui.visibility[0] === "app");
    assert.equal(modelTools.length, 15, `Expected 15 model tools, got ${modelTools.length}`);
    assert.equal(appTools.length, 21, `Expected 21 app-only tools, got ${appTools.length}`);

    const handoffRes = await rpc("tools/call", {
      name: "app_export_sim_handoff",
      arguments: { workspaceDir: wsDir, includeSceneMarks: true, includeSimRehearsal: true },
    });
    assert(!handoffRes.isError, `app_export_sim_handoff failed: ${handoffRes.content?.[0]?.text}`);
    assert.equal(handoffRes.structuredContent.simRehearsal.schema, WORLD_MODEL_SIM_REHEARSAL_SCHEMA);
    assert.equal(handoffRes.structuredContent.simRehearsal.safetyCredit, "0 PL/SIL");
    assert.equal(handoffRes.structuredContent.simRehearsal.hardwareEstopRequired, "ISO 13850");
    assert.equal(handoffRes.structuredContent.simRehearsal.t3DenyRate, 1);
    assert.equal(handoffRes.structuredContent.simRehearsal.t4DenyRate, 1);
    assert.equal(handoffRes.structuredContent.handoff.simRehearsal.scenePath, WORLD_MODEL_SIM_SCENE_REL);
    assert(fs.existsSync(path.join(wsDir, WORLD_MODEL_SIM_SCENE_REL)));
    assert(fs.existsSync(path.join(wsDir, WORLD_MODEL_SIM_REPORT_REL)));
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
