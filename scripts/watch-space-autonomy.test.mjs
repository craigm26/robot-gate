import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  buildActiveWiggleScanSteps,
  buildHighArchBenchSteps,
  computePhysicalBenchPose,
  solvePhysicalBenchDelta,
} from "./geometry-kernel.mjs";
import { initCellMemory, verifyCellMemory } from "./cell-memory.mjs";
import { scaffoldCell } from "./cell-scaffolder.mjs";
import {
  AUTONOMY_STAGES,
  MAX_GRASP_RETRIES,
  advanceAutonomyStage,
  buildWiggleScanPlan,
  checkCompliantLoadGuard,
  configureWatchSpace,
  runWatchSpaceTick,
  verifyTactileGrasp,
} from "./watch-space.mjs";

const BOB_GRASP_JOINTS = {
  shoulder_pan: -11.3,
  shoulder_lift: 60.1,
  elbow_flex: 20.0,
  wrist_flex: 5.3,
  wrist_roll: 0.0,
};

const BOB_DROP_JOINTS = {
  shoulder_pan: 6.7,
  shoulder_lift: 54.4,
  elbow_flex: 26.0,
  wrist_flex: -5.7,
  wrist_roll: 0.0,
};

function makeCellState(overrides = {}) {
  return {
    preset: "so-arm101",
    initialized: true,
    tcp_m: [0.15, 0.0, 0.14],
    envelope: {
      workspace: { min_m: [-0.25, -0.25, -0.35], max_m: [0.36, 0.36, 0.35] },
      keepOuts: [],
    },
    limits: { maxVelocityMps: 0.25, maxForceN: 15 },
    trust: { level: "L0_OBSERVE" },
    charter: { signed: true },
    estop: { softwareHold: false },
    ...overrides,
  };
}

test("computePhysicalBenchPose and solvePhysicalBenchDelta solve Bob bench deltas < 1.5mm inside safe stops", () => {
  const grasp = computePhysicalBenchPose("so-arm101", BOB_GRASP_JOINTS, { gripperPct: 5 });
  const lifted = computePhysicalBenchPose("so-arm101", { ...BOB_GRASP_JOINTS, shoulder_lift: 36.4 }, { gripperPct: 5 });
  const drop = computePhysicalBenchPose("so-arm101", BOB_DROP_JOINTS, { gripperPct: 90 });

  assert.equal(grasp.allWithinSafeLimits, true);
  assert.equal(lifted.allWithinSafeLimits, true);
  assert.equal(drop.allWithinSafeLimits, true);
  // Lifting shoulder_lift from 60.1 deg -> 36.4 deg raises the physical gripper significantly
  assert(lifted.heightRelMm > grasp.heightRelMm + 35, `Expected lift > +35mm, got ${lifted.heightRelMm - grasp.heightRelMm}`);
  // Positive pan (+6.7 deg) moves left (+leftMm), negative pan (-11.3 deg) moves right (-leftMm)
  assert(grasp.leftMm < 0, `Expected negative leftMm at pan=-11.3, got ${grasp.leftMm}`);
  assert(drop.leftMm > 0, `Expected positive leftMm at pan=+6.7, got ${drop.leftMm}`);
  // Near-vertical downward pitch around 175 deg
  assert(Math.abs(grasp.verticalPitchDeg - 175.4) < 0.2, `Unexpected pitch ${grasp.verticalPitchDeg}`);

  // Relative move solver (+20mm up, +15mm left, -10mm forward)
  const solved = solvePhysicalBenchDelta("so-arm101", BOB_GRASP_JOINTS, {
    dForwardMm: -10,
    dLeftMm: 15,
    dUpMm: 20,
  });
  assert.equal(solved.ok, true);
  assert.equal(solved.allWithinSafeLimits, true);
  assert(solved.residualMm <= 1.5, `Expected residual <= 1.5mm, got ${solved.residualMm}mm`);
  assert(Math.abs((solved.afterPose.heightRelMm - grasp.heightRelMm) - 20) <= 1.5);
  assert(Math.abs((solved.afterPose.leftMm - grasp.leftMm) - 15) <= 1.5);
});

test("buildHighArchBenchSteps and buildWiggleScanPlan stay inside Envelope 0.2 and safe stops", () => {
  const arch = buildHighArchBenchSteps({
    presetId: "so-arm101",
    startJointsDeg: BOB_GRASP_JOINTS,
    targetJointsDeg: BOB_DROP_JOINTS,
    gripperPct: 5,
  });
  assert.equal(arch.length, 3);
  assert(arch[0].joints_deg.shoulder_lift <= 40, "First arch step must lift clear before pan/transit");
  assert.equal(arch[0].joints_deg.shoulder_pan, BOB_GRASP_JOINTS.shoulder_pan);
  assert.equal(arch[1].joints_deg.shoulder_lift, arch[0].joints_deg.shoulder_lift);
  assert.equal(arch[1].joints_deg.shoulder_pan, BOB_DROP_JOINTS.shoulder_pan);
  assert.equal(arch[2].joints_deg.shoulder_lift, BOB_DROP_JOINTS.shoulder_lift);

  const wiggleSteps = buildActiveWiggleScanSteps({ presetId: "so-arm101", panSweepDeg: [-14, 0, 14] });
  assert.equal(wiggleSteps.length, 3);
  assert.deepEqual(wiggleSteps.map((s) => s.joints_deg.shoulder_pan), [-14, 0, 14]);
  assert(wiggleSteps.every((s) => s.joints_deg.shoulder_lift === 12 && s.gripper_pct === 90));

  const wigglePlan = buildWiggleScanPlan({ cellState: makeCellState() });
  assert.equal(wigglePlan.ok, true, `Wiggle plan denied: ${JSON.stringify(wigglePlan.denyCodes)}`);
  assert(/^[0-9a-f]{64}$/.test(wigglePlan.planHash), "Expected 64-hex planHash");
  assert.equal(wigglePlan.steps.length, 3);
  assert(wigglePlan.safetyNotice.includes("0 PL/SIL"));
});

test("verifyTactileGrasp and checkCompliantLoadGuard separate valid grasp clamp from arm collisions", () => {
  // Empirical Bob red 2x4 LEGO brick grasp: 66.8% @ 20% load
  const held = verifyTactileGrasp({
    connected: true,
    gripperPct: 66.8,
    servos: [
      { name: "shoulder_pan", loadPct: 3.0, followingErrorDeg: 0.4 },
      { name: "shoulder_lift", loadPct: 12.0, followingErrorDeg: 1.1 },
      { name: "elbow_flex", loadPct: 10.0, followingErrorDeg: 0.8 },
      { name: "wrist_flex", loadPct: 5.0, followingErrorDeg: 0.5 },
      { name: "gripper", deg: 66.8, loadPct: 20.0, followingErrorDeg: 2.0 },
    ],
  });
  assert.equal(held.grasped, true);
  assert.equal(held.gripperPct, 66.8);
  assert.equal(held.gripperLoadPct, 20);

  // Arm load guard must NOT falsely trip on intentional 20% gripper clamp
  const armClear = checkCompliantLoadGuard({
    connected: true,
    servos: [
      { name: "shoulder_lift", loadPct: 14.0, followingErrorDeg: 1.0 },
      { name: "elbow_flex", loadPct: 12.0, followingErrorDeg: 0.9 },
      { name: "gripper", loadPct: 28.0, followingErrorDeg: 10.0 },
    ],
  });
  assert.equal(armClear.tripped, false);

  // Empty closed stop (51% @ 8% load) -> whiff (not grasped)
  const whiff = verifyTactileGrasp({
    connected: true,
    gripperPct: 51.0,
    servos: [{ name: "gripper", deg: 51.0, loadPct: 8.0 }],
  });
  assert.equal(whiff.grasped, false);

  // Open jaws after release (89.2% @ 2.8% load) -> released (not grasped)
  const released = verifyTactileGrasp({
    connected: true,
    gripperPct: 89.2,
    servos: [{ name: "gripper", deg: 89.2, loadPct: 2.8 }],
  });
  assert.equal(released.grasped, false);

  // Arm table/box bump: shoulder_lift 42% -> trips arm load guard
  const armBump = checkCompliantLoadGuard({
    connected: true,
    servos: [
      { name: "shoulder_lift", loadPct: 42.0, followingErrorDeg: 2.0 },
      { name: "gripper", loadPct: 5.0, followingErrorDeg: 0.2 },
    ],
  });
  assert.equal(armBump.tripped, true);
  assert.equal(armBump.trippedJoints[0].name, "shoulder_lift");

  // Arm following error >= 8 deg -> trips arm load guard even at moderate load
  const armStall = checkCompliantLoadGuard({
    connected: true,
    servos: [{ name: "elbow_flex", loadPct: 18.0, followingErrorDeg: 9.5 }],
  });
  assert.equal(armStall.tripped, true);
});

test("runWatchSpaceTick builds high-arch transit steps, recommends wiggle on arm occlusion, and fails closed on stand drift or arm resistance", async () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-ws-auto-"));
  try {
    const lease = new Date(Date.now() + 600_000).toISOString();
    configureWatchSpace(wsDir, {
      enabled: true,
      mode: "autonomous_l3",
      leaseExpiresAt: lease,
      targetContainer: { label: "open_box", interiorMm: [120, 80, 60], clearanceMarginMm: 8, xyz_m: [0.14, 0.08, 0.03] },
      gripperMaxWidthMm: 42,
      useLocalVlm: false,
    }, "so-arm101");

    const cellL3 = makeCellState({ trust: { level: "L3_AUTONOMOUS" } });
    const brick = { id: "lego-1", label: "red_block", sizeMm: [32, 16, 10], xyz_m: [0.16, -0.05, 0.04], source: "scene_mark" };

    // 1. Nominal L3 tick produces box-safe 6-step high-arch trajectory
    const okTick = await runWatchSpaceTick({
      workspaceDir: wsDir,
      cellState: cellL3,
      observedObjects: [brick],
      liveMode: true,
      iphoneParticipant: { connected: true, standStable: true, standMovedMm: 1.2, sourceTag: "[LiDAR]" },
    });
    assert.equal(okTick.status, "AUTONOMOUS_ELIGIBLE");
    assert.equal(okTick.decisions[0].steps.length, 6, "Expected 6-step box-safe high-arch trajectory");
    assert(okTick.decisions[0].steps[0].label.toLowerCase().includes("clear lift"));
    assert(okTick.decisions[0].steps[3].label.toLowerCase().includes("high-arch lift"));

    // 2. iPhone stand drift > 15mm fails closed to HOLD_STAND_DRIFT in autonomous_l3
    const driftTick = await runWatchSpaceTick({
      workspaceDir: wsDir,
      cellState: cellL3,
      observedObjects: [brick],
      liveMode: true,
      iphoneParticipant: { connected: true, standStable: false, standMovedMm: 22.4, sourceTag: "[LiDAR]" },
    });
    assert.equal(driftTick.status, "HOLD_STAND_DRIFT");
    assert.equal(driftTick.lastPlan, null);

    // 3. Arm load spike >= 35% fails closed to HOLD_SERVO_RESISTANCE in autonomous_l3
    const loadTick = await runWatchSpaceTick({
      workspaceDir: wsDir,
      cellState: makeCellState({
        trust: { level: "L3_AUTONOMOUS" },
        servoTelemetry: { connected: true, servos: [{ name: "shoulder_lift", loadPct: 44.0, followingErrorDeg: 2.0 }] },
      }),
      observedObjects: [brick],
      liveMode: true,
      iphoneParticipant: { connected: true, standStable: true, standMovedMm: 1.0, sourceTag: "[LiDAR]" },
    });
    assert.equal(loadTick.status, "HOLD_SERVO_RESISTANCE");
    assert.equal(loadTick.lastPlan, null);

    // 4. Low depth coverage sets wiggleScanRecommended = true
    const lowCovTick = await runWatchSpaceTick({
      workspaceDir: wsDir,
      cellState: cellL3,
      observedObjects: [{ ...brick, source: "oakd_detect", zone: "bench", validRatio: 0.12 }],
      liveMode: true,
    });
    assert.equal(lowCovTick.wiggleScanRecommended, true);
    assert(lowCovTick.wiggleScanReason.includes("wiggle"));
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("advanceAutonomyStage executes full 5-stage pick-place -> signed T1 memory ratchet, retry cap, and fail-closed watchdogs", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-auto-fsm-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "test-autonomy", preset: "so-arm101" });
    initCellMemory(wsDir, { packId: "test-autonomy-pack", cellId: "test-autonomy", preset: "so-arm101" });

    assert(AUTONOMY_STAGES.includes("SCAN_WIGGLE") && AUTONOMY_STAGES.includes("RATCHET_MEMORY"));
    const cell = makeCellState({ trust: { level: "L1_ATOMIC" } });
    const calmServos = { connected: true, gripperPct: 89.0, servos: [{ name: "shoulder_lift", loadPct: 10 }, { name: "gripper", deg: 89.0, loadPct: 3 }] };
    const heldServos = { connected: true, gripperPct: 66.8, servos: [{ name: "shoulder_lift", loadPct: 14 }, { name: "gripper", deg: 66.8, loadPct: 20 }] };
    const whiffServos = { connected: true, gripperPct: 51.0, servos: [{ name: "shoulder_lift", loadPct: 10 }, { name: "gripper", deg: 51.0, loadPct: 6 }] };

    // 1. Happy path through all stages to signed T1 memory ratchet
    let r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos, targetLabel: "red_block", containerLabel: "open_box" });
    assert.equal(r.autonomy.stage, "SCAN_WIGGLE");
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos });
    assert.equal(r.autonomy.stage, "ALIGN_HOVER");
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos, verifiedVisual: true });
    assert.equal(r.autonomy.stage, "COMPLIANT_DESCEND");
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos });
    assert.equal(r.autonomy.stage, "CLAMP_VERIFY");
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: heldServos });
    assert.equal(r.autonomy.stage, "TEST_LIFT");
    r = advanceAutonomyStage(wsDir, {
      cellState: cell,
      servoTelemetry: heldServos,
      verifiedVisual: true,
      graspJointsDeg: BOB_GRASP_JOINTS,
      placeJointsDeg: BOB_DROP_JOINTS,
    });
    assert.equal(r.autonomy.stage, "TRANSIT_PLACE");
    assert.equal(r.autonomy.highArchPreviewSteps.length, 3);
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: heldServos, verifiedVisual: true });
    assert.equal(r.autonomy.stage, "RELEASE_VERIFY");
    r = advanceAutonomyStage(wsDir, {
      cellState: cell,
      servoTelemetry: calmServos,
      verifiedVisual: true,
      targetLabel: "red_block",
      containerLabel: "open_box",
      sizeMm: [32, 16, 10],
      graspXyzM: [0.22, -0.05, 0.04],
    });
    assert.equal(r.autonomy.stage, "RATCHET_MEMORY");
    assert(r.autonomy.ratchetedEntryId, "Expected ratchetedEntryId in signed T1 memory");

    const memVer = verifyCellMemory(wsDir, { requirePq: true });
    assert.equal(memVer.ok, true, `Signed T1 memory must verify pqc-hybrid-v1 after auto-ratchet: ${JSON.stringify(memVer)}`);

    // 2. Grasp whiff retry cap (3/3 -> HOLD_WATCHDOG)
    advanceAutonomyStage(wsDir, { cellState: cell, event: "reset" });
    for (let attempt = 1; attempt <= MAX_GRASP_RETRIES; attempt += 1) {
      advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos }); // -> SCAN_WIGGLE (on attempt 1; already SCAN_WIGGLE on 2,3)
      if (attempt === 1) advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos }); // -> ALIGN_HOVER
      advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos, verifiedVisual: true }); // -> COMPLIANT_DESCEND
      advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos }); // -> CLAMP_VERIFY
      r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: whiffServos });
      if (attempt < MAX_GRASP_RETRIES) {
        assert.equal(r.autonomy.stage, "SCAN_WIGGLE");
        assert.equal(r.autonomy.retries, attempt);
      } else {
        assert.equal(r.autonomy.stage, "HOLD_WATCHDOG");
        assert.equal(r.autonomy.retries, MAX_GRASP_RETRIES);
        assert.equal(r.ok, false);
      }
    }

    // 3. Reset clears HOLD_WATCHDOG; arm load spike immediately trips HOLD_WATCHDOG
    r = advanceAutonomyStage(wsDir, { cellState: cell, event: "reset" });
    assert.equal(r.autonomy.stage, "IDLE");
    r = advanceAutonomyStage(wsDir, { cellState: cell, servoTelemetry: calmServos }); // -> SCAN_WIGGLE
    r = advanceAutonomyStage(wsDir, {
      cellState: cell,
      servoTelemetry: { connected: true, servos: [{ name: "shoulder_lift", loadPct: 48.0 }] },
    });
    assert.equal(r.autonomy.stage, "HOLD_WATCHDOG");
    assert.equal(r.ok, false);
    assert(r.autonomy.watchdogReason.includes("shoulder_lift"));

    // 4. Stand drift > 15mm immediately trips HOLD_WATCHDOG
    advanceAutonomyStage(wsDir, { cellState: cell, event: "reset" });
    r = advanceAutonomyStage(wsDir, {
      cellState: cell,
      servoTelemetry: calmServos,
      iphoneParticipant: { connected: true, standStable: false, standMovedMm: 19.5 },
    });
    assert.equal(r.autonomy.stage, "HOLD_WATCHDOG");
    assert(r.autonomy.watchdogReason.includes("19.5"));
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
