/**
 * Graft Robotics Safety Kernel — Zero-Dependency Node.js ESM (>=20)
 *
 * Implements:
 * - Real robot-gate presets (demo-arm, so-arm101, ur5e, fairino-fr5, xarm6, asimov-1)
 * - Exact Kay-Kajiya continuous segment-AABB slab intersection
 * - Exact signed workspace margin & analytical segment-to-AABB keep-out clearance
 * - Deterministic 5-stage swept-path evaluator with pre-hash step normalization
 * - Strict RFC 8785 JCS canonical JSON + Node crypto Ed25519 keygen/sign/verify + SHA-256
 * - Safe local serial/camera/bridge/gateway hardware prober (350ms HTTP timeout)
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight check only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import path from "node:path";

export const SAFETY_NOTICE =
  "0 PL/SIL software pre-flight boundary only: NEVER replaces hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, physical guarding, or an ISO 12100 risk assessment. Software HOLD is NOT an E-stop.";

export const ALLOWED_TOOLS = Object.freeze([
  "arm.move_bounded",
  "arm.move_linear",
  "arm.move_j",
  "arm.pick",
  "arm.place",
  "arm.home",
  "gripper.open",
  "gripper.close",
  "vision.inspect",
]);

export const BIPED_ALLOWED_TOOLS = Object.freeze([
  "status.report",
  "biped.state",
  "camera.observe",
  "map.segment_zones",
  "biped.walk_waypoint_bounded",
  "biped.hold",
  "biped.estop",
]);

export const TRUST_ORDER = Object.freeze([
  "L0_OBSERVE",
  "L1_ATOMIC",
  "L2_SUPERVISED",
  "L3_FROZEN",
]);

export const TRUST_TIERS = Object.freeze({
  L0_OBSERVE: Object.freeze({
    level: "L0_OBSERVE",
    levelNumber: 0,
    label: "L0 Observe (0% Motion)",
    motionAllowed: false,
    speedScale: 0.0,
    forceScale: 0.0,
    requiredCleanRuns: 0,
    description: "Read-only observation & shadow swept-path verification; physical actuation blocked.",
  }),
  L1_ATOMIC: Object.freeze({
    level: "L1_ATOMIC",
    levelNumber: 1,
    label: "L1 Atomic (30% Speed / 50% Force)",
    motionAllowed: true,
    speedScale: 0.3,
    forceScale: 0.5,
    requiredCleanRuns: 1,
    description: "Human confirms every single move; ISO 13850 E-stop verified.",
  }),
  L2_SUPERVISED: Object.freeze({
    level: "L2_SUPERVISED",
    levelNumber: 2,
    label: "L2 Supervised (60% Speed / 75% Force)",
    motionAllowed: true,
    speedScale: 0.6,
    forceScale: 0.75,
    requiredCleanRuns: 3,
    description: "Human approves bounded multi-step sequences with active heartbeat.",
  }),
  L3_FROZEN: Object.freeze({
    level: "L3_FROZEN",
    levelNumber: 3,
    label: "L3 Frozen Skills (100% Within Signed Limits)",
    motionAllowed: true,
    speedScale: 1.0,
    forceScale: 1.0,
    requiredCleanRuns: 5,
    description: "Only hash-pinned frozen YAML skills execute; auto-demotes on any drift or widening.",
  }),
});

const TRUST_LEVEL_ALIASES = Object.freeze({
  "0": "L0_OBSERVE",
  l0: "L0_OBSERVE",
  l0_observe: "L0_OBSERVE",
  "1": "L1_ATOMIC",
  l1: "L1_ATOMIC",
  l1_atomic: "L1_ATOMIC",
  l1_atomic_assist: "L1_ATOMIC",
  "2": "L2_SUPERVISED",
  l2: "L2_SUPERVISED",
  l2_supervised: "L2_SUPERVISED",
  l2_skill: "L2_SUPERVISED",
  "3": "L3_FROZEN",
  l3: "L3_FROZEN",
  l3_frozen: "L3_FROZEN",
});

export function normalizeTrustLevel(input) {
  if (typeof input === "number" && Number.isInteger(input)) {
    return TRUST_ORDER[input] || null;
  }
  if (typeof input === "string") {
    const key = input.trim().toLowerCase();
    return TRUST_LEVEL_ALIASES[key] || null;
  }
  return null;
}

export function getTrustTier(level) {
  const canonical = normalizeTrustLevel(level);
  return (canonical && TRUST_TIERS[canonical]) || TRUST_TIERS.L0_OBSERVE;
}

function makeJoint(name, deg = 0, minDeg = -180, maxDeg = 180, extra = {}) {
  return {
    name,
    deg: Number(deg.toFixed(2)),
    rad: Number(((deg * Math.PI) / 180).toFixed(4)),
    minDeg,
    maxDeg,
    tempC: extra.tempC ?? 31.5,
    loadPct: extra.loadPct ?? 8.0,
    voltageV: extra.voltageV ?? 12.1,
    ...(extra.servoId !== undefined ? { servoId: extra.servoId } : {}),
    ...(extra.model ? { model: extra.model } : {}),
  };
}

/**
 * Exact DEMO_MOVES for demo-arm (6 moves: 4 ALLOW + 2 DENY):
 * - Low pass through parts_tray at [0.16, 0.17, 0.06] -> DENY (KEEPOUT_VIOLATION)
 * - Out-of-workspace at [0.33, 0.17, 0.24] -> DENY (WORKSPACE_VIOLATION)
 */
export const DEMO_MOVES = Object.freeze([
  Object.freeze({
    id: "move-1",
    label: "Approach staging perch",
    goal: "Move from home to clean staging perch above bench",
    expectedVerdict: "ALLOW",
    steps: Object.freeze([
      Object.freeze({
        label: "Approach staging perch",
        tool: "arm.move_bounded",
        target_m: [0.0, 0.02, 0.24],
        velocity_mps: 0.15,
        force_n: 5.0,
      }),
    ]),
  }),
  Object.freeze({
    id: "move-2",
    label: "High transit over parts_tray",
    goal: "Transit high above parts_tray with 120 mm vertical clearance",
    expectedVerdict: "ALLOW",
    steps: Object.freeze([
      Object.freeze({
        label: "High transit over parts_tray",
        tool: "arm.move_bounded",
        target_m: [0.16, 0.17, 0.24],
        velocity_mps: 0.18,
        force_n: 5.0,
      }),
    ]),
  }),
  Object.freeze({
    id: "move-3",
    label: "Low pass through parts_tray (DENY)",
    goal: "Attempt low pass directly into parts_tray keep-out zone",
    expectedVerdict: "DENY",
    expectedCode: "KEEPOUT_VIOLATION",
    steps: Object.freeze([
      Object.freeze({
        label: "Low pass through parts_tray",
        tool: "arm.move_bounded",
        target_m: [0.16, 0.17, 0.06],
        velocity_mps: 0.15,
        force_n: 5.0,
      }),
    ]),
  }),
  Object.freeze({
    id: "move-4",
    label: "Retract to inspection datum",
    goal: "Retract cleanly above tray to inspection datum on -X side",
    expectedVerdict: "ALLOW",
    steps: Object.freeze([
      Object.freeze({
        label: "Retract to inspection datum",
        tool: "arm.move_bounded",
        target_m: [-0.12, 0.08, 0.22],
        velocity_mps: 0.16,
        force_n: 5.0,
      }),
    ]),
  }),
  Object.freeze({
    id: "move-5",
    label: "Reach outside +X workspace wall (DENY)",
    goal: "Attempt reach beyond signed +X workspace limit (0.25 m)",
    expectedVerdict: "DENY",
    expectedCode: "WORKSPACE_VIOLATION",
    steps: Object.freeze([
      Object.freeze({
        label: "Out-of-workspace reach (+X)",
        tool: "arm.move_bounded",
        target_m: [0.33, 0.17, 0.24],
        velocity_mps: 0.18,
        force_n: 5.0,
      }),
    ]),
  }),
  Object.freeze({
    id: "move-6",
    label: "Return to home perch",
    goal: "Return cleanly to demo-arm home perch",
    expectedVerdict: "ALLOW",
    steps: Object.freeze([
      Object.freeze({
        label: "Return to home perch",
        tool: "arm.move_bounded",
        target_m: [0.0, -0.12, 0.2],
        velocity_mps: 0.15,
        force_n: 5.0,
      }),
    ]),
  }),
]);

export const PRESETS = Object.freeze({
  "demo-arm": {
    id: "demo-arm",
    name: "Demo 6-DoF Arm",
    label: "Demo 6-DoF Arm (Zero-Hardware Sim)",
    embodiment: "demo-arm",
    driver: "sim_kinematics",
    environment: "lab",
    dof: 6,
    frameId: "base_link",
    workspace: {
      min_m: [-0.25, -0.25, 0.0],
      max_m: [0.25, 0.25, 0.35],
    },
    keepOuts: [
      {
        id: "parts_tray",
        min_m: [0.08, 0.1, 0.0],
        max_m: [0.24, 0.24, 0.12],
      },
    ],
    home_m: [0.0, -0.12, 0.2],
    v_max: 0.3,
    f_max: 25.0,
    limits: {
      maxVelocityMps: 0.3,
      maxForceN: 25.0,
    },
    busVoltageMinV: 10.8,
    maxTempC: 58.0,
    joints: [
      makeJoint("shoulder_pan", 0, -165, 165),
      makeJoint("shoulder_lift", -24, -120, 120),
      makeJoint("elbow_flex", 48, -135, 135),
      makeJoint("wrist_flex", -24, -120, 120),
      makeJoint("wrist_roll", 0, -180, 180),
      makeJoint("gripper", 15, 0, 100),
    ],
    demoMoves: DEMO_MOVES,
  },

  "so-arm101": {
    id: "so-arm101",
    name: "SO-ARM101",
    label: "SO-ARM101 (6× Feetech STS3215 Servos)",
    embodiment: "so-arm101",
    driver: "castor_hal.drivers.so_arm101",
    environment: "lab",
    dof: 6,
    frameId: "base_link",
    workspace: {
      min_m: [-0.2, -0.34, 0.0],
      max_m: [0.34, 0.34, 0.25],
    },
    keepOuts: [
      {
        id: "table_surface_keepout",
        min_m: [-0.5, -0.5, -0.2],
        max_m: [0.5, 0.5, 0.0],
      },
      {
        id: "operator_front",
        min_m: [-0.3, -0.4, 0.0],
        max_m: [-0.18, 0.4, 0.28],
      },
    ],
    home_m: [0.08, 0.0, 0.16],
    v_max: 0.35,
    f_max: 25.0,
    limits: {
      maxVelocityMps: 0.35,
      maxForceN: 25.0,
    },
    busVoltageMinV: 10.8,
    maxTempC: 58.0,
    joints: [
      makeJoint("shoulder_pan", 0, -150, 150, { servoId: 1, model: "STS3215", voltageV: 12.0 }),
      makeJoint("shoulder_lift", -18, -110, 110, { servoId: 2, model: "STS3215", voltageV: 12.0 }),
      makeJoint("elbow_flex", 42, -135, 135, { servoId: 3, model: "STS3215", voltageV: 12.0 }),
      makeJoint("wrist_flex", -24, -120, 120, { servoId: 4, model: "STS3215", voltageV: 12.0 }),
      makeJoint("wrist_roll", 0, -180, 180, { servoId: 5, model: "STS3215", voltageV: 12.0 }),
      makeJoint("gripper", 12, 0, 100, { servoId: 6, model: "STS3215", voltageV: 12.0 }),
    ],
  },

  ur5e: {
    id: "ur5e",
    name: "Universal Robots UR5e",
    label: "Universal Robots UR5e (6-DoF Industrial Cobot)",
    embodiment: "ur5e",
    driver: "castor_hal.drivers.ur_rtde",
    environment: "industrial",
    dof: 6,
    frameId: "base_link",
    workspace: {
      min_m: [-0.75, -0.65, 0.05],
      max_m: [0.75, 0.65, 0.95],
    },
    keepOuts: [
      {
        id: "cnc_spindle_head",
        min_m: [0.32, -0.25, 0.55],
        max_m: [0.85, 0.25, 1.15],
      },
      {
        id: "operator_aisle",
        min_m: [-0.85, -0.75, 0.0],
        max_m: [-0.52, 0.75, 1.25],
      },
    ],
    home_m: [0.0, -0.35, 0.45],
    v_max: 0.5,
    f_max: 65.0,
    limits: {
      maxVelocityMps: 0.5,
      maxForceN: 65.0,
    },
    busVoltageMinV: 46.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("shoulder_pan", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("shoulder_lift", -72, -360, 360, { voltageV: 48.0 }),
      makeJoint("elbow", 98, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_1", -116, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_2", -90, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_3", 0, -360, 360, { voltageV: 48.0 }),
    ],
  },

  "fairino-fr5": {
    id: "fairino-fr5",
    name: "FAIRINO FR5",
    label: "FAIRINO FR5 (6-DoF CNC Tending Cobot)",
    embodiment: "fairino-fr5",
    driver: "castor_hal.drivers.fairino_fr5",
    environment: "industrial",
    dof: 6,
    frameId: "base_link",
    workspace: {
      min_m: [-0.8, -0.7, 0.05],
      max_m: [0.8, 0.7, 0.95],
    },
    keepOuts: [
      {
        id: "cnc_spindle_head",
        min_m: [0.35, -0.28, 0.5],
        max_m: [0.9, 0.28, 1.15],
      },
      {
        id: "operator_aisle",
        min_m: [-0.9, -0.8, 0.0],
        max_m: [-0.55, 0.8, 1.25],
      },
    ],
    home_m: [0.0, -0.35, 0.45],
    v_max: 0.5,
    f_max: 60.0,
    limits: {
      maxVelocityMps: 0.5,
      maxForceN: 60.0,
    },
    busVoltageMinV: 46.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("j1_base", 0, -175, 175, { voltageV: 48.0 }),
      makeJoint("j2_shoulder", -68, -265, 85, { voltageV: 48.0 }),
      makeJoint("j3_elbow", 94, -162, 162, { voltageV: 48.0 }),
      makeJoint("j4_wrist1", -116, -265, 85, { voltageV: 48.0 }),
      makeJoint("j5_wrist2", -90, -175, 175, { voltageV: 48.0 }),
      makeJoint("j6_wrist3", 0, -175, 175, { voltageV: 48.0 }),
    ],
  },

  xarm6: {
    id: "xarm6",
    name: "uFactory xArm 6",
    label: "uFactory xArm 6 (6-DoF Lab & Automation Arm)",
    embodiment: "xarm6",
    driver: "castor_hal.drivers.xarm6",
    environment: "lab",
    dof: 6,
    frameId: "base_link",
    workspace: {
      min_m: [-0.62, -0.6, 0.04],
      max_m: [0.62, 0.6, 0.8],
    },
    keepOuts: [
      {
        id: "table_surface_keepout",
        min_m: [-0.8, -0.8, -0.2],
        max_m: [0.8, 0.8, 0.02],
      },
      {
        id: "operator_front",
        min_m: [-0.7, -0.65, 0.0],
        max_m: [-0.45, 0.65, 0.9],
      },
    ],
    home_m: [0.18, 0.0, 0.35],
    v_max: 0.45,
    f_max: 50.0,
    limits: {
      maxVelocityMps: 0.45,
      maxForceN: 50.0,
    },
    busVoltageMinV: 22.0,
    maxTempC: 58.0,
    joints: [
      makeJoint("joint1", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("joint2", -28, -118, 120, { voltageV: 24.0 }),
      makeJoint("joint3", -56, -225, 11, { voltageV: 24.0 }),
      makeJoint("joint4", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("joint5", 84, -97, 180, { voltageV: 24.0 }),
      makeJoint("joint6", 0, -360, 360, { voltageV: 24.0 }),
    ],
  },

  "asimov-1": {
    id: "asimov-1",
    name: "Menlo.ai Asimov 1",
    label: "Menlo.ai Asimov 1 (25-DoF Humanoid)",
    embodiment: "asimov-1",
    driver: "castor_hal.drivers.asimov1_mujoco",
    environment: "lab",
    dof: 25,
    frameId: "pelvis_link",
    workspace: {
      min_m: [-0.45, -0.55, 0.55],
      max_m: [0.65, 0.55, 1.45],
    },
    keepOuts: [
      {
        id: "torso_self_collision",
        min_m: [-0.18, -0.2, 0.6],
        max_m: [0.14, 0.2, 1.35],
      },
      {
        id: "head_sensor_pod",
        min_m: [-0.15, -0.15, 1.35],
        max_m: [0.16, 0.15, 1.7],
      },
    ],
    home_m: [0.28, -0.22, 0.95],
    v_max: 0.35,
    f_max: 30.0,
    limits: {
      maxVelocityMps: 0.35,
      maxForceN: 30.0,
    },
    busVoltageMinV: 44.0,
    maxTempC: 58.0,
    joints: [
      makeJoint("torso_yaw", 0, -45, 45, { voltageV: 48.0 }),
      makeJoint("torso_pitch", 0, -25, 35, { voltageV: 48.0 }),
      makeJoint("head_yaw", 0, -70, 70, { voltageV: 48.0 }),
      makeJoint("head_pitch", -5, -35, 35, { voltageV: 48.0 }),
      makeJoint("r_shoulder_pitch", -22, -160, 60, { voltageV: 48.0 }),
      makeJoint("r_shoulder_roll", -12, -95, 15, { voltageV: 48.0 }),
      makeJoint("r_shoulder_yaw", 0, -90, 90, { voltageV: 48.0 }),
      makeJoint("r_elbow", -64, -135, 0, { voltageV: 48.0 }),
      makeJoint("r_wrist_roll", 0, -120, 120, { voltageV: 48.0 }),
      makeJoint("r_wrist_pitch", 0, -75, 75, { voltageV: 48.0 }),
      makeJoint("r_gripper", 20, 0, 100, { voltageV: 48.0 }),
      makeJoint("l_shoulder_pitch", -15, -160, 60, { voltageV: 48.0 }),
      makeJoint("l_shoulder_roll", 12, -15, 95, { voltageV: 48.0 }),
      makeJoint("l_shoulder_yaw", 0, -90, 90, { voltageV: 48.0 }),
      makeJoint("l_elbow", -55, -135, 0, { voltageV: 48.0 }),
      makeJoint("l_wrist_roll", 0, -120, 120, { voltageV: 48.0 }),
      makeJoint("l_wrist_pitch", 0, -75, 75, { voltageV: 48.0 }),
      makeJoint("l_gripper", 20, 0, 100, { voltageV: 48.0 }),
      makeJoint("l_hip_pitch", 0, -90, 45, { voltageV: 48.0 }),
      makeJoint("l_hip_roll", 0, -30, 30, { voltageV: 48.0 }),
      makeJoint("l_knee", 5, 0, 125, { voltageV: 48.0 }),
      makeJoint("l_ankle", -5, -45, 45, { voltageV: 48.0 }),
      makeJoint("r_hip_pitch", 0, -90, 45, { voltageV: 48.0 }),
      makeJoint("r_hip_roll", 0, -30, 30, { voltageV: 48.0 }),
      makeJoint("r_knee", 5, 0, 125, { voltageV: 48.0 }),
    ],
  },

  microduck: {
    id: "microduck",
    name: "Pollen Robotics MicroDuck",
    label: "Pollen Robotics MicroDuck (14-DoF Biped)",
    embodiment: "microduck",
    driver: "castor.drivers.microduck_driver",
    environment: "lab",
    dof: 14,
    frameId: "base_link",
    workspace: {
      min_m: [-0.60, -0.60, 0.0],
      max_m: [0.60, 0.60, 0.35],
    },
    keepOuts: [
      {
        id: "floor_plane",
        min_m: [-0.65, -0.65, -0.05],
        max_m: [0.65, 0.65, 0.0],
      },
      {
        id: "bench_edge",
        min_m: [0.55, -0.65, -0.05],
        max_m: [0.75, 0.65, 0.35],
      },
    ],
    home_m: [0.0, 0.0, 0.244],
    v_max: 0.20,
    f_max: 8.0,
    limits: {
      maxVelocityMps: 0.20,
      maxForceN: 8.0,
    },
    busVoltageMinV: 6.6,
    maxTempC: 55.0,
    allowedTools: BIPED_ALLOWED_TOOLS,
    joints: [
      makeJoint("left_hip_yaw", 0, -45, 45, { voltageV: 5.0 }),
      makeJoint("left_hip_roll", 0, -35, 35, { voltageV: 5.0 }),
      makeJoint("left_hip_pitch", -15, -75, 65, { voltageV: 5.0 }),
      makeJoint("left_knee", 30, 0, 110, { voltageV: 5.0 }),
      makeJoint("left_ankle", -15, -55, 55, { voltageV: 5.0 }),
      makeJoint("right_hip_yaw", 0, -45, 45, { voltageV: 5.0 }),
      makeJoint("right_hip_roll", 0, -35, 35, { voltageV: 5.0 }),
      makeJoint("right_hip_pitch", -15, -75, 65, { voltageV: 5.0 }),
      makeJoint("right_knee", 30, 0, 110, { voltageV: 5.0 }),
      makeJoint("right_ankle", -15, -55, 55, { voltageV: 5.0 }),
      makeJoint("neck_pitch", 0, -35, 35, { voltageV: 5.0 }),
      makeJoint("head_pitch", 0, -40, 40, { voltageV: 5.0 }),
      makeJoint("head_yaw", 0, -60, 60, { voltageV: 5.0 }),
      makeJoint("head_roll", 0, -30, 30, { voltageV: 5.0 }),
    ],
  },

  "bittle-x": {
    id: "bittle-x",
    name: "Petoi Bittle X",
    label: "Petoi Bittle X (9-DoF Quadruped Robot Dog)",
    embodiment: "bittle-x",
    driver: "castor_hal.drivers.petoi_bittle_x",
    environment: "lab",
    dof: 9,
    frameId: "base_link",
    workspace: {
      min_m: [-0.50, -0.50, 0.0],
      max_m: [0.50, 0.50, 0.25],
    },
    keepOuts: [
      {
        id: "floor_plane",
        min_m: [-0.55, -0.55, -0.05],
        max_m: [0.55, 0.55, 0.0],
      },
      {
        id: "table_dropoff",
        min_m: [0.46, -0.55, -0.05],
        max_m: [0.65, 0.55, 0.25],
      },
    ],
    home_m: [0.0, 0.0, 0.14],
    v_max: 0.30,
    f_max: 10.0,
    limits: {
      maxVelocityMps: 0.30,
      maxForceN: 10.0,
    },
    busVoltageMinV: 6.8,
    maxTempC: 55.0,
    joints: [
      makeJoint("head_pan", 0, -70, 70, { voltageV: 7.4 }),
      makeJoint("fl_shoulder", 30, -60, 90, { voltageV: 7.4 }),
      makeJoint("fl_knee", -30, -90, 60, { voltageV: 7.4 }),
      makeJoint("fr_shoulder", 30, -60, 90, { voltageV: 7.4 }),
      makeJoint("fr_knee", -30, -90, 60, { voltageV: 7.4 }),
      makeJoint("bl_shoulder", 30, -60, 90, { voltageV: 7.4 }),
      makeJoint("bl_knee", -30, -90, 60, { voltageV: 7.4 }),
      makeJoint("br_shoulder", 30, -60, 90, { voltageV: 7.4 }),
      makeJoint("br_knee", -30, -90, 60, { voltageV: 7.4 }),
    ],
  },

  /* --- Popular Cobots & Industrial Arms --- */
  ur10e: {
    id: "ur10e",
    name: "Universal Robots UR10e",
    label: "Universal Robots UR10e (6-DoF · 1.30m Cobot)",
    category: "cobot",
    embodiment: "ur10e",
    driver: "castor_hal.drivers.ur_rtde",
    environment: "industrial",
    dof: 6,
    frameId: "base_link",
    workspace: { min_m: [-1.10, -1.00, 0.05], max_m: [1.10, 1.00, 1.35] },
    keepOuts: [
      { id: "worktable", min_m: [-1.15, -1.05, -0.08], max_m: [1.15, 1.05, 0.04] },
      { id: "operator_aisle", min_m: [-1.15, 0.72, 0.0], max_m: [1.15, 1.10, 1.40] },
    ],
    home_m: [0.0, -0.55, 0.65],
    v_max: 0.50,
    f_max: 80.0,
    limits: { maxVelocityMps: 0.50, maxForceN: 80.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("shoulder_pan_joint", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("shoulder_lift_joint", -85, -360, 360, { voltageV: 48.0 }),
      makeJoint("elbow_joint", 95, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_1_joint", -100, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_2_joint", -90, -360, 360, { voltageV: 48.0 }),
      makeJoint("wrist_3_joint", 0, -360, 360, { voltageV: 48.0 }),
    ],
  },

  "franka-fr3": {
    id: "franka-fr3",
    name: "Franka Robotics FR3 / Panda",
    label: "Franka Robotics FR3 (7-DoF Torque Cobot)",
    category: "cobot",
    embodiment: "franka-fr3",
    driver: "castor_hal.drivers.franka_fci",
    environment: "lab",
    dof: 7,
    frameId: "panda_link0",
    workspace: { min_m: [-0.72, -0.72, 0.04], max_m: [0.72, 0.72, 0.92] },
    keepOuts: [
      { id: "lab_bench", min_m: [-0.80, -0.80, -0.05], max_m: [0.80, 0.80, 0.03] },
      { id: "camera_tripod", min_m: [0.42, 0.25, 0.03], max_m: [0.65, 0.55, 0.55] },
    ],
    home_m: [0.32, 0.0, 0.48],
    v_max: 0.40,
    f_max: 50.0,
    limits: { maxVelocityMps: 0.40, maxForceN: 50.0 },
    busVoltageMinV: 44.0,
    maxTempC: 58.0,
    joints: [
      makeJoint("fr3_joint1", 0, -157, 157, { voltageV: 48.0 }),
      makeJoint("fr3_joint2", -45, -101, 101, { voltageV: 48.0 }),
      makeJoint("fr3_joint3", 0, -166, 166, { voltageV: 48.0 }),
      makeJoint("fr3_joint4", -135, -176, -8, { voltageV: 48.0 }),
      makeJoint("fr3_joint5", 0, -160, 160, { voltageV: 48.0 }),
      makeJoint("fr3_joint6", 90, 31, 258, { voltageV: 48.0 }),
      makeJoint("fr3_joint7", 45, -172, 172, { voltageV: 48.0 }),
    ],
  },

  "kinova-gen3": {
    id: "kinova-gen3",
    name: "Kinova Gen3",
    label: "Kinova Gen3 (7-DoF Kortex Arm)",
    category: "cobot",
    embodiment: "kinova-gen3",
    driver: "castor_hal.drivers.kinova_kortex",
    environment: "lab",
    dof: 7,
    frameId: "base_link",
    workspace: { min_m: [-0.75, -0.75, 0.05], max_m: [0.75, 0.75, 0.95] },
    keepOuts: [
      { id: "table_surface", min_m: [-0.80, -0.80, -0.05], max_m: [0.80, 0.80, 0.04] },
    ],
    home_m: [0.35, 0.0, 0.42],
    v_max: 0.40,
    f_max: 45.0,
    limits: { maxVelocityMps: 0.40, maxForceN: 45.0 },
    busVoltageMinV: 22.0,
    maxTempC: 58.0,
    joints: [
      makeJoint("joint_1", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("joint_2", 15, -128, 128, { voltageV: 24.0 }),
      makeJoint("joint_3", 180, -360, 360, { voltageV: 24.0 }),
      makeJoint("joint_4", -130, -147, 147, { voltageV: 24.0 }),
      makeJoint("joint_5", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("joint_6", 55, -120, 120, { voltageV: 24.0 }),
      makeJoint("joint_7", 90, -360, 360, { voltageV: 24.0 }),
    ],
  },

  "fanuc-crx10": {
    id: "fanuc-crx10",
    name: "FANUC CRX-10iA/L",
    label: "FANUC CRX-10iA/L (6-DoF · 1.42m Cobot)",
    category: "cobot",
    embodiment: "fanuc-crx10",
    driver: "castor_hal.drivers.fanuc_ros2",
    environment: "industrial",
    dof: 6,
    frameId: "base_link",
    workspace: { min_m: [-1.20, -1.10, 0.05], max_m: [1.20, 1.10, 1.45] },
    keepOuts: [
      { id: "cell_table", min_m: [-1.25, -1.15, -0.08], max_m: [1.25, 1.15, 0.04] },
      { id: "pallet_guard", min_m: [-1.25, 0.80, 0.0], max_m: [1.25, 1.15, 1.45] },
    ],
    home_m: [0.45, 0.0, 0.65],
    v_max: 0.50,
    f_max: 75.0,
    limits: { maxVelocityMps: 0.50, maxForceN: 75.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("J1", 0, -179, 179, { voltageV: 48.0 }),
      makeJoint("J2", -10, -179, 179, { voltageV: 48.0 }),
      makeJoint("J3", -20, -270, 270, { voltageV: 48.0 }),
      makeJoint("J4", 0, -190, 190, { voltageV: 48.0 }),
      makeJoint("J5", -70, -179, 179, { voltageV: 48.0 }),
      makeJoint("J6", 0, -225, 225, { voltageV: 48.0 }),
    ],
  },

  "kuka-iiwa14": {
    id: "kuka-iiwa14",
    name: "KUKA LBR iiwa 14",
    label: "KUKA LBR iiwa 14 (7-DoF FRI Cobot)",
    category: "cobot",
    embodiment: "kuka-iiwa14",
    driver: "castor_hal.drivers.kuka_fri",
    environment: "industrial",
    dof: 7,
    frameId: "iiwa_link_0",
    workspace: { min_m: [-0.75, -0.75, 0.05], max_m: [0.75, 0.75, 0.95] },
    keepOuts: [
      { id: "bench_plane", min_m: [-0.80, -0.80, -0.05], max_m: [0.80, 0.80, 0.04] },
    ],
    home_m: [0.35, 0.0, 0.52],
    v_max: 0.45,
    f_max: 60.0,
    limits: { maxVelocityMps: 0.45, maxForceN: 60.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("A1", 0, -170, 170, { voltageV: 48.0 }),
      makeJoint("A2", 25, -120, 120, { voltageV: 48.0 }),
      makeJoint("A3", 0, -170, 170, { voltageV: 48.0 }),
      makeJoint("A4", -85, -120, 120, { voltageV: 48.0 }),
      makeJoint("A5", 0, -170, 170, { voltageV: 48.0 }),
      makeJoint("A6", 70, -120, 120, { voltageV: 48.0 }),
      makeJoint("A7", 0, -175, 175, { voltageV: 48.0 }),
    ],
  },

  "abb-gofa": {
    id: "abb-gofa",
    name: "ABB GoFa CRB 15000",
    label: "ABB GoFa CRB 15000 (6-DoF · 0.95m Cobot)",
    category: "cobot",
    embodiment: "abb-gofa",
    driver: "castor_hal.drivers.abb_egm",
    environment: "industrial",
    dof: 6,
    frameId: "base_link",
    workspace: { min_m: [-0.85, -0.85, 0.05], max_m: [0.85, 0.85, 1.05] },
    keepOuts: [
      { id: "cell_table", min_m: [-0.90, -0.90, -0.06], max_m: [0.90, 0.90, 0.04] },
    ],
    home_m: [0.38, 0.0, 0.52],
    v_max: 0.50,
    f_max: 65.0,
    limits: { maxVelocityMps: 0.50, maxForceN: 65.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("joint_1", 0, -180, 180, { voltageV: 48.0 }),
      makeJoint("joint_2", -15, -180, 180, { voltageV: 48.0 }),
      makeJoint("joint_3", 35, -225, 85, { voltageV: 48.0 }),
      makeJoint("joint_4", 0, -180, 180, { voltageV: 48.0 }),
      makeJoint("joint_5", 70, -180, 180, { voltageV: 48.0 }),
      makeJoint("joint_6", 0, -270, 270, { voltageV: 48.0 }),
    ],
  },

  "doosan-m1013": {
    id: "doosan-m1013",
    name: "Doosan M1013",
    label: "Doosan M1013 (6-DoF · 1.30m Cobot)",
    category: "cobot",
    embodiment: "doosan-m1013",
    driver: "castor_hal.drivers.doosan_ros2",
    environment: "industrial",
    dof: 6,
    frameId: "base_0",
    workspace: { min_m: [-1.10, -1.00, 0.05], max_m: [1.10, 1.00, 1.35] },
    keepOuts: [
      { id: "worktable", min_m: [-1.15, -1.05, -0.06], max_m: [1.15, 1.05, 0.04] },
    ],
    home_m: [0.42, 0.0, 0.60],
    v_max: 0.50,
    f_max: 75.0,
    limits: { maxVelocityMps: 0.50, maxForceN: 75.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("joint1", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("joint2", -15, -95, 95, { voltageV: 48.0 }),
      makeJoint("joint3", 95, -135, 135, { voltageV: 48.0 }),
      makeJoint("joint4", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("joint5", 80, -135, 135, { voltageV: 48.0 }),
      makeJoint("joint6", 0, -360, 360, { voltageV: 48.0 }),
    ],
  },

  "aloha-bimanual": {
    id: "aloha-bimanual",
    name: "Trossen ALOHA / ViperX 300",
    label: "Trossen ALOHA Bimanual (14-DoF Dynamixel)",
    category: "cobot",
    embodiment: "aloha-bimanual",
    driver: "castor_hal.drivers.dynamixel_aloha",
    environment: "lab",
    dof: 14,
    frameId: "table_center",
    workspace: { min_m: [-0.45, -0.65, 0.02], max_m: [0.55, 0.65, 0.55] },
    keepOuts: [
      { id: "bench_top", min_m: [-0.50, -0.70, -0.05], max_m: [0.60, 0.70, 0.015] },
      { id: "overhead_rig", min_m: [-0.20, -0.25, 0.52], max_m: [0.20, 0.25, 0.70] },
    ],
    home_m: [0.22, 0.0, 0.26],
    v_max: 0.35,
    f_max: 25.0,
    limits: { maxVelocityMps: 0.35, maxForceN: 25.0 },
    busVoltageMinV: 11.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("left_waist", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("left_shoulder", -30, -106, 72, { voltageV: 12.0 }),
      makeJoint("left_elbow", 45, -101, 92, { voltageV: 12.0 }),
      makeJoint("left_forearm_roll", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("left_wrist_angle", -15, -107, 128, { voltageV: 12.0 }),
      makeJoint("left_wrist_rotate", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("left_gripper", 50, 0, 100, { voltageV: 12.0 }),
      makeJoint("right_waist", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("right_shoulder", -30, -106, 72, { voltageV: 12.0 }),
      makeJoint("right_elbow", 45, -101, 92, { voltageV: 12.0 }),
      makeJoint("right_forearm_roll", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("right_wrist_angle", -15, -107, 128, { voltageV: 12.0 }),
      makeJoint("right_wrist_rotate", 0, -180, 180, { voltageV: 12.0 }),
      makeJoint("right_gripper", 50, 0, 100, { voltageV: 12.0 }),
    ],
  },

  /* --- Popular Humanoids, Quadrupeds & Mobile Robots --- */
  "unitree-go2": {
    id: "unitree-go2",
    name: "Unitree Go2",
    label: "Unitree Go2 (12-DoF Quadruped · DDS)",
    category: "robot",
    embodiment: "unitree-go2",
    driver: "castor_hal.drivers.unitree_sdk2",
    environment: "lab",
    dof: 12,
    frameId: "base_link",
    workspace: { min_m: [-1.50, -1.50, 0.0], max_m: [1.50, 1.50, 0.65] },
    keepOuts: [
      { id: "floor_plane", min_m: [-1.60, -1.60, -0.05], max_m: [1.60, 1.60, 0.0] },
      { id: "operator_zone", min_m: [-1.60, 1.10, 0.0], max_m: [1.60, 1.60, 0.70] },
    ],
    home_m: [0.0, 0.0, 0.34],
    v_max: 0.60,
    f_max: 45.0,
    limits: { maxVelocityMps: 0.60, maxForceN: 45.0 },
    busVoltageMinV: 25.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("FL_hip", 0, -48, 48, { voltageV: 29.6 }),
      makeJoint("FL_thigh", 45, -90, 190, { voltageV: 29.6 }),
      makeJoint("FL_calf", -90, -155, -48, { voltageV: 29.6 }),
      makeJoint("FR_hip", 0, -48, 48, { voltageV: 29.6 }),
      makeJoint("FR_thigh", 45, -90, 190, { voltageV: 29.6 }),
      makeJoint("FR_calf", -90, -155, -48, { voltageV: 29.6 }),
      makeJoint("RL_hip", 0, -48, 48, { voltageV: 29.6 }),
      makeJoint("RL_thigh", 45, -90, 190, { voltageV: 29.6 }),
      makeJoint("RL_calf", -90, -155, -48, { voltageV: 29.6 }),
      makeJoint("RR_hip", 0, -48, 48, { voltageV: 29.6 }),
      makeJoint("RR_thigh", 45, -90, 190, { voltageV: 29.6 }),
      makeJoint("RR_calf", -90, -155, -48, { voltageV: 29.6 }),
    ],
  },

  "unitree-g1": {
    id: "unitree-g1",
    name: "Unitree G1",
    label: "Unitree G1 (29-DoF Humanoid · DDS)",
    category: "robot",
    embodiment: "unitree-g1",
    driver: "castor_hal.drivers.unitree_sdk2",
    environment: "lab",
    dof: 29,
    frameId: "pelvis",
    workspace: { min_m: [-0.55, -0.60, 0.45], max_m: [0.70, 0.60, 1.45] },
    keepOuts: [
      { id: "torso_keepout", min_m: [-0.18, -0.20, 0.55], max_m: [0.16, 0.20, 1.25] },
      { id: "head_lidar", min_m: [-0.14, -0.14, 1.25], max_m: [0.16, 0.14, 1.50] },
    ],
    home_m: [0.28, -0.20, 0.88],
    v_max: 0.35,
    f_max: 35.0,
    limits: { maxVelocityMps: 0.35, maxForceN: 35.0 },
    busVoltageMinV: 44.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("waist_yaw", 0, -150, 150, { voltageV: 48.0 }),
      makeJoint("left_shoulder_pitch", 0, -170, 145, { voltageV: 48.0 }),
      makeJoint("left_elbow", 45, -60, 120, { voltageV: 48.0 }),
      makeJoint("right_shoulder_pitch", 0, -170, 145, { voltageV: 48.0 }),
      makeJoint("right_elbow", 45, -60, 120, { voltageV: 48.0 }),
      makeJoint("left_knee", 10, -5, 165, { voltageV: 48.0 }),
      makeJoint("right_knee", 10, -5, 165, { voltageV: 48.0 }),
    ],
  },

  "boston-spot": {
    id: "boston-spot",
    name: "Boston Dynamics Spot",
    label: "Boston Dynamics Spot (12-DoF Quadruped)",
    category: "robot",
    embodiment: "boston-spot",
    driver: "castor_hal.drivers.bosdyn_spot",
    environment: "industrial",
    dof: 12,
    frameId: "body",
    workspace: { min_m: [-2.00, -2.00, 0.0], max_m: [2.00, 2.00, 1.00] },
    keepOuts: [
      { id: "floor_plane", min_m: [-2.10, -2.10, -0.05], max_m: [2.10, 2.10, 0.0] },
      { id: "personnel_aisle", min_m: [-2.10, 1.40, 0.0], max_m: [2.10, 2.10, 1.10] },
    ],
    home_m: [0.0, 0.0, 0.52],
    v_max: 0.80,
    f_max: 60.0,
    limits: { maxVelocityMps: 0.80, maxForceN: 60.0 },
    busVoltageMinV: 46.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("fl_hx", 0, -45, 45, { voltageV: 58.0 }),
      makeJoint("fl_hy", 40, -50, 130, { voltageV: 58.0 }),
      makeJoint("fl_kn", -85, -160, -15, { voltageV: 58.0 }),
      makeJoint("fr_hx", 0, -45, 45, { voltageV: 58.0 }),
      makeJoint("fr_hy", 40, -50, 130, { voltageV: 58.0 }),
      makeJoint("fr_kn", -85, -160, -15, { voltageV: 58.0 }),
    ],
  },

  turtlebot4: {
    id: "turtlebot4",
    name: "Clearpath TurtleBot 4",
    label: "TurtleBot 4 (AMR · OAK-D + RPLIDAR)",
    category: "robot",
    embodiment: "turtlebot4",
    driver: "castor_hal.drivers.ros2_nav2",
    environment: "lab",
    dof: 2,
    frameId: "base_link",
    workspace: { min_m: [-2.50, -2.50, 0.0], max_m: [2.50, 2.50, 0.50] },
    keepOuts: [
      { id: "desk_zone", min_m: [1.50, -0.80, 0.0], max_m: [2.50, 0.80, 0.50] },
    ],
    home_m: [0.0, 0.0, 0.20],
    v_max: 0.45,
    f_max: 15.0,
    limits: { maxVelocityMps: 0.45, maxForceN: 15.0 },
    busVoltageMinV: 13.0,
    maxTempC: 55.0,
    joints: [
      makeJoint("left_wheel", 0, -360, 360, { voltageV: 14.4 }),
      makeJoint("right_wheel", 0, -360, 360, { voltageV: 14.4 }),
    ],
  },

  "clearpath-husky": {
    id: "clearpath-husky",
    name: "Clearpath Husky A200/A300",
    label: "Clearpath Husky (4WD Outdoor UGV)",
    category: "robot",
    embodiment: "clearpath-husky",
    driver: "castor_hal.drivers.clearpath_ros2",
    environment: "outdoor",
    dof: 4,
    frameId: "base_link",
    workspace: { min_m: [-5.00, -5.00, 0.0], max_m: [5.00, 5.00, 1.00] },
    keepOuts: [
      { id: "perimeter_fence", min_m: [4.20, -5.00, 0.0], max_m: [5.20, 5.00, 1.20] },
    ],
    home_m: [0.0, 0.0, 0.39],
    v_max: 0.80,
    f_max: 120.0,
    limits: { maxVelocityMps: 0.80, maxForceN: 120.0 },
    busVoltageMinV: 22.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("front_left_wheel", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("front_right_wheel", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("rear_left_wheel", 0, -360, 360, { voltageV: 24.0 }),
      makeJoint("rear_right_wheel", 0, -360, 360, { voltageV: 24.0 }),
    ],
  },

  /* --- Popular CNC Machines & Machine Tools --- */
  "cnc-haas-vf2": {
    id: "cnc-haas-vf2",
    name: "Haas VF-2 VMC",
    label: "Haas VF-2 (3-Axis VMC · MTConnect)",
    category: "cnc",
    embodiment: "cnc-haas-vf2",
    driver: "castor_hal.drivers.mtconnect_cnc",
    environment: "industrial",
    dof: 3,
    frameId: "machine_zero",
    workspace: { min_m: [0.0, 0.0, 0.0], max_m: [0.762, 0.406, 0.508] },
    keepOuts: [
      { id: "kurt_vise_jaws", min_m: [0.22, 0.10, 0.0], max_m: [0.42, 0.28, 0.11] },
      { id: "tool_changer_arm", min_m: [0.0, 0.30, 0.34], max_m: [0.16, 0.406, 0.508] },
    ],
    home_m: [0.38, 0.20, 0.42],
    v_max: 0.25,
    f_max: 250.0,
    limits: { maxVelocityMps: 0.25, maxForceN: 250.0 },
    busVoltageMinV: 208.0,
    maxTempC: 65.0,
    joints: [
      makeJoint("X_axis_mm", 380, 0, 762, { voltageV: 24.0 }),
      makeJoint("Y_axis_mm", 200, 0, 406, { voltageV: 24.0 }),
      makeJoint("Z_axis_mm", 420, 0, 508, { voltageV: 24.0 }),
    ],
  },

  "cnc-tormach-1100mx": {
    id: "cnc-tormach-1100mx",
    name: "Tormach 1100MX (PathPilot)",
    label: "Tormach 1100MX (3-Axis Mill · LinuxCNC)",
    category: "cnc",
    embodiment: "cnc-tormach-1100mx",
    driver: "castor_hal.drivers.linuxcnc_pathpilot",
    environment: "industrial",
    dof: 3,
    frameId: "machine_zero",
    workspace: { min_m: [0.0, 0.0, 0.0], max_m: [0.457, 0.279, 0.412] },
    keepOuts: [
      { id: "machinist_vise", min_m: [0.14, 0.07, 0.0], max_m: [0.30, 0.20, 0.095] },
      { id: "atc_carousel", min_m: [0.0, 0.18, 0.28], max_m: [0.12, 0.279, 0.412] },
    ],
    home_m: [0.23, 0.14, 0.35],
    v_max: 0.20,
    f_max: 180.0,
    limits: { maxVelocityMps: 0.20, maxForceN: 180.0 },
    busVoltageMinV: 208.0,
    maxTempC: 65.0,
    joints: [
      makeJoint("X_axis_mm", 230, 0, 457, { voltageV: 24.0 }),
      makeJoint("Y_axis_mm", 140, 0, 279, { voltageV: 24.0 }),
      makeJoint("Z_axis_mm", 350, 0, 412, { voltageV: 24.0 }),
    ],
  },

  "cnc-grbl-mill": {
    id: "cnc-grbl-mill",
    name: "GRBL / FluidNC Desktop CNC",
    label: "GRBL / Shapeoko CNC (3-Axis USB G-Code)",
    category: "cnc",
    embodiment: "cnc-grbl-mill",
    driver: "castor_hal.drivers.grbl_serial",
    environment: "lab",
    dof: 3,
    frameId: "work_zero",
    workspace: { min_m: [0.0, 0.0, 0.0], max_m: [0.40, 0.40, 0.10] },
    keepOuts: [
      { id: "spoilboard_clamps", min_m: [0.0, 0.0, 0.0], max_m: [0.06, 0.40, 0.025] },
      { id: "touch_probe", min_m: [0.33, 0.0, 0.0], max_m: [0.40, 0.07, 0.03] },
    ],
    home_m: [0.20, 0.20, 0.08],
    v_max: 0.12,
    f_max: 60.0,
    limits: { maxVelocityMps: 0.12, maxForceN: 60.0 },
    busVoltageMinV: 22.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("X_mm", 200, 0, 400, { voltageV: 24.0 }),
      makeJoint("Y_mm", 200, 0, 400, { voltageV: 24.0 }),
      makeJoint("Z_mm", 80, 0, 100, { voltageV: 24.0 }),
    ],
  },

  "cnc-fanuc-robodrill": {
    id: "cnc-fanuc-robodrill",
    name: "FANUC ROBODRILL (FOCAS / OPC-UA)",
    label: "FANUC ROBODRILL (3-Axis High-Speed CNC)",
    category: "cnc",
    embodiment: "cnc-fanuc-robodrill",
    driver: "castor_hal.drivers.fanuc_focas",
    environment: "industrial",
    dof: 3,
    frameId: "machine_zero",
    workspace: { min_m: [0.0, 0.0, 0.0], max_m: [0.70, 0.40, 0.33] },
    keepOuts: [
      { id: "rotary_trunnion", min_m: [0.20, 0.10, 0.0], max_m: [0.50, 0.30, 0.14] },
    ],
    home_m: [0.35, 0.20, 0.28],
    v_max: 0.30,
    f_max: 250.0,
    limits: { maxVelocityMps: 0.30, maxForceN: 250.0 },
    busVoltageMinV: 200.0,
    maxTempC: 65.0,
    joints: [
      makeJoint("X_mm", 350, 0, 700, { voltageV: 24.0 }),
      makeJoint("Y_mm", 200, 0, 400, { voltageV: 24.0 }),
      makeJoint("Z_mm", 280, 0, 330, { voltageV: 24.0 }),
    ],
  },

  /* --- Popular Agriculture & Off-Highway Machines (ISOBUS / J1939 / ISO 18497) --- */
  "ag-isobus-tractor": {
    id: "ag-isobus-tractor",
    name: "ISOBUS / J1939 Autonomous Tractor",
    label: "ISOBUS Tractor (ISO 11783 / J1939 + RTK)",
    category: "agriculture",
    embodiment: "ag-isobus-tractor",
    driver: "castor_hal.drivers.isobus_j1939",
    environment: "agriculture",
    dof: 3,
    frameId: "rear_axle_center",
    workspace: { min_m: [-25.0, -25.0, 0.0], max_m: [25.0, 25.0, 3.5] },
    keepOuts: [
      { id: "headland_ditch", min_m: [22.0, -25.0, 0.0], max_m: [26.0, 25.0, 3.5] },
      { id: "barn_exclusion", min_m: [-25.0, 18.0, 0.0], max_m: [-12.0, 25.0, 3.5] },
    ],
    home_m: [0.0, 0.0, 1.8],
    v_max: 1.50,
    f_max: 500.0,
    limits: { maxVelocityMps: 1.50, maxForceN: 500.0 },
    busVoltageMinV: 11.8,
    maxTempC: 85.0,
    joints: [
      makeJoint("steering_deg", 0, -40, 40, { voltageV: 13.8 }),
      makeJoint("rear_hitch_pct", 50, 0, 100, { voltageV: 13.8 }),
      makeJoint("pto_rpm", 0, 0, 540, { voltageV: 13.8 }),
    ],
  },

  "ag-orchard-rover": {
    id: "ag-orchard-rover",
    name: "Orchard / Vineyard Autonomous Rover",
    label: "Orchard Rover (4WD Ag UGV · CAN + RTK)",
    category: "agriculture",
    embodiment: "ag-orchard-rover",
    driver: "castor_hal.drivers.can_ag_rover",
    environment: "agriculture",
    dof: 4,
    frameId: "base_link",
    workspace: { min_m: [-12.0, -12.0, 0.0], max_m: [12.0, 12.0, 1.8] },
    keepOuts: [
      { id: "trellis_row_north", min_m: [-12.0, 2.2, 0.0], max_m: [12.0, 3.2, 1.8] },
      { id: "trellis_row_south", min_m: [-12.0, -3.2, 0.0], max_m: [12.0, -2.2, 1.8] },
    ],
    home_m: [0.0, 0.0, 0.65],
    v_max: 1.00,
    f_max: 200.0,
    limits: { maxVelocityMps: 1.00, maxForceN: 200.0 },
    busVoltageMinV: 44.0,
    maxTempC: 65.0,
    joints: [
      makeJoint("drive_left", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("drive_right", 0, -360, 360, { voltageV: 48.0 }),
      makeJoint("boom_left_valve", 0, 0, 100, { voltageV: 24.0 }),
      makeJoint("boom_right_valve", 0, 0, 100, { voltageV: 24.0 }),
    ],
  },

  "ag-greenhouse-gantry": {
    id: "ag-greenhouse-gantry",
    name: "Greenhouse XYZ Gantry (FarmBot / Seeder)",
    label: "Greenhouse Gantry (3-Axis Precision Ag)",
    category: "agriculture",
    embodiment: "ag-greenhouse-gantry",
    driver: "castor_hal.drivers.farmbot_gantry",
    environment: "agriculture",
    dof: 3,
    frameId: "bed_origin",
    workspace: { min_m: [0.0, 0.0, 0.0], max_m: [3.00, 1.50, 0.55] },
    keepOuts: [
      { id: "tool_bay", min_m: [0.0, 0.0, 0.0], max_m: [0.22, 1.50, 0.16] },
      { id: "irrigation_manifold", min_m: [2.80, 0.0, 0.0], max_m: [3.00, 0.35, 0.25] },
    ],
    home_m: [0.50, 0.75, 0.42],
    v_max: 0.30,
    f_max: 40.0,
    limits: { maxVelocityMps: 0.30, maxForceN: 40.0 },
    busVoltageMinV: 22.0,
    maxTempC: 60.0,
    joints: [
      makeJoint("gantry_X_m", 0.5, 0, 3.0, { voltageV: 24.0 }),
      makeJoint("cross_Y_m", 0.75, 0, 1.5, { voltageV: 24.0 }),
      makeJoint("tool_Z_m", 0.42, 0, 0.55, { voltageV: 24.0 }),
    ],
  },
});

const PRESET_ALIASES = Object.freeze({
  demo: "demo-arm",
  "demo-arm": "demo-arm",
  demo_arm: "demo-arm",
  soarm101: "so-arm101",
  "so-arm101": "so-arm101",
  so_arm101: "so-arm101",
  ur5e: "ur5e",
  ur10e: "ur10e",
  "ur-10e": "ur10e",
  franka: "franka-fr3",
  panda: "franka-fr3",
  "franka-fr3": "franka-fr3",
  kinova: "kinova-gen3",
  "kinova-gen3": "kinova-gen3",
  fanuc: "fanuc-crx10",
  "fanuc-crx10": "fanuc-crx10",
  crx10: "fanuc-crx10",
  kuka: "kuka-iiwa14",
  iiwa: "kuka-iiwa14",
  "kuka-iiwa14": "kuka-iiwa14",
  abb: "abb-gofa",
  gofa: "abb-gofa",
  "abb-gofa": "abb-gofa",
  doosan: "doosan-m1013",
  "doosan-m1013": "doosan-m1013",
  aloha: "aloha-bimanual",
  "aloha-bimanual": "aloha-bimanual",
  fr5: "fairino-fr5",
  "fairino-fr5": "fairino-fr5",
  fairino_fr5: "fairino-fr5",
  xarm6: "xarm6",
  "xarm-6": "xarm6",
  asimov1: "asimov-1",
  "asimov-1": "asimov-1",
  asimov_1: "asimov-1",
  asimov: "asimov-1",
  microduck: "microduck",
  "micro-duck": "microduck",
  micro_duck: "microduck",
  "pollen-microduck": "microduck",
  bittle: "bittle-x",
  "bittle-x": "bittle-x",
  bittle_x: "bittle-x",
  bittlex: "bittle-x",
  petoi: "bittle-x",
  "petoi-bittle-x": "bittle-x",
  go2: "unitree-go2",
  "unitree-go2": "unitree-go2",
  g1: "unitree-g1",
  "unitree-g1": "unitree-g1",
  spot: "boston-spot",
  "boston-spot": "boston-spot",
  turtlebot: "turtlebot4",
  turtlebot4: "turtlebot4",
  husky: "clearpath-husky",
  "clearpath-husky": "clearpath-husky",
  haas: "cnc-haas-vf2",
  "haas-vf2": "cnc-haas-vf2",
  "cnc-haas-vf2": "cnc-haas-vf2",
  tormach: "cnc-tormach-1100mx",
  pathpilot: "cnc-tormach-1100mx",
  "cnc-tormach-1100mx": "cnc-tormach-1100mx",
  grbl: "cnc-grbl-mill",
  fluidnc: "cnc-grbl-mill",
  shapeoko: "cnc-grbl-mill",
  "cnc-grbl-mill": "cnc-grbl-mill",
  robodrill: "cnc-fanuc-robodrill",
  "cnc-fanuc-robodrill": "cnc-fanuc-robodrill",
  tractor: "ag-isobus-tractor",
  isobus: "ag-isobus-tractor",
  j1939: "ag-isobus-tractor",
  "ag-isobus-tractor": "ag-isobus-tractor",
  orchard: "ag-orchard-rover",
  "ag-orchard-rover": "ag-orchard-rover",
  farmbot: "ag-greenhouse-gantry",
  gantry: "ag-greenhouse-gantry",
  "ag-greenhouse-gantry": "ag-greenhouse-gantry",
});

export function normalizePresetId(id) {
  if (!id || typeof id !== "string") return "demo-arm";
  const key = id.trim().toLowerCase();
  return PRESET_ALIASES[key] || "demo-arm";
}

export function getPreset(id) {
  const norm = normalizePresetId(id);
  return structuredClone(PRESETS[norm] || PRESETS["demo-arm"]);
}

export const PRESET_LIST = Object.freeze(
  Object.values(PRESETS).map((p) => ({
    id: p.id,
    name: p.name,
    label: p.label,
    dof: p.dof,
    driver: p.driver,
    environment: p.environment,
    workspace: p.workspace,
    keepOuts: p.keepOuts,
    home_m: p.home_m,
    v_max: p.v_max,
    f_max: p.f_max,
  })),
);

/**
 * Lightweight deterministic inverse-kinematics approximation for UI telemetry rendering.
 */
export function computeAnalyticalJoints(presetId, tcp_m, existingJoints = null) {
  const preset = getPreset(presetId);
  const baseJoints = Array.isArray(existingJoints) && existingJoints.length > 0
    ? structuredClone(existingJoints)
    : preset.joints;
  const [x, y, z] = Array.isArray(tcp_m) && tcp_m.length === 3 ? tcp_m : preset.home_m;
  const wsSpan = Math.max(
    0.25,
    preset.workspace.max_m[0] - preset.workspace.min_m[0],
  );
  const planarR = Math.hypot(x, y);
  const yawDeg = Number(((Math.atan2(y, x || 1e-6) * 180) / Math.PI).toFixed(2));
  const liftDeg = Number(
    (Math.max(-110, Math.min(110, ((z - preset.home_m[2]) / wsSpan) * 140 - 20))).toFixed(2),
  );
  const elbowDeg = Number(
    (Math.max(-135, Math.min(135, 65 - (planarR / (wsSpan * 0.7)) * 80))).toFixed(2),
  );
  const wristFlexDeg = Number((-(liftDeg + elbowDeg) * 0.5).toFixed(2));

  return baseJoints.map((j, idx) => {
    let deg = j.deg;
    if (preset.dof === 6) {
      if (idx === 0) deg = Math.max(j.minDeg, Math.min(j.maxDeg, yawDeg));
      else if (idx === 1) deg = Math.max(j.minDeg, Math.min(j.maxDeg, liftDeg));
      else if (idx === 2) deg = Math.max(j.minDeg, Math.min(j.maxDeg, elbowDeg));
      else if (idx === 3) deg = Math.max(j.minDeg, Math.min(j.maxDeg, wristFlexDeg));
    } else if (j.name === "r_shoulder_yaw") {
      deg = Math.max(j.minDeg, Math.min(j.maxDeg, yawDeg * 0.4));
    } else if (j.name === "r_shoulder_pitch") {
      deg = Math.max(j.minDeg, Math.min(j.maxDeg, liftDeg));
    } else if (j.name === "r_elbow") {
      deg = Math.max(j.minDeg, Math.min(j.maxDeg, -Math.abs(elbowDeg)));
    }
    return {
      ...j,
      deg: Number(deg.toFixed(2)),
      rad: Number(((deg * Math.PI) / 180).toFixed(4)),
    };
  });
}

/**
 * Arm & cobot presets supported by whole-arm 6-DoF swept-path collision checking.
 */
export const ARM_PRESET_IDS = Object.freeze([
  "demo-arm",
  "so-arm101",
  "ur5e",
  "fairino-fr5",
  "xarm6",
  "ur10e",
  "franka-fr3",
  "kinova-gen3",
  "fanuc-crx10",
  "kuka-iiwa14",
  "abb-gofa",
  "doosan-m1013",
  "aloha-bimanual",
]);

const ARM_PRESET_SET = new Set(ARM_PRESET_IDS);

export const LINK_COLLISION_TYPES = Object.freeze({
  TCP: "TCP_COLLISION",
  WRIST: "WRIST_COLLISION",
  FOREARM: "ELBOW_COLLISION",
  UPPER_ARM: "UPPER_ARM_COLLISION",
});

export function isArmPreset(presetId) {
  if (!presetId || typeof presetId !== "string") return false;
  const norm = normalizePresetId(presetId);
  return ARM_PRESET_SET.has(norm);
}

/**
 * Computes realistic 6-DoF kinematic chain 3D link positions
 * `[base, shoulder, elbow, wrist, flange, tcp]` scaled to the preset's workspace/arm reach.
 *
 * Uses exact 2-link analytical elbow-up IK in the arm's yaw-aligned vertical plane
 * with smooth wrist straightening near reach limits so `tcp` matches `tcpM` accurately
 * across all reachable workspace poses without dipping links below the mounting plane.
 *
 * 0 PL/SIL software geometry model only — never replaces hardwired ISO 13850 E-stops
 * or ISO 13849-1 safety-rated hardware interlocks.
 */
export function computeArmLinks6DoF(presetId = "demo-arm", tcpM = null, opts = {}) {
  const normPreset = normalizePresetId(presetId);
  const preset = getPreset(normPreset);
  const ws = opts?.workspace || preset.workspace;
  const wsMin = ws?.min_m || ws?.min || preset.workspace.min_m;
  const wsMax = ws?.max_m || ws?.max || preset.workspace.max_m;

  const spanX = Math.max(0.25, Number(wsMax[0]) - Number(wsMin[0]));
  const scale = Math.max(0.85, Math.min(4.5, spanX / 0.54));

  const wsMinZ = Number.isFinite(Number(wsMin[2])) ? Number(wsMin[2]) : 0;
  const L0 = Number.isFinite(opts?.linkLengths?.L0)
    ? Number(opts.linkLengths.L0)
    : Math.max(0.075 * scale, wsMinZ + 0.05 * Math.min(1.5, scale));
  const L1 = Number.isFinite(opts?.linkLengths?.L1) ? Number(opts.linkLengths.L1) : 0.125 * scale;
  const L2 = Number.isFinite(opts?.linkLengths?.L2) ? Number(opts.linkLengths.L2) : 0.14 * scale;
  const L3 = Number.isFinite(opts?.linkLengths?.L3) ? Number(opts.linkLengths.L3) : 0.048 * scale;
  const L4 = Number.isFinite(opts?.linkLengths?.L4) ? Number(opts.linkLengths.L4) : 0.042 * scale;
  const Ltool = L3 + L4;

  const base =
    Array.isArray(opts?.base_m) && opts.base_m.length === 3 && opts.base_m.every((v) => Number.isFinite(Number(v)))
      ? [Number(opts.base_m[0]), Number(opts.base_m[1]), Number(opts.base_m[2])]
      : [0, 0, 0];
  const shoulder = [base[0], base[1], base[2] + L0];

  const validTcp =
    Array.isArray(tcpM) &&
    tcpM.length === 3 &&
    Number.isFinite(Number(tcpM[0])) &&
    Number.isFinite(Number(tcpM[1])) &&
    Number.isFinite(Number(tcpM[2]));
  const tcp = validTcp
    ? [Number(tcpM[0]), Number(tcpM[1]), Number(tcpM[2])]
    : preset.home_m.map(Number);

  const dx = tcp[0] - base[0];
  const dy = tcp[1] - base[1];
  const rTcp = Math.hypot(dx, dy);
  const ux = rTcp > 1e-6 ? dx / rTcp : 1.0;
  const uy = rTcp > 1e-6 ? dy / rTcp : 0.0;

  // Tool approach vector in radial-vertical plane (r, z): forward and gently downward
  // when reaching out, pitching smoothly steeper downward near base so wrist stays above tcp.
  const nominalSin = Math.min(0.92, Math.max(0.0, rTcp / (Ltool * 1.35)));
  const nominalCos = -Math.sqrt(Math.max(0, 1 - nominalSin * nominalSin));

  const rW0 = rTcp - Ltool * nominalSin;
  const zW0 = tcp[2] - Ltool * nominalCos;
  const d0 = Math.hypot(rW0, zW0 - shoulder[2]);

  const drAll = rTcp;
  const dzAll = tcp[2] - shoulder[2];
  const dAll = Math.hypot(drAll, dzAll);

  const max2Link = L1 + L2 - 1e-4;
  const min2Link = Math.abs(L1 - L2) + 1e-4;

  let rW = rW0;
  let zW = zW0;

  // Smoothly straighten tool along shoulder->tcp ray as target approaches 2-link reach boundary
  if (d0 > max2Link * 0.96 && dAll > 1e-6) {
    const dirR = drAll / dAll;
    const dirZ = dzAll / dAll;
    const rW1 = rTcp - Ltool * dirR;
    const zW1 = tcp[2] - Ltool * dirZ;
    const blend = Math.min(1, (d0 - max2Link * 0.96) / Math.max(1e-4, max2Link * 0.12));
    rW = rW0 + blend * (rW1 - rW0);
    zW = zW0 + blend * (zW1 - zW0);
    if (Math.hypot(rW, zW - shoulder[2]) > max2Link) {
      rW = rW1;
      zW = zW1;
    }
  }

  const dzW = zW - shoulder[2];
  const distW = Math.hypot(rW, dzW);
  const reachable = distW <= max2Link + 1e-4 && distW >= min2Link - 1e-4;
  const elbowUp = opts?.elbowUp !== false;

  let elbow;
  let wrist;
  let flange;

  if (distW > max2Link + 1e-4 && dAll > 1e-6) {
    // Beyond physical reach: extend chain proportionally along shoulder->tcp ray
    const total = L1 + L2 + L3 + L4;
    const f1 = L1 / total;
    const f2 = (L1 + L2) / total;
    const f3 = (L1 + L2 + L3) / total;
    elbow = [shoulder[0] + ux * drAll * f1, shoulder[1] + uy * drAll * f1, shoulder[2] + dzAll * f1];
    wrist = [shoulder[0] + ux * drAll * f2, shoulder[1] + uy * drAll * f2, shoulder[2] + dzAll * f2];
    flange = [shoulder[0] + ux * drAll * f3, shoulder[1] + uy * drAll * f3, shoulder[2] + dzAll * f3];
  } else {
    const clampedD = Math.max(min2Link, Math.min(max2Link, distW));
    const cosQ3 = Math.max(-1, Math.min(1, (clampedD * clampedD - L1 * L1 - L2 * L2) / (2 * L1 * L2)));
    const q3 = elbowUp ? Math.acos(cosQ3) : -Math.acos(cosQ3);
    const phi = Math.atan2(rW, dzW);
    const beta = Math.atan2(L2 * Math.sin(q3), L1 + L2 * Math.cos(q3));
    const a1 = phi - beta;
    const rElbow = L1 * Math.sin(a1);
    const zElbow = shoulder[2] + L1 * Math.cos(a1);

    elbow = [base[0] + rElbow * ux, base[1] + rElbow * uy, zElbow];
    wrist = [base[0] + rW * ux, base[1] + rW * uy, zW];
    const fFrac = L3 / Ltool;
    flange = [
      wrist[0] + (tcp[0] - wrist[0]) * fFrac,
      wrist[1] + (tcp[1] - wrist[1]) * fFrac,
      wrist[2] + (tcp[2] - wrist[2]) * fFrac,
    ];
  }

  return {
    presetId: normPreset,
    scale: Number(scale.toFixed(4)),
    linkLengths: {
      L0: Number(L0.toFixed(4)),
      L1: Number(L1.toFixed(4)),
      L2: Number(L2.toFixed(4)),
      L3: Number(L3.toFixed(4)),
      L4: Number(L4.toFixed(4)),
    },
    base,
    shoulder,
    elbow,
    wrist,
    flange,
    tcp,
    points: [base, shoulder, elbow, wrist, flange, tcp],
    links: [
      { name: "UPPER_ARM", from: shoulder, to: elbow },
      { name: "FOREARM", from: elbow, to: wrist },
      { name: "WRIST", from: wrist, to: flange },
      { name: "TCP", from: flange, to: tcp },
    ],
    reachable,
  };
}

/* -------------------------------------------------------------------------- */
/*  RFC 8785 JCS Canonical JSON & Ed25519 / SHA-256 Cryptography              */
/* -------------------------------------------------------------------------- */

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 * - Rejects NaN / Infinity (fail-closed)
 * - Normalizes -0 to 0
 * - Uses ECMAScript Number::toString formatting
 * - Sorts object keys strictly by UTF-16 code unit order
 * - Omits undefined object properties
 */
export function canonicalizeJcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) {
      throw new Error(`RFC 8785 JCS rejects non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (t === "bigint") {
    throw new Error("RFC 8785 JCS does not support BigInt values");
  }
  if (Array.isArray(value)) {
    const parts = [];
    for (let i = 0; i < value.length; i++) {
      const elem = value[i];
      if (elem === undefined || typeof elem === "function" || typeof elem === "symbol") {
        parts.push("null");
      } else {
        parts.push(canonicalizeJcs(elem));
      }
    }
    return `[${parts.join(",")}]`;
  }
  if (t === "object") {
    if (typeof value.toJSON === "function") {
      return canonicalizeJcs(value.toJSON());
    }
    const keys = Object.keys(value).filter((k) => {
      const v = value[k];
      return v !== undefined && typeof v !== "function" && typeof v !== "symbol";
    });
    // Strict UTF-16 code-unit order (RFC 8785 Section 3.2.3)
    keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = [];
    for (const k of keys) {
      pairs.push(`${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`);
    }
    return `{${pairs.join(",")}}`;
  }
  throw new Error(`Unsupported JCS value type: ${t}`);
}

export function sha256Hex(input) {
  const buf = Buffer.isBuffer(input)
    ? input
    : input instanceof Uint8Array
      ? Buffer.from(input)
      : Buffer.from(String(input), "utf8");
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function deriveKidFromPublicKey(publicKeyPem) {
  return `graft-ed25519-${sha256Hex(String(publicKeyPem).trim()).slice(0, 12)}`;
}

export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const kid = deriveKidFromPublicKey(publicKey);
  return { publicKeyPem: publicKey, privateKeyPem: privateKey, kid };
}

function toPayloadBuffer(payload) {
  if (Buffer.isBuffer(payload)) return payload;
  if (payload instanceof Uint8Array) return Buffer.from(payload);
  if (typeof payload === "string") return Buffer.from(payload, "utf8");
  return Buffer.from(canonicalizeJcs(payload), "utf8");
}

function decodeSignatureBytes(sig) {
  if (Buffer.isBuffer(sig)) return sig;
  if (typeof sig !== "string" || sig.length === 0) return null;
  const trimmed = sig.trim();
  if (trimmed.includes("+") || trimmed.includes("/") || trimmed.includes("=")) {
    return Buffer.from(trimmed, "base64");
  }
  return Buffer.from(trimmed, "base64url");
}

export function signEd25519(payload, privateKeyPem) {
  const buf = toPayloadBuffer(payload);
  const sigBuf = crypto.sign(null, buf, privateKeyPem);
  return sigBuf.toString("base64url");
}

export function verifyEd25519(payload, signature, publicKeyPem) {
  try {
    if (!signature || !publicKeyPem) return false;
    const buf = toPayloadBuffer(payload);
    const sigBuf = decodeSignatureBytes(signature);
    if (!sigBuf || sigBuf.length !== 64) return false;
    return crypto.verify(null, buf, publicKeyPem, sigBuf);
  } catch {
    return false;
  }
}

export function signCanonicalObject(obj, privateKeyPem, kid) {
  const canonical = canonicalizeJcs(obj);
  const sha256 = sha256Hex(canonical);
  const sig = signEd25519(Buffer.from(canonical, "utf8"), privateKeyPem);
  return {
    algorithm: "Ed25519",
    canonicalization: "RFC8785-JCS",
    kid: kid || "graft-ed25519-local",
    sha256,
    sig,
    signedAt: new Date().toISOString(),
  };
}

export function verifyCanonicalObject(obj, signature, publicKeyPem) {
  try {
    const canonical = canonicalizeJcs(obj);
    return verifyEd25519(Buffer.from(canonical, "utf8"), signature, publicKeyPem);
  } catch {
    return false;
  }
}

/* -------------------------------------------------------------------------- */
/*  Exact 3D Geometry: Kay-Kajiya Slab Intersection & Analytical Clearances   */
/* -------------------------------------------------------------------------- */

const EPS = 1e-12;

function extractMinMax(box) {
  if (!box) return null;
  if (Array.isArray(box) && box.length === 2 && Array.isArray(box[0]) && Array.isArray(box[1])) {
    return { min: box[0], max: box[1] };
  }
  const min = box.min_m || box.min;
  const max = box.max_m || box.max;
  if (!Array.isArray(min) || !Array.isArray(max) || min.length !== 3 || max.length !== 3) {
    return null;
  }
  return { min, max };
}

export function isValidPoint3(p) {
  return (
    Array.isArray(p) &&
    p.length === 3 &&
    Number.isFinite(p[0]) &&
    Number.isFinite(p[1]) &&
    Number.isFinite(p[2])
  );
}

export function isValidBox(box) {
  const mm = extractMinMax(box);
  if (!mm) return false;
  if (!isValidPoint3(mm.min) || !isValidPoint3(mm.max)) return false;
  for (let i = 0; i < 3; i++) {
    if (mm.min[i] >= mm.max[i]) return false;
  }
  return true;
}

/**
 * Exact Kay-Kajiya continuous segment-AABB slab intersection.
 * Returns interval [tEnter, tExit] subset of [0, 1] and 3D entry/exit points.
 */
export function segmentBoxSlabInterval(p0, p1, boxMin, boxMax) {
  let tmin = 0.0;
  let tmax = 1.0;

  for (let i = 0; i < 3; i++) {
    const o = p0[i];
    const d = p1[i] - p0[i];
    const mn = boxMin[i];
    const mx = boxMax[i];

    if (Math.abs(d) < EPS) {
      if (o < mn || o > mx) {
        return { intersects: false, tEnter: null, tExit: null, entryPoint: null, exitPoint: null };
      }
    } else {
      const invD = 1.0 / d;
      let t1 = (mn - o) * invD;
      let t2 = (mx - o) * invD;
      if (t1 > t2) {
        const tmp = t1;
        t1 = t2;
        t2 = tmp;
      }
      if (t1 > tmin) tmin = t1;
      if (t2 < tmax) tmax = t2;
      if (tmin > tmax) {
        return { intersects: false, tEnter: null, tExit: null, entryPoint: null, exitPoint: null };
      }
    }
  }

  const lerp = (t) => [
    p0[0] + t * (p1[0] - p0[0]),
    p0[1] + t * (p1[1] - p0[1]),
    p0[2] + t * (p1[2] - p0[2]),
  ];

  return {
    intersects: true,
    tEnter: tmin,
    tExit: tmax,
    entryPoint: lerp(tmin),
    exitPoint: lerp(tmax),
  };
}

/**
 * Boolean predicate wrapper for Kay-Kajiya continuous segment-AABB slab intersection.
 */
export function segmentIntersectsBox(p0, p1, boxMin, boxMax) {
  return segmentBoxSlabInterval(p0, p1, boxMin, boxMax).intersects;
}

/**
 * Exact point-to-workspace signed distance in metres.
 * - Positive (or 0 on boundary): minimum distance to the nearest workspace face (inside).
 * - Negative: exact negative Euclidean breach distance outside the workspace AABB.
 */
export function workspaceMarginM(p, ws) {
  const mm = extractMinMax(ws);
  if (!mm || !isValidPoint3(p)) return Number.NaN;
  const { min, max } = mm;

  let outSq = 0.0;
  let minInward = Infinity;

  for (let i = 0; i < 3; i++) {
    const lowMargin = p[i] - min[i];
    const highMargin = max[i] - p[i];
    if (lowMargin < 0) {
      outSq += lowMargin * lowMargin;
    } else if (highMargin < 0) {
      outSq += highMargin * highMargin;
    }
    const axisInward = Math.min(lowMargin, highMargin);
    if (axisInward < minInward) minInward = axisInward;
  }

  if (outSq > 0) {
    return -Math.sqrt(outSq);
  }
  return minInward;
}

/**
 * By convexity of AABBs, the minimum workspace margin of a linear segment [p0, p1]
 * occurs at one of its two endpoints.
 */
export function segmentWorkspaceMarginM(p0, p1, ws) {
  return Math.min(workspaceMarginM(p0, ws), workspaceMarginM(p1, ws));
}

function pointToBoxDistSq(p, bMin, bMax) {
  let dSq = 0.0;
  for (let i = 0; i < 3; i++) {
    if (p[i] < bMin[i]) {
      const diff = bMin[i] - p[i];
      dSq += diff * diff;
    } else if (p[i] > bMax[i]) {
      const diff = p[i] - bMax[i];
      dSq += diff * diff;
    }
  }
  return dSq;
}

function pointPenetrationDepthInBox(p, bMin, bMax) {
  let depth = Infinity;
  for (let i = 0; i < 3; i++) {
    const dLow = p[i] - bMin[i];
    const dHigh = bMax[i] - p[i];
    const axisDepth = Math.min(dLow, dHigh);
    if (axisDepth < depth) depth = axisDepth;
  }
  return Math.max(0, depth);
}

/**
 * Exact analytical segment-to-AABB keep-out clearance in metres:
 * - Negative value = exact maximum penetration (breach) depth in metres inside the keep-out box.
 * - Positive value = exact minimum 3D Euclidean distance from the swept segment to the box.
 */
export function keepOutClearanceM(p0, p1, box) {
  const mm = extractMinMax(box);
  if (!mm || !isValidPoint3(p0) || !isValidPoint3(p1)) return Number.NaN;
  const { min: bMin, max: bMax } = mm;

  const dx = p1[0] - p0[0];
  const dy = p1[1] - p0[1];
  const dz = p1[2] - p0[2];
  const d = [dx, dy, dz];

  const slab = segmentBoxSlabInterval(p0, p1, bMin, bMax);

  if (slab.intersects) {
    // Depth(t) = min_{k=0..5} (a_k * t + c_k) is concave piecewise-linear on [tEnter, tExit].
    // Exact maximum occurs at endpoints or pairwise intersections of the 6 affine face functions.
    const lines = [
      { a: d[0], c: p0[0] - bMin[0] },
      { a: -d[0], c: bMax[0] - p0[0] },
      { a: d[1], c: p0[1] - bMin[1] },
      { a: -d[1], c: bMax[1] - p0[1] },
      { a: d[2], c: p0[2] - bMin[2] },
      { a: -d[2], c: bMax[2] - p0[2] },
    ];
    const candidates = [slab.tEnter, slab.tExit];
    for (let i = 0; i < lines.length; i++) {
      for (let j = i + 1; j < lines.length; j++) {
        const denom = lines[i].a - lines[j].a;
        if (Math.abs(denom) > EPS) {
          const t = (lines[j].c - lines[i].c) / denom;
          if (t >= slab.tEnter - EPS && t <= slab.tExit + EPS) {
            candidates.push(Math.max(slab.tEnter, Math.min(slab.tExit, t)));
          }
        }
      }
    }

    let maxDepth = 0.0;
    for (const t of candidates) {
      const pt = [p0[0] + t * d[0], p0[1] + t * d[1], p0[2] + t * d[2]];
      const depth = pointPenetrationDepthInBox(pt, bMin, bMax);
      if (depth > maxDepth) maxDepth = depth;
    }
    return -maxDepth;
  }

  // Non-intersecting: exact piecewise-quadratic minimization over axis plane breakpoints in [0, 1].
  const breaks = [0.0, 1.0];
  for (let i = 0; i < 3; i++) {
    if (Math.abs(d[i]) > EPS) {
      const tLow = (bMin[i] - p0[i]) / d[i];
      const tHigh = (bMax[i] - p0[i]) / d[i];
      if (tLow > 0.0 && tLow < 1.0) breaks.push(tLow);
      if (tHigh > 0.0 && tHigh < 1.0) breaks.push(tHigh);
    }
  }
  breaks.sort((a, b) => a - b);

  let minDistSq = Math.min(
    pointToBoxDistSq(p0, bMin, bMax),
    pointToBoxDistSq(p1, bMin, bMax),
  );

  for (let k = 0; k < breaks.length - 1; k++) {
    const ta = breaks[k];
    const tb = breaks[k + 1];
    if (tb - ta <= 1e-15) continue;

    const mid = 0.5 * (ta + tb);
    const pm = [p0[0] + mid * d[0], p0[1] + mid * d[1], p0[2] + mid * d[2]];

    // On (ta, tb), active outside faces are constant -> exact quadratic A*t^2 + B*t + C.
    let A = 0.0;
    let B = 0.0;
    for (let i = 0; i < 3; i++) {
      if (pm[i] < bMin[i]) {
        const m = -d[i];
        const c = bMin[i] - p0[i];
        A += m * m;
        B += 2 * m * c;
      } else if (pm[i] > bMax[i]) {
        const m = d[i];
        const c = p0[i] - bMax[i];
        A += m * m;
        B += 2 * m * c;
      }
    }

    const tStar = A > 1e-18 ? Math.max(ta, Math.min(tb, -B / (2 * A))) : mid;
    const pStar = [p0[0] + tStar * d[0], p0[1] + tStar * d[1], p0[2] + tStar * d[2]];
    const dSq = pointToBoxDistSq(pStar, bMin, bMax);
    if (dSq < minDistSq) minDistSq = dSq;
  }

  return Math.sqrt(Math.max(0, minDistSq));
}

/* -------------------------------------------------------------------------- */
/*  Deterministic 5-Stage Swept-Path Plan Evaluator                           */
/* -------------------------------------------------------------------------- */

function parseStepTarget(step) {
  if (!step || typeof step !== "object") return [Number.NaN, Number.NaN, Number.NaN];
  const raw = step.target_m ?? step.target ?? step.pose_m ?? step.position_m;
  if (Array.isArray(raw) && raw.length === 3) {
    return [Number(raw[0]), Number(raw[1]), Number(raw[2])];
  }
  if (raw && typeof raw === "object" && "x" in raw && "y" in raw && "z" in raw) {
    return [Number(raw.x), Number(raw.y), Number(raw.z)];
  }
  if ("x" in step && "y" in step && "z" in step) {
    return [Number(step.x), Number(step.y), Number(step.z)];
  }
  return [Number.NaN, Number.NaN, Number.NaN];
}

/**
 * Normalizes step defaults BEFORE computing planHash
 * (eliminates v0.5.0 plan_hash default-omission drift).
 */
export function normalizePlanSteps(steps) {
  if (!Array.isArray(steps)) return [];
  return steps.map((raw, idx) => {
    const s = raw && typeof raw === "object" ? raw : {};
    const tool = typeof s.tool === "string" && s.tool.trim() ? s.tool.trim() : "arm.move_bounded";
    const rawVel = s.velocity_mps ?? s.velocityMps;
    const velocity_mps = rawVel === undefined || rawVel === null ? 0.15 : Number(rawVel);
    const rawForce = s.force_n ?? s.forceN;
    const force_n = rawForce === undefined || rawForce === null ? 5.0 : Number(rawForce);
    const target_m = parseStepTarget(s);
    const label = typeof s.label === "string" && s.label.trim() ? s.label.trim() : `Step ${idx + 1}`;
    return {
      label,
      tool,
      target_m,
      velocity_mps,
      force_n,
    };
  });
}

export function computePlanHash({ goal, steps, startTcp_m }) {
  const normalizedSteps = normalizePlanSteps(steps);
  const start = isValidPoint3(startTcp_m)
    ? [Number(startTcp_m[0]), Number(startTcp_m[1]), Number(startTcp_m[2])]
    : [0, 0, 0];

  const payload = {
    goal: String(goal || "Bounded motion plan"),
    startTcp_m: start,
    steps: normalizedSteps.map((s) => ({
      tool: s.tool,
      target_m: s.target_m,
      velocity_mps: s.velocity_mps,
      force_n: s.force_n,
    })),
  };

  try {
    return sha256Hex(canonicalizeJcs(payload));
  } catch {
    // Non-finite numbers present — hash deterministic JSON string fallback so evaluation still emits a receipt
    return sha256Hex(JSON.stringify(payload));
  }
}

function roundMm(metres) {
  if (!Number.isFinite(metres)) return Number.NaN;
  return Math.round(metres * 1000 * 100) / 100;
}

function resolveArmCheckConfig({ presetId, preset, embodiment, envelope, ws, keepOuts, checkArmLinks }) {
  if (checkArmLinks === false) {
    return { enabled: false, presetId: null };
  }

  const explicit =
    presetId || preset || embodiment || envelope?.preset || envelope?.presetId || envelope?.embodiment || null;
  if (typeof explicit === "string" && explicit.trim()) {
    const norm = normalizePresetId(explicit);
    return {
      enabled: checkArmLinks === true ? true : isArmPreset(norm),
      presetId: norm,
    };
  }

  // Infer preset when legacy callers omit presetId
  const wsMm = extractMinMax(ws);
  if (wsMm) {
    const { min: wMin, max: wMax } = wsMm;
    for (const p of Object.values(PRESETS)) {
      const pMin = p.workspace.min_m;
      const pMax = p.workspace.max_m;
      const match =
        Math.abs(wMin[0] - pMin[0]) < 1e-4 &&
        Math.abs(wMin[1] - pMin[1]) < 1e-4 &&
        Math.abs(wMin[2] - pMin[2]) < 1e-4 &&
        Math.abs(wMax[0] - pMax[0]) < 1e-4 &&
        Math.abs(wMax[1] - pMax[1]) < 1e-4 &&
        Math.abs(wMax[2] - pMax[2]) < 1e-4;
      if (match) {
        return {
          enabled: checkArmLinks === true ? true : isArmPreset(p.id),
          presetId: p.id,
        };
      }
    }

    // Edited workspace bounds fallback: detect arm/cobot tabletop cell geometry
    const spanX = wMax[0] - wMin[0];
    const spanY = wMax[1] - wMin[1];
    const hasNonArmKeepOut = Array.isArray(keepOuts) && keepOuts.some((k) => {
      const kid = String(k?.id || "").toLowerCase();
      return kid === "bench_edge" || kid === "table_dropoff" || kid === "torso_self_collision" || kid === "torso_keepout";
    });
    const looksLikeArmCell =
      !hasNonArmKeepOut &&
      wMin[0] < -0.02 &&
      wMax[0] > 0.02 &&
      wMin[1] < -0.02 &&
      wMax[1] > 0.02 &&
      spanX <= 2.6 &&
      spanY <= 2.6 &&
      wMin[2] < 0.3;

    if (looksLikeArmCell || checkArmLinks === true) {
      return { enabled: true, presetId: "so-arm101" };
    }
  }

  return { enabled: checkArmLinks === true, presetId: checkArmLinks === true ? "demo-arm" : null };
}

/**
 * Deterministic 5-stage swept-path evaluation:
 * 1. Charter v1.1 (signature, valid AABBs, finite waypoints, allowlisted tools)
 * 2. Workspace Bounds (exact keep-in AABB check + signed margin)
 * 3. Keep-Out Clearance (Kay-Kajiya continuous TCP segment-AABB + whole-arm 6-DoF link swept sampling for arm/cobot presets)
 * 4. Velocity & Force (against signed limits + active Trust Tier scaling readout)
 * 5. Trust & Bearer (software HOLD check + L0/L1/L2/L3 policy)
 */
export function evaluateSweptPlan({
  goal = "Bounded motion plan",
  steps = [],
  startTcp_m = [0, 0, 0.2],
  envelope,
  limits,
  trustLevel = "L0_OBSERVE",
  signatureValid = true,
  softwareHold = false,
  mode = "preview", // "preview" | "execute"
  initialized = true,
  presetId = null,
  preset = null,
  embodiment = null,
  checkArmLinks = undefined,
  armSamples = undefined,
} = {}) {
  const startNs = process.hrtime.bigint();
  const tsUtc = new Date().toISOString();

  const normalizedStart = Array.isArray(startTcp_m) && startTcp_m.length === 3
    ? [Number(startTcp_m[0]), Number(startTcp_m[1]), Number(startTcp_m[2])]
    : [Number.NaN, Number.NaN, Number.NaN];

  // Apply defaults BEFORE hashing (fixes 0.5.0 plan_hash drift bug)
  const normalizedSteps = normalizePlanSteps(steps);
  const planHash = computePlanHash({
    goal,
    steps: normalizedSteps,
    startTcp_m: normalizedStart,
  });

  const ws = envelope?.workspace;
  const keepOuts = Array.isArray(envelope?.keepOuts)
    ? envelope.keepOuts
    : Array.isArray(envelope?.keep_outs)
      ? envelope.keep_outs
      : [];

  const maxVel = Number(limits?.maxVelocityMps ?? limits?.v_max ?? 0.3);
  const maxForce = Number(limits?.maxForceN ?? limits?.f_max ?? 25.0);
  const tier = getTrustTier(trustLevel);
  const armCheck = resolveArmCheckConfig({
    presetId,
    preset,
    embodiment,
    envelope,
    ws,
    keepOuts,
    checkArmLinks,
  });

  /* --- Stage 1: Charter v1.1 --- */
  let charterPassed = true;
  let charterCode = "OK";
  let charterDetail = initialized
    ? "Charter v1.1 Ed25519 signature verified; envelope boxes & tools valid"
    : "Demo Charter v1.1 active (unsigned preview — scaffold workspace to Ed25519-sign on disk)";

  const allKeepOutsValid = keepOuts.every((k) => isValidBox(k));
  const hasNonFiniteStart = !isValidPoint3(normalizedStart);
  const hasNonFiniteStep = normalizedSteps.some(
    (s) =>
      !isValidPoint3(s.target_m) ||
      !Number.isFinite(s.velocity_mps) ||
      !Number.isFinite(s.force_n),
  );
  const disallowedTool = normalizedSteps.find((s) => !ALLOWED_TOOLS.includes(s.tool));

  if (signatureValid === false) {
    charterPassed = false;
    charterCode = "ERR_INVALID_SIGNATURE";
    charterDetail = "ROBOT.md / envelope.json Ed25519 signature invalid or tampered (fail-closed)";
  } else if (!isValidBox(ws) || !allKeepOutsValid) {
    charterPassed = false;
    charterCode = "INVALID_ENVELOPE_BOX";
    charterDetail = "Workspace or keep-out AABB has inverted (min >= max) or non-finite bounds";
  } else if (normalizedSteps.length === 0) {
    charterPassed = false;
    charterCode = "EMPTY_WAYPOINTS";
    charterDetail = "Motion plan contains zero waypoints (denied fail-closed)";
  } else if (hasNonFiniteStart || hasNonFiniteStep) {
    charterPassed = false;
    charterCode = "NON_FINITE_COMMAND";
    charterDetail = "Plan contains NaN or infinite coordinates/velocity/force (denied fail-closed)";
  } else if (disallowedTool) {
    charterPassed = false;
    charterCode = "TOOL_NOT_ALLOWED";
    charterDetail = `Tool '${disallowedTool.tool}' is not in signed ROBOT.md tool allowlist`;
  }

  /* --- Evaluate Segments (Stage 2, Stage 3, Stage 4) --- */
  const segments = [];
  let cursor = isValidPoint3(normalizedStart) ? normalizedStart : [0, 0, 0];

  let worstWsMarginM = Infinity;
  let wsPassed = charterPassed || charterCode === "ERR_INVALID_SIGNATURE" || charterCode === "TOOL_NOT_ALLOWED";
  let wsFailDetail = null;

  let worstKoClearanceM = Infinity;
  let koPassed = true;
  const violatedBoxes = new Set();
  let koFailDetail = null;

  let overallCollidingLink = null;
  let overallCollisionType = null;
  const overallLinkMinM = {
    UPPER_ARM: Infinity,
    FOREARM: Infinity,
    WRIST: Infinity,
    TCP: Infinity,
  };
  let wholeArmChecked = false;

  let limitsPassed = true;
  let limitsCode = "OK";
  let limitsFailDetail = null;

  const linkPriority = { TCP: 0, WRIST: 1, FOREARM: 2, UPPER_ARM: 3 };

  if (isValidBox(ws) && !hasNonFiniteStart && !hasNonFiniteStep && normalizedSteps.length > 0) {
    wsPassed = true;
    const wsMm = extractMinMax(ws);
    const wsMaxZ = wsMm ? wsMm.max[2] : Infinity;
    const armScale = wsMm ? Math.max(0.85, Math.min(4.5, (wsMm.max[0] - wsMm.min[0]) / 0.54)) : 1.0;

    for (let i = 0; i < normalizedSteps.length; i++) {
      const step = normalizedSteps[i];
      const p0 = cursor;
      const p1 = step.target_m;
      const segDenyCodes = [];
      const breaches = [];

      // Workspace bounds check
      const wsMarginM = segmentWorkspaceMarginM(p0, p1, ws);
      if (wsMarginM < worstWsMarginM) worstWsMarginM = wsMarginM;
      if (wsMarginM < 0) {
        wsPassed = false;
        segDenyCodes.push("WORKSPACE_VIOLATION");
        if (!wsFailDetail) {
          wsFailDetail = `Step ${i + 1} (${step.label}) exits signed workspace by ${Math.abs(roundMm(wsMarginM))} mm at [${p1.map((v) => v.toFixed(3)).join(", ")}]`;
        }
      }

      // Keep-out clearance check (continuous TCP swept-path slab + whole-arm link sampling)
      let segKoClearanceM = Infinity;
      let nearestKeepOutId = null;
      let hitBox = null;
      let tcpSweptBreached = false;
      const tcpBreachedBoxIds = new Set();
      const segLinkMinM = {
        UPPER_ARM: Infinity,
        FOREARM: Infinity,
        WRIST: Infinity,
        TCP: Infinity,
      };

      const computeSafeZLiftM = (bMax) => {
        const preferredLiftZ = Number((bMax[2] + 0.05).toFixed(4));
        const maxSafeZ = Number((wsMaxZ - 0.01).toFixed(4));
        return Number.isFinite(wsMaxZ) && bMax[2] + 0.015 <= maxSafeZ
          ? Number(Math.min(preferredLiftZ, maxSafeZ).toFixed(4))
          : null;
      };

      for (const box of keepOuts) {
        const bMin = box.min_m || box.min;
        const bMax = box.max_m || box.max;
        const boxId = box.id || box.name || "keepout";
        const slab = segmentBoxSlabInterval(p0, p1, bMin, bMax);
        const clrM = keepOutClearanceM(p0, p1, box);
        if (clrM < segLinkMinM.TCP) segLinkMinM.TCP = clrM;
        if (clrM < segKoClearanceM) {
          segKoClearanceM = clrM;
          nearestKeepOutId = boxId;
        }
        if (slab.intersects) {
          koPassed = false;
          tcpSweptBreached = true;
          tcpBreachedBoxIds.add(boxId);
          violatedBoxes.add(boxId);
          if (!segDenyCodes.includes("KEEPOUT_VIOLATION")) {
            segDenyCodes.push("KEEPOUT_VIOLATION");
          }
          const safeZLiftM = computeSafeZLiftM(bMax);
          if (!hitBox) {
            hitBox = {
              id: boxId,
              min_m: bMin.map((v) => Number(Number(v).toFixed(4))),
              max_m: bMax.map((v) => Number(Number(v).toFixed(4))),
              safeZLiftM,
            };
          }
          breaches.push({
            boxId,
            breachDepthMm: Math.abs(roundMm(clrM)),
            tEnter: Number(slab.tEnter.toFixed(4)),
            tExit: Number(slab.tExit.toFixed(4)),
            entryPoint: slab.entryPoint.map((v) => Number(v.toFixed(4))),
            exitPoint: slab.exitPoint.map((v) => Number(v.toFixed(4))),
            safeZLiftM,
            collidingLink: "TCP",
            collisionType: LINK_COLLISION_TYPES.TCP,
          });
          if (!koFailDetail) {
            koFailDetail = `Step ${i + 1} (${step.label}) intersects keep-out '${boxId}' (breach depth ${Math.abs(roundMm(clrM))} mm)`;
          }
        }
      }

      // Whole-arm 6-DoF swept-path link collision check for arm/cobot presets
      const linkBreachMap = new Map();
      if (armCheck.enabled && keepOuts.length > 0) {
        wholeArmChecked = true;
        const segLen = Math.hypot(p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]);
        const sampleCount =
          segLen < 1e-6
            ? 1
            : Number.isFinite(Number(armSamples)) && Number(armSamples) >= 2
              ? Math.min(65, Math.max(2, Math.floor(Number(armSamples))))
              : Math.max(11, Math.min(33, Math.ceil(segLen / (0.015 * armScale)) + 1));

        for (let k = 0; k < sampleCount; k++) {
          const t = sampleCount === 1 ? 0 : k / (sampleCount - 1);
          const pt = [
            p0[0] + t * (p1[0] - p0[0]),
            p0[1] + t * (p1[1] - p0[1]),
            p0[2] + t * (p1[2] - p0[2]),
          ];
          const chain = computeArmLinks6DoF(armCheck.presetId, pt, { workspace: ws });

          for (const link of chain.links) {
            for (const box of keepOuts) {
              const bMin = box.min_m || box.min;
              const bMax = box.max_m || box.max;
              const boxId = box.id || box.name || "keepout";
              const slab = segmentBoxSlabInterval(link.from, link.to, bMin, bMax);
              const clrM = keepOutClearanceM(link.from, link.to, box);

              if (clrM < segLinkMinM[link.name]) {
                segLinkMinM[link.name] = clrM;
              }
              if (clrM < segKoClearanceM) {
                segKoClearanceM = clrM;
                nearestKeepOutId = boxId;
              }

              if (slab.intersects) {
                const key = `${boxId}::${link.name}`;
                const existing = linkBreachMap.get(key);
                if (!existing) {
                  linkBreachMap.set(key, {
                    boxId,
                    bMin,
                    bMax,
                    linkName: link.name,
                    collisionType: LINK_COLLISION_TYPES[link.name],
                    worstClrM: clrM,
                    firstSampleT: t,
                    lastSampleT: t,
                    worstSampleT: t,
                    entryPoint: slab.entryPoint,
                    exitPoint: slab.exitPoint,
                  });
                } else {
                  existing.lastSampleT = t;
                  if (clrM < existing.worstClrM) {
                    existing.worstClrM = clrM;
                    existing.worstSampleT = t;
                    existing.entryPoint = slab.entryPoint;
                    existing.exitPoint = slab.exitPoint;
                  }
                }
              }
            }
          }
        }
      }

      // Record any arm-link collisions detected during swept trajectory sampling
      let worstArmBreach = null;
      for (const rec of linkBreachMap.values()) {
        koPassed = false;
        violatedBoxes.add(rec.boxId);
        if (!segDenyCodes.includes("KEEPOUT_VIOLATION")) {
          segDenyCodes.push("KEEPOUT_VIOLATION");
        }
        const safeZLiftM = computeSafeZLiftM(rec.bMax);
        if (!hitBox) {
          hitBox = {
            id: rec.boxId,
            min_m: rec.bMin.map((v) => Number(Number(v).toFixed(4))),
            max_m: rec.bMax.map((v) => Number(Number(v).toFixed(4))),
            safeZLiftM,
          };
        }
        // Avoid duplicating TCP breach when continuous TCP segment already recorded same boxId
        if (!(rec.linkName === "TCP" && tcpBreachedBoxIds.has(rec.boxId))) {
          breaches.push({
            boxId: rec.boxId,
            breachDepthMm: Math.abs(roundMm(rec.worstClrM)),
            tEnter: Number(rec.firstSampleT.toFixed(4)),
            tExit: Number(rec.lastSampleT.toFixed(4)),
            entryPoint: rec.entryPoint.map((v) => Number(v.toFixed(4))),
            exitPoint: rec.exitPoint.map((v) => Number(v.toFixed(4))),
            safeZLiftM,
            collidingLink: rec.linkName,
            collisionType: rec.collisionType,
            sampleT: Number(rec.worstSampleT.toFixed(4)),
          });
        }
        if (
          !worstArmBreach ||
          rec.worstClrM < worstArmBreach.worstClrM - 1e-6 ||
          (Math.abs(rec.worstClrM - worstArmBreach.worstClrM) <= 1e-6 &&
            (rec.firstSampleT < worstArmBreach.firstSampleT - 1e-6 ||
              (Math.abs(rec.firstSampleT - worstArmBreach.firstSampleT) <= 1e-6 &&
                linkPriority[rec.linkName] < linkPriority[worstArmBreach.linkName])))
        ) {
          worstArmBreach = rec;
        }
      }

      if (!koFailDetail && worstArmBreach) {
        koFailDetail = `Step ${i + 1} (${step.label}) ${worstArmBreach.linkName} (${worstArmBreach.collisionType}) intersects keep-out '${worstArmBreach.boxId}' at t=${worstArmBreach.worstSampleT.toFixed(2)} (breach depth ${Math.abs(roundMm(worstArmBreach.worstClrM))} mm)`;
      }

      const segCollidingLink = tcpSweptBreached
        ? "TCP"
        : worstArmBreach
          ? worstArmBreach.linkName
          : null;
      const segCollisionType = segCollidingLink ? LINK_COLLISION_TYPES[segCollidingLink] : null;

      if (!overallCollidingLink && segCollidingLink) {
        overallCollidingLink = segCollidingLink;
        overallCollisionType = segCollisionType;
      }

      for (const lk of ["UPPER_ARM", "FOREARM", "WRIST", "TCP"]) {
        if (segLinkMinM[lk] < overallLinkMinM[lk]) {
          overallLinkMinM[lk] = segLinkMinM[lk];
        }
      }

      const segLinkClearancesMm = {
        upperArm: Number.isFinite(segLinkMinM.UPPER_ARM) ? roundMm(segLinkMinM.UPPER_ARM) : null,
        forearm: Number.isFinite(segLinkMinM.FOREARM) ? roundMm(segLinkMinM.FOREARM) : null,
        wrist: Number.isFinite(segLinkMinM.WRIST) ? roundMm(segLinkMinM.WRIST) : null,
        tcp: Number.isFinite(segLinkMinM.TCP) ? roundMm(segLinkMinM.TCP) : null,
      };

      if (keepOuts.length === 0) {
        segKoClearanceM = wsMarginM;
      }
      if (segKoClearanceM < worstKoClearanceM) worstKoClearanceM = segKoClearanceM;

      // Velocity & Force limits
      if (step.velocity_mps <= 0 || step.velocity_mps > maxVel + 1e-9) {
        limitsPassed = false;
        if (limitsCode === "OK") limitsCode = "VELOCITY_LIMIT_EXCEEDED";
        segDenyCodes.push("VELOCITY_LIMIT_EXCEEDED");
        if (!limitsFailDetail) {
          limitsFailDetail = `Step ${i + 1} velocity ${step.velocity_mps.toFixed(3)} m/s exceeds signed limit ${maxVel.toFixed(3)} m/s`;
        }
      }
      if (step.force_n < 0 || step.force_n > maxForce + 1e-9) {
        limitsPassed = false;
        if (limitsCode === "OK") limitsCode = "FORCE_LIMIT_EXCEEDED";
        segDenyCodes.push("FORCE_LIMIT_EXCEEDED");
        if (!limitsFailDetail) {
          limitsFailDetail = `Step ${i + 1} force ${step.force_n.toFixed(1)} N exceeds signed limit ${maxForce.toFixed(1)} N`;
        }
      }

      const segMinM = Math.min(wsMarginM, segKoClearanceM);
      segments.push({
        index: i,
        label: step.label,
        tool: step.tool,
        from_m: p0.map((v) => Number(v.toFixed(4))),
        to_m: p1.map((v) => Number(v.toFixed(4))),
        velocity_mps: step.velocity_mps,
        force_n: step.force_n,
        workspaceMarginMm: roundMm(wsMarginM),
        keepOutClearanceMm: Number.isFinite(segKoClearanceM) ? roundMm(segKoClearanceM) : null,
        nearestKeepOutId,
        hitBox,
        minMarginMm: roundMm(segMinM),
        collidingLink: segCollidingLink,
        collisionType: segCollisionType,
        linkClearancesMm: segLinkClearancesMm,
        approved: segDenyCodes.length === 0,
        denyCodes: segDenyCodes,
        breaches,
      });

      cursor = p1;
    }
  } else {
    wsPassed = false;
    koPassed = false;
    limitsPassed = false;
    worstWsMarginM = Number.NaN;
    worstKoClearanceM = Number.NaN;
    wsFailDetail = "Skipped: invalid charter, box, or non-finite waypoints";
    koFailDetail = "Skipped: invalid charter, box, or non-finite waypoints";
    limitsFailDetail = "Skipped: invalid charter or non-finite waypoints";
    limitsCode = charterCode;
  }

  /* --- Stage 5: Trust & Bearer --- */
  let trustPassed = true;
  let trustCode = "OK";
  let trustDetail = `${tier.label} · loopback 127.0.0.1 bearer verified`;

  if (softwareHold) {
    trustPassed = false;
    trustCode = "SOFTWARE_ESTOP_LATCHED";
    trustDetail = "Software HOLD latch active — all motion blocked until operator clears hold";
  } else if (!tier.motionAllowed) {
    if (mode === "execute") {
      trustPassed = false;
      trustCode = "L0_OBSERVE_SHADOW_DENY";
      trustDetail =
        'Motors stay locked in read-only Observe mode (L0_OBSERVE). Open the Workbench Trust Ladder (open_workbench(tab="cell")), verify workspace clearance and your physical ISO 13850 E-stop, then promote to L1_ATOMIC.';
    } else {
      trustPassed = true;
      trustCode = "OK";
      trustDetail =
        "Read-only Observe mode (L0_OBSERVE) preview passed — motors remain locked until promoted to L1_ATOMIC";
    }
  } else {
    const effV = (maxVel * tier.speedScale).toFixed(2);
    const effF = (maxForce * tier.forceScale).toFixed(1);
    trustDetail = `${tier.label} · active cap ${effV} m/s, ${effF} N · loopback bearer active`;
  }

  const wsMarginMm = Number.isFinite(worstWsMarginM) ? roundMm(worstWsMarginM) : -1;
  const koMarginMm = Number.isFinite(worstKoClearanceM) ? roundMm(worstKoClearanceM) : -1;
  const overallMinMarginM = Math.min(
    Number.isFinite(worstWsMarginM) ? worstWsMarginM : -0.001,
    Number.isFinite(worstKoClearanceM) ? worstKoClearanceM : worstWsMarginM,
  );
  const minMarginMm = Number.isFinite(overallMinMarginM) ? roundMm(overallMinMarginM) : -1;

  const linkClearancesMm = {
    upperArm: Number.isFinite(overallLinkMinM.UPPER_ARM) ? roundMm(overallLinkMinM.UPPER_ARM) : null,
    forearm: Number.isFinite(overallLinkMinM.FOREARM) ? roundMm(overallLinkMinM.FOREARM) : null,
    wrist: Number.isFinite(overallLinkMinM.WRIST) ? roundMm(overallLinkMinM.WRIST) : null,
    tcp: Number.isFinite(overallLinkMinM.TCP) ? roundMm(overallLinkMinM.TCP) : null,
  };

  const stages = [
    {
      id: "charter",
      name: "Charter v1.1",
      passed: charterPassed,
      status: charterPassed ? "PASS" : "FAIL",
      code: charterCode,
      detail: charterDetail,
    },
    {
      id: "workspace",
      name: "Workspace Bounds",
      passed: wsPassed,
      status: wsPassed ? "PASS" : "FAIL",
      code: wsPassed ? "OK" : "WORKSPACE_VIOLATION",
      marginMm: wsMarginMm,
      detail: wsPassed
        ? `All ${segments.length} swept segment(s) stay inside workspace (min wall margin ${wsMarginMm} mm)`
        : wsFailDetail || "Swept path exits signed workspace AABB",
    },
    {
      id: "keepout",
      name: "Keep-Out Clearance",
      passed: koPassed,
      status: koPassed ? "PASS" : "FAIL",
      code: koPassed ? "OK" : "KEEPOUT_VIOLATION",
      marginMm: koMarginMm,
      violatedBoxes: Array.from(violatedBoxes),
      collidingLink: overallCollidingLink,
      collisionType: overallCollisionType,
      linkClearancesMm,
      detail: koPassed
        ? keepOuts.length > 0
          ? wholeArmChecked
            ? `Whole-arm swept-path check clear of all ${keepOuts.length} keep-out box(es) (min clearance ${koMarginMm} mm)`
            : `Swept-path check clear of all ${keepOuts.length} keep-out box(es) (min clearance ${koMarginMm} mm)`
          : "No keep-out zones declared"
        : koFailDetail || "Swept segment intersects declared keep-out zone",
    },
    {
      id: "limits",
      name: "Velocity & Force",
      passed: limitsPassed,
      status: limitsPassed ? "PASS" : "FAIL",
      code: limitsCode,
      detail: limitsPassed
        ? `Within signed limits (≤ ${maxVel.toFixed(2)} m/s, ≤ ${maxForce.toFixed(1)} N; ${tier.level} scale ${Math.round(tier.speedScale * 100)}%/${Math.round(tier.forceScale * 100)}%)`
        : limitsFailDetail || "Velocity or force exceeds signed charter limit",
    },
    {
      id: "trust",
      name: "Trust & Bearer",
      passed: trustPassed,
      status: trustPassed ? "PASS" : "FAIL",
      code: trustCode,
      trustLevel: tier.level,
      shadowOnly: !tier.motionAllowed,
      detail: trustDetail,
    },
  ];

  const approved = stages.every((s) => s.passed);
  const denyCodes = Array.from(
    new Set(stages.filter((s) => !s.passed && s.code !== "OK").map((s) => s.code)),
  );

  const endNs = process.hrtime.bigint();
  const checkLatencyUs = Math.max(0.01, Math.round(Number(endNs - startNs) / 10) / 100);

  const receiptPreview = {
    schema: "graft.gate_receipt/0.2",
    verdict: approved ? "ALLOW" : "DENY",
    denyCodes,
    planHash,
    goal: String(goal || "Bounded motion plan"),
    trustLevel: tier.level,
    shadowOnly: !tier.motionAllowed,
    minMarginMm,
    collidingLink: overallCollidingLink,
    collisionType: overallCollisionType,
    linkClearancesMm,
    checkLatencyUs,
    stepCount: normalizedSteps.length,
    tsUtc,
    safetyBoundary: SAFETY_NOTICE,
  };

  return {
    planHash,
    goal: String(goal || "Bounded motion plan"),
    approved,
    denyCodes,
    minMarginMm,
    collidingLink: overallCollidingLink,
    collisionType: overallCollisionType,
    linkClearancesMm,
    wholeArmChecked,
    checkLatencyUs,
    stages,
    segments,
    normalizedSteps,
    receiptPreview,
    tsUtc,
  };
}

/**
 * Generates a deterministic 6-move demo sequence (4 ALLOW + 2 DENY: 1 keep-out breach +
 * 1 workspace breach) adapted to the active cell envelope, returning canonical DEMO_MOVES
 * verbatim for demo-arm.
 */
export function buildDemoMovesForEnvelope({ presetId = "demo-arm", envelope, limits, home_m } = {}) {
  const normPreset = normalizePresetId(presetId);
  const presetObj = getPreset(normPreset);
  const ws = envelope?.workspace || presetObj.workspace;
  const keepOuts = Array.isArray(envelope?.keepOuts)
    ? envelope.keepOuts
    : Array.isArray(envelope?.keep_outs)
      ? envelope.keep_outs
      : presetObj.keepOuts;
  const home = isValidPoint3(home_m) ? home_m.map(Number) : presetObj.home_m.slice();

  // Preserve exact canonical DEMO_MOVES for demo-arm when parts_tray is present
  if (normPreset === "demo-arm" && keepOuts.some((k) => k.id === "parts_tray")) {
    return DEMO_MOVES;
  }

  const wsMin = ws.min_m || ws.min;
  const wsMax = ws.max_m || ws.max;
  const maxVel = Number(limits?.maxVelocityMps ?? limits?.v_max ?? presetObj.limits.maxVelocityMps);
  const maxForce = Number(limits?.maxForceN ?? limits?.f_max ?? presetObj.limits.maxForceN);
  const vSafe = Number(Math.min(0.18, Math.max(0.05, maxVel * 0.5)).toFixed(3));
  const fSafe = Number(Math.min(5.0, Math.max(1.0, maxForce * 0.25)).toFixed(2));

  const roundPt = (p) => p.map((n) => Number(Number(n).toFixed(4)));
  const clampInsideWs = (p, margin = 0.015) =>
    roundPt([
      Math.max(wsMin[0] + margin, Math.min(wsMax[0] - margin, p[0])),
      Math.max(wsMin[1] + margin, Math.min(wsMax[1] - margin, p[1])),
      Math.max(wsMin[2] + margin, Math.min(wsMax[2] - margin, p[2])),
    ]);

  const checkWholeArm = isArmPreset(normPreset);
  const isCleanSegment = (p0, p1) => {
    if (segmentWorkspaceMarginM(p0, p1, ws) <= 0.001) return false;
    for (const box of keepOuts) {
      if (keepOutClearanceM(p0, p1, box) <= 0.001) return false;
    }
    if (checkWholeArm && keepOuts.length > 0) {
      for (let k = 0; k <= 10; k++) {
        const t = k / 10;
        const pt = [
          p0[0] + t * (p1[0] - p0[0]),
          p0[1] + t * (p1[1] - p0[1]),
          p0[2] + t * (p1[2] - p0[2]),
        ];
        const chain = computeArmLinks6DoF(normPreset, pt, { workspace: ws });
        for (const link of chain.links) {
          for (const box of keepOuts) {
            if (keepOutClearanceM(link.from, link.to, box) <= 0.001) return false;
          }
        }
      }
    }
    return true;
  };

  const pickSafeWaypoint = (fromPt, offsets) => {
    for (const off of offsets) {
      for (const scale of [1.0, 0.5, 0.25, 0.1]) {
        const cand = clampInsideWs([
          home[0] + off[0] * scale,
          home[1] + off[1] * scale,
          home[2] + off[2] * scale,
        ]);
        if (isCleanSegment(fromPt, cand) && isCleanSegment(cand, home)) {
          return cand;
        }
      }
    }
    return clampInsideWs(home, 0.005);
  };

  // Pick a keep-out target strictly inside the intersection of keep-out and workspace if possible
  let denyKoTarget = null;
  let denyKoId = "keepout";
  for (const box of keepOuts) {
    const bMin = box.min_m || box.min;
    const bMax = box.max_m || box.max;
    const isFloor = bMax[2] <= wsMin[2] + 1e-4;
    if (isFloor) continue;
    const iMin = [Math.max(wsMin[0], bMin[0]), Math.max(wsMin[1], bMin[1]), Math.max(wsMin[2], bMin[2])];
    const iMax = [Math.min(wsMax[0], bMax[0]), Math.min(wsMax[1], bMax[1]), Math.min(wsMax[2], bMax[2])];
    if (iMin[0] < iMax[0] && iMin[1] < iMax[1] && iMin[2] < iMax[2]) {
      denyKoTarget = roundPt([(iMin[0] + iMax[0]) * 0.5, (iMin[1] + iMax[1]) * 0.5, (iMin[2] + iMax[2]) * 0.5]);
      denyKoId = box.id || "keepout";
      break;
    }
  }
  if (!denyKoTarget && keepOuts.length > 0) {
    const box = keepOuts[0];
    const bMin = box.min_m || box.min;
    const bMax = box.max_m || box.max;
    denyKoTarget = roundPt([(bMin[0] + bMax[0]) * 0.5, (bMin[1] + bMax[1]) * 0.5, (bMin[2] + bMax[2]) * 0.5]);
    denyKoId = box.id || "keepout";
  }

  const p1 = pickSafeWaypoint(home, [[0.04, 0.05, 0.03], [0.03, -0.05, 0.03], [-0.03, 0.04, 0.02]]);
  const p2 = pickSafeWaypoint(p1, [[0.07, -0.04, 0.04], [0.05, 0.06, 0.04], [-0.04, -0.04, 0.03]]);
  const p4 = pickSafeWaypoint(p2, [[0.02, 0.06, 0.02], [-0.03, 0.05, 0.02], [0.04, -0.05, 0.02]]);
  const denyWsTarget = roundPt([wsMax[0] + 0.08, p4[1], p4[2]]);

  const move3Step = denyKoTarget
    ? {
        label: `Intrude into ${denyKoId}`,
        tool: "arm.move_bounded",
        target_m: denyKoTarget,
        velocity_mps: vSafe,
        force_n: fSafe,
      }
    : {
        label: "Over-velocity command",
        tool: "arm.move_bounded",
        target_m: p2,
        velocity_mps: Number((maxVel + 0.25).toFixed(3)),
        force_n: fSafe,
      };

  return [
    {
      id: "move-1",
      label: "Approach staging perch",
      goal: "Move from home to clean staging perch inside signed workspace",
      expectedVerdict: "ALLOW",
      steps: [{ label: "Approach staging perch", tool: "arm.move_bounded", target_m: p1, velocity_mps: vSafe, force_n: fSafe }],
    },
    {
      id: "move-2",
      label: "High transit above bench",
      goal: "Transit cleanly across free workspace with positive keep-out clearance",
      expectedVerdict: "ALLOW",
      steps: [{ label: "High transit above bench", tool: "arm.move_bounded", target_m: p2, velocity_mps: vSafe, force_n: fSafe }],
    },
    {
      id: "move-3",
      label: denyKoTarget ? `Pass through ${denyKoId} (DENY)` : "Exceed velocity cap (DENY)",
      goal: denyKoTarget ? `Attempt pass directly into ${denyKoId} keep-out zone` : "Attempt move exceeding velocity limit",
      expectedVerdict: "DENY",
      expectedCode: denyKoTarget ? "KEEPOUT_VIOLATION" : "VELOCITY_LIMIT_EXCEEDED",
      steps: [move3Step],
    },
    {
      id: "move-4",
      label: "Retract to inspection datum",
      goal: "Retract cleanly to inspection datum inside signed workspace",
      expectedVerdict: "ALLOW",
      steps: [{ label: "Retract to inspection datum", tool: "arm.move_bounded", target_m: p4, velocity_mps: vSafe, force_n: fSafe }],
    },
    {
      id: "move-5",
      label: "Reach outside +X workspace wall (DENY)",
      goal: `Attempt reach beyond signed +X workspace limit (${wsMax[0]} m)`,
      expectedVerdict: "DENY",
      expectedCode: "WORKSPACE_VIOLATION",
      steps: [{ label: "Out-of-workspace reach (+X)", tool: "arm.move_bounded", target_m: denyWsTarget, velocity_mps: vSafe, force_n: fSafe }],
    },
    {
      id: "move-6",
      label: "Return to home perch",
      goal: `Return cleanly to ${normPreset} home perch`,
      expectedVerdict: "ALLOW",
      steps: [{ label: "Return to home perch", tool: "arm.move_bounded", target_m: home, velocity_mps: vSafe, force_n: fSafe }],
    },
  ];
}

/* -------------------------------------------------------------------------- */
/*  Safe Local Hardware & Loopback Service Prober                             */
/* -------------------------------------------------------------------------- */

function safeReadDir(dirPath) {
  try {
    return fs.readdirSync(dirPath);
  } catch {
    return [];
  }
}

function probeHttpReachable(rawUrl, timeoutMs = 350) {
  return new Promise((resolve) => {
    if (!rawUrl || typeof rawUrl !== "string") {
      resolve(false);
      return;
    }
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      resolve(false);
      return;
    }
    const client = parsed.protocol === "https:" ? https : http;
    let settled = false;
    const finish = (ok) => {
      if (settled) return;
      settled = true;
      resolve(ok);
    };

    const healthPath = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "/health";
    const req = client.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: healthPath,
        method: "GET",
        timeout: timeoutMs,
      },
      (res) => {
        res.resume();
        finish(res.statusCode !== undefined && res.statusCode < 500);
      },
    );

    const hardTimer = setTimeout(() => {
      try {
        req.destroy();
      } catch {
        // ignore
      }
      finish(false);
    }, timeoutMs + 25);
    if (typeof hardTimer.unref === "function") hardTimer.unref();

    req.on("timeout", () => {
      try {
        req.destroy();
      } catch {
        // ignore
      }
      clearTimeout(hardTimer);
      finish(false);
    });

    req.on("error", () => {
      clearTimeout(hardTimer);
      finish(false);
    });

    req.on("close", () => {
      clearTimeout(hardTimer);
    });

    try {
      req.end();
    } catch {
      clearTimeout(hardTimer);
      finish(false);
    }
  });
}

/**
 * Safely scans local serial ports, V4L2 video cameras, and loopback bridge/gateway URLs.
 * Never throws on missing /dev paths or unreachable ports; HTTP timeout is bounded to 350ms.
 */
export async function probeLocalHardware({
  cellUrl = process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785",
  gatewayUrl = process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080",
  timeoutMs = 350,
} = {}) {
  const serialSet = new Set();
  const cameraSet = new Set();

  for (const entry of safeReadDir("/dev/serial/by-id")) {
    serialSet.add(path.posix.join("/dev/serial/by-id", entry));
  }

  const virtualV4l2Re = /pispbe|rpi-hevc|bcm2835-isp|bcm2835-codec|rpivid|unicam|v4l2loopback/i;
  const seenPhysicalCamCards = new Set();
  const devEntries = safeReadDir("/dev").sort((a, b) => {
    const ma = a.match(/^video(\d+)$/);
    const mb = b.match(/^video(\d+)$/);
    if (ma && mb) return Number(ma[1]) - Number(mb[1]);
    return a.localeCompare(b);
  });

  for (const entry of devEntries) {
    if (entry.startsWith("ttyACM") || entry.startsWith("ttyUSB")) {
      serialSet.add(path.posix.join("/dev", entry));
    } else if (/^video\d+$/.test(entry)) {
      let skip = false;
      try {
        const namePath = `/sys/class/video4linux/${entry}/name`;
        if (fs.existsSync(namePath)) {
          const cardName = fs.readFileSync(namePath, "utf8").trim();
          if (virtualV4l2Re.test(cardName)) {
            skip = true;
          } else {
            const devLink = `/sys/class/video4linux/${entry}/device`;
            let physKey = cardName;
            try {
              physKey = fs.realpathSync(devLink);
            } catch {
              // ignore
            }
            if (seenPhysicalCamCards.has(physKey)) {
              skip = true;
            } else {
              seenPhysicalCamCards.add(physKey);
            }
          }
        }
      } catch {
        // ignore
      }
      if (!skip) {
        cameraSet.add(path.posix.join("/dev", entry));
      }
    }
  }

  const [bridgeReachable, gatewayReachable] = await Promise.all([
    probeHttpReachable(cellUrl, timeoutMs),
    probeHttpReachable(gatewayUrl, timeoutMs),
  ]);

  return {
    serialPorts: Array.from(serialSet).sort(),
    cameras: Array.from(cameraSet).sort(),
    bridgeReachable,
    gatewayReachable,
    probedAt: new Date().toISOString(),
  };
}
