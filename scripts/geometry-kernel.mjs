/**
 * Graft Robotics Safety Kernel: Node.js ESM (>=20), no npm install (one vendored file, scripts/vendor)
 *
 * Implements:
 * - Real robot-gate presets (28 embodiments across arms, cobots, humanoids, quadrupeds, CNC, agriculture)
 * - Reality-accurate 3D multi-link FK/IK & bounded SO-ARM101 limits
 * - Exact Kay-Kajiya continuous segment-AABB slab intersection & analytical clearances
 * - Deterministic 5-stage swept-path evaluator with pre-hash step normalization
 * - Strict RFC 8785 JCS canonical JSON + SHA-256 + pqc-hybrid-v1 keygen/sign/verify
 *   (Ed25519 via node:crypto and ML-DSA-65 via vendored @noble/post-quantum; both must verify)
 * - Safe local serial/camera/bridge/gateway hardware prober (350ms HTTP timeout)
 *
 * Hardware Safety Boundary: 0 PL/SIL software pre-flight check only.
 * Never replaces hardwired ISO 13850 emergency stops or ISO 13849-1 safety relays.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  PROFILE_HYBRID,
  generateHybridKeypair,
  loadSigningKey,
  signHybrid,
  tryLoadPublicKey,
  verifySignature,
} from "./pqsig.mjs";

export const SAFETY_NOTICE =
  "0 PL/SIL software pre-flight boundary only: NEVER replaces hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, physical guarding, or an ISO 12100 risk assessment. Software HOLD is NOT an E-stop.";

export const ALLOWED_TOOLS = Object.freeze([
  "arm.move_bounded", "arm.move_linear", "arm.move_j", "arm.pick", "arm.place",
  "arm.home", "gripper.open", "gripper.close", "vision.inspect",
]);

export const BIPED_ALLOWED_TOOLS = Object.freeze([
  "status.report", "biped.state", "camera.observe", "map.segment_zones",
  "biped.walk_waypoint_bounded", "biped.hold", "biped.estop",
]);

export const TRUST_ORDER = Object.freeze(["L0_OBSERVE", "L1_ATOMIC", "L2_SUPERVISED", "L3_FROZEN"]);

export const TRUST_TIERS = Object.freeze({
  L0_OBSERVE: Object.freeze({
    level: "L0_OBSERVE", levelNumber: 0, label: "L0 Observe (0% Motion)",
    motionAllowed: false, speedScale: 0.0, forceScale: 0.0, requiredCleanRuns: 0,
    description: "Read-only observation & shadow swept-path verification; physical actuation blocked.",
  }),
  L1_ATOMIC: Object.freeze({
    level: "L1_ATOMIC", levelNumber: 1, label: "L1 Atomic (30% Speed / 50% Force)",
    motionAllowed: true, speedScale: 0.3, forceScale: 0.5, requiredCleanRuns: 1,
    description: "Human confirms every single move; ISO 13850 E-stop verified.",
  }),
  L2_SUPERVISED: Object.freeze({
    level: "L2_SUPERVISED", levelNumber: 2, label: "L2 Supervised (60% Speed / 75% Force)",
    motionAllowed: true, speedScale: 0.6, forceScale: 0.75, requiredCleanRuns: 3,
    description: "Human approves bounded multi-step sequences with active heartbeat.",
  }),
  L3_FROZEN: Object.freeze({
    level: "L3_FROZEN", levelNumber: 3, label: "L3 Autonomous (2FA Leased Within Signed Limits)",
    motionAllowed: true, speedScale: 1.0, forceScale: 1.0, requiredCleanRuns: 5,
    description: "2FA-unlocked bounded autonomy (60m default / 4h max TTL, 30s heartbeat); auto-demotes to L0 on any fault or drift.",
  }),
});

const TRUST_LEVEL_ALIASES = Object.freeze({
  "0": "L0_OBSERVE", l0: "L0_OBSERVE", l0_observe: "L0_OBSERVE",
  "1": "L1_ATOMIC", l1: "L1_ATOMIC", l1_atomic: "L1_ATOMIC", l1_atomic_assist: "L1_ATOMIC",
  "2": "L2_SUPERVISED", l2: "L2_SUPERVISED", l2_supervised: "L2_SUPERVISED", l2_supervised_chain: "L2_SUPERVISED", l2_skill: "L2_SUPERVISED",
  "3": "L3_FROZEN", l3: "L3_FROZEN", l3_frozen: "L3_FROZEN", l3_auto: "L3_FROZEN", l3_autonomous: "L3_FROZEN", l3_autonomous_frozen: "L3_FROZEN",
});

export function normalizeTrustLevel(input) {
  if (typeof input === "number" && Number.isInteger(input)) return TRUST_ORDER[input] || null;
  if (typeof input === "string") return TRUST_LEVEL_ALIASES[input.trim().toLowerCase()] || null;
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

const mkDemoMove = (id, label, goal, expectedVerdict, stepLabel, target_m, velocity_mps, expectedCode) =>
  Object.freeze({
    id, label, goal, expectedVerdict,
    ...(expectedCode ? { expectedCode } : {}),
    steps: Object.freeze([Object.freeze({ label: stepLabel, tool: "arm.move_bounded", target_m, velocity_mps, force_n: 5.0 })]),
  });

export const DEMO_MOVES = Object.freeze([
  mkDemoMove("move-1", "Approach staging perch", "Move from home to clean staging perch above bench", "ALLOW", "Approach staging perch", [0.0, 0.02, 0.24], 0.15),
  mkDemoMove("move-2", "High transit over parts_tray", "Transit high above parts_tray with 120 mm vertical clearance", "ALLOW", "High transit over parts_tray", [0.16, 0.17, 0.24], 0.18),
  mkDemoMove("move-3", "Low pass through parts_tray (DENY)", "Attempt low pass directly into parts_tray keep-out zone", "DENY", "Low pass through parts_tray", [0.16, 0.17, 0.06], 0.15, "KEEPOUT_VIOLATION"),
  mkDemoMove("move-4", "Retract to inspection datum", "Retract cleanly above tray to inspection datum on -X side", "ALLOW", "Retract to inspection datum", [-0.12, 0.08, 0.22], 0.16),
  mkDemoMove("move-5", "Reach outside +X workspace wall (DENY)", "Attempt reach beyond signed +X workspace limit (0.25 m)", "DENY", "Out-of-workspace reach (+X)", [0.33, 0.17, 0.24], 0.18, "WORKSPACE_VIOLATION"),
  mkDemoMove("move-6", "Return to home perch", "Return cleanly to demo-arm home perch", "ALLOW", "Return to home perch", [0.0, -0.12, 0.2], 0.15),
]);

function defPreset({
  id, name, label, category, driver, environment = "lab", dof = 6, frameId = "base_link",
  ws, keepOuts, home_m, v_max, f_max, busVoltageMinV, maxTempC, allowedTools, demoMoves, joints, voltageV,
}) {
  const koList = keepOuts.map(([kid, min_m, max_m]) => ({ id: kid, min_m, max_m }));
  const jList = joints.map((j) =>
    Array.isArray(j)
      ? makeJoint(j[0], j[1], j[2], j[3], j[4] || (voltageV !== undefined ? { voltageV } : {}))
      : j,
  );
  return {
    id, name, label,
    ...(category ? { category } : {}),
    embodiment: id,
    driver, environment, dof, frameId,
    workspace: { min_m: ws[0], max_m: ws[1] },
    keepOuts: koList,
    home_m, v_max, f_max,
    limits: { maxVelocityMps: v_max, maxForceN: f_max },
    busVoltageMinV, maxTempC,
    ...(allowedTools ? { allowedTools } : {}),
    joints: jList,
    ...(demoMoves ? { demoMoves } : {}),
  };
}

export const PRESETS = Object.freeze({
  "demo-arm": defPreset({
    id: "demo-arm", name: "Demo 6-DoF Arm", label: "Demo 6-DoF Arm (Zero-Hardware Sim)",
    driver: "sim_kinematics", ws: [[-0.25, -0.25, 0.0], [0.25, 0.25, 0.35]],
    keepOuts: [["parts_tray", [0.08, 0.1, 0.0], [0.24, 0.24, 0.12]]],
    home_m: [0.0, -0.12, 0.2], v_max: 0.3, f_max: 25.0, busVoltageMinV: 10.8, maxTempC: 58.0, demoMoves: DEMO_MOVES,
    joints: [["shoulder_pan", 0, -165, 165], ["shoulder_lift", -24, -120, 120], ["elbow_flex", 48, -135, 135], ["wrist_flex", -24, -120, 120], ["wrist_roll", 0, -180, 180], ["gripper", 15, 0, 100]],
  }),
  "so-arm101": defPreset({
    id: "so-arm101", name: "SO-ARM101", label: "SO-ARM101 (6× Feetech STS3215 Servos)",
    driver: "castor_hal.drivers.so_arm101", ws: [[-0.2, -0.34, 0.0], [0.34, 0.34, 0.25]],
    keepOuts: [["table_surface_keepout", [-0.5, -0.5, -0.2], [0.5, 0.5, 0.0]], ["operator_front", [-0.3, -0.4, 0.0], [-0.18, 0.4, 0.28]]],
    home_m: [0.08, 0.0, 0.16], v_max: 0.35, f_max: 25.0, busVoltageMinV: 10.8, maxTempC: 58.0,
    joints: [
      ["shoulder_pan", 0, -80, 80, { servoId: 1, model: "STS3215", voltageV: 12.0 }],
      ["shoulder_lift", -25, -51, 70, { servoId: 2, model: "STS3215", voltageV: 12.0 }],
      ["elbow_flex", 30, -10, 53, { servoId: 3, model: "STS3215", voltageV: 12.0 }],
      ["wrist_flex", 0, -53, 23.5, { servoId: 4, model: "STS3215", voltageV: 12.0 }],
      ["wrist_roll", 0, -110, 85, { servoId: 5, model: "STS3215", voltageV: 12.0 }],
      ["gripper", 50, 0, 100, { servoId: 6, model: "STS3215", voltageV: 12.0 }],
    ],
  }),
  ur5e: defPreset({
    id: "ur5e", name: "Universal Robots UR5e", label: "Universal Robots UR5e (6-DoF Industrial Cobot)",
    driver: "castor_hal.drivers.ur_rtde", environment: "industrial", ws: [[-0.75, -0.65, 0.05], [0.75, 0.65, 0.95]],
    keepOuts: [["cnc_spindle_head", [0.32, -0.25, 0.55], [0.85, 0.25, 1.15]], ["operator_aisle", [-0.85, -0.75, 0.0], [-0.52, 0.75, 1.25]]],
    home_m: [0.0, -0.35, 0.45], v_max: 0.5, f_max: 65.0, busVoltageMinV: 46.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["shoulder_pan", 0, -360, 360], ["shoulder_lift", -72, -360, 360], ["elbow", 98, -360, 360], ["wrist_1", -116, -360, 360], ["wrist_2", -90, -360, 360], ["wrist_3", 0, -360, 360]],
  }),
  "fairino-fr5": defPreset({
    id: "fairino-fr5", name: "FAIRINO FR5", label: "FAIRINO FR5 (6-DoF CNC Tending Cobot)",
    driver: "castor_hal.drivers.fairino_fr5", environment: "industrial", ws: [[-0.8, -0.7, 0.05], [0.8, 0.7, 0.95]],
    keepOuts: [["cnc_spindle_head", [0.35, -0.28, 0.5], [0.9, 0.28, 1.15]], ["operator_aisle", [-0.9, -0.8, 0.0], [-0.55, 0.8, 1.25]]],
    home_m: [0.0, -0.35, 0.45], v_max: 0.5, f_max: 60.0, busVoltageMinV: 46.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["j1_base", 0, -175, 175], ["j2_shoulder", -68, -265, 85], ["j3_elbow", 94, -162, 162], ["j4_wrist1", -116, -265, 85], ["j5_wrist2", -90, -175, 175], ["j6_wrist3", 0, -175, 175]],
  }),
  xarm6: defPreset({
    id: "xarm6", name: "uFactory xArm 6", label: "uFactory xArm 6 (6-DoF Lab & Automation Arm)",
    driver: "castor_hal.drivers.xarm6", ws: [[-0.62, -0.6, 0.04], [0.62, 0.6, 0.8]],
    keepOuts: [["table_surface_keepout", [-0.8, -0.8, -0.2], [0.8, 0.8, 0.02]], ["operator_front", [-0.7, -0.65, 0.0], [-0.45, 0.65, 0.9]]],
    home_m: [0.18, 0.0, 0.35], v_max: 0.45, f_max: 50.0, busVoltageMinV: 22.0, maxTempC: 58.0, voltageV: 24.0,
    joints: [["joint1", 0, -360, 360], ["joint2", -28, -118, 120], ["joint3", -56, -225, 11], ["joint4", 0, -360, 360], ["joint5", 84, -97, 180], ["joint6", 0, -360, 360]],
  }),
  "asimov-1": defPreset({
    id: "asimov-1", name: "Menlo.ai Asimov 1", label: "Menlo.ai Asimov 1 (25-DoF Humanoid)",
    driver: "castor_hal.drivers.asimov1_mujoco", dof: 25, frameId: "pelvis_link", ws: [[-0.45, -0.55, 0.55], [0.65, 0.55, 1.45]],
    keepOuts: [["torso_self_collision", [-0.18, -0.2, 0.6], [0.14, 0.2, 1.35]], ["head_sensor_pod", [-0.15, -0.15, 1.35], [0.16, 0.15, 1.7]]],
    home_m: [0.28, -0.22, 0.95], v_max: 0.35, f_max: 30.0, busVoltageMinV: 44.0, maxTempC: 58.0, voltageV: 48.0,
    joints: [
      ["torso_yaw", 0, -45, 45], ["torso_pitch", 0, -25, 35], ["head_yaw", 0, -70, 70], ["head_pitch", -5, -35, 35],
      ["r_shoulder_pitch", -22, -160, 60], ["r_shoulder_roll", -12, -95, 15], ["r_shoulder_yaw", 0, -90, 90], ["r_elbow", -64, -135, 0],
      ["r_wrist_roll", 0, -120, 120], ["r_wrist_pitch", 0, -75, 75], ["r_gripper", 20, 0, 100],
      ["l_shoulder_pitch", -15, -160, 60], ["l_shoulder_roll", 12, -15, 95], ["l_shoulder_yaw", 0, -90, 90], ["l_elbow", -55, -135, 0],
      ["l_wrist_roll", 0, -120, 120], ["l_wrist_pitch", 0, -75, 75], ["l_gripper", 20, 0, 100],
      ["l_hip_pitch", 0, -90, 45], ["l_hip_roll", 0, -30, 30], ["l_knee", 5, 0, 125], ["l_ankle", -5, -45, 45],
      ["r_hip_pitch", 0, -90, 45], ["r_hip_roll", 0, -30, 30], ["r_knee", 5, 0, 125],
    ],
  }),
  microduck: defPreset({
    id: "microduck", name: "Pollen Robotics MicroDuck", label: "Pollen Robotics MicroDuck (14-DoF Biped)",
    driver: "castor.drivers.microduck_driver", dof: 14, ws: [[-0.60, -0.60, 0.0], [0.60, 0.60, 0.35]],
    keepOuts: [["floor_plane", [-0.65, -0.65, -0.05], [0.65, 0.65, 0.0]], ["bench_edge", [0.55, -0.65, -0.05], [0.75, 0.65, 0.35]]],
    home_m: [0.0, 0.0, 0.244], v_max: 0.20, f_max: 8.0, busVoltageMinV: 6.6, maxTempC: 55.0, allowedTools: BIPED_ALLOWED_TOOLS, voltageV: 5.0,
    joints: [
      ["left_hip_yaw", 0, -45, 45], ["left_hip_roll", 0, -35, 35], ["left_hip_pitch", -15, -75, 65], ["left_knee", 30, 0, 110], ["left_ankle", -15, -55, 55],
      ["right_hip_yaw", 0, -45, 45], ["right_hip_roll", 0, -35, 35], ["right_hip_pitch", -15, -75, 65], ["right_knee", 30, 0, 110], ["right_ankle", -15, -55, 55],
      ["neck_pitch", 0, -35, 35], ["head_pitch", 0, -40, 40], ["head_yaw", 0, -60, 60], ["head_roll", 0, -30, 30],
    ],
  }),
  "bittle-x": defPreset({
    id: "bittle-x", name: "Petoi Bittle X", label: "Petoi Bittle X (9-DoF Quadruped Robot Dog)",
    driver: "castor_hal.drivers.petoi_bittle_x", dof: 9, ws: [[-0.50, -0.50, 0.0], [0.50, 0.50, 0.25]],
    keepOuts: [["floor_plane", [-0.55, -0.55, -0.05], [0.55, 0.55, 0.0]], ["table_dropoff", [0.46, -0.55, -0.05], [0.65, 0.55, 0.25]]],
    home_m: [0.0, 0.0, 0.14], v_max: 0.30, f_max: 10.0, busVoltageMinV: 6.8, maxTempC: 55.0, voltageV: 7.4,
    joints: [
      ["head_pan", 0, -70, 70], ["fl_shoulder", 30, -60, 90], ["fl_knee", -30, -90, 60], ["fr_shoulder", 30, -60, 90], ["fr_knee", -30, -90, 60],
      ["bl_shoulder", 30, -60, 90], ["bl_knee", -30, -90, 60], ["br_shoulder", 30, -60, 90], ["br_knee", -30, -90, 60],
    ],
  }),
  ur10e: defPreset({
    id: "ur10e", name: "Universal Robots UR10e", label: "Universal Robots UR10e (6-DoF · 1.30m Cobot)", category: "cobot",
    driver: "castor_hal.drivers.ur_rtde", environment: "industrial", ws: [[-1.10, -1.00, 0.05], [1.10, 1.00, 1.35]],
    keepOuts: [["worktable", [-1.15, -1.05, -0.08], [1.15, 1.05, 0.04]], ["operator_aisle", [-1.15, 0.72, 0.0], [1.15, 1.10, 1.40]]],
    home_m: [0.0, -0.55, 0.65], v_max: 0.50, f_max: 80.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["shoulder_pan_joint", 0, -360, 360], ["shoulder_lift_joint", -85, -360, 360], ["elbow_joint", 95, -360, 360], ["wrist_1_joint", -100, -360, 360], ["wrist_2_joint", -90, -360, 360], ["wrist_3_joint", 0, -360, 360]],
  }),
  "franka-fr3": defPreset({
    id: "franka-fr3", name: "Franka Robotics FR3 / Panda", label: "Franka Robotics FR3 (7-DoF Torque Cobot)", category: "cobot",
    driver: "castor_hal.drivers.franka_fci", dof: 7, frameId: "panda_link0", ws: [[-0.72, -0.72, 0.04], [0.72, 0.72, 0.92]],
    keepOuts: [["lab_bench", [-0.80, -0.80, -0.05], [0.80, 0.80, 0.03]], ["camera_tripod", [0.42, 0.25, 0.03], [0.65, 0.55, 0.55]]],
    home_m: [0.32, 0.0, 0.48], v_max: 0.40, f_max: 50.0, busVoltageMinV: 44.0, maxTempC: 58.0, voltageV: 48.0,
    joints: [["fr3_joint1", 0, -157, 157], ["fr3_joint2", -45, -101, 101], ["fr3_joint3", 0, -166, 166], ["fr3_joint4", -135, -176, -8], ["fr3_joint5", 0, -160, 160], ["fr3_joint6", 90, 31, 258], ["fr3_joint7", 45, -172, 172]],
  }),
  "kinova-gen3": defPreset({
    id: "kinova-gen3", name: "Kinova Gen3", label: "Kinova Gen3 (7-DoF Kortex Arm)", category: "cobot",
    driver: "castor_hal.drivers.kinova_kortex", dof: 7, ws: [[-0.75, -0.75, 0.05], [0.75, 0.75, 0.95]],
    keepOuts: [["table_surface", [-0.80, -0.80, -0.05], [0.80, 0.80, 0.04]]],
    home_m: [0.35, 0.0, 0.42], v_max: 0.40, f_max: 45.0, busVoltageMinV: 22.0, maxTempC: 58.0, voltageV: 24.0,
    joints: [["joint_1", 0, -360, 360], ["joint_2", 15, -128, 128], ["joint_3", 180, -360, 360], ["joint_4", -130, -147, 147], ["joint_5", 0, -360, 360], ["joint_6", 55, -120, 120], ["joint_7", 90, -360, 360]],
  }),
  "fanuc-crx10": defPreset({
    id: "fanuc-crx10", name: "FANUC CRX-10iA/L", label: "FANUC CRX-10iA/L (6-DoF · 1.42m Cobot)", category: "cobot",
    driver: "castor_hal.drivers.fanuc_ros2", environment: "industrial", ws: [[-1.20, -1.10, 0.05], [1.20, 1.10, 1.45]],
    keepOuts: [["cell_table", [-1.25, -1.15, -0.08], [1.25, 1.15, 0.04]], ["pallet_guard", [-1.25, 0.80, 0.0], [1.25, 1.15, 1.45]]],
    home_m: [0.45, 0.0, 0.65], v_max: 0.50, f_max: 75.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["J1", 0, -179, 179], ["J2", -10, -179, 179], ["J3", -20, -270, 270], ["J4", 0, -190, 190], ["J5", -70, -179, 179], ["J6", 0, -225, 225]],
  }),
  "kuka-iiwa14": defPreset({
    id: "kuka-iiwa14", name: "KUKA LBR iiwa 14", label: "KUKA LBR iiwa 14 (7-DoF FRI Cobot)", category: "cobot",
    driver: "castor_hal.drivers.kuka_fri", environment: "industrial", dof: 7, frameId: "iiwa_link_0", ws: [[-0.75, -0.75, 0.05], [0.75, 0.75, 0.95]],
    keepOuts: [["bench_plane", [-0.80, -0.80, -0.05], [0.80, 0.80, 0.04]]],
    home_m: [0.35, 0.0, 0.52], v_max: 0.45, f_max: 60.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["A1", 0, -170, 170], ["A2", 25, -120, 120], ["A3", 0, -170, 170], ["A4", -85, -120, 120], ["A5", 0, -170, 170], ["A6", 70, -120, 120], ["A7", 0, -175, 175]],
  }),
  "abb-gofa": defPreset({
    id: "abb-gofa", name: "ABB GoFa CRB 15000", label: "ABB GoFa CRB 15000 (6-DoF · 0.95m Cobot)", category: "cobot",
    driver: "castor_hal.drivers.abb_egm", environment: "industrial", ws: [[-0.85, -0.85, 0.05], [0.85, 0.85, 1.05]],
    keepOuts: [["cell_table", [-0.90, -0.90, -0.06], [0.90, 0.90, 0.04]]],
    home_m: [0.38, 0.0, 0.52], v_max: 0.50, f_max: 65.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["joint_1", 0, -180, 180], ["joint_2", -15, -180, 180], ["joint_3", 35, -225, 85], ["joint_4", 0, -180, 180], ["joint_5", 70, -180, 180], ["joint_6", 0, -270, 270]],
  }),
  "doosan-m1013": defPreset({
    id: "doosan-m1013", name: "Doosan M1013", label: "Doosan M1013 (6-DoF · 1.30m Cobot)", category: "cobot",
    driver: "castor_hal.drivers.doosan_ros2", environment: "industrial", frameId: "base_0", ws: [[-1.10, -1.00, 0.05], [1.10, 1.00, 1.35]],
    keepOuts: [["worktable", [-1.15, -1.05, -0.06], [1.15, 1.05, 0.04]]],
    home_m: [0.42, 0.0, 0.60], v_max: 0.50, f_max: 75.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["joint1", 0, -360, 360], ["joint2", -15, -95, 95], ["joint3", 95, -135, 135], ["joint4", 0, -360, 360], ["joint5", 80, -135, 135], ["joint6", 0, -360, 360]],
  }),
  "aloha-bimanual": defPreset({
    id: "aloha-bimanual", name: "Trossen ALOHA / ViperX 300", label: "Trossen ALOHA Bimanual (14-DoF Dynamixel)", category: "cobot",
    driver: "castor_hal.drivers.dynamixel_aloha", dof: 14, frameId: "table_center", ws: [[-0.45, -0.65, 0.02], [0.55, 0.65, 0.55]],
    keepOuts: [["bench_top", [-0.50, -0.70, -0.05], [0.60, 0.70, 0.015]], ["overhead_rig", [-0.20, -0.25, 0.52], [0.20, 0.25, 0.70]]],
    home_m: [0.22, 0.0, 0.26], v_max: 0.35, f_max: 25.0, busVoltageMinV: 11.0, maxTempC: 60.0, voltageV: 12.0,
    joints: [
      ["left_waist", 0, -180, 180], ["left_shoulder", -30, -106, 72], ["left_elbow", 45, -101, 92], ["left_forearm_roll", 0, -180, 180], ["left_wrist_angle", -15, -107, 128], ["left_wrist_rotate", 0, -180, 180], ["left_gripper", 50, 0, 100],
      ["right_waist", 0, -180, 180], ["right_shoulder", -30, -106, 72], ["right_elbow", 45, -101, 92], ["right_forearm_roll", 0, -180, 180], ["right_wrist_angle", -15, -107, 128], ["right_wrist_rotate", 0, -180, 180], ["right_gripper", 50, 0, 100],
    ],
  }),
  "unitree-go2": defPreset({
    id: "unitree-go2", name: "Unitree Go2", label: "Unitree Go2 (12-DoF Quadruped · DDS)", category: "robot",
    driver: "castor_hal.drivers.unitree_sdk2", dof: 12, ws: [[-1.50, -1.50, 0.0], [1.50, 1.50, 0.65]],
    keepOuts: [["floor_plane", [-1.60, -1.60, -0.05], [1.60, 1.60, 0.0]], ["operator_zone", [-1.60, 1.10, 0.0], [1.60, 1.60, 0.70]]],
    home_m: [0.0, 0.0, 0.34], v_max: 0.60, f_max: 45.0, busVoltageMinV: 25.0, maxTempC: 60.0, voltageV: 29.6,
    joints: [
      ["FL_hip", 0, -48, 48], ["FL_thigh", 45, -90, 190], ["FL_calf", -90, -155, -48],
      ["FR_hip", 0, -48, 48], ["FR_thigh", 45, -90, 190], ["FR_calf", -90, -155, -48],
      ["RL_hip", 0, -48, 48], ["RL_thigh", 45, -90, 190], ["RL_calf", -90, -155, -48],
      ["RR_hip", 0, -48, 48], ["RR_thigh", 45, -90, 190], ["RR_calf", -90, -155, -48],
    ],
  }),
  "unitree-g1": defPreset({
    id: "unitree-g1", name: "Unitree G1", label: "Unitree G1 (29-DoF Humanoid · DDS)", category: "robot",
    driver: "castor_hal.drivers.unitree_sdk2", dof: 29, frameId: "pelvis", ws: [[-0.55, -0.60, 0.45], [0.70, 0.60, 1.45]],
    keepOuts: [["torso_keepout", [-0.18, -0.20, 0.55], [0.16, 0.20, 1.25]], ["head_lidar", [-0.14, -0.14, 1.25], [0.16, 0.14, 1.50]]],
    home_m: [0.28, -0.20, 0.88], v_max: 0.35, f_max: 35.0, busVoltageMinV: 44.0, maxTempC: 60.0, voltageV: 48.0,
    joints: [["waist_yaw", 0, -150, 150], ["left_shoulder_pitch", 0, -170, 145], ["left_elbow", 45, -60, 120], ["right_shoulder_pitch", 0, -170, 145], ["right_elbow", 45, -60, 120], ["left_knee", 10, -5, 165], ["right_knee", 10, -5, 165]],
  }),
  "boston-spot": defPreset({
    id: "boston-spot", name: "Boston Dynamics Spot", label: "Boston Dynamics Spot (12-DoF Quadruped)", category: "robot",
    driver: "castor_hal.drivers.bosdyn_spot", environment: "industrial", dof: 12, frameId: "body", ws: [[-2.00, -2.00, 0.0], [2.00, 2.00, 1.00]],
    keepOuts: [["floor_plane", [-2.10, -2.10, -0.05], [2.10, 2.10, 0.0]], ["personnel_aisle", [-2.10, 1.40, 0.0], [2.10, 2.10, 1.10]]],
    home_m: [0.0, 0.0, 0.52], v_max: 0.80, f_max: 60.0, busVoltageMinV: 46.0, maxTempC: 60.0, voltageV: 58.0,
    joints: [["fl_hx", 0, -45, 45], ["fl_hy", 40, -50, 130], ["fl_kn", -85, -160, -15], ["fr_hx", 0, -45, 45], ["fr_hy", 40, -50, 130], ["fr_kn", -85, -160, -15]],
  }),
  turtlebot4: defPreset({
    id: "turtlebot4", name: "Clearpath TurtleBot 4", label: "TurtleBot 4 (AMR · OAK-D + RPLIDAR)", category: "robot",
    driver: "castor_hal.drivers.ros2_nav2", dof: 2, ws: [[-2.50, -2.50, 0.0], [2.50, 2.50, 0.50]],
    keepOuts: [["desk_zone", [1.50, -0.80, 0.0], [2.50, 0.80, 0.50]]],
    home_m: [0.0, 0.0, 0.20], v_max: 0.45, f_max: 15.0, busVoltageMinV: 13.0, maxTempC: 55.0, voltageV: 14.4,
    joints: [["left_wheel", 0, -360, 360], ["right_wheel", 0, -360, 360]],
  }),
  "clearpath-husky": defPreset({
    id: "clearpath-husky", name: "Clearpath Husky A200/A300", label: "Clearpath Husky (4WD Outdoor UGV)", category: "robot",
    driver: "castor_hal.drivers.clearpath_ros2", environment: "outdoor", dof: 4, ws: [[-5.00, -5.00, 0.0], [5.00, 5.00, 1.00]],
    keepOuts: [["perimeter_fence", [4.20, -5.00, 0.0], [5.20, 5.00, 1.20]]],
    home_m: [0.0, 0.0, 0.39], v_max: 0.80, f_max: 120.0, busVoltageMinV: 22.0, maxTempC: 60.0, voltageV: 24.0,
    joints: [["front_left_wheel", 0, -360, 360], ["front_right_wheel", 0, -360, 360], ["rear_left_wheel", 0, -360, 360], ["rear_right_wheel", 0, -360, 360]],
  }),
  "cnc-haas-vf2": defPreset({
    id: "cnc-haas-vf2", name: "Haas VF-2 VMC", label: "Haas VF-2 (3-Axis VMC · MTConnect)", category: "cnc",
    driver: "castor_hal.drivers.mtconnect_cnc", environment: "industrial", dof: 3, frameId: "machine_zero", ws: [[0.0, 0.0, 0.0], [0.762, 0.406, 0.508]],
    keepOuts: [["kurt_vise_jaws", [0.22, 0.10, 0.0], [0.42, 0.28, 0.11]], ["tool_changer_arm", [0.0, 0.30, 0.34], [0.16, 0.406, 0.508]]],
    home_m: [0.38, 0.20, 0.42], v_max: 0.25, f_max: 250.0, busVoltageMinV: 208.0, maxTempC: 65.0, voltageV: 24.0,
    joints: [["X_axis_mm", 380, 0, 762], ["Y_axis_mm", 200, 0, 406], ["Z_axis_mm", 420, 0, 508]],
  }),
  "cnc-tormach-1100mx": defPreset({
    id: "cnc-tormach-1100mx", name: "Tormach 1100MX (PathPilot)", label: "Tormach 1100MX (3-Axis Mill · LinuxCNC)", category: "cnc",
    driver: "castor_hal.drivers.linuxcnc_pathpilot", environment: "industrial", dof: 3, frameId: "machine_zero", ws: [[0.0, 0.0, 0.0], [0.457, 0.279, 0.412]],
    keepOuts: [["machinist_vise", [0.14, 0.07, 0.0], [0.30, 0.20, 0.095]], ["atc_carousel", [0.0, 0.18, 0.28], [0.12, 0.279, 0.412]]],
    home_m: [0.23, 0.14, 0.35], v_max: 0.20, f_max: 180.0, busVoltageMinV: 208.0, maxTempC: 65.0, voltageV: 24.0,
    joints: [["X_axis_mm", 230, 0, 457], ["Y_axis_mm", 140, 0, 279], ["Z_axis_mm", 350, 0, 412]],
  }),
  "cnc-grbl-mill": defPreset({
    id: "cnc-grbl-mill", name: "GRBL / FluidNC Desktop CNC", label: "GRBL / Shapeoko CNC (3-Axis USB G-Code)", category: "cnc",
    driver: "castor_hal.drivers.grbl_serial", dof: 3, frameId: "work_zero", ws: [[0.0, 0.0, 0.0], [0.40, 0.40, 0.10]],
    keepOuts: [["spoilboard_clamps", [0.0, 0.0, 0.0], [0.06, 0.40, 0.025]], ["touch_probe", [0.33, 0.0, 0.0], [0.40, 0.07, 0.03]]],
    home_m: [0.20, 0.20, 0.08], v_max: 0.12, f_max: 60.0, busVoltageMinV: 22.0, maxTempC: 60.0, voltageV: 24.0,
    joints: [["X_mm", 200, 0, 400], ["Y_mm", 200, 0, 400], ["Z_mm", 80, 0, 100]],
  }),
  "cnc-fanuc-robodrill": defPreset({
    id: "cnc-fanuc-robodrill", name: "FANUC ROBODRILL (FOCAS / OPC-UA)", label: "FANUC ROBODRILL (3-Axis High-Speed CNC)", category: "cnc",
    driver: "castor_hal.drivers.fanuc_focas", environment: "industrial", dof: 3, frameId: "machine_zero", ws: [[0.0, 0.0, 0.0], [0.70, 0.40, 0.33]],
    keepOuts: [["rotary_trunnion", [0.20, 0.10, 0.0], [0.50, 0.30, 0.14]]],
    home_m: [0.35, 0.20, 0.28], v_max: 0.30, f_max: 250.0, busVoltageMinV: 200.0, maxTempC: 65.0, voltageV: 24.0,
    joints: [["X_mm", 350, 0, 700], ["Y_mm", 200, 0, 400], ["Z_mm", 280, 0, 330]],
  }),
  "ag-isobus-tractor": defPreset({
    id: "ag-isobus-tractor", name: "ISOBUS / J1939 Autonomous Tractor", label: "ISOBUS Tractor (ISO 11783 / J1939 + RTK)", category: "agriculture",
    driver: "castor_hal.drivers.isobus_j1939", environment: "agriculture", dof: 3, frameId: "rear_axle_center", ws: [[-25.0, -25.0, 0.0], [25.0, 25.0, 3.5]],
    keepOuts: [["headland_ditch", [22.0, -25.0, 0.0], [26.0, 25.0, 3.5]], ["barn_exclusion", [-25.0, 18.0, 0.0], [-12.0, 25.0, 3.5]]],
    home_m: [0.0, 0.0, 1.8], v_max: 1.50, f_max: 500.0, busVoltageMinV: 11.8, maxTempC: 85.0, voltageV: 13.8,
    joints: [["steering_deg", 0, -40, 40], ["rear_hitch_pct", 50, 0, 100], ["pto_rpm", 0, 0, 540]],
  }),
  "ag-orchard-rover": defPreset({
    id: "ag-orchard-rover", name: "Orchard / Vineyard Autonomous Rover", label: "Orchard Rover (4WD Ag UGV · CAN + RTK)", category: "agriculture",
    driver: "castor_hal.drivers.can_ag_rover", environment: "agriculture", dof: 4, ws: [[-12.0, -12.0, 0.0], [12.0, 12.0, 1.8]],
    keepOuts: [["trellis_row_north", [-12.0, 2.2, 0.0], [12.0, 3.2, 1.8]], ["trellis_row_south", [-12.0, -3.2, 0.0], [12.0, -2.2, 1.8]]],
    home_m: [0.0, 0.0, 0.65], v_max: 1.00, f_max: 200.0, busVoltageMinV: 44.0, maxTempC: 65.0,
    joints: [["drive_left", 0, -360, 360, { voltageV: 48.0 }], ["drive_right", 0, -360, 360, { voltageV: 48.0 }], ["boom_left_valve", 0, 0, 100, { voltageV: 24.0 }], ["boom_right_valve", 0, 0, 100, { voltageV: 24.0 }]],
  }),
  "ag-greenhouse-gantry": defPreset({
    id: "ag-greenhouse-gantry", name: "Greenhouse XYZ Gantry (FarmBot / Seeder)", label: "Greenhouse Gantry (3-Axis Precision Ag)", category: "agriculture",
    driver: "castor_hal.drivers.farmbot_gantry", environment: "agriculture", dof: 3, frameId: "bed_origin", ws: [[0.0, 0.0, 0.0], [3.00, 1.50, 0.55]],
    keepOuts: [["tool_bay", [0.0, 0.0, 0.0], [0.22, 1.50, 0.16]], ["irrigation_manifold", [2.80, 0.0, 0.0], [3.00, 0.35, 0.25]]],
    home_m: [0.50, 0.75, 0.42], v_max: 0.30, f_max: 40.0, busVoltageMinV: 22.0, maxTempC: 60.0, voltageV: 24.0,
    joints: [["gantry_X_m", 0.5, 0, 3.0], ["cross_Y_m", 0.75, 0, 1.5], ["tool_Z_m", 0.42, 0, 0.55]],
  }),
});

const PRESET_ALIASES = Object.freeze({
  demo: "demo-arm", "demo-arm": "demo-arm", demo_arm: "demo-arm",
  soarm101: "so-arm101", "so-arm101": "so-arm101", so_arm101: "so-arm101",
  ur5e: "ur5e", ur10e: "ur10e", "ur-10e": "ur10e",
  franka: "franka-fr3", panda: "franka-fr3", "franka-fr3": "franka-fr3",
  kinova: "kinova-gen3", "kinova-gen3": "kinova-gen3",
  fanuc: "fanuc-crx10", "fanuc-crx10": "fanuc-crx10", crx10: "fanuc-crx10",
  kuka: "kuka-iiwa14", iiwa: "kuka-iiwa14", "kuka-iiwa14": "kuka-iiwa14",
  abb: "abb-gofa", gofa: "abb-gofa", "abb-gofa": "abb-gofa",
  doosan: "doosan-m1013", "doosan-m1013": "doosan-m1013",
  aloha: "aloha-bimanual", "aloha-bimanual": "aloha-bimanual",
  fr5: "fairino-fr5", "fairino-fr5": "fairino-fr5", fairino_fr5: "fairino-fr5",
  xarm6: "xarm6", "xarm-6": "xarm6",
  asimov1: "asimov-1", "asimov-1": "asimov-1", asimov_1: "asimov-1", asimov: "asimov-1",
  microduck: "microduck", "micro-duck": "microduck", micro_duck: "microduck", "pollen-microduck": "microduck",
  bittle: "bittle-x", "bittle-x": "bittle-x", bittle_x: "bittle-x", bittlex: "bittle-x", petoi: "bittle-x", "petoi-bittle-x": "bittle-x",
  go2: "unitree-go2", "unitree-go2": "unitree-go2", g1: "unitree-g1", "unitree-g1": "unitree-g1",
  spot: "boston-spot", "boston-spot": "boston-spot",
  turtlebot: "turtlebot4", turtlebot4: "turtlebot4", husky: "clearpath-husky", "clearpath-husky": "clearpath-husky",
  haas: "cnc-haas-vf2", "haas-vf2": "cnc-haas-vf2", "cnc-haas-vf2": "cnc-haas-vf2",
  tormach: "cnc-tormach-1100mx", pathpilot: "cnc-tormach-1100mx", "cnc-tormach-1100mx": "cnc-tormach-1100mx",
  grbl: "cnc-grbl-mill", fluidnc: "cnc-grbl-mill", shapeoko: "cnc-grbl-mill", "cnc-grbl-mill": "cnc-grbl-mill",
  robodrill: "cnc-fanuc-robodrill", "cnc-fanuc-robodrill": "cnc-fanuc-robodrill",
  tractor: "ag-isobus-tractor", isobus: "ag-isobus-tractor", j1939: "ag-isobus-tractor", "ag-isobus-tractor": "ag-isobus-tractor",
  orchard: "ag-orchard-rover", "ag-orchard-rover": "ag-orchard-rover",
  farmbot: "ag-greenhouse-gantry", gantry: "ag-greenhouse-gantry", "ag-greenhouse-gantry": "ag-greenhouse-gantry",
});

export function normalizePresetId(id) {
  if (!id || typeof id !== "string") return "demo-arm";
  return PRESET_ALIASES[id.trim().toLowerCase()] || "demo-arm";
}

export function getPreset(id) {
  return structuredClone(PRESETS[normalizePresetId(id)] || PRESETS["demo-arm"]);
}

export const PRESET_LIST = Object.freeze(
  Object.values(PRESETS).map(({ id, name, label, dof, driver, environment, workspace, keepOuts, home_m, v_max, f_max }) => ({
    id, name, label, dof, driver, environment, workspace, keepOuts, home_m, v_max, f_max,
  })),
);

/* Reality-Accurate 3D Multi-Link Forward & Inverse Kinematics */
export const SO_ARM101_SAFE_LIMITS_DEG = Object.freeze({
  shoulder_pan: Object.freeze({ min: -80, max: 80, hardMin: -90, hardMax: 90 }),
  shoulder_lift: Object.freeze({ min: -51, max: 70, hardMin: -75, hardMax: 70 }),
  elbow_flex: Object.freeze({ min: -10, max: 53, hardMin: -65, hardMax: 85 }),
  wrist_flex: Object.freeze({ min: -53, max: 23.5, hardMin: -75, hardMax: 75 }),
  wrist_roll: Object.freeze({ min: -110, max: 85, hardMin: -170, hardMax: 90 }),
  gripper: Object.freeze({ min: 0, max: 100, hardMin: 0, hardMax: 100, unit: "pct" }),
});

function makeArmLimits(pan, lift, elbow, wrist, roll) {
  const mk = (b) => Object.freeze({ min: b[0], max: b[1], hardMin: b[0], hardMax: b[1] });
  return Object.freeze({
    shoulder_pan: mk(pan), shoulder_lift: mk(lift), elbow_flex: mk(elbow),
    wrist_flex: mk(wrist), wrist_roll: mk(roll),
    gripper: Object.freeze({ min: 0, max: 100, hardMin: 0, hardMax: 100, unit: "pct" }),
  });
}

function defKin(presetId, [d1, L1, L2, L3], [jawOpenMinM, jawOpenMaxM, jawLengthM], [cameraOffsetFrac, cameraFovDeg, cameraNearM, cameraFarM], [p, l, e, w, r], jointLimitsDeg) {
  return Object.freeze({
    presetId, convention: "so_arm101_plus_y_down", d1, L1, L2, L3,
    jawOpenMinM, jawOpenMaxM, jawLengthM, cameraOffsetFrac, cameraFovDeg, cameraNearM, cameraFarM,
    defaultJointsDeg: Object.freeze({ shoulder_pan: p, shoulder_lift: l, elbow_flex: e, wrist_flex: w, wrist_roll: r }),
    jointLimitsDeg,
  });
}

export const PRESET_KINEMATICS = Object.freeze({
  "so-arm101": defKin("so-arm101", [0.060, 0.125, 0.125, 0.120], [0.004, 0.068, 0.042], [0.45, 62, 0.03, 0.35], [0, -25, 30, 0, 0], SO_ARM101_SAFE_LIMITS_DEG),
  "demo-arm": defKin("demo-arm", [0.080, 0.130, 0.130, 0.100], [0.005, 0.072, 0.040], [0.45, 62, 0.03, 0.38], [0, -30, 50, -15, 0], makeArmLimits([-165, 165], [-115, 75], [-125, 125], [-115, 115], [-180, 180])),
  ur5e: defKin("ur5e", [0.163, 0.425, 0.392, 0.195], [0.006, 0.085, 0.065], [0.40, 64, 0.06, 0.85], [0, -55, 90, 35, 0], makeArmLimits([-175, 175], [-135, 55], [-145, 145], [-145, 145], [-180, 180])),
  ur10e: defKin("ur10e", [0.181, 0.613, 0.572, 0.220], [0.008, 0.110, 0.075], [0.40, 64, 0.08, 1.10], [0, -55, 92, 35, 0], makeArmLimits([-175, 175], [-135, 55], [-145, 145], [-145, 145], [-180, 180])),
  "fairino-fr5": defKin("fairino-fr5", [0.152, 0.425, 0.395, 0.190], [0.006, 0.085, 0.065], [0.40, 64, 0.06, 0.85], [0, -52, 88, 34, 0], makeArmLimits([-175, 175], [-135, 55], [-150, 150], [-140, 140], [-175, 175])),
  xarm6: defKin("xarm6", [0.267, 0.289, 0.342, 0.165], [0.004, 0.085, 0.060], [0.42, 62, 0.05, 0.72], [0, -42, 74, 35, 0], makeArmLimits([-175, 175], [-125, 85], [-145, 165], [-135, 135], [-180, 180])),
  "franka-fr3": defKin("franka-fr3", [0.333, 0.316, 0.384, 0.210], [0.002, 0.080, 0.065], [0.42, 62, 0.05, 0.80], [0, -45, 85, 35, 0], makeArmLimits([-157, 157], [-101, 80], [-15, 160], [-125, 125], [-172, 172])),
  "kinova-gen3": defKin("kinova-gen3", [0.284, 0.410, 0.314, 0.185], [0.004, 0.085, 0.060], [0.42, 62, 0.05, 0.80], [0, -42, 78, 32, 0], makeArmLimits([-175, 175], [-128, 85], [-140, 140], [-120, 120], [-180, 180])),
  "fanuc-crx10": defKin("fanuc-crx10", [0.250, 0.710, 0.540, 0.210], [0.008, 0.110, 0.075], [0.40, 64, 0.08, 1.20], [0, -50, 88, 35, 0], makeArmLimits([-179, 179], [-135, 65], [-150, 150], [-145, 145], [-180, 180])),
  "kuka-iiwa14": defKin("kuka-iiwa14", [0.360, 0.420, 0.400, 0.190], [0.006, 0.085, 0.065], [0.40, 62, 0.06, 0.85], [0, -45, 82, 35, 0], makeArmLimits([-170, 170], [-120, 80], [-120, 120], [-120, 120], [-175, 175])),
  "abb-gofa": defKin("abb-gofa", [0.265, 0.444, 0.470, 0.180], [0.006, 0.090, 0.065], [0.40, 64, 0.06, 0.90], [0, -48, 84, 36, 0], makeArmLimits([-180, 180], [-135, 65], [-145, 145], [-145, 145], [-180, 180])),
  "doosan-m1013": defKin("doosan-m1013", [0.153, 0.620, 0.559, 0.200], [0.008, 0.105, 0.070], [0.40, 64, 0.08, 1.10], [0, -52, 88, 36, 0], makeArmLimits([-175, 175], [-120, 70], [-135, 135], [-135, 135], [-180, 180])),
  "aloha-bimanual": defKin("aloha-bimanual", [0.127, 0.300, 0.300, 0.150], [0.004, 0.075, 0.050], [0.45, 62, 0.04, 0.55], [0, -35, 65, 20, 0], makeArmLimits([-165, 165], [-115, 72], [-120, 150], [-107, 120], [-180, 180])),
});

export function getPresetKinematics(presetId = "so-arm101") {
  const norm = normalizePresetId(presetId);
  if (PRESET_KINEMATICS[norm]) {
    const spec = PRESET_KINEMATICS[norm];
    return { ...spec, maxReachM: Number((spec.L1 + spec.L2 + spec.L3).toFixed(4)), isArmPreset: true };
  }
  const ws = getPreset(norm).workspace;
  const scale = Math.max(0.85, Math.min(3.5, Math.max(0.25, Number(ws.max_m[0]) - Number(ws.min_m[0])) / 0.54));
  const d1 = Number((0.08 * scale).toFixed(4));
  const L1 = Number((0.125 * scale).toFixed(4));
  const L2 = Number((0.125 * scale).toFixed(4));
  const L3 = Number((0.10 * scale).toFixed(4));
  return {
    presetId: norm, convention: "so_arm101_plus_y_down", d1, L1, L2, L3,
    maxReachM: Number((L1 + L2 + L3).toFixed(4)),
    jawOpenMinM: 0.005, jawOpenMaxM: 0.07, jawLengthM: 0.04,
    cameraOffsetFrac: 0.45, cameraFovDeg: 62, cameraNearM: 0.03,
    cameraFarM: Number(Math.max(0.35, 0.35 * scale).toFixed(3)),
    defaultJointsDeg: { shoulder_pan: 0, shoulder_lift: -25, elbow_flex: 35, wrist_flex: 0, wrist_roll: 0 },
    jointLimitsDeg: makeArmLimits([-165, 165], [-110, 75], [-125, 125], [-115, 115], [-180, 180]),
    isArmPreset: isArmPreset(norm),
  };
}

const r4 = (n) => (Number.isFinite(n) ? Math.round(n * 10000) / 10000 : 0);
const r2 = (n) => (Number.isFinite(n) ? Math.round(n * 100) / 100 : 0);
const clampFinite = (val, lo, hi, fallback = 0) => {
  const n = Number(val);
  return Number.isFinite(n) ? Math.max(lo, Math.min(hi, n)) : fallback;
};

const CANONICAL_ARM_JOINT_NAMES = Object.freeze(["shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll"]);
const JOINT_ALIAS_GROUPS = Object.freeze({
  shoulder_pan: ["shoulder_pan", "shoulder_pan_joint", "j1_base", "joint1", "joint_1", "fr3_joint1", "j1", "a1", "left_waist", "waist_yaw"],
  shoulder_lift: ["shoulder_lift", "shoulder_lift_joint", "j2_shoulder", "joint2", "joint_2", "fr3_joint2", "j2", "a2", "left_shoulder", "r_shoulder_pitch"],
  elbow_flex: ["elbow_flex", "elbow", "elbow_joint", "j3_elbow", "joint3", "joint_3", "fr3_joint4", "j3", "a4", "left_elbow", "r_elbow"],
  wrist_flex: ["wrist_flex", "wrist_1", "wrist_1_joint", "j4_wrist1", "joint5", "joint_6", "fr3_joint6", "j5", "a6", "left_wrist_angle", "r_wrist_pitch"],
  wrist_roll: ["wrist_roll", "wrist_3", "wrist_3_joint", "j6_wrist3", "joint6", "joint_7", "fr3_joint7", "j6", "a7", "left_wrist_rotate", "r_wrist_roll"],
  gripper: ["gripper", "left_gripper", "right_gripper", "r_gripper"],
});

function extractCanonicalArmJoints(jointsInput, kinSpec, gripperPctOverride = undefined) {
  const defaults = kinSpec.defaultJointsDeg || { shoulder_pan: 0, shoulder_lift: -25, elbow_flex: 30, wrist_flex: 0, wrist_roll: 0 };
  const byLower = new Map();
  let arrayItems = null;
  if (Array.isArray(jointsInput)) {
    arrayItems = jointsInput;
    for (const item of jointsInput) {
      if (item && typeof item === "object" && typeof item.name === "string" && Number.isFinite(Number(item.deg))) {
        byLower.set(item.name.trim().toLowerCase(), Number(item.deg));
      }
    }
  } else if (jointsInput && typeof jointsInput === "object") {
    for (const [k, v] of Object.entries(jointsInput)) {
      const val = typeof v === "object" && v !== null ? Number(v.deg) : Number(v);
      if (Number.isFinite(val)) byLower.set(String(k).trim().toLowerCase(), val);
    }
  }
  const pickJoint = (canonical, idx) => {
    for (const alias of JOINT_ALIAS_GROUPS[canonical] || [canonical]) {
      if (byLower.has(alias)) return byLower.get(alias);
    }
    if (arrayItems?.[idx] && Number.isFinite(Number(arrayItems[idx].deg))) return Number(arrayItems[idx].deg);
    return Number(defaults[canonical] ?? 0);
  };
  const jointsDeg = {
    shoulder_pan: r2(pickJoint("shoulder_pan", 0)),
    shoulder_lift: r2(pickJoint("shoulder_lift", 1)),
    elbow_flex: r2(pickJoint("elbow_flex", 2)),
    wrist_flex: r2(pickJoint("wrist_flex", 3)),
    wrist_roll: r2(pickJoint("wrist_roll", 4)),
  };
  const gripRaw = Number.isFinite(Number(gripperPctOverride))
    ? gripperPctOverride
    : (byLower.get("gripper_pct") ?? byLower.get("gripper") ?? byLower.get("left_gripper") ?? byLower.get("r_gripper") ?? 50);
  return { jointsDeg, gripperPct: r2(clampFinite(gripRaw, 0, 100, 50)) };
}

function evaluateJointHeadroom(jointsDeg, gripperPct, jointLimitsDeg) {
  const jointHeadroom = {};
  const violatedJoints = [];
  let allWithinSafeLimits = true;
  let allWithinHardLimits = true;
  let minJointHeadroomDeg = Infinity;

  for (const name of CANONICAL_ARM_JOINT_NAMES) {
    const lim = jointLimitsDeg[name] || { min: -180, max: 180, hardMin: -180, hardMax: 180 };
    const deg = r2(Number(jointsDeg[name] ?? 0));
    const marginToMinDeg = r2(deg - lim.min);
    const marginToMaxDeg = r2(lim.max - deg);
    const minMarginDeg = r2(Math.min(marginToMinDeg, marginToMaxDeg));
    const inSafeLimits = deg >= lim.min - 1e-6 && deg <= lim.max + 1e-6;
    const hardMin = lim.hardMin ?? lim.min;
    const hardMax = lim.hardMax ?? lim.max;
    const inHardLimits = deg >= hardMin - 1e-6 && deg <= hardMax + 1e-6;
    const span = Math.max(1e-6, lim.max - lim.min);
    if (!inSafeLimits) {
      allWithinSafeLimits = false;
      violatedJoints.push(name);
    }
    if (!inHardLimits) allWithinHardLimits = false;
    if (minMarginDeg < minJointHeadroomDeg) minJointHeadroomDeg = minMarginDeg;
    jointHeadroom[name] = {
      deg, min: lim.min, max: lim.max, hardMin, hardMax,
      marginToMinDeg, marginToMaxDeg, minMarginDeg, inSafeLimits, inHardLimits,
      utilizationPct: Number(Math.max(0, Math.min(100, ((deg - lim.min) / span) * 100)).toFixed(1)),
      nearLimit: inSafeLimits && minMarginDeg < Math.min(5.0, span * 0.08),
    };
  }
  const gripLim = jointLimitsDeg.gripper || { min: 0, max: 100, hardMin: 0, hardMax: 100, unit: "pct" };
  const gVal = r2(gripperPct);
  const gMinM = r2(gVal - gripLim.min);
  const gMaxM = r2(gripLim.max - gVal);
  jointHeadroom.gripper = {
    deg: gVal, pct: gVal, min: gripLim.min, max: gripLim.max,
    hardMin: gripLim.hardMin ?? 0, hardMax: gripLim.hardMax ?? 100,
    marginToMinDeg: gMinM, marginToMaxDeg: gMaxM, minMarginDeg: r2(Math.min(gMinM, gMaxM)),
    inSafeLimits: gVal >= gripLim.min - 1e-6 && gVal <= gripLim.max + 1e-6,
    inHardLimits: gVal >= -1e-6 && gVal <= 100 + 1e-6,
    utilizationPct: Number(Math.max(0, Math.min(100, gVal)).toFixed(1)),
    nearLimit: false, unit: "pct",
  };
  return {
    jointHeadroom, violatedJoints, allWithinSafeLimits, allWithinHardLimits,
    minJointHeadroomDeg: Number.isFinite(minJointHeadroomDeg) ? r2(minJointHeadroomDeg) : 0,
  };
}

export function computeArmLinks3D(presetId = "so-arm101", jointsInput = null, opts = {}) {
  const kin = getPresetKinematics(presetId);
  const { d1, L1, L2, L3 } = kin;
  const { jointsDeg, gripperPct } = extractCanonicalArmJoints(jointsInput, kin, opts?.gripperPct);
  const base = Array.isArray(opts?.base_m) && opts.base_m.length === 3 && opts.base_m.every((v) => Number.isFinite(Number(v)))
    ? opts.base_m.map((v) => r4(Number(v)))
    : [0, 0, 0];

  const pan = (jointsDeg.shoulder_pan * Math.PI) / 180;
  const t1 = (jointsDeg.shoulder_lift * Math.PI) / 180;
  const t12 = t1 + (jointsDeg.elbow_flex * Math.PI) / 180;
  const t123 = t12 + (jointsDeg.wrist_flex * Math.PI) / 180;
  const roll = (jointsDeg.wrist_roll * Math.PI) / 180;
  const cPan = Math.cos(pan), sPan = Math.sin(pan);

  const shoulder = [r4(base[0]), r4(base[1]), r4(base[2] + d1)];
  const r1 = L1 * Math.cos(t1), z1 = d1 - L1 * Math.sin(t1);
  const elbow = [r4(base[0] + r1 * cPan), r4(base[1] + r1 * sPan), r4(base[2] + z1)];
  const r2Val = r1 + L2 * Math.cos(t12), z2Val = z1 - L2 * Math.sin(t12);
  const wrist = [r4(base[0] + r2Val * cPan), r4(base[1] + r2Val * sPan), r4(base[2] + z2Val)];
  const r3Val = r2Val + L3 * Math.cos(t123), z3Val = z2Val - L3 * Math.sin(t123);
  const tcp = [r4(base[0] + r3Val * cPan), r4(base[1] + r3Val * sPan), r4(base[2] + z3Val)];

  const cPitch = Math.cos(t123), sPitch = Math.sin(t123);
  const fwd = [cPitch * cPan, cPitch * sPan, -sPitch];
  const u0 = [sPitch * cPan, sPitch * sPan, cPitch];
  const r0 = [sPan, -cPan, 0];
  const cRoll = Math.cos(roll), sRoll = Math.sin(roll);
  const rightUnit = [0, 1, 2].map((i) => r4(cRoll * r0[i] + sRoll * u0[i]));
  const upUnit = [0, 1, 2].map((i) => r4(-sRoll * r0[i] + cRoll * u0[i]));
  const forwardUnit = fwd.map(r4);

  const openingM = r4(kin.jawOpenMinM + (gripperPct / 100) * (kin.jawOpenMaxM - kin.jawOpenMinM));
  const halfGap = openingM * 0.5;
  const jawLen = kin.jawLengthM;
  const leftTip_m = [0, 1, 2].map((i) => r4(tcp[i] - halfGap * rightUnit[i]));
  const rightTip_m = [0, 1, 2].map((i) => r4(tcp[i] + halfGap * rightUnit[i]));
  const leftBase_m = [0, 1, 2].map((i) => r4(tcp[i] - jawLen * forwardUnit[i] - halfGap * 0.65 * rightUnit[i]));
  const rightBase_m = [0, 1, 2].map((i) => r4(tcp[i] - jawLen * forwardUnit[i] + halfGap * 0.65 * rightUnit[i]));
  const camOrigin = [0, 1, 2].map((i) => r4(wrist[i] + kin.cameraOffsetFrac * (tcp[i] - wrist[i]) + 0.015 * upUnit[i]));
  const headroom = evaluateJointHeadroom(jointsDeg, gripperPct, kin.jointLimitsDeg);

  return {
    presetId: kin.presetId, convention: kin.convention, linkLengths: { d1, L1, L2, L3 },
    joints: { base, shoulder, elbow, wrist, tcp },
    jointPositions: [
      { name: "base", xyz_m: base }, { name: "shoulder", xyz_m: shoulder },
      { name: "elbow", xyz_m: elbow }, { name: "wrist", xyz_m: wrist }, { name: "tcp", xyz_m: tcp },
    ],
    points: [base, shoulder, elbow, wrist, tcp],
    segments: [
      { id: "pedestal", name: "BASE", from: base, to: shoulder, length_m: d1 },
      { id: "upper_arm", name: "UPPER_ARM", from: shoulder, to: elbow, length_m: L1 },
      { id: "forearm", name: "FOREARM", from: elbow, to: wrist, length_m: L2 },
      { id: "wrist_tcp", name: "TCP", from: wrist, to: tcp, length_m: L3 },
    ],
    jointsDeg,
    toolPitchDeg: r2(jointsDeg.shoulder_lift + jointsDeg.elbow_flex + jointsDeg.wrist_flex),
    toolYawDeg: r2(jointsDeg.shoulder_pan),
    toolRollDeg: r2(jointsDeg.wrist_roll),
    tcp_m: tcp,
    gripperPct,
    gripperJaws: { openingPct: gripperPct, openingM, leftTip_m, rightTip_m, leftBase_m, rightBase_m, axis_unit: rightUnit },
    cameraFrustum: {
      origin_m: camOrigin, forward_unit: forwardUnit, up_unit: upUnit, right_unit: rightUnit,
      fovDeg: kin.cameraFovDeg, near_m: kin.cameraNearM, far_m: kin.cameraFarM,
    },
    jointLimitsDeg: kin.jointLimitsDeg,
    ...headroom,
  };
}

export function solveArmIK3D(presetId = "so-arm101", targetM = null, opts = {}) {
  const kin = getPresetKinematics(presetId);
  const preset = getPreset(kin.presetId);
  const { d1, L1, L2, L3, jointLimitsDeg } = kin;
  const base = Array.isArray(opts?.base_m) && opts.base_m.length === 3 && opts.base_m.every((v) => Number.isFinite(Number(v)))
    ? opts.base_m.map(Number)
    : [0, 0, 0];
  const tgt = Array.isArray(targetM) && targetM.length === 3 && targetM.every((v) => Number.isFinite(Number(v)))
    ? targetM.map(Number)
    : preset.home_m.map(Number);
  const [x, y, z] = [tgt[0] - base[0], tgt[1] - base[1], tgt[2] - base[2]];

  const { shoulder_pan: panLim, shoulder_lift: liftLim, elbow_flex: elbLim, wrist_flex: wristLim, wrist_roll: rollLim } = jointLimitsDeg;
  const panDeg = clampFinite(Math.abs(x) + Math.abs(y) > 1e-6 ? (Math.atan2(y, x) * 180) / Math.PI : 0, panLim.min, panLim.max, 0);
  const panRad = (panDeg * Math.PI) / 180;
  const rTgt = x * Math.cos(panRad) + y * Math.sin(panRad);
  const wristRollDeg = clampFinite(opts?.wristRollDeg ?? 0, rollLim.min, rollLim.max, 0);
  const gripperPct = clampFinite(opts?.gripperPct ?? 50, 0, 100, 50);
  const hasPreferredPitch = Number.isFinite(Number(opts?.preferredPitchDeg));
  const preferredPitchDeg = hasPreferredPitch ? Number(opts.preferredPitchDeg) : null;

  let bestExact = null;
  let bestApprox = null;
  const evalFkErr = (d1Deg, d2Deg, d3Deg) => {
    const t1 = (d1Deg * Math.PI) / 180;
    const t12 = t1 + (d2Deg * Math.PI) / 180;
    const t123 = t12 + (d3Deg * Math.PI) / 180;
    const r = L1 * Math.cos(t1) + L2 * Math.cos(t12) + L3 * Math.cos(t123);
    const fz = d1 - L1 * Math.sin(t1) - L2 * Math.sin(t12) - L3 * Math.sin(t123);
    return Math.hypot(r * Math.cos(panRad) - x, r * Math.sin(panRad) - y, fz - z);
  };

  const phiMax = kin.presetId === "so-arm101" ? 75 : 95;
  const phiMin = kin.presetId === "so-arm101" ? -15 : -45;
  for (let phiDeg = phiMax; phiDeg >= phiMin; phiDeg -= 1) {
    const phi = (phiDeg * Math.PI) / 180;
    const rW = rTgt - L3 * Math.cos(phi);
    const dzW = d1 - (z + L3 * Math.sin(phi));
    const d2 = rW * rW + dzW * dzW;
    if (d2 < 1e-8) continue;
    const cosE = (d2 - L1 * L1 - L2 * L2) / (2.0 * L1 * L2);
    const cosClamped = Math.max(-1.0, Math.min(1.0, cosE));

    for (const sign of [1.0, -1.0]) {
      const t2 = sign * Math.acos(cosClamped);
      const t1 = Math.atan2(dzW, rW) - Math.atan2(L2 * Math.sin(t2), L1 + L2 * Math.cos(t2));
      const d1Deg = (t1 * 180) / Math.PI;
      const d2Deg = (t2 * 180) / Math.PI;
      const d3Deg = ((phi - t1 - t2) * 180) / Math.PI;

      if (cosE >= -1 && cosE <= 1 && d1Deg >= liftLim.min && d1Deg <= liftLim.max && d2Deg >= elbLim.min && d2Deg <= elbLim.max && d3Deg >= wristLim.min && d3Deg <= wristLim.max) {
        const elbowPref = sign > 0 ? 1 : 0;
        const pitchPref = hasPreferredPitch ? -Math.abs(phiDeg - preferredPitchDeg) : phiDeg;
        if (!bestExact || elbowPref > bestExact.elbowPref || (elbowPref === bestExact.elbowPref && pitchPref > bestExact.pitchPref)) {
          bestExact = {
            elbowPref, pitchPref,
            cand: { shoulder_pan: r2(panDeg), shoulder_lift: r2(d1Deg), elbow_flex: r2(d2Deg), wrist_flex: r2(d3Deg), wrist_roll: r2(wristRollDeg) },
          };
        }
      } else {
        const c1 = r2(Math.max(liftLim.min, Math.min(liftLim.max, d1Deg)));
        const c2 = r2(Math.max(elbLim.min, Math.min(elbLim.max, d2Deg)));
        const c3 = r2(Math.max(wristLim.min, Math.min(wristLim.max, d3Deg)));
        const err = evalFkErr(c1, c2, c3);
        const pitchPenalty = hasPreferredPitch ? Math.abs(phiDeg - preferredPitchDeg) : -phiDeg;
        if (!bestApprox || err < bestApprox.err - 1e-4 || (Math.abs(err - bestApprox.err) <= 1e-4 && pitchPenalty < bestApprox.pitchPenalty)) {
          bestApprox = {
            err, pitchPenalty,
            cand: { shoulder_pan: r2(panDeg), shoulder_lift: c1, elbow_flex: c2, wrist_flex: c3, wrist_roll: r2(wristRollDeg) },
          };
        }
      }
    }
  }

  const chosen = bestExact?.cand || bestApprox?.cand || { ...kin.defaultJointsDeg, wrist_roll: r2(wristRollDeg) };
  const armLinks3D = computeArmLinks3D(kin.presetId, chosen, { base_m: base, gripperPct });
  const posErrM = Math.hypot(armLinks3D.tcp_m[0] - tgt[0], armLinks3D.tcp_m[1] - tgt[1], armLinks3D.tcp_m[2] - tgt[2]);
  return {
    presetId: kin.presetId, exact: Boolean(bestExact) && posErrM <= 0.0025, reachable: posErrM <= 0.015,
    target_m: tgt.map(r4), solvedTcp_m: armLinks3D.tcp_m, positionError_m: r4(posErrM), positionErrorMm: r2(posErrM * 1000),
    jointsDeg: armLinks3D.jointsDeg, toolPitchDeg: armLinks3D.toolPitchDeg, toolYawDeg: armLinks3D.toolYawDeg, toolRollDeg: armLinks3D.toolRollDeg,
    gripperPct: armLinks3D.gripperPct, jointLimitsDeg: armLinks3D.jointLimitsDeg, jointHeadroom: armLinks3D.jointHeadroom,
    allWithinSafeLimits: armLinks3D.allWithinSafeLimits, minJointHeadroomDeg: armLinks3D.minJointHeadroomDeg, armLinks3D,
  };
}

/**
 * Calibrated physical bench-frame FK for SO-ARM101 (and generic arm presets).
 * Empirically verified on Bob: shoulder_lift=0 is vertical up (+Z), elbow_flex=0 is 90 deg
 * forward from upper arm, positive pan rotates left (+leftMm), and verticalPitchDeg=180 is
 * dead-vertical downward. Preserves signed ROBOT.md DH FK separately via computeArmLinks3D.
 * 0 PL/SIL software kinematics helper; never widens signed Envelope 0.2 bounds.
 */
export function computePhysicalBenchPose(presetId = "so-arm101", jointsInput = null, opts = {}) {
  const kin = getPresetKinematics(presetId);
  const { jointsDeg, gripperPct } = extractCanonicalArmJoints(jointsInput, kin, opts?.gripperPct);
  const L1 = kin.L1 * 1000;
  const L2 = kin.L2 * 1000;
  const L3 = (kin.presetId === "so-arm101" ? 0.090 : kin.L3) * 1000;
  const D1 = kin.d1 * 1000;
  const panRad = (jointsDeg.shoulder_pan * Math.PI) / 180;
  const t1 = (jointsDeg.shoulder_lift * Math.PI) / 180;
  const t2 = ((jointsDeg.shoulder_lift + 90 + jointsDeg.elbow_flex) * Math.PI) / 180;
  const t3 = ((jointsDeg.shoulder_lift + 90 + jointsDeg.elbow_flex + jointsDeg.wrist_flex) * Math.PI) / 180;
  const radialMm = L1 * Math.sin(t1) + L2 * Math.sin(t2) + L3 * Math.sin(t3);
  const heightRelMm = D1 + L1 * Math.cos(t1) + L2 * Math.cos(t2) + L3 * Math.cos(t3);
  const forwardMm = radialMm * Math.cos(panRad);
  const leftMm = radialMm * Math.sin(panRad);
  const verticalPitchDeg = jointsDeg.shoulder_lift + 90 + jointsDeg.elbow_flex + jointsDeg.wrist_flex;
  const gateLinks = computeArmLinks3D(kin.presetId, jointsDeg, { gripperPct });
  return {
    presetId: kin.presetId,
    forwardMm: r2(forwardMm),
    leftMm: r2(leftMm),
    heightRelMm: r2(heightRelMm),
    radialMm: r2(radialMm),
    verticalPitchDeg: r2(verticalPitchDeg),
    jointsDeg,
    gripperPct,
    gateTcpM: gateLinks.tcp_m,
    allWithinSafeLimits: gateLinks.allWithinSafeLimits,
  };
}

/**
 * Solve a bounded physical bench-frame relative move [dForwardMm, dLeftMm, dUpMm] from
 * currentJointsInput while staying strictly inside preset safe joint stops (0 PL/SIL).
 */
export function solvePhysicalBenchDelta(
  presetId = "so-arm101",
  currentJointsInput = null,
  { dForwardMm = 0, dLeftMm = 0, dUpMm = 0, targetVerticalPitchDeg = null, gripperPct = null } = {},
) {
  const kin = getPresetKinematics(presetId);
  const resolvedGripper = gripperPct !== null && gripperPct !== undefined && Number.isFinite(Number(gripperPct))
    ? Number(gripperPct)
    : undefined;
  const before = computePhysicalBenchPose(kin.presetId, currentJointsInput, { gripperPct: resolvedGripper });
  const lim = kin.jointLimitsDeg;
  const tgtFwd = before.forwardMm + Number(dForwardMm || 0);
  const tgtLeft = before.leftMm + Number(dLeftMm || 0);
  const tgtZ = before.heightRelMm + Number(dUpMm || 0);
  const panRad = Math.atan2(tgtLeft, Math.max(20, tgtFwd));
  const panDeg = clampFinite((panRad * 180) / Math.PI, lim.shoulder_pan.min, lim.shoulder_pan.max, before.jointsDeg.shoulder_pan);
  const tgtRadial = Math.hypot(tgtFwd, tgtLeft);
  const pitchGoal =
    targetVerticalPitchDeg !== null && targetVerticalPitchDeg !== undefined && Number.isFinite(Number(targetVerticalPitchDeg))
      ? Number(targetVerticalPitchDeg)
      : before.verticalPitchDeg;

  const L1 = kin.L1 * 1000;
  const L2 = kin.L2 * 1000;
  const L3 = (kin.presetId === "so-arm101" ? 0.090 : kin.L3) * 1000;
  const D1 = kin.d1 * 1000;

  let best = null;
  for (let pOff = 0; pOff <= 24; pOff += 2) {
    const cands = pOff === 0 ? [pitchGoal] : [pitchGoal - pOff, pitchGoal + pOff];
    for (const pitchDeg of cands) {
      const pRad = (pitchDeg * Math.PI) / 180;
      const rw = tgtRadial - L3 * Math.sin(pRad);
      const zw = tgtZ - D1 - L3 * Math.cos(pRad);
      const d2 = rw * rw + zw * zw;
      if (d2 < 1e-4) continue;
      // Physical elbow angle: t2 = t1 + 90 + e => angle between L1 and L2 is (90 + e)
      const cosA = (d2 - L1 * L1 - L2 * L2) / (2 * L1 * L2);
      if (cosA < -1.001 || cosA > 1.001) continue;
      const a = Math.acos(Math.max(-1, Math.min(1, cosA)));
      for (const s of [1, -1]) {
        const ang12 = s * a;
        const eDeg = (ang12 * 180) / Math.PI - 90;
        const t1 = Math.atan2(rw, zw) - Math.atan2(L2 * Math.sin(ang12), L1 + L2 * Math.cos(ang12));
        const lDeg = (t1 * 180) / Math.PI;
        const wDeg = pitchDeg - lDeg - 90 - eDeg;
        if (lDeg < lim.shoulder_lift.min || lDeg > lim.shoulder_lift.max) continue;
        if (eDeg < lim.elbow_flex.min || eDeg > lim.elbow_flex.max) continue;
        if (wDeg < lim.wrist_flex.min || wDeg > lim.wrist_flex.max) continue;
        const j = {
          shoulder_pan: r2(panDeg),
          shoulder_lift: r2(lDeg),
          elbow_flex: r2(eDeg),
          wrist_flex: r2(wDeg),
          wrist_roll: before.jointsDeg.wrist_roll,
        };
        const after = computePhysicalBenchPose(kin.presetId, j, { gripperPct: before.gripperPct });
        const errMm = Math.hypot(after.forwardMm - tgtFwd, after.leftMm - tgtLeft, after.heightRelMm - tgtZ);
        const jump = Math.abs(lDeg - before.jointsDeg.shoulder_lift) + Math.abs(eDeg - before.jointsDeg.elbow_flex) + 0.5 * Math.abs(wDeg - before.jointsDeg.wrist_flex);
        const score = errMm * 10 + Math.abs(pitchDeg - pitchGoal) * 0.6 + jump * 0.08;
        if (!best || score < best.score) best = { score, errMm, after };
      }
    }
    if (best && best.errMm <= 1.0) break;
  }

  if (!best) {
    return {
      ok: false,
      error: `No arm position inside the joint end stops for delta [${dForwardMm}, ${dLeftMm}, ${dUpMm}] mm`,
      beforePose: before,
      afterPose: before,
      jointsDeg: before.jointsDeg,
      gateTcpM: before.gateTcpM,
      residualMm: null,
    };
  }
  return {
    ok: true,
    jointsDeg: best.after.jointsDeg,
    beforePose: before,
    afterPose: best.after,
    gateTcpM: best.after.gateTcpM,
    residualMm: r2(best.errMm),
    allWithinSafeLimits: best.after.allWithinSafeLimits,
  };
}

/**
 * Build a 3-step box-safe high-arch trajectory (Lift clear -> Glide high -> Drop vertical)
 * so horizontal transits never sweep cardboard boxes or rims (0 PL/SIL).
 */
export function buildHighArchBenchSteps({
  presetId = "so-arm101",
  startJointsDeg,
  targetJointsDeg,
  archLiftDeg = 34,
  gripperPct = 90,
  velocityMps = 0.06,
  approachVelocityMps = 0.05,
  labelPrefix = "High-arch",
} = {}) {
  const kin = getPresetKinematics(presetId);
  const s = extractCanonicalArmJoints(startJointsDeg, kin, gripperPct).jointsDeg;
  const t = extractCanonicalArmJoints(targetJointsDeg, kin, gripperPct).jointsDeg;
  const safeLift = clampFinite(
    Math.min(archLiftDeg, s.shoulder_lift - 14, t.shoulder_lift - 14),
    kin.jointLimitsDeg.shoulder_lift.min,
    kin.jointLimitsDeg.shoulder_lift.max,
    30,
  );
  const wp1 = { ...s, shoulder_lift: r2(safeLift) };
  const wp2 = { ...t, shoulder_lift: r2(safeLift) };
  const mk = (label, joints, vel) => ({
    label,
    joints_deg: joints,
    target_m: computeArmLinks3D(kin.presetId, joints, { gripperPct }).tcp_m,
    gripper_pct: gripperPct,
    ...(gripperPct >= 70 ? { gripper_open: true } : gripperPct <= 20 ? { gripper_close: true } : {}),
    velocity_mps: vel,
  });
  return [
    mk(`${labelPrefix}: lift straight up clear`, wp1, velocityMps),
    mk(`${labelPrefix}: glide high over obstacles`, wp2, velocityMps),
    mk(`${labelPrefix}: descend vertically to target`, t, approachVelocityMps),
  ];
}

/**
 * Build a gated 3-pose active-perception "wiggle" scan trajectory (high clear fold +
 * left/right parallax pan sweep) to clear OAK-D/LiDAR arm occlusion shadows (0 PL/SIL).
 */
export function buildActiveWiggleScanSteps({
  presetId = "so-arm101",
  panSweepDeg = [-14, 0, 14],
  liftDeg = 12,
  elbowDeg = 48,
  wristDeg = 20,
  gripperPct = 90,
  velocityMps = 0.07,
} = {}) {
  const kin = getPresetKinematics(presetId);
  const lim = kin.jointLimitsDeg;
  const clampedLift = clampFinite(liftDeg, lim.shoulder_lift.min, lim.shoulder_lift.max, 12);
  const clampedElbow = clampFinite(elbowDeg, lim.elbow_flex.min, lim.elbow_flex.max, 48);
  const clampedWrist = clampFinite(wristDeg, lim.wrist_flex.min, lim.wrist_flex.max, 20);
  const pans = (Array.isArray(panSweepDeg) && panSweepDeg.length ? panSweepDeg : [-14, 0, 14]).slice(0, 5);
  return pans.map((rawPan, idx) => {
    const pan = r2(clampFinite(rawPan, lim.shoulder_pan.min, lim.shoulder_pan.max, 0));
    const joints = { shoulder_pan: pan, shoulder_lift: r2(clampedLift), elbow_flex: r2(clampedElbow), wrist_flex: r2(clampedWrist), wrist_roll: 0 };
    return {
      label: `Wiggle scan ${idx + 1}/${pans.length} (pan ${pan >= 0 ? "+" : ""}${pan} deg clear)`,
      joints_deg: joints,
      target_m: computeArmLinks3D(kin.presetId, joints, { gripperPct }).tcp_m,
      gripper_open: true,
      gripper_pct: gripperPct,
      velocity_mps: velocityMps,
    };
  });
}

/**
 * Build a bold, multi-pose "Learning Sweep" trajectory (wide parallax left/center/right +
 * elevation shift + automatic return to unobstructed high-clear Home) so multi-camera vision
 * can calibrate its empirical visual Jacobian and build a full world model without occluding
 * the overhead OAK-D camera (0 PL/SIL).
 */
export function buildLearningSweepSteps({
  presetId = "so-arm101",
  panSweepDeg = [-24, 0, 24],
  midLiftDeg = -42,
  elbowDeg = 48,
  wristDeg = 18,
  homeLiftDeg = -48,
  homeElbowDeg = 38,
  homeWristDeg = 5,
  gripperPct = 90,
  velocityMps = 0.08,
} = {}) {
  const kin = getPresetKinematics(presetId);
  const lim = kin.jointLimitsDeg;
  const cMidLift = clampFinite(midLiftDeg, lim.shoulder_lift.min, lim.shoulder_lift.max, -42);
  const cElbow = clampFinite(elbowDeg, lim.elbow_flex.min, lim.elbow_flex.max, 48);
  const cWrist = clampFinite(wristDeg, lim.wrist_flex.min, lim.wrist_flex.max, 18);
  const cHomeLift = clampFinite(homeLiftDeg, lim.shoulder_lift.min, lim.shoulder_lift.max, -48);
  const cHomeElbow = clampFinite(homeElbowDeg, lim.elbow_flex.min, lim.elbow_flex.max, 38);
  const cHomeWrist = clampFinite(homeWristDeg, lim.wrist_flex.min, lim.wrist_flex.max, 5);
  const pans = (Array.isArray(panSweepDeg) && panSweepDeg.length ? panSweepDeg : [-24, 0, 24]).slice(0, 5);
  const sweepSteps = pans.map((rawPan, idx) => {
    const pan = r2(clampFinite(rawPan, lim.shoulder_pan.min, lim.shoulder_pan.max, 0));
    const joints = { shoulder_pan: pan, shoulder_lift: r2(cMidLift), elbow_flex: r2(cElbow), wrist_flex: r2(cWrist), wrist_roll: 0 };
    return {
      label: `Learning sweep ${idx + 1}/${pans.length} (wide parallax pan ${pan >= 0 ? "+" : ""}${pan} deg)`,
      joints_deg: joints,
      target_m: computeArmLinks3D(kin.presetId, joints, { gripperPct }).tcp_m,
      gripper_open: true,
      gripper_pct: gripperPct,
      velocity_mps: velocityMps,
    };
  });
  const homeJoints = {
    shoulder_pan: 0,
    shoulder_lift: r2(cHomeLift),
    elbow_flex: r2(cHomeElbow),
    wrist_flex: r2(cHomeWrist),
    wrist_roll: 0,
  };
  sweepSteps.push({
    label: "Auto-home to unobstructed WATCHING_IDLE pose",
    joints_deg: homeJoints,
    target_m: computeArmLinks3D(kin.presetId, homeJoints, { gripperPct }).tcp_m,
    gripper_open: true,
    gripper_pct: gripperPct,
    velocity_mps: velocityMps,
  });
  return sweepSteps;
}

export function computeAnalyticalJoints(presetId, tcp_m, existingJoints = null) {
  const norm = normalizePresetId(presetId);
  const preset = getPreset(norm);
  const baseJoints = Array.isArray(existingJoints) && existingJoints.length > 0 ? structuredClone(existingJoints) : preset.joints;
  const target = Array.isArray(tcp_m) && tcp_m.length === 3 ? tcp_m : preset.home_m;

  if (isArmPreset(norm)) {
    const existingGrip = baseJoints.find((j) => String(j.name || "").toLowerCase().includes("gripper"));
    const existingRoll = baseJoints.find((j) => /wrist_roll|wrist_3|j6_wrist3|joint6|joint_7|a7|rotate/i.test(String(j.name || "")));
    const solved = solveArmIK3D(norm, target, { gripperPct: existingGrip ? existingGrip.deg : 50, wristRollDeg: existingRoll ? existingRoll.deg : 0 });
    const jd = solved.jointsDeg;
    return baseJoints.map((j, idx) => {
      const n = String(j.name || "").toLowerCase();
      let deg = Number(j.deg ?? 0);
      if (n.includes("gripper")) deg = solved.gripperPct;
      else if (idx === 0 || JOINT_ALIAS_GROUPS.shoulder_pan.includes(n)) deg = jd.shoulder_pan;
      else if (idx === 1 || JOINT_ALIAS_GROUPS.shoulder_lift.includes(n)) deg = jd.shoulder_lift;
      else if (idx === 2 || JOINT_ALIAS_GROUPS.elbow_flex.includes(n)) deg = jd.elbow_flex;
      else if (idx === 3 || JOINT_ALIAS_GROUPS.wrist_flex.includes(n)) deg = jd.wrist_flex;
      else if (idx === 4 || JOINT_ALIAS_GROUPS.wrist_roll.includes(n)) deg = jd.wrist_roll;
      deg = Math.max(j.minDeg, Math.min(j.maxDeg, deg));
      return { ...j, deg: Number(deg.toFixed(2)), rad: Number(((deg * Math.PI) / 180).toFixed(4)) };
    });
  }

  const [x, y, z] = target;
  const wsSpan = Math.max(0.25, preset.workspace.max_m[0] - preset.workspace.min_m[0]);
  const yawDeg = Number(((Math.atan2(y, x || 1e-6) * 180) / Math.PI).toFixed(2));
  const liftDeg = Number(Math.max(-110, Math.min(110, ((z - preset.home_m[2]) / wsSpan) * 140 - 20)).toFixed(2));
  const elbowDeg = Number(Math.max(-135, Math.min(135, 65 - (Math.hypot(x, y) / (wsSpan * 0.7)) * 80)).toFixed(2));
  const wristFlexDeg = Number((-(liftDeg + elbowDeg) * 0.5).toFixed(2));
  return baseJoints.map((j, idx) => {
    let deg = j.deg;
    if (preset.dof === 6) {
      if (idx === 0) deg = yawDeg;
      else if (idx === 1) deg = liftDeg;
      else if (idx === 2) deg = elbowDeg;
      else if (idx === 3) deg = wristFlexDeg;
    } else if (j.name === "r_shoulder_yaw") deg = yawDeg * 0.4;
    else if (j.name === "r_shoulder_pitch") deg = liftDeg;
    else if (j.name === "r_elbow") deg = -Math.abs(elbowDeg);
    deg = Math.max(j.minDeg, Math.min(j.maxDeg, deg));
    return { ...j, deg: Number(deg.toFixed(2)), rad: Number(((deg * Math.PI) / 180).toFixed(4)) };
  });
}

export const ARM_PRESET_IDS = Object.freeze([
  "demo-arm", "so-arm101", "ur5e", "fairino-fr5", "xarm6", "ur10e", "franka-fr3",
  "kinova-gen3", "fanuc-crx10", "kuka-iiwa14", "abb-gofa", "doosan-m1013", "aloha-bimanual",
]);
const ARM_PRESET_SET = new Set(ARM_PRESET_IDS);

export const LINK_COLLISION_TYPES = Object.freeze({
  TCP: "TCP_COLLISION",
  WRIST: "WRIST_COLLISION",
  FOREARM: "ELBOW_COLLISION",
  UPPER_ARM: "UPPER_ARM_COLLISION",
});

export function isArmPreset(presetId) {
  return Boolean(presetId && typeof presetId === "string" && ARM_PRESET_SET.has(normalizePresetId(presetId)));
}

/**
 * 6-DoF kinematic chain 3D link positions [base, shoulder, elbow, wrist, flange, tcp].
 * 0 PL/SIL software geometry model only - never replaces hardwired ISO 13850 E-stops
 * or ISO 13849-1 hardware interlocks.
 */
export function computeArmLinks6DoF(presetId = "demo-arm", tcpM = null, opts = {}) {
  const normPreset = normalizePresetId(presetId);
  const preset = getPreset(normPreset);
  const ws = opts?.workspace || preset.workspace;
  const wsMin = ws?.min_m || ws?.min || preset.workspace.min_m;
  const wsMax = ws?.max_m || ws?.max || preset.workspace.max_m;
  const scale = Math.max(0.85, Math.min(4.5, Math.max(0.25, Number(wsMax[0]) - Number(wsMin[0])) / 0.54));
  const wsMinZ = Number.isFinite(Number(wsMin[2])) ? Number(wsMin[2]) : 0;

  const ll = opts?.linkLengths || {};
  const L0 = Number.isFinite(ll.L0) ? Number(ll.L0) : Math.max(0.075 * scale, wsMinZ + 0.05 * Math.min(1.5, scale));
  const L1 = Number.isFinite(ll.L1) ? Number(ll.L1) : 0.125 * scale;
  const L2 = Number.isFinite(ll.L2) ? Number(ll.L2) : 0.14 * scale;
  const L3 = Number.isFinite(ll.L3) ? Number(ll.L3) : 0.048 * scale;
  const L4 = Number.isFinite(ll.L4) ? Number(ll.L4) : 0.042 * scale;
  const Ltool = L3 + L4;

  const base = Array.isArray(opts?.base_m) && opts.base_m.length === 3 && opts.base_m.every((v) => Number.isFinite(Number(v)))
    ? opts.base_m.map(Number)
    : [0, 0, 0];
  const shoulder = [base[0], base[1], base[2] + L0];
  const tcp = Array.isArray(tcpM) && tcpM.length === 3 && tcpM.every((v) => Number.isFinite(Number(v)))
    ? tcpM.map(Number)
    : preset.home_m.map(Number);

  const dx = tcp[0] - base[0], dy = tcp[1] - base[1];
  const rTcp = Math.hypot(dx, dy);
  const ux = rTcp > 1e-6 ? dx / rTcp : 1.0, uy = rTcp > 1e-6 ? dy / rTcp : 0.0;

  const nominalSin = Math.min(0.92, Math.max(0.0, rTcp / (Ltool * 1.35)));
  const nominalCos = -Math.sqrt(Math.max(0, 1 - nominalSin * nominalSin));
  let rW = rTcp - Ltool * nominalSin;
  let zW = tcp[2] - Ltool * nominalCos;
  const d0 = Math.hypot(rW, zW - shoulder[2]);
  const dzAll = tcp[2] - shoulder[2];
  const dAll = Math.hypot(rTcp, dzAll);
  const max2Link = L1 + L2 - 1e-4;
  const min2Link = Math.abs(L1 - L2) + 1e-4;

  if (d0 > max2Link * 0.96 && dAll > 1e-6) {
    const rW1 = rTcp - Ltool * (rTcp / dAll);
    const zW1 = tcp[2] - Ltool * (dzAll / dAll);
    const blend = Math.min(1, (d0 - max2Link * 0.96) / Math.max(1e-4, max2Link * 0.12));
    rW += blend * (rW1 - rW);
    zW += blend * (zW1 - zW);
    if (Math.hypot(rW, zW - shoulder[2]) > max2Link) {
      rW = rW1;
      zW = zW1;
    }
  }

  const dzW = zW - shoulder[2];
  const distW = Math.hypot(rW, dzW);
  const reachable = distW <= max2Link + 1e-4 && distW >= min2Link - 1e-4;
  let elbow, wrist, flange;
  if (distW > max2Link + 1e-4 && dAll > 1e-6) {
    const total = L1 + L2 + L3 + L4;
    const ptAt = (f) => [shoulder[0] + ux * rTcp * f, shoulder[1] + uy * rTcp * f, shoulder[2] + dzAll * f];
    elbow = ptAt(L1 / total);
    wrist = ptAt((L1 + L2) / total);
    flange = ptAt((L1 + L2 + L3) / total);
  } else {
    const clampedD = Math.max(min2Link, Math.min(max2Link, distW));
    const cosQ3 = Math.max(-1, Math.min(1, (clampedD * clampedD - L1 * L1 - L2 * L2) / (2 * L1 * L2)));
    const q3 = opts?.elbowUp !== false ? Math.acos(cosQ3) : -Math.acos(cosQ3);
    const a1 = Math.atan2(rW, dzW) - Math.atan2(L2 * Math.sin(q3), L1 + L2 * Math.cos(q3));
    elbow = [base[0] + L1 * Math.sin(a1) * ux, base[1] + L1 * Math.sin(a1) * uy, shoulder[2] + L1 * Math.cos(a1)];
    wrist = [base[0] + rW * ux, base[1] + rW * uy, zW];
    const fFrac = L3 / Ltool;
    flange = [0, 1, 2].map((i) => wrist[i] + (tcp[i] - wrist[i]) * fFrac);
  }

  return {
    presetId: normPreset, scale: Number(scale.toFixed(4)),
    linkLengths: { L0: r4(L0), L1: r4(L1), L2: r4(L2), L3: r4(L3), L4: r4(L4) },
    base, shoulder, elbow, wrist, flange, tcp,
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

/* RFC 8785 JCS, pqc-hybrid-v1 (ML-DSA-65 + Ed25519) and SHA-256 */
export function canonicalizeJcs(value) {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value)) throw new Error(`RFC 8785 JCS rejects non-finite number: ${value}`);
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (t === "bigint") throw new Error("RFC 8785 JCS does not support BigInt values");
  if (Array.isArray(value)) {
    return `[${value.map((e) => (e === undefined || typeof e === "function" || typeof e === "symbol" ? "null" : canonicalizeJcs(e))).join(",")}]`;
  }
  if (t === "object") {
    if (typeof value.toJSON === "function") return canonicalizeJcs(value.toJSON());
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== "function" && typeof value[k] !== "symbol")
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`).join(",")}}`;
  }
  throw new Error(`Unsupported JCS value type: ${t}`);
}

export function sha256Hex(input) {
  const buf = Buffer.isBuffer(input) ? input : input instanceof Uint8Array ? Buffer.from(input) : Buffer.from(String(input), "utf8");
  return crypto.createHash("sha256").update(buf).digest("hex");
}

/**
 * Cell kid: `graft-ed25519-<12 hex>` over the Ed25519 half's SPKI PEM, so a cell keeps the same
 * kid when its key gains an ML-DSA-65 half. Accepts PEM or pqc-hybrid-v1 key-file JSON text.
 */
export function deriveKidFromPublicKey(publicKeyText) {
  let pem = String(publicKeyText);
  if (pem.trimStart().startsWith("{")) {
    const pub = tryLoadPublicKey(pem);
    if (pub) pem = pub.publicPem;
  }
  return `graft-ed25519-${sha256Hex(pem.trim()).slice(0, 12)}`;
}

/**
 * Mint a pqc-hybrid-v1 cell key (Ed25519 + ML-DSA-65).
 * Returns { privateKeyText, publicKeyText (key-file JSON), publicKeyPem (Ed25519 half), kid, pqKid }.
 */
export function generateCellKeypair() {
  const kp = generateHybridKeypair();
  return {
    privateKeyText: kp.privateKeyJson,
    publicKeyText: kp.publicKeyJson,
    publicKeyPem: kp.publicPem,
    kid: deriveKidFromPublicKey(kp.publicPem),
    pqKid: kp.pqKid,
  };
}

/** Legacy classical Ed25519-only keypair (used to test v=2 / legacy classical verification). */
export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey, kid: deriveKidFromPublicKey(publicKey) };
}

function toPayloadBuffer(payload) {
  if (Buffer.isBuffer(payload)) return payload;
  if (payload instanceof Uint8Array) return Buffer.from(payload);
  return Buffer.from(typeof payload === "string" ? payload : canonicalizeJcs(payload), "utf8");
}

/** Sign with the cell's hybrid key (key-file JSON text). Returns `pqc-hybrid-v1.<ed>.<ml>`. */
export function signRecord(payload, privateKeyText) {
  return signHybrid(toPayloadBuffer(payload), privateKeyText);
}

/**
 * Verify a record signature with the no-downgrade policy. Returns { ok, profile, reason }.
 * opts: { alg, requirePq, pqKid }.
 */
export function verifyRecord(payload, signature, publicKeyText, opts = {}) {
  if (!signature || !publicKeyText) return { ok: false, profile: null, reason: "signature or public key missing" };
  try {
    return verifySignature(toPayloadBuffer(payload), signature, publicKeyText, opts);
  } catch (err) {
    return { ok: false, profile: null, reason: String(err && err.message ? err.message : err) };
  }
}

export function signCanonicalObject(obj, privateKeyText, kid) {
  const canonical = canonicalizeJcs(obj);
  const sha256 = sha256Hex(canonical);
  const key = loadSigningKey(privateKeyText);
  const sig = signHybrid(Buffer.from(canonical, "utf8"), key);
  return {
    alg: PROFILE_HYBRID,
    algorithm: PROFILE_HYBRID,
    canonicalization: "RFC8785-JCS",
    kid: kid || "graft-ed25519-local",
    pq_kid: key.pqKid,
    sha256,
    sig,
    signedAt: new Date().toISOString(),
  };
}

/** Verify a detached signature over the JCS form of `obj`. Returns { ok, profile, reason }. */
export function verifyCanonicalObject(obj, signature, publicKeyText, opts = {}) {
  try {
    const canonical = canonicalizeJcs(obj);
    return verifyRecord(Buffer.from(canonical, "utf8"), signature, publicKeyText, opts);
  } catch (err) {
    return { ok: false, profile: null, reason: String(err && err.message ? err.message : err) };
  }
}

/* Exact 3D Geometry: Kay-Kajiya Slab Intersection & Analytical Clearances */
const EPS = 1e-12;

function extractMinMax(box) {
  if (!box) return null;
  if (Array.isArray(box) && box.length === 2 && Array.isArray(box[0]) && Array.isArray(box[1])) return { min: box[0], max: box[1] };
  const min = box.min_m || box.min;
  const max = box.max_m || box.max;
  return Array.isArray(min) && Array.isArray(max) && min.length === 3 && max.length === 3 ? { min, max } : null;
}

export const isValidPoint3 = (p) => Array.isArray(p) && p.length === 3 && Number.isFinite(p[0]) && Number.isFinite(p[1]) && Number.isFinite(p[2]);

export function isValidBox(box) {
  const mm = extractMinMax(box);
  return Boolean(mm && isValidPoint3(mm.min) && isValidPoint3(mm.max) && mm.min[0] < mm.max[0] && mm.min[1] < mm.max[1] && mm.min[2] < mm.max[2]);
}

export function segmentBoxSlabInterval(p0, p1, boxMin, boxMax) {
  let tmin = 0.0, tmax = 1.0;
  for (let i = 0; i < 3; i++) {
    const o = p0[i], d = p1[i] - p0[i];
    if (Math.abs(d) < EPS) {
      if (o < boxMin[i] || o > boxMax[i]) return { intersects: false, tEnter: null, tExit: null, entryPoint: null, exitPoint: null };
    } else {
      let t1 = (boxMin[i] - o) / d, t2 = (boxMax[i] - o) / d;
      if (t1 > t2) [t1, t2] = [t2, t1];
      if (t1 > tmin) tmin = t1;
      if (t2 < tmax) tmax = t2;
      if (tmin > tmax) return { intersects: false, tEnter: null, tExit: null, entryPoint: null, exitPoint: null };
    }
  }
  const lerp = (t) => [0, 1, 2].map((i) => p0[i] + t * (p1[i] - p0[i]));
  return { intersects: true, tEnter: tmin, tExit: tmax, entryPoint: lerp(tmin), exitPoint: lerp(tmax) };
}

export const segmentIntersectsBox = (p0, p1, boxMin, boxMax) => segmentBoxSlabInterval(p0, p1, boxMin, boxMax).intersects;

export function workspaceMarginM(p, ws) {
  const mm = extractMinMax(ws);
  if (!mm || !isValidPoint3(p)) return Number.NaN;
  let outSq = 0.0, minInward = Infinity;
  for (let i = 0; i < 3; i++) {
    const low = p[i] - mm.min[i], high = mm.max[i] - p[i];
    if (low < 0) outSq += low * low;
    else if (high < 0) outSq += high * high;
    const inward = Math.min(low, high);
    if (inward < minInward) minInward = inward;
  }
  return outSq > 0 ? -Math.sqrt(outSq) : minInward;
}

export const segmentWorkspaceMarginM = (p0, p1, ws) => Math.min(workspaceMarginM(p0, ws), workspaceMarginM(p1, ws));

function pointToBoxDistSq(p, bMin, bMax) {
  let dSq = 0.0;
  for (let i = 0; i < 3; i++) {
    if (p[i] < bMin[i]) dSq += (bMin[i] - p[i]) ** 2;
    else if (p[i] > bMax[i]) dSq += (p[i] - bMax[i]) ** 2;
  }
  return dSq;
}

function pointPenetrationDepthInBox(p, bMin, bMax) {
  return Math.max(0, Math.min(p[0] - bMin[0], bMax[0] - p[0], p[1] - bMin[1], bMax[1] - p[1], p[2] - bMin[2], bMax[2] - p[2]));
}

export function keepOutClearanceM(p0, p1, box) {
  const mm = extractMinMax(box);
  if (!mm || !isValidPoint3(p0) || !isValidPoint3(p1)) return Number.NaN;
  const { min: bMin, max: bMax } = mm;
  const d = [p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]];
  const slab = segmentBoxSlabInterval(p0, p1, bMin, bMax);

  if (slab.intersects) {
    const lines = [
      { a: d[0], c: p0[0] - bMin[0] }, { a: -d[0], c: bMax[0] - p0[0] },
      { a: d[1], c: p0[1] - bMin[1] }, { a: -d[1], c: bMax[1] - p0[1] },
      { a: d[2], c: p0[2] - bMin[2] }, { a: -d[2], c: bMax[2] - p0[2] },
    ];
    const candidates = [slab.tEnter, slab.tExit];
    for (let i = 0; i < lines.length; i++) {
      for (let j = i + 1; j < lines.length; j++) {
        const denom = lines[i].a - lines[j].a;
        if (Math.abs(denom) > EPS) {
          const t = (lines[j].c - lines[i].c) / denom;
          if (t >= slab.tEnter - EPS && t <= slab.tExit + EPS) candidates.push(Math.max(slab.tEnter, Math.min(slab.tExit, t)));
        }
      }
    }
    let maxDepth = 0.0;
    for (const t of candidates) {
      const depth = pointPenetrationDepthInBox([p0[0] + t * d[0], p0[1] + t * d[1], p0[2] + t * d[2]], bMin, bMax);
      if (depth > maxDepth) maxDepth = depth;
    }
    return -maxDepth;
  }

  const breaks = [0.0, 1.0];
  for (let i = 0; i < 3; i++) {
    if (Math.abs(d[i]) > EPS) {
      const tLow = (bMin[i] - p0[i]) / d[i], tHigh = (bMax[i] - p0[i]) / d[i];
      if (tLow > 0 && tLow < 1) breaks.push(tLow);
      if (tHigh > 0 && tHigh < 1) breaks.push(tHigh);
    }
  }
  breaks.sort((a, b) => a - b);

  let minDistSq = Math.min(pointToBoxDistSq(p0, bMin, bMax), pointToBoxDistSq(p1, bMin, bMax));
  for (let k = 0; k < breaks.length - 1; k++) {
    const ta = breaks[k], tb = breaks[k + 1];
    if (tb - ta <= 1e-15) continue;
    const mid = 0.5 * (ta + tb);
    const pm = [p0[0] + mid * d[0], p0[1] + mid * d[1], p0[2] + mid * d[2]];
    let A = 0.0, B = 0.0;
    for (let i = 0; i < 3; i++) {
      if (pm[i] < bMin[i]) {
        const m = -d[i];
        A += m * m;
        B += 2 * m * (bMin[i] - p0[i]);
      } else if (pm[i] > bMax[i]) {
        const m = d[i];
        A += m * m;
        B += 2 * m * (p0[i] - bMax[i]);
      }
    }
    const tStar = A > 1e-18 ? Math.max(ta, Math.min(tb, -B / (2 * A))) : mid;
    const dSq = pointToBoxDistSq([p0[0] + tStar * d[0], p0[1] + tStar * d[1], p0[2] + tStar * d[2]], bMin, bMax);
    if (dSq < minDistSq) minDistSq = dSq;
  }
  return Math.sqrt(Math.max(0, minDistSq));
}

/* Deterministic 5-Stage Swept-Path Plan Evaluator */
function parseStepTarget(step) {
  if (!step || typeof step !== "object") return [Number.NaN, Number.NaN, Number.NaN];
  const raw = step.target_m ?? step.target ?? step.pose_m ?? step.position_m;
  if (Array.isArray(raw) && raw.length === 3) return [Number(raw[0]), Number(raw[1]), Number(raw[2])];
  if (raw && typeof raw === "object" && "x" in raw && "y" in raw && "z" in raw) return [Number(raw.x), Number(raw.y), Number(raw.z)];
  if ("x" in step && "y" in step && "z" in step) return [Number(step.x), Number(step.y), Number(step.z)];
  return [Number.NaN, Number.NaN, Number.NaN];
}

export function normalizePlanSteps(steps) {
  if (!Array.isArray(steps)) return [];
  return steps.map((raw, idx) => {
    const s = raw && typeof raw === "object" ? raw : {};
    const rawVel = s.velocity_mps ?? s.velocityMps;
    const rawForce = s.force_n ?? s.forceN;
    const out = {
      label: typeof s.label === "string" && s.label.trim() ? s.label.trim() : `Step ${idx + 1}`,
      tool: typeof s.tool === "string" && s.tool.trim() ? s.tool.trim() : "arm.move_bounded",
      target_m: parseStepTarget(s),
      velocity_mps: rawVel === undefined || rawVel === null ? 0.15 : Number(rawVel),
      force_n: rawForce === undefined || rawForce === null ? 5.0 : Number(rawForce),
    };
    if (s.gripper_open === true) out.gripper_open = true;
    if (s.gripper_close === true) out.gripper_close = true;
    if (s.gripper_pct !== undefined && s.gripper_pct !== null && Number.isFinite(Number(s.gripper_pct))) {
      out.gripper_pct = Math.max(0, Math.min(100, Number(s.gripper_pct)));
    }
    if (s.joints_deg && typeof s.joints_deg === "object" && !Array.isArray(s.joints_deg)) {
      const cleanJoints = {};
      for (const [jk, jv] of Object.entries(s.joints_deg)) {
        if (Number.isFinite(Number(jv))) cleanJoints[jk] = r2(Number(jv));
      }
      if (Object.keys(cleanJoints).length > 0) out.joints_deg = cleanJoints;
    }
    return out;
  });
}

export function computePlanHash({ goal, steps, startTcp_m }) {
  const payload = {
    goal: String(goal || "Bounded motion plan"),
    startTcp_m: isValidPoint3(startTcp_m) ? [Number(startTcp_m[0]), Number(startTcp_m[1]), Number(startTcp_m[2])] : [0, 0, 0],
    steps: normalizePlanSteps(steps).map((s) => ({
      tool: s.tool, target_m: s.target_m, velocity_mps: s.velocity_mps, force_n: s.force_n,
      ...(s.gripper_open === true ? { gripper_open: true } : {}),
      ...(s.gripper_close === true ? { gripper_close: true } : {}),
      ...(s.gripper_pct !== undefined ? { gripper_pct: s.gripper_pct } : {}),
      ...(s.joints_deg ? { joints_deg: s.joints_deg } : {}),
    })),
  };
  try {
    return sha256Hex(canonicalizeJcs(payload));
  } catch {
    return sha256Hex(JSON.stringify(payload));
  }
}

const roundMm = (metres) => (Number.isFinite(metres) ? Math.round(metres * 100000) / 100 : Number.NaN);

function resolveArmCheckConfig({ presetId, preset, embodiment, envelope, ws, keepOuts, checkArmLinks }) {
  if (checkArmLinks === false) return { enabled: false, presetId: null };
  const explicit = presetId || preset || embodiment || envelope?.preset || envelope?.presetId || envelope?.embodiment || null;
  if (typeof explicit === "string" && explicit.trim()) {
    const norm = normalizePresetId(explicit);
    return { enabled: checkArmLinks === true ? true : isArmPreset(norm), presetId: norm };
  }
  const wsMm = extractMinMax(ws);
  if (wsMm) {
    const { min: wMin, max: wMax } = wsMm;
    for (const p of Object.values(PRESETS)) {
      const pMin = p.workspace.min_m, pMax = p.workspace.max_m;
      if ([0, 1, 2].every((i) => Math.abs(wMin[i] - pMin[i]) < 1e-4 && Math.abs(wMax[i] - pMax[i]) < 1e-4)) {
        return { enabled: checkArmLinks === true ? true : isArmPreset(p.id), presetId: p.id };
      }
    }
    const hasNonArmKeepOut = Array.isArray(keepOuts) && keepOuts.some((k) => ["bench_edge", "table_dropoff", "torso_self_collision", "torso_keepout"].includes(String(k?.id || "").toLowerCase()));
    const looksLikeArmCell = !hasNonArmKeepOut && wMin[0] < -0.02 && wMax[0] > 0.02 && wMin[1] < -0.02 && wMax[1] > 0.02 && wMax[0] - wMin[0] <= 2.6 && wMax[1] - wMin[1] <= 2.6 && wMin[2] < 0.3;
    if (looksLikeArmCell || checkArmLinks === true) return { enabled: true, presetId: "so-arm101" };
  }
  return { enabled: checkArmLinks === true, presetId: checkArmLinks === true ? "demo-arm" : null };
}

export function evaluateSweptPlan({
  goal = "Bounded motion plan", steps = [], startTcp_m = [0, 0, 0.2],
  envelope, limits, trustLevel = "L0_OBSERVE", signatureValid = true, signatureProfile = null,
  softwareHold = false, mode = "preview", initialized = true, presetId = null, preset = null,
  embodiment = null, checkArmLinks = undefined, armSamples = undefined,
} = {}) {
  const startNs = process.hrtime.bigint();
  const tsUtc = new Date().toISOString();
  const normalizedStart = Array.isArray(startTcp_m) && startTcp_m.length === 3 ? startTcp_m.map(Number) : [Number.NaN, Number.NaN, Number.NaN];
  const normalizedSteps = normalizePlanSteps(steps);
  const planHash = computePlanHash({ goal, steps: normalizedSteps, startTcp_m: normalizedStart });

  const ws = envelope?.workspace;
  const keepOuts = Array.isArray(envelope?.keepOuts) ? envelope.keepOuts : Array.isArray(envelope?.keep_outs) ? envelope.keep_outs : [];
  const maxVel = Number(limits?.maxVelocityMps ?? limits?.v_max ?? 0.3);
  const maxForce = Number(limits?.maxForceN ?? limits?.f_max ?? 25.0);
  const tier = getTrustTier(trustLevel);
  const armCheck = resolveArmCheckConfig({ presetId, preset, embodiment, envelope, ws, keepOuts, checkArmLinks });

  /* Stage 1: Charter v1.1 */
  let charterPassed = true;
  let charterCode = "OK";
  let charterDetail = initialized
    ? signatureProfile === "ed25519"
      ? "Charter v1.1 signature verified, ed25519 (classical signature only); envelope boxes & tools valid"
      : "Charter v1.1 signature verified, pqc-hybrid-v1 (ML-DSA-65 + Ed25519); envelope boxes & tools valid"
    : "Demo Charter v1.1 active (unsigned preview; scaffold the workspace to sign it on disk with ML-DSA-65 + Ed25519)";

  const allKeepOutsValid = keepOuts.every((k) => isValidBox(k));
  const hasNonFiniteStart = !isValidPoint3(normalizedStart);
  const hasNonFiniteStep = normalizedSteps.some((s) => !isValidPoint3(s.target_m) || !Number.isFinite(s.velocity_mps) || !Number.isFinite(s.force_n));
  const disallowedTool = normalizedSteps.find((s) => !ALLOWED_TOOLS.includes(s.tool));

  if (signatureValid === false) {
    charterPassed = false;
    charterCode = "ERR_INVALID_SIGNATURE";
    charterDetail = "ROBOT.md / envelope.json signature invalid or tampered (fail-closed)";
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

  /* Stages 2-4: Workspace, Keep-Outs (TCP + Whole-Arm), Velocity & Force */
  const segments = [];
  let cursor = isValidPoint3(normalizedStart) ? normalizedStart : [0, 0, 0];
  let worstWsMarginM = Infinity, wsPassed = charterPassed || charterCode === "ERR_INVALID_SIGNATURE" || charterCode === "TOOL_NOT_ALLOWED", wsFailDetail = null;
  let worstKoClearanceM = Infinity, koPassed = true, koFailDetail = null;
  const violatedBoxes = new Set();
  let overallCollidingLink = null, overallCollisionType = null, wholeArmChecked = false;
  const overallLinkMinM = { UPPER_ARM: Infinity, FOREARM: Infinity, WRIST: Infinity, TCP: Infinity };
  let limitsPassed = true, limitsCode = "OK", limitsFailDetail = null;
  const linkPriority = { TCP: 0, WRIST: 1, FOREARM: 2, UPPER_ARM: 3 };

  if (isValidBox(ws) && !hasNonFiniteStart && !hasNonFiniteStep && normalizedSteps.length > 0) {
    wsPassed = true;
    const wsMm = extractMinMax(ws);
    const wsMaxZ = wsMm ? wsMm.max[2] : Infinity;
    const armScale = wsMm ? Math.max(0.85, Math.min(4.5, (wsMm.max[0] - wsMm.min[0]) / 0.54)) : 1.0;
    const computeSafeZLiftM = (bMax) => {
      const maxSafeZ = r4(wsMaxZ - 0.01);
      return Number.isFinite(wsMaxZ) && bMax[2] + 0.015 <= maxSafeZ ? r4(Math.min(bMax[2] + 0.05, maxSafeZ)) : null;
    };

    for (let i = 0; i < normalizedSteps.length; i++) {
      const step = normalizedSteps[i];
      const p0 = cursor, p1 = step.target_m;
      const segDenyCodes = [], breaches = [];

      const wsMarginM = segmentWorkspaceMarginM(p0, p1, ws);
      if (wsMarginM < worstWsMarginM) worstWsMarginM = wsMarginM;
      if (wsMarginM < 0) {
        wsPassed = false;
        segDenyCodes.push("WORKSPACE_VIOLATION");
        wsFailDetail ||= `Step ${i + 1} (${step.label}) exits signed workspace by ${Math.abs(roundMm(wsMarginM))} mm at [${p1.map((v) => v.toFixed(3)).join(", ")}]`;
      }

      let segKoClearanceM = Infinity, nearestKeepOutId = null, hitBox = null, tcpSweptBreached = false;
      const tcpBreachedBoxIds = new Set();
      const segLinkMinM = { UPPER_ARM: Infinity, FOREARM: Infinity, WRIST: Infinity, TCP: Infinity };

      for (const box of keepOuts) {
        const bMin = box.min_m || box.min, bMax = box.max_m || box.max, boxId = box.id || box.name || "keepout";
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
          if (!segDenyCodes.includes("KEEPOUT_VIOLATION")) segDenyCodes.push("KEEPOUT_VIOLATION");
          const safeZLiftM = computeSafeZLiftM(bMax);
          hitBox ||= { id: boxId, min_m: bMin.map((v) => r4(Number(v))), max_m: bMax.map((v) => r4(Number(v))), safeZLiftM };
          breaches.push({
            boxId, breachDepthMm: Math.abs(roundMm(clrM)), tEnter: r4(slab.tEnter), tExit: r4(slab.tExit),
            entryPoint: slab.entryPoint.map(r4), exitPoint: slab.exitPoint.map(r4), safeZLiftM,
            collidingLink: "TCP", collisionType: LINK_COLLISION_TYPES.TCP,
          });
          koFailDetail ||= `Step ${i + 1} (${step.label}) intersects keep-out '${boxId}' (breach depth ${Math.abs(roundMm(clrM))} mm)`;
        }
      }

      const linkBreachMap = new Map();
      if (armCheck.enabled && keepOuts.length > 0) {
        wholeArmChecked = true;
        const segLen = Math.hypot(p1[0] - p0[0], p1[1] - p0[1], p1[2] - p0[2]);
        const sampleCount = segLen < 1e-6 ? 1 : Number.isFinite(Number(armSamples)) && Number(armSamples) >= 2
          ? Math.min(65, Math.max(2, Math.floor(Number(armSamples))))
          : Math.max(11, Math.min(33, Math.ceil(segLen / (0.015 * armScale)) + 1));

        for (let k = 0; k < sampleCount; k++) {
          const t = sampleCount === 1 ? 0 : k / (sampleCount - 1);
          const chain = computeArmLinks6DoF(armCheck.presetId, [0, 1, 2].map((a) => p0[a] + t * (p1[a] - p0[a])), { workspace: ws });
          for (const link of chain.links) {
            for (const box of keepOuts) {
              const bMin = box.min_m || box.min, bMax = box.max_m || box.max, boxId = box.id || box.name || "keepout";
              const slab = segmentBoxSlabInterval(link.from, link.to, bMin, bMax);
              const clrM = keepOutClearanceM(link.from, link.to, box);
              if (clrM < segLinkMinM[link.name]) segLinkMinM[link.name] = clrM;
              if (clrM < segKoClearanceM) {
                segKoClearanceM = clrM;
                nearestKeepOutId = boxId;
              }
              if (slab.intersects) {
                const key = `${boxId}::${link.name}`;
                const existing = linkBreachMap.get(key);
                if (!existing) {
                  linkBreachMap.set(key, {
                    boxId, bMin, bMax, linkName: link.name, collisionType: LINK_COLLISION_TYPES[link.name],
                    worstClrM: clrM, firstSampleT: t, lastSampleT: t, worstSampleT: t,
                    entryPoint: slab.entryPoint, exitPoint: slab.exitPoint,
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

      let worstArmBreach = null;
      for (const rec of linkBreachMap.values()) {
        koPassed = false;
        violatedBoxes.add(rec.boxId);
        if (!segDenyCodes.includes("KEEPOUT_VIOLATION")) segDenyCodes.push("KEEPOUT_VIOLATION");
        const safeZLiftM = computeSafeZLiftM(rec.bMax);
        hitBox ||= { id: rec.boxId, min_m: rec.bMin.map((v) => r4(Number(v))), max_m: rec.bMax.map((v) => r4(Number(v))), safeZLiftM };
        if (!(rec.linkName === "TCP" && tcpBreachedBoxIds.has(rec.boxId))) {
          breaches.push({
            boxId: rec.boxId, breachDepthMm: Math.abs(roundMm(rec.worstClrM)),
            tEnter: r4(rec.firstSampleT), tExit: r4(rec.lastSampleT),
            entryPoint: rec.entryPoint.map(r4), exitPoint: rec.exitPoint.map(r4),
            safeZLiftM, collidingLink: rec.linkName, collisionType: rec.collisionType, sampleT: r4(rec.worstSampleT),
          });
        }
        if (
          !worstArmBreach ||
          rec.worstClrM < worstArmBreach.worstClrM - 1e-6 ||
          (Math.abs(rec.worstClrM - worstArmBreach.worstClrM) <= 1e-6 &&
            (rec.firstSampleT < worstArmBreach.firstSampleT - 1e-6 ||
              (Math.abs(rec.firstSampleT - worstArmBreach.firstSampleT) <= 1e-6 && linkPriority[rec.linkName] < linkPriority[worstArmBreach.linkName])))
        ) {
          worstArmBreach = rec;
        }
      }

      if (!koFailDetail && worstArmBreach) {
        koFailDetail = `Step ${i + 1} (${step.label}) ${worstArmBreach.linkName} (${worstArmBreach.collisionType}) intersects keep-out '${worstArmBreach.boxId}' at t=${worstArmBreach.worstSampleT.toFixed(2)} (breach depth ${Math.abs(roundMm(worstArmBreach.worstClrM))} mm)`;
      }

      const segCollidingLink = tcpSweptBreached ? "TCP" : worstArmBreach ? worstArmBreach.linkName : null;
      const segCollisionType = segCollidingLink ? LINK_COLLISION_TYPES[segCollidingLink] : null;
      if (!overallCollidingLink && segCollidingLink) {
        overallCollidingLink = segCollidingLink;
        overallCollisionType = segCollisionType;
      }
      for (const lk of ["UPPER_ARM", "FOREARM", "WRIST", "TCP"]) {
        if (segLinkMinM[lk] < overallLinkMinM[lk]) overallLinkMinM[lk] = segLinkMinM[lk];
      }
      if (keepOuts.length === 0) segKoClearanceM = wsMarginM;
      if (segKoClearanceM < worstKoClearanceM) worstKoClearanceM = segKoClearanceM;

      if (step.velocity_mps <= 0 || step.velocity_mps > maxVel + 1e-9) {
        limitsPassed = false;
        if (limitsCode === "OK") limitsCode = "VELOCITY_LIMIT_EXCEEDED";
        segDenyCodes.push("VELOCITY_LIMIT_EXCEEDED");
        limitsFailDetail ||= `Step ${i + 1} velocity ${step.velocity_mps.toFixed(3)} m/s exceeds signed limit ${maxVel.toFixed(3)} m/s`;
      }
      if (step.force_n < 0 || step.force_n > maxForce + 1e-9) {
        limitsPassed = false;
        if (limitsCode === "OK") limitsCode = "FORCE_LIMIT_EXCEEDED";
        segDenyCodes.push("FORCE_LIMIT_EXCEEDED");
        limitsFailDetail ||= `Step ${i + 1} force ${step.force_n.toFixed(1)} N exceeds signed limit ${maxForce.toFixed(1)} N`;
      }

      segments.push({
        index: i, label: step.label, tool: step.tool, from_m: p0.map(r4), to_m: p1.map(r4),
        velocity_mps: step.velocity_mps, force_n: step.force_n,
        ...(step.gripper_open === true ? { gripper_open: true } : {}),
        ...(step.gripper_close === true ? { gripper_close: true } : {}),
        ...(step.gripper_pct !== undefined ? { gripper_pct: step.gripper_pct } : {}),
        ...(step.joints_deg ? { joints_deg: step.joints_deg } : {}),
        workspaceMarginMm: roundMm(wsMarginM),
        keepOutClearanceMm: Number.isFinite(segKoClearanceM) ? roundMm(segKoClearanceM) : null,
        nearestKeepOutId, hitBox, minMarginMm: roundMm(Math.min(wsMarginM, segKoClearanceM)),
        collidingLink: segCollidingLink, collisionType: segCollisionType,
        linkClearancesMm: {
          upperArm: Number.isFinite(segLinkMinM.UPPER_ARM) ? roundMm(segLinkMinM.UPPER_ARM) : null,
          forearm: Number.isFinite(segLinkMinM.FOREARM) ? roundMm(segLinkMinM.FOREARM) : null,
          wrist: Number.isFinite(segLinkMinM.WRIST) ? roundMm(segLinkMinM.WRIST) : null,
          tcp: Number.isFinite(segLinkMinM.TCP) ? roundMm(segLinkMinM.TCP) : null,
        },
        approved: segDenyCodes.length === 0, denyCodes: segDenyCodes, breaches,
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
    koFailDetail = wsFailDetail;
    limitsFailDetail = "Skipped: invalid charter or non-finite waypoints";
    limitsCode = charterCode;
  }

  /* Stage 5: Trust & Bearer */
  let trustPassed = true, trustCode = "OK", trustDetail;
  if (softwareHold) {
    trustPassed = false;
    trustCode = "SOFTWARE_ESTOP_LATCHED";
    trustDetail = "Software HOLD latch active - all motion blocked until operator clears hold";
  } else if (!tier.motionAllowed) {
    if (mode === "execute") {
      trustPassed = false;
      trustCode = "L0_OBSERVE_SHADOW_DENY";
      trustDetail = 'Motors stay locked in read-only Observe mode (L0_OBSERVE). Open the Workbench Trust Ladder (open_workbench(tab="cell")), verify workspace clearance and your physical ISO 13850 E-stop, then promote to L1_ATOMIC.';
    } else {
      trustDetail = "Read-only Observe mode (L0_OBSERVE) preview passed - motors remain locked until promoted to L1_ATOMIC";
    }
  } else {
    trustDetail = `${tier.label} · active cap ${(maxVel * tier.speedScale).toFixed(2)} m/s, ${(maxForce * tier.forceScale).toFixed(1)} N · loopback bearer active`;
  }

  const wsMarginMm = Number.isFinite(worstWsMarginM) ? roundMm(worstWsMarginM) : -1;
  const koMarginMm = Number.isFinite(worstKoClearanceM) ? roundMm(worstKoClearanceM) : -1;
  const overallMinMarginM = Math.min(Number.isFinite(worstWsMarginM) ? worstWsMarginM : -0.001, Number.isFinite(worstKoClearanceM) ? worstKoClearanceM : worstWsMarginM);
  const minMarginMm = Number.isFinite(overallMinMarginM) ? roundMm(overallMinMarginM) : -1;
  const linkClearancesMm = {
    upperArm: Number.isFinite(overallLinkMinM.UPPER_ARM) ? roundMm(overallLinkMinM.UPPER_ARM) : null,
    forearm: Number.isFinite(overallLinkMinM.FOREARM) ? roundMm(overallLinkMinM.FOREARM) : null,
    wrist: Number.isFinite(overallLinkMinM.WRIST) ? roundMm(overallLinkMinM.WRIST) : null,
    tcp: Number.isFinite(overallLinkMinM.TCP) ? roundMm(overallLinkMinM.TCP) : null,
  };

  const stages = [
    { id: "charter", name: "Charter v1.1", passed: charterPassed, status: charterPassed ? "PASS" : "FAIL", code: charterCode, detail: charterDetail },
    {
      id: "workspace", name: "Workspace Bounds", passed: wsPassed, status: wsPassed ? "PASS" : "FAIL",
      code: wsPassed ? "OK" : "WORKSPACE_VIOLATION", marginMm: wsMarginMm,
      detail: wsPassed ? `All ${segments.length} swept segment(s) stay inside workspace (min wall margin ${wsMarginMm} mm)` : wsFailDetail || "Swept path exits signed workspace AABB",
    },
    {
      id: "keepout", name: "Keep-Out Clearance", passed: koPassed, status: koPassed ? "PASS" : "FAIL",
      code: koPassed ? "OK" : "KEEPOUT_VIOLATION", marginMm: koMarginMm,
      violatedBoxes: Array.from(violatedBoxes), collidingLink: overallCollidingLink, collisionType: overallCollisionType, linkClearancesMm,
      detail: koPassed
        ? keepOuts.length > 0
          ? `${wholeArmChecked ? "Whole-arm swept-path" : "Swept-path"} check clear of all ${keepOuts.length} keep-out box(es) (min clearance ${koMarginMm} mm)`
          : "No keep-out zones declared"
        : koFailDetail || "Swept segment intersects declared keep-out zone",
    },
    {
      id: "limits", name: "Velocity & Force", passed: limitsPassed, status: limitsPassed ? "PASS" : "FAIL", code: limitsCode,
      detail: limitsPassed
        ? `Within signed limits (<= ${maxVel.toFixed(2)} m/s, <= ${maxForce.toFixed(1)} N; ${tier.level} scale ${Math.round(tier.speedScale * 100)}%/${Math.round(tier.forceScale * 100)}%)`
        : limitsFailDetail || "Velocity or force exceeds signed charter limit",
    },
    { id: "trust", name: "Trust & Bearer", passed: trustPassed, status: trustPassed ? "PASS" : "FAIL", code: trustCode, trustLevel: tier.level, shadowOnly: !tier.motionAllowed, detail: trustDetail },
  ];

  const approved = stages.every((s) => s.passed);
  const denyCodes = Array.from(new Set(stages.filter((s) => !s.passed && s.code !== "OK").map((s) => s.code)));
  const checkLatencyUs = Math.max(0.01, Math.round(Number(process.hrtime.bigint() - startNs) / 10) / 100);
  const goalStr = String(goal || "Bounded motion plan");

  const receiptPreview = {
    schema: "graft.gate_receipt/0.2", verdict: approved ? "ALLOW" : "DENY", denyCodes, planHash, goal: goalStr,
    trustLevel: tier.level, shadowOnly: !tier.motionAllowed, minMarginMm, collidingLink: overallCollidingLink,
    collisionType: overallCollisionType, linkClearancesMm, checkLatencyUs, stepCount: normalizedSteps.length, tsUtc, safetyBoundary: SAFETY_NOTICE,
  };

  return {
    planHash, goal: goalStr, approved, denyCodes, minMarginMm, collidingLink: overallCollidingLink,
    collisionType: overallCollisionType, linkClearancesMm, wholeArmChecked, checkLatencyUs,
    stages, segments, normalizedSteps, receiptPreview, tsUtc,
  };
}

export function buildDemoMovesForEnvelope({ presetId = "demo-arm", envelope, limits, home_m } = {}) {
  const normPreset = normalizePresetId(presetId);
  const presetObj = getPreset(normPreset);
  const ws = envelope?.workspace || presetObj.workspace;
  const keepOuts = Array.isArray(envelope?.keepOuts) ? envelope.keepOuts : Array.isArray(envelope?.keep_outs) ? envelope.keep_outs : presetObj.keepOuts;
  const home = isValidPoint3(home_m) ? home_m.map(Number) : presetObj.home_m.slice();
  if (normPreset === "demo-arm" && keepOuts.some((k) => k.id === "parts_tray")) return DEMO_MOVES;

  const wsMin = ws.min_m || ws.min, wsMax = ws.max_m || ws.max;
  const maxVel = Number(limits?.maxVelocityMps ?? limits?.v_max ?? presetObj.limits.maxVelocityMps);
  const maxForce = Number(limits?.maxForceN ?? limits?.f_max ?? presetObj.limits.maxForceN);
  const vSafe = Number(Math.min(0.18, Math.max(0.05, maxVel * 0.5)).toFixed(3));
  const fSafe = Number(Math.min(5.0, Math.max(1.0, maxForce * 0.25)).toFixed(2));
  const roundPt = (p) => p.map((n) => r4(Number(n)));
  const clampInsideWs = (p, margin = 0.015) => roundPt([0, 1, 2].map((i) => Math.max(wsMin[i] + margin, Math.min(wsMax[i] - margin, p[i]))));
  const checkWholeArm = isArmPreset(normPreset);

  const isCleanSegment = (p0, p1) => {
    if (segmentWorkspaceMarginM(p0, p1, ws) <= 0.001) return false;
    if (keepOuts.some((box) => keepOutClearanceM(p0, p1, box) <= 0.001)) return false;
    if (checkWholeArm && keepOuts.length > 0) {
      for (let k = 0; k <= 10; k++) {
        const t = k / 10;
        const chain = computeArmLinks6DoF(normPreset, [0, 1, 2].map((i) => p0[i] + t * (p1[i] - p0[i])), { workspace: ws });
        for (const link of chain.links) {
          if (keepOuts.some((box) => keepOutClearanceM(link.from, link.to, box) <= 0.001)) return false;
        }
      }
    }
    return true;
  };

  const pickSafeWaypoint = (fromPt, offsets) => {
    for (const off of offsets) {
      for (const scale of [1.0, 0.5, 0.25, 0.1]) {
        const cand = clampInsideWs([0, 1, 2].map((i) => home[i] + off[i] * scale));
        if (isCleanSegment(fromPt, cand) && isCleanSegment(cand, home)) return cand;
      }
    }
    return clampInsideWs(home, 0.005);
  };

  let denyKoTarget = null, denyKoId = "keepout";
  for (const box of keepOuts) {
    const bMin = box.min_m || box.min, bMax = box.max_m || box.max;
    if (bMax[2] <= wsMin[2] + 1e-4) continue;
    const iMin = [0, 1, 2].map((i) => Math.max(wsMin[i], bMin[i]));
    const iMax = [0, 1, 2].map((i) => Math.min(wsMax[i], bMax[i]));
    if (iMin[0] < iMax[0] && iMin[1] < iMax[1] && iMin[2] < iMax[2]) {
      denyKoTarget = roundPt([0, 1, 2].map((i) => (iMin[i] + iMax[i]) * 0.5));
      denyKoId = box.id || "keepout";
      break;
    }
  }
  if (!denyKoTarget && keepOuts.length > 0) {
    const bMin = keepOuts[0].min_m || keepOuts[0].min, bMax = keepOuts[0].max_m || keepOuts[0].max;
    denyKoTarget = roundPt([0, 1, 2].map((i) => (bMin[i] + bMax[i]) * 0.5));
    denyKoId = keepOuts[0].id || "keepout";
  }

  const p1 = pickSafeWaypoint(home, [[0.04, 0.05, 0.03], [0.03, -0.05, 0.03], [-0.03, 0.04, 0.02]]);
  const p2 = pickSafeWaypoint(p1, [[0.07, -0.04, 0.04], [0.05, 0.06, 0.04], [-0.04, -0.04, 0.03]]);
  const p4 = pickSafeWaypoint(p2, [[0.02, 0.06, 0.02], [-0.03, 0.05, 0.02], [0.04, -0.05, 0.02]]);
  const denyWsTarget = roundPt([wsMax[0] + 0.08, p4[1], p4[2]]);
  const mkStep = (label, target_m, vel = vSafe) => ({ label, tool: "arm.move_bounded", target_m, velocity_mps: vel, force_n: fSafe });

  return [
    { id: "move-1", label: "Approach staging perch", goal: "Move from home to clean staging perch inside signed workspace", expectedVerdict: "ALLOW", steps: [mkStep("Approach staging perch", p1)] },
    { id: "move-2", label: "High transit above bench", goal: "Transit cleanly across free workspace with positive keep-out clearance", expectedVerdict: "ALLOW", steps: [mkStep("High transit above bench", p2)] },
    {
      id: "move-3",
      label: denyKoTarget ? `Pass through ${denyKoId} (DENY)` : "Exceed velocity cap (DENY)",
      goal: denyKoTarget ? `Attempt pass directly into ${denyKoId} keep-out zone` : "Attempt move exceeding velocity limit",
      expectedVerdict: "DENY",
      expectedCode: denyKoTarget ? "KEEPOUT_VIOLATION" : "VELOCITY_LIMIT_EXCEEDED",
      steps: [denyKoTarget ? mkStep(`Intrude into ${denyKoId}`, denyKoTarget) : mkStep("Over-velocity command", p2, Number((maxVel + 0.25).toFixed(3)))],
    },
    { id: "move-4", label: "Retract to inspection datum", goal: "Retract cleanly to inspection datum inside signed workspace", expectedVerdict: "ALLOW", steps: [mkStep("Retract to inspection datum", p4)] },
    { id: "move-5", label: "Reach outside +X workspace wall (DENY)", goal: `Attempt reach beyond signed +X workspace limit (${wsMax[0]} m)`, expectedVerdict: "DENY", expectedCode: "WORKSPACE_VIOLATION", steps: [mkStep("Out-of-workspace reach (+X)", denyWsTarget)] },
    { id: "move-6", label: "Return to home perch", goal: `Return cleanly to ${normPreset} home perch`, expectedVerdict: "ALLOW", steps: [mkStep("Return to home perch", home)] },
  ];
}

/* Safe Local Hardware & Loopback Service Prober */
function safeReadDir(dirPath) {
  try {
    return fs.readdirSync(dirPath);
  } catch {
    return [];
  }
}

async function probeHttpReachable(rawUrl, timeoutMs = 350) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  const target = `${parsed.origin}${parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "/health"}${parsed.search || ""}`;
  try {
    const res = await fetch(target, { method: "GET", signal: AbortSignal.timeout(timeoutMs) });
    return res.status < 500;
  } catch {
    return false;
  }
}

export async function probeLocalHardware({
  cellUrl = process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785",
  gatewayUrl = process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080",
  timeoutMs = 350,
} = {}) {
  const serialSet = new Set(safeReadDir("/dev/serial/by-id").map((e) => path.posix.join("/dev/serial/by-id", e)));
  const cameraSet = new Set();
  const virtualV4l2Re = /pispbe|rpi-hevc|bcm2835-isp|bcm2835-codec|rpivid|unicam|v4l2loopback/i;
  const seenPhysicalCamCards = new Set();

  const devEntries = safeReadDir("/dev").sort((a, b) => {
    const ma = a.match(/^video(\d+)$/), mb = b.match(/^video(\d+)$/);
    return ma && mb ? Number(ma[1]) - Number(mb[1]) : a.localeCompare(b);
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
          if (virtualV4l2Re.test(cardName)) skip = true;
          else {
            let physKey = cardName;
            try {
              physKey = fs.realpathSync(`/sys/class/video4linux/${entry}/device`);
            } catch {
              // ignore
            }
            if (seenPhysicalCamCards.has(physKey)) skip = true;
            else seenPhysicalCamCards.add(physKey);
          }
        }
      } catch {
        // ignore
      }
      if (!skip) cameraSet.add(path.posix.join("/dev", entry));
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

export function deriveMountGeometry(workspace, keepOuts = [], mountMeta = null) {
  const zMin = Number.isFinite(Number(workspace?.min_m?.[2])) ? Number(workspace.min_m[2]) : 0;
  const zMax = Number.isFinite(Number(workspace?.max_m?.[2])) ? Number(workspace.max_m[2]) : 0.3;
  const explicitHeight = Number(mountMeta?.height_m);
  const floorZ = Number.isFinite(explicitHeight) && explicitHeight > 0.005 ? -Math.abs(explicitHeight) : zMin < -0.005 ? zMin : Math.min(0, zMin);
  const elevated = floorZ < -0.005;
  const elevation_m = elevated ? r4(Math.abs(floorZ)) : 0;
  const type = (typeof mountMeta?.type === "string" && mountMeta.type.trim()) || (elevated ? "chassis_elevated" : "tabletop");

  const signedDeck = (Array.isArray(keepOuts) ? keepOuts : []).find(
    (ko) => ko && typeof ko.id === "string" && /chassis|mobile|base|pedestal|rover|deck|cart/i.test(ko.id) && Array.isArray(ko.min_m) && Array.isArray(ko.max_m),
  );
  let deckBox = null;
  let isSignedKeepOut = false;
  if (signedDeck) {
    deckBox = { id: signedDeck.id, min_m: signedDeck.min_m.map(Number), max_m: signedDeck.max_m.map(Number) };
    isSignedKeepOut = true;
  } else if (elevated) {
    const halfX = Number.isFinite(Number(mountMeta?.halfX_m)) ? Number(mountMeta.halfX_m) : 0.11;
    const halfY = Number.isFinite(Number(mountMeta?.halfY_m)) ? Number(mountMeta.halfY_m) : 0.10;
    deckBox = { id: "mount_chassis_ref", min_m: [r4(-halfX), r4(-halfY), r4(floorZ)], max_m: [r4(halfX), r4(halfY), 0] };
  }
  return {
    type, elevated, floorZ_m: r4(floorZ), baseTopZ_m: 0, ceilingZ_m: r4(zMax),
    elevation_m, elevationMm: Math.round(elevation_m * 1000),
    floorLabel: elevated ? `TABLETOP ${Math.round(floorZ * 1000)} mm` : "TABLETOP Z=0",
    deckBox, isSignedKeepOut,
  };
}

const mkRecovery = (code, category, title, plainEnglish, primaryAction, secondaryAction, chatPrompt, safetyNote) =>
  Object.freeze({
    code, category, title, plainEnglish,
    primaryAction: Object.freeze(primaryAction),
    secondaryAction: secondaryAction ? Object.freeze(secondaryAction) : null,
    chatPrompt, safetyNote,
  });

export const DENY_RECOVERY_CATALOG = Object.freeze({
  SOFTWARE_ESTOP_LATCHED: mkRecovery("SOFTWARE_ESTOP_LATCHED", "hold", "Software HOLD is latched", "All software-dispatched motion is paused until a person at the robot releases the HOLD: robot-gate hold release --dir <cell>, or Release in the Cell Console with the clear token.", { id: "release_hold", label: "Released at the robot? Check", tab: "cell" }, null, "SW HOLD is latched (0 PL/SIL). An agent cannot release it. Ask the person at the robot to check the workspace and run robot-gate hold release --dir <cell> there (or use the Cell Console with the clear token).", "Software HOLD provides 0 PL/SIL credit and never replaces a hardwired ISO 13850 E-stop."),
  HARD_RECEIPT_LATCH_DISARMED: mkRecovery("HARD_RECEIPT_LATCH_DISARMED", "arm", "Live bridge is disarmed", "The motors are locked. On a real cell a person turns them on from the phone: HearAura, Robot tab, Go live.", { id: "go_live", label: "See the next step", tab: "cell" }, null, "The motors are locked. Call get_cell_status and repeat the gate's next step with its place. Nothing here can turn the motors on.", "Software only (0 PL/SIL). It never replaces the robot's own stop."),
  HARDWARE_DRIFT: mkRecovery("HARDWARE_DRIFT", "baseline", "Arm moved since last baseline snapshot", "Live encoders differ from hardware_profile.json. Confirm the resting pose looks normal and accept it as the new L0 baseline.", { id: "rebaseline_l0", label: "Accept Current Pose as Baseline (L0)", tab: "cell" }, { id: "open_bench", label: "Inspect Servos", tab: "bench" }, "Stage 2 hardware_drift failed because the arm resting pose changed. Check that the arm is clear, then run a read-only L0 baseline refresh.", "Read-only L0 snapshot does not energize motors (0 PL/SIL)."),
  L0_OBSERVE_SHADOW_DENY: mkRecovery("L0_OBSERVE_SHADOW_DENY", "trust", "Motors locked in L0 Observe", "This level looks only and makes no moves. On a real cell a person raises it from the phone: HearAura, Robot tab, Go live.", { id: "open_trust", label: "See the next step", tab: "cell" }, null, "The cell is at L0_OBSERVE, so it makes no moves. Call get_cell_status and repeat the gate's next step with its place. In a practice cell the level can be raised in the Workbench.", "Software only (0 PL/SIL). It never replaces the robot's own stop."),
  ERR_INVALID_SIGNATURE: mkRecovery("ERR_INVALID_SIGNATURE", "charter", "ROBOT.md signature missing or invalid", "Actuation fails closed when ROBOT.md has been modified without re-signing its Ed25519 signature.", { id: "open_charter", label: "Inspect & Re-Sign Charter", tab: "charter" }, null, "ROBOT.md Ed25519 signature failed verification. Audit the diff and re-sign ROBOT.md before any motion.", "Unsigned manifests fail closed (0 PL/SIL software integrity check)."),
  WORKSPACE_BOUNDS_VIOLATION: mkRecovery("WORKSPACE_BOUNDS_VIOLATION", "bounds", "Target exits signed workspace bounds", "The planned path leaves the signed keep-in box (for elevated chassis mounts, check if z_min needs negative tabletop headroom).", { id: "replan_bounds", label: "Replan Inside Signed Bounds", tab: "cell" }, { id: "open_bounds", label: "Edit Workspace Bounds", tab: "bounds" }, "Motion plan exited signed workspace bounds. Replan inside bounds or check if z_min should be updated for the mount height.", "Widening bounds automatically re-signs ROBOT.md and demotes to L0_OBSERVE (0 PL/SIL)."),
  KEEPOUT_VIOLATION: mkRecovery("KEEPOUT_VIOLATION", "keepout", "Path enters a signed keep-out zone", "At least one link or swept segment collides with a protected keep-out box.", { id: "replan_keepout", label: "Replan Around Keep-Out", tab: "cell" }, { id: "open_bounds", label: "Inspect Keep-Outs", tab: "bounds" }, "Motion plan intersected a signed keep-out zone. Replan a clear multi-waypoint hover path around the obstacle.", "Swept-path clearance checks provide 0 PL/SIL credit; verify physical clearance."),
  JOINT_LIMIT_VIOLATION: mkRecovery("JOINT_LIMIT_VIOLATION", "joints", "Joint angle is past its end stop", "One or more target joint angles cross the calibrated mechanical stop ceiling or floor.", { id: "open_joints", label: "Adjust Joint Sliders", tab: "cell" }, null, "The target pose is past a joint end stop. Recompute a reachable pose strictly inside calibrated joint stops.", "Respect calibrated mechanical stops to avoid servo stall or overheating (0 PL/SIL)."),
  VELOCITY_LIMIT_EXCEEDED: mkRecovery("VELOCITY_LIMIT_EXCEEDED", "limits", "Speed exceeds active tier or charter cap", "Lower the requested velocity to stay within the active trust-tier and signed ROBOT.md speed cap.", { id: "replan_slower", label: "Retry at L1 speed", tab: "cell" }, null, "Requested velocity exceeded the active speed cap. Re-propose the same move at conservative L1 speed.", "Software speed caps provide 0 PL/SIL credit; they never replace the robot's own stop."),
  FORCE_LIMIT_EXCEEDED: mkRecovery("FORCE_LIMIT_EXCEEDED", "limits", "Force exceeds signed limit", "Lower the force cap to stay within ROBOT.md and ISO/TS 15066 / Annex M limits.", { id: "replan_slower", label: "Retry with Lower Force Cap", tab: "cell" }, null, "Requested force cap exceeded the signed limit. Re-propose with a conservative contact force limit.", "Software force limits provide 0 PL/SIL credit; they never replace the robot's own stop."),
  PORT_IN_USE: mkRecovery("PORT_IN_USE", "service", "Bridge port is already in use", "Another robot-gate serve instance or systemd user service is already listening on this port.", { id: "open_bench", label: "Check Bridge Service", tab: "bench" }, null, "Port 8785 is already in use. Identify the active robot-gate PID or systemd user service and restart it cleanly.", "Always keep a single bus owner per physical arm (0 PL/SIL)."),
});

export function resolveDenyRecovery(codeOrReason, context = {}) {
  const raw = Array.isArray(codeOrReason) ? codeOrReason.filter(Boolean).join(" ") : String(codeOrReason || "");
  const upper = raw.toUpperCase();
  const key =
    upper.includes("SOFTWARE_ESTOP") || upper.includes("SOFTWARE_HOLD") || upper.includes("SW HOLD") ? "SOFTWARE_ESTOP_LATCHED" :
    upper.includes("HARD_RECEIPT_LATCH") || upper.includes("DISARMED") ? "HARD_RECEIPT_LATCH_DISARMED" :
    upper.includes("HARDWARE_DRIFT") || upper.includes("ZERO/POSE DRIFT") ? "HARDWARE_DRIFT" :
    upper.includes("L0_OBSERVE") ? "L0_OBSERVE_SHADOW_DENY" :
    upper.includes("INVALID_SIGNATURE") || upper.includes("UNSIGNED") || upper.includes("TAMPER") ? "ERR_INVALID_SIGNATURE" :
    upper.includes("JOINT_LIMIT") ? "JOINT_LIMIT_VIOLATION" :
    upper.includes("KEEPOUT") ? "KEEPOUT_VIOLATION" :
    upper.includes("VELOCITY") ? "VELOCITY_LIMIT_EXCEEDED" :
    upper.includes("FORCE") ? "FORCE_LIMIT_EXCEEDED" :
    upper.includes("PORT") && upper.includes("IN USE") ? "PORT_IN_USE" :
    upper.includes("WORKSPACE") || upper.includes("BOUNDS") || upper.includes("TCP_COLLISION") || upper.includes("LINK_COLLISION") ? "WORKSPACE_BOUNDS_VIOLATION" :
    null;

  const entry = key ? DENY_RECOVERY_CATALOG[key] : null;
  if (!entry) {
    return {
      code: key || "PREFLIGHT_DENY", category: "general", title: "Motion pre-flight blocked",
      plainEnglish: raw || "Review gate stages and check the robot and its workspace before you try again.",
      primaryAction: { id: "open_cell", label: "Review Gate Stages", tab: "cell" }, secondaryAction: null,
      chatPrompt: `Motion pre-flight was denied (${raw || "unspecified"}). Diagnose the exact failing stage and name the next step.`,
      safetyNote: "Software checks provide 0 PL/SIL credit; they never replace the robot's own stop.",
    };
  }
  const planId = context?.planHash ? String(context.planHash).slice(0, 10) : null;
  const targetNote = Array.isArray(context?.targetMm) && context.targetMm.length === 3 ? ` (target [${context.targetMm.join(", ")}] mm)` : "";
  return { ...entry, chatPrompt: planId ? `Plan ${planId}${targetNote}: ${entry.chatPrompt}` : entry.chatPrompt };
}
