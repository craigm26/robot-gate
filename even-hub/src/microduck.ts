/**
 * Pollen Robotics Microduck constants, offline scenarios, azimuth thermal radar,
 * and dry-run motion presets for the Graft Assist Even Hub G2 plugin.
 *
 * Numbers match `robot-gate/src/robot_gate/microduck_facts.py` (conservative
 * walking envelope until verified on a production robot):
 *   - max_vx: 0.20 m/s, max_vy: 0.10 m/s, max_vyaw: 1.0 rad/s, max_duration_s: 5.0 s
 *   - battery_floor_v: 7.0 V (holds before robotd's 6.6 V sit-down point)
 *
 * Hardware honesty (0 PL/SIL):
 *   - Software checks carry 0 PL/SIL safety credit.
 *   - Microduck has no hardware E-stop. Holding Select on the gamepad cuts torque
 *     and powers off; pulling the battery pack is the last resort.
 *   - Battery percent comes from the servo rail and sags under load.
 *   - On abort, robot-gate sends robot.stop (keeps the duck standing), never a
 *     torque-cut command that collapses a standing duck.
 */

export const MICRODUCK_LIMITS = {
  maxVxMps: 0.2,
  maxVyMps: 0.1,
  maxVyawRps: 1.0,
  maxDurationS: 5.0,
  batteryFloorV: 7.0,
  robotdSitdownV: 6.6,
  mlx90640HfovDeg: 110,
} as const;

export interface MicroduckTwist {
  vx: number;
  vy: number;
  vyaw: number;
  duration_s: number;
}

export interface MicroduckMovePreset {
  id: string;
  label: string;
  action: "move" | "stop";
  twist: MicroduckTwist;
  note: string;
}

export interface MicroduckThermalSummary {
  sensor: string;
  i2cAddr: string;
  status: string;
  trustworthy: boolean;
  stale: boolean;
  validFraction: number | null;
  unusableReason: string | null;
  maxTempC: number | null;
  minTempC: number | null;
  meanTempC: number | null;
  hotspotAzDeg: number | null;
  hotspotElDeg: number | null;
  fusedHotspotDistM: number | null;
  hotSpotDetected: boolean;
  coldLeakDetected: boolean;
  humanPresenceDetected: boolean;
}

export interface MicroduckTelemetrySnapshot {
  source: "live" | "practice";
  reachable: boolean;
  connected: boolean;
  state: string;
  held: boolean;
  trustLevel: string;
  batteryV: number | null;
  batteryBelowFloor: boolean;
  hardGatesPassed: boolean;
  hardGateViolations: string[];
  thermal: MicroduckThermalSummary;
  thermalHistoryPeakC: number[];
  scenarioLabel: string;
  note: string;
  error?: string;
}

export interface MicroduckProposalResult {
  source: "live" | "practice";
  ok: boolean;
  decision: "ALLOW" | "DENY";
  proposalId: string | null;
  code: string;
  reason: string;
  presetLabel: string;
  action: "move" | "stop";
  clamped: MicroduckTwist;
}

export function clampMicroduckTwist(input: Partial<MicroduckTwist>): MicroduckTwist {
  const finiteOrZero = (v: unknown): number =>
    typeof v === "number" && Number.isFinite(v) ? v : 0;
  const clamp = (v: number, lo: number, hi: number): number =>
    Math.max(lo, Math.min(hi, v));
  return {
    vx: Number(
      clamp(
        finiteOrZero(input.vx),
        -MICRODUCK_LIMITS.maxVxMps,
        MICRODUCK_LIMITS.maxVxMps
      ).toFixed(3)
    ),
    vy: Number(
      clamp(
        finiteOrZero(input.vy),
        -MICRODUCK_LIMITS.maxVyMps,
        MICRODUCK_LIMITS.maxVyMps
      ).toFixed(3)
    ),
    vyaw: Number(
      clamp(
        finiteOrZero(input.vyaw),
        -MICRODUCK_LIMITS.maxVyawRps,
        MICRODUCK_LIMITS.maxVyawRps
      ).toFixed(3)
    ),
    duration_s: Number(
      clamp(
        finiteOrZero(input.duration_s),
        0,
        MICRODUCK_LIMITS.maxDurationS
      ).toFixed(2)
    ),
  };
}

export const MICRODUCK_MOVE_PRESETS: MicroduckMovePreset[] = [
  {
    id: "walk-forward",
    label: "Walk forward (0.12 m/s)",
    action: "move",
    twist: { vx: 0.12, vy: 0.0, vyaw: 0.0, duration_s: 2.0 },
    note: "Standard aisle advance inside 0.20 m/s conservative limit.",
  },
  {
    id: "under-rack-crawl",
    label: "Under-rack crawl (0.08 m/s)",
    action: "move",
    twist: { vx: 0.08, vy: 0.0, vyaw: 0.0, duration_s: 2.5 },
    note: "Slow inspection pass under 25 cm server plinths.",
  },
  {
    id: "pivot-left",
    label: "Pivot left (+0.60 rad/s)",
    action: "move",
    twist: { vx: 0.0, vy: 0.0, vyaw: 0.6, duration_s: 1.5 },
    note: "Aim MLX90640 + 8x8 ToF at left rack bay.",
  },
  {
    id: "pivot-right",
    label: "Pivot right (-0.60 rad/s)",
    action: "move",
    twist: { vx: 0.0, vy: 0.0, vyaw: -0.6, duration_s: 1.5 },
    note: "Aim MLX90640 + 8x8 ToF at right rack bay.",
  },
  {
    id: "roller-transit",
    label: "Roller-skate check (0.20 m/s)",
    action: "move",
    twist: { vx: 0.2, vy: 0.0, vyaw: 0.0, duration_s: 2.5 },
    note: "Monotonically clamped to 0.20 m/s until roller limits are verified.",
  },
  {
    id: "standing-stop",
    label: "Safe standing stop (robot.stop)",
    action: "stop",
    twist: { vx: 0.0, vy: 0.0, vyaw: 0.0, duration_s: 0.0 },
    note: "Zeroed move + robot.stop keeps the duck standing (never cuts torque).",
  },
];

export const MICRODUCK_PRACTICE_SCENARIOS: MicroduckTelemetrySnapshot[] = [
  {
    source: "practice",
    reachable: true,
    connected: true,
    state: "idle",
    held: false,
    trustLevel: "L0_OBSERVE",
    batteryV: 7.6,
    batteryBelowFloor: false,
    hardGatesPassed: true,
    hardGateViolations: [],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "ok",
      trustworthy: true,
      stale: false,
      validFraction: 1.0,
      unusableReason: null,
      maxTempC: 68.4,
      minTempC: 23.1,
      meanTempC: 29.8,
      hotspotAzDeg: 18,
      hotspotElDeg: -4,
      fusedHotspotDistM: 0.62,
      hotSpotDetected: true,
      coldLeakDetected: false,
      humanPresenceDetected: false,
    },
    thermalHistoryPeakC: [29.4, 34.1, 47.8, 61.2, 68.4],
    scenarioLabel: "Rack-12 Fan Failure (Hotspot)",
    note: "MLX90640 flags 68.4 C at bay R12-B4 even when front LED shows green.",
  },
  {
    source: "practice",
    reachable: true,
    connected: true,
    state: "idle",
    held: false,
    trustLevel: "L0_OBSERVE",
    batteryV: 7.5,
    batteryBelowFloor: false,
    hardGatesPassed: true,
    hardGateViolations: [],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "ok",
      trustworthy: true,
      stale: false,
      validFraction: 1.0,
      unusableReason: null,
      maxTempC: 28.6,
      minTempC: 11.8,
      meanTempC: 22.4,
      hotspotAzDeg: -24,
      hotspotElDeg: -14,
      fusedHotspotDistM: 0.95,
      hotSpotDetected: false,
      coldLeakDetected: true,
      humanPresenceDetected: false,
    },
    thermalHistoryPeakC: [24.0, 25.1, 27.3, 28.1, 28.6],
    scenarioLabel: "Chilled-Water Cold Leak",
    note: "Floor cold band 11.8 C (<14.5 C) detected under CDU manifold.",
  },
  {
    source: "practice",
    reachable: true,
    connected: true,
    state: "held",
    held: true,
    trustLevel: "L0_OBSERVE",
    batteryV: 7.4,
    batteryBelowFloor: false,
    hardGatesPassed: false,
    hardGateViolations: ["HOLD_HAND_INTRUSION"],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "ok",
      trustworthy: true,
      stale: false,
      validFraction: 1.0,
      unusableReason: null,
      maxTempC: 36.2,
      minTempC: 22.0,
      meanTempC: 26.5,
      hotspotAzDeg: 6,
      hotspotElDeg: 10,
      fusedHotspotDistM: 0.48,
      hotSpotDetected: false,
      coldLeakDetected: false,
      humanPresenceDetected: true,
    },
    thermalHistoryPeakC: [26.2, 28.4, 33.9, 36.2],
    scenarioLabel: "360-JEPA Human Intrusion Hold",
    note: "Person in aisle at 0.48 m. Duck held standing via robot.stop (0 PL/SIL).",
  },
  {
    source: "practice",
    reachable: true,
    connected: true,
    state: "held",
    held: true,
    trustLevel: "L0_OBSERVE",
    batteryV: 6.9,
    batteryBelowFloor: true,
    hardGatesPassed: false,
    hardGateViolations: ["BATTERY_BELOW_7_0V_FLOOR"],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "ok",
      trustworthy: true,
      stale: false,
      validFraction: 1.0,
      unusableReason: null,
      maxTempC: 31.0,
      minTempC: 23.4,
      meanTempC: 26.8,
      hotspotAzDeg: 0,
      hotspotElDeg: 0,
      fusedHotspotDistM: 1.2,
      hotSpotDetected: false,
      coldLeakDetected: false,
      humanPresenceDetected: false,
    },
    thermalHistoryPeakC: [30.1, 30.6, 31.0],
    scenarioLabel: "Servo-Rail Battery Floor (6.9 V)",
    note: "Held before 6.6 V robotd sit-down. Hold duck before power off.",
  },
  {
    source: "practice",
    reachable: true,
    connected: true,
    state: "idle",
    held: false,
    trustLevel: "L0_OBSERVE",
    batteryV: 7.7,
    batteryBelowFloor: false,
    hardGatesPassed: true,
    hardGateViolations: [],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "i2c_error",
      trustworthy: false,
      stale: true,
      validFraction: 0.0,
      unusableReason: "I2C NACK on /dev/i2c-pihat 0x33",
      maxTempC: null,
      minTempC: null,
      meanTempC: null,
      hotspotAzDeg: null,
      hotspotElDeg: null,
      fusedHotspotDistM: null,
      hotSpotDetected: false,
      coldLeakDetected: false,
      humanPresenceDetected: false,
    },
    thermalHistoryPeakC: [],
    scenarioLabel: "Qwiic I2C Fault (Fail-Closed)",
    note: "Sensor marked untrustworthy. Never silently shown as cool or clear.",
  },
];

/**
 * Render a 17-slot monochrome azimuth radar bar across MLX90640's 110 deg FOV
 * (-55 deg left to +55 deg right) for the 576x288 G2 lenses. Zero pixels used.
 */
export function renderAzimuthRadarBar(thermal: MicroduckThermalSummary): string {
  if (!thermal.trustworthy || thermal.stale) {
    return "[! UNTRUSTED THERMAL - DO NOT READ AS COOL !]";
  }
  const slots = 17;
  const center = 8;
  const cells: string[] = Array.from({ length: slots }, (_, idx) =>
    idx === center ? "|" : "."
  );
  if (typeof thermal.hotspotAzDeg === "number" && Number.isFinite(thermal.hotspotAzDeg)) {
    const halfFov = MICRODUCK_LIMITS.mlx90640HfovDeg / 2;
    const norm = Math.max(-1, Math.min(1, thermal.hotspotAzDeg / halfFov));
    const pos = Math.round(((norm + 1) / 2) * (slots - 1));
    cells[pos] = thermal.hotSpotDetected
      ? "#"
      : thermal.coldLeakDetected
        ? "C"
        : thermal.humanPresenceDetected
          ? "H"
          : "*";
  }
  return `L[${cells.join("")}]R`;
}

export function formatThermalHistoryTrend(peaks: number[]): string {
  if (!peaks || peaks.length === 0) {
    return "Trend: none";
  }
  return `Trend: ${peaks
    .slice(-5)
    .map((v) => `${Math.round(v)}C`)
    .join(">")}`;
}

export function simulatePracticeProposal(
  preset: MicroduckMovePreset,
  practiceHoldLatched: boolean
): MicroduckProposalResult {
  const clamped = clampMicroduckTwist(preset.twist);
  if (practiceHoldLatched && preset.action === "move") {
    return {
      source: "practice",
      ok: false,
      decision: "DENY",
      proposalId: null,
      code: "HOLD_ACTIVE",
      reason: "Software HOLD is latched. Only stop is allowed until reset/released.",
      presetLabel: preset.label,
      action: preset.action,
      clamped,
    };
  }
  return {
    source: "practice",
    ok: true,
    decision: "ALLOW",
    proposalId: `sim-duck-${preset.id}`,
    code: preset.action === "stop" ? "MICRODUCK_STOP_READY" : "MICRODUCK_ENVELOPE_OK",
    reason: "Dry-run preview passed (0 PL/SIL). Live moves require operator approval.",
    presetLabel: preset.label,
    action: preset.action,
    clamped,
  };
}
