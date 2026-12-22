/**
 * Multi-robot Fleet Roster, ShopSwarm Mission Templates, and Watch Space
 * Autonomy Runner state (offline practice + live robot-gate integration).
 *
 * Lab page. The runner is software only (0 PL/SIL) and starts as a test run. The gate ends a run
 * when heartbeats stay away for 30 seconds. This app sends them only while the glasses are
 * connected and worn (hud-layout.ts, heartbeatAllowed).
 */

export interface FleetRobotNode {
  id: string;
  label: string;
  role: "microduck" | "arm" | "humanoid" | "quadruped" | "robot";
  scopeUri: string;
  state: "idle" | "active" | "held" | "offline" | "not known";
  trustTier: string;
  zoneLease: string;
  detail: string;
}

export interface SwarmTaskItem {
  id: string;
  title: string;
  role: string;
  scopeUri: string;
  status: string;
  priority: string;
}

export interface FleetBoardSnapshot {
  source: "live" | "practice";
  reachable: boolean;
  scopeHeldUris: string[];
  robots: FleetRobotNode[];
  tasks: SwarmTaskItem[];
  /** Null when the gate did not say. */
  hardGatesPassed: boolean | null;
  note: string;
  error?: string;
}

export interface AutonomyRunnerSnapshot {
  source: "live" | "practice";
  running: boolean;
  dryRun: boolean;
  stage: string;
  leaseValid: boolean;
  heartbeatRemainingS: number;
  cyclesCompleted: number;
  wearingPaused: boolean;
  lastEvent: string;
  error?: string;
}

export interface FleetMissionPreset {
  id: string;
  title: string;
  role: string;
  scopeUri: string;
  priority: "high" | "normal";
}

export const FLEET_MISSION_PRESETS: FleetMissionPreset[] = [
  {
    id: "rack12-cooling",
    title: "Server 12 cooling failure: Microduck thermal verify + arm swap",
    role: "microduck",
    scopeUri: "site://hall-a/aisle-a",
    priority: "high",
  },
  {
    id: "cdu-leak-sweep",
    title: "CDU manifold under-rack cold-leak thermal sweep",
    role: "microduck",
    scopeUri: "site://hall-a/aisle-a",
    priority: "high",
  },
  {
    id: "arm-cartridge-swap",
    title: "Swap failed fan cartridge in bay R12-B4 after Microduck verify",
    role: "arm",
    scopeUri: "site://hall-a/aisle-a",
    priority: "normal",
  },
  {
    id: "aisle-patrol",
    title: "Autonomous 360-JEPA + MLX90640 aisle patrol pass",
    role: "microduck",
    scopeUri: "site://hall-a/all",
    priority: "normal",
  },
];

export const AUTONOMY_STAGES = [
  "IDLE",
  "WATCHING_IDLE",
  "SCAN_WIGGLE",
  "ALIGN_HOVER",
  "COMPLIANT_DESCEND",
  "VERIFY_RESULT",
  "RATCHET_MEMORY",
] as const;

const STAGE_WORDS: Record<(typeof AUTONOMY_STAGES)[number], string> = {
  IDLE: "wait",
  WATCHING_IDLE: "watch",
  SCAN_WIGGLE: "look for the part",
  ALIGN_HOVER: "line up above it",
  COMPLIANT_DESCEND: "go down",
  VERIFY_RESULT: "check the result",
  RATCHET_MEMORY: "write it down",
};

export function createPracticeFleetBoard(): FleetBoardSnapshot {
  return {
    source: "practice",
    reachable: true,
    scopeHeldUris: [],
    robots: [
      {
        id: "microduck-01",
        label: "Microduck-01",
        role: "microduck",
        scopeUri: "site://hall-a/aisle-a",
        state: "active",
        trustTier: "L0_OBSERVE",
        zoneLease: "zone:rack-12-under",
        detail: "MLX90640 68.4 C hotspot @ R12-B4 (7.6 V)",
      },
      {
        id: "microduck-02",
        label: "Microduck-02 (Roller)",
        role: "microduck",
        scopeUri: "site://hall-a/aisle-b",
        state: "idle",
        trustTier: "L0_OBSERVE",
        zoneLease: "zone:aisle-b-transit",
        detail: "Roller-skate transit ready (7.5 V)",
      },
      {
        id: "sample-arm",
        label: "Sample arm",
        role: "arm",
        scopeUri: "site://hall-a/aisle-a",
        state: "idle",
        trustTier: "L0_OBSERVE",
        zoneLease: "zone:rack-12-front",
        detail: "Sample data. No robot is connected.",
      },
      {
        id: "g1-carrier",
        label: "G1 Carrier",
        role: "humanoid",
        scopeUri: "site://hall-a/aisle-b",
        state: "idle",
        trustTier: "L0_OBSERVE",
        zoneLease: "zone:spares-cart",
        detail: "Spares carrier staged (+0.19 m duck clearance)",
      },
    ],
    tasks: [
      {
        id: "task-r12",
        title: "Verify Rack-12 bay B4 failed fan (green LED lie)",
        role: "microduck",
        scopeUri: "site://hall-a/aisle-a",
        status: "open",
        priority: "high",
      },
      {
        id: "task-cdu",
        title: "Check CDU chilled-water leak under aisle A",
        role: "microduck",
        scopeUri: "site://hall-a/aisle-a",
        status: "open",
        priority: "normal",
      },
    ],
    hardGatesPassed: true,
    note: "Sample data: four robots that do not exist.",
  };
}

export function createInitialAutonomySnapshot(): AutonomyRunnerSnapshot {
  return {
    source: "practice",
    running: false,
    dryRun: true,
    stage: "IDLE",
    leaseValid: true,
    heartbeatRemainingS: 30,
    cyclesCompleted: 0,
    wearingPaused: false,
    lastEvent: "Not started.",
  };
}

export function stepPracticeAutonomy(
  current: AutonomyRunnerSnapshot,
  holdLatched: boolean
): AutonomyRunnerSnapshot {
  if (holdLatched) {
    return {
      ...current,
      running: false,
      stage: "HOLD_WATCHDOG",
      heartbeatRemainingS: 0,
      lastEvent: "The practice HOLD stopped it.",
    };
  }
  const idx = AUTONOMY_STAGES.indexOf(
    current.stage as (typeof AUTONOMY_STAGES)[number]
  );
  const nextIdx = idx < 0 || idx >= AUTONOMY_STAGES.length - 1 ? 1 : idx + 1;
  const nextStage = AUTONOMY_STAGES[nextIdx];
  const cyclesCompleted =
    nextStage === "RATCHET_MEMORY"
      ? current.cyclesCompleted + 1
      : current.cyclesCompleted;
  return {
    ...current,
    running: true,
    stage: nextStage,
    heartbeatRemainingS: 30,
    cyclesCompleted,
    lastEvent: `Practice step ${nextIdx} of ${AUTONOMY_STAGES.length - 1}: ${STAGE_WORDS[nextStage]}.`,
    dryRun: true,
  };
}
