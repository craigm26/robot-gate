/**
 * Multi-robot Fleet Roster, ShopSwarm Mission Templates, and Watch Space
 * Autonomy Runner state (offline practice + live robot-gate integration).
 *
 * Software autonomy runner carries 0 PL/SIL credit, defaults to dry_run=true,
 * and enforces a 30-second deadman heartbeat. On Even G2 glasses, heartbeats
 * pause immediately if the glasses report isWearing=false or disconnect.
 */

export interface FleetRobotNode {
  id: string;
  label: string;
  role: "microduck" | "arm" | "humanoid" | "quadruped";
  scopeUri: string;
  state: "idle" | "active" | "held" | "offline";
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
  hardGatesPassed: boolean;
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
        id: "bob-so101",
        label: "SO-ARM101 (Bob)",
        role: "arm",
        scopeUri: "site://hall-a/aisle-a",
        state: "idle",
        trustTier: "L0_OBSERVE",
        zoneLease: "zone:rack-12-front",
        detail: "Envelope 0.2 ready; ISO 13850 E-stop declared",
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
    note: "Practice 4-robot fleet (L0_OBSERVE). Connect robot-gate for live ShopSwarm.",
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
    lastEvent: "Stopped (default dry_run=true, 0 PL/SIL).",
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
      lastEvent: "HOLD_WATCHDOG: Software HOLD latched (0 PL/SIL).",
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
    lastEvent: `Step -> ${nextStage} (${current.dryRun ? "SIM dry_run" : "LIVE armed"}, 0 PL/SIL)`,
  };
}
