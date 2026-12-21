/**
 * Pure 576x288 monochrome G2 container layout builder for Graft Assist v0.2.0:
 * standalone Even Realities G2 + R1 Ring + Voice + Fleet + Microduck controller.
 *
 * Home mode uses a native Even OS ListContainerProperty so the R1 Ring scrolls
 * smoothly through every subsystem on the lenses. Every page container passes
 * validateEvenHubPageContainer() from @evenrealities/even_hub_sdk 0.0.16.
 */

import {
  CreateStartUpPageContainer,
  ListContainerProperty,
  ListItemContainerProperty,
  MenuContainerProperty,
  MenuItemProperty,
  RebuildPageContainer,
  TextContainerProperty,
  validateEvenHubPageContainer,
} from "@evenrealities/even_hub_sdk";
import type {
  AutonomyRunnerSnapshot,
  FleetBoardSnapshot,
} from "./fleet-autonomy.ts";
import { FLEET_MISSION_PRESETS } from "./fleet-autonomy.ts";
import type { ArmProposalResult, LiveGateSnapshot } from "./gate-client.ts";
import {
  formatThermalHistoryTrend,
  MICRODUCK_MOVE_PRESETS,
  MICRODUCK_PRACTICE_SCENARIOS,
  renderAzimuthRadarBar,
  type MicroduckProposalResult,
  type MicroduckTelemetrySnapshot,
} from "./microduck.ts";
import {
  HEARAURA_QUICK_CARDS,
  PRACTICE_SCENARIOS,
} from "./practice-cell.ts";
import { QUICK_VOICE_PHRASES, renderAudioMeterBar } from "./voice-intent.ts";

export type HudMode =
  | "home"
  | "voice"
  | "fleet"
  | "microduck"
  | "duck_moves"
  | "arm"
  | "hearaura"
  | "safety";

export const HOME_ITEMS = [
  "Voice Command (Mic + Phrases)",
  "Fleet & Autonomous Go",
  "Microduck Thermal Radar",
  "Microduck Drive (R1 Ring)",
  "Arm & Live robot-gate",
  "HearAura Captions & Cards",
  "Software HOLD (0 PL/SIL)",
] as const;

export const MENU_IDS = {
  HOLD: 1,
  HOME: 2,
  VOICE_TOGGLE: 3,
  FLEET: 4,
  MICRODUCK: 5,
  DUCK_MOVES: 6,
  ARM: 7,
  HEARAURA: 8,
} as const;

export const CONTAINER_IDS = {
  HEADER: 1,
  BODY: 2,
  FOOTER: 3,
  HOME_LIST: 4,
} as const;

export interface HudState {
  mode: HudMode;
  homeIndex: number;
  // Voice + Ring + IMU state
  voiceMicOpen: boolean;
  voiceSource: "glasses" | "phone";
  voiceAudioLevel: number;
  voiceSpeakerRole: string;
  voiceDirectionDeg: number | null;
  voicePhraseIndex: number;
  lastVoiceTranscript: string;
  lastVoiceSummary: string;
  imuNodEnabled: boolean;
  lastInputSource: string;
  ringHoldingConfirm: boolean;
  // Standalone Live Dispatch safety gates (default OFF / L0_OBSERVE)
  liveDispatchArmed: boolean;
  stopMeansConfirmed: boolean;
  // Fleet & Watch Space Autonomy
  fleetUseLive: boolean;
  fleetBoard: FleetBoardSnapshot;
  fleetMissionIndex: number;
  autonomy: AutonomyRunnerSnapshot;
  // Microduck
  microduckIndex: number;
  microduckUseLive: boolean;
  microduckLive: MicroduckTelemetrySnapshot;
  duckMoveIndex: number;
  lastDuckProposal: MicroduckProposalResult | null;
  lastExecutionStatus: string;
  // Arm & Practice
  practiceIndex: number;
  practiceHoldLatched: boolean;
  lastArmProposal: ArmProposalResult | null;
  liveGate: LiveGateSnapshot;
  // HearAura
  cardIndex: number;
  localCaptions: string[];
  // Hold & Device
  holdBanner: string;
  glassesConnected: boolean;
  glassesWearing: boolean | null;
  batteryLevel: number | null;
}

export interface RenderedHudText {
  header: string;
  body: string;
  footer: string;
  homeItems?: readonly string[];
}

export function buildG2ContextualMenu(): MenuContainerProperty {
  return new MenuContainerProperty({
    menuItems: [
      new MenuItemProperty({ itemID: MENU_IDS.HOLD, itemName: "Software HOLD (0 PL/SIL)" }),
      new MenuItemProperty({ itemID: MENU_IDS.HOME, itemName: "Home Command Hub" }),
      new MenuItemProperty({ itemID: MENU_IDS.VOICE_TOGGLE, itemName: "Voice Mic On/Off" }),
      new MenuItemProperty({ itemID: MENU_IDS.FLEET, itemName: "Fleet & Autonomy Go" }),
      new MenuItemProperty({ itemID: MENU_IDS.MICRODUCK, itemName: "Microduck Thermal HUD" }),
      new MenuItemProperty({ itemID: MENU_IDS.DUCK_MOVES, itemName: "Microduck Ring Drive" }),
      new MenuItemProperty({ itemID: MENU_IDS.ARM, itemName: "Arm & Live Gate" }),
      new MenuItemProperty({ itemID: MENU_IDS.HEARAURA, itemName: "HearAura Cards" }),
    ],
  });
}

export function activeMicroduckSnapshot(
  state: HudState
): MicroduckTelemetrySnapshot {
  if (state.microduckUseLive) {
    return state.microduckLive;
  }
  const len = MICRODUCK_PRACTICE_SCENARIOS.length;
  return MICRODUCK_PRACTICE_SCENARIOS[
    ((state.microduckIndex % len) + len) % len
  ];
}

export function formatHudText(state: HudState): RenderedHudText {
  const bat =
    typeof state.batteryLevel === "number" ? ` ${state.batteryLevel}%` : "";
  const micTag = state.voiceMicOpen ? "MIC:ON" : "MIC:OFF";
  const autoTag = state.autonomy.running ? "AUTO:RUN" : "AUTO:OFF";
  const dispatchTag = state.liveDispatchArmed ? "ARMED" : "SIM-L0";
  const srcTag = state.lastInputSource ? ` [${state.lastInputSource}]` : "";

  if (state.holdBanner) {
    return {
      header: `GRAFT HUB | HOLD (0 PL/SIL)${bat}`,
      body: `${state.holdBanner}\nUse red E-stop (or gamepad Select on Microduck).\nLive HOLD releases only at the robot.`,
      footer: "Tap: dismiss | Menu: Home | 2x tap: exit",
    };
  }

  if (state.mode === "home") {
    const duck = activeMicroduckSnapshot(state);
    const railStr = duck.batteryV !== null ? `${duck.batteryV.toFixed(1)}V` : "--";
    return {
      header: `GRAFT HUB | ${dispatchTag} | ${autoTag} | ${micTag} | ${railStr}${bat}`,
      body: HOME_ITEMS.map((item, idx) =>
        `${idx === state.homeIndex ? ">" : " "} ${idx + 1}. ${item}`
      ).join("\n"),
      footer: `R1 Ring: scroll/click${srcTag} | Left hold: SW HOLD | 2x tap: exit`,
      homeItems: HOME_ITEMS,
    };
  }

  if (state.mode === "voice") {
    const len = QUICK_VOICE_PHRASES.length;
    const pIdx = ((state.voicePhraseIndex % len) + len) % len;
    const quick = QUICK_VOICE_PHRASES[pIdx];
    const dirStr =
      state.voiceDirectionDeg !== null ? ` dir=${state.voiceDirectionDeg}` : "";
    return {
      header: `VOICE | ${state.voiceMicOpen ? "LISTENING" : "READY"} (${state.voiceSource.toUpperCase()})${bat}`,
      body: [
        `Meter: ${renderAudioMeterBar(state.voiceAudioLevel)} role=${state.voiceSpeakerRole}${dirStr}`,
        `Heard: ${state.lastVoiceTranscript || "(tap or speak a command)"}`,
        `Action: ${state.lastVoiceSummary || "Priority-0 STOP overrides every phrase."}`,
        `Ring quick [${pIdx + 1}/${len}]: "${quick.phrase}"`,
      ].join("\n"),
      footer: "Ring scroll: phrase | Click: run | Long press: SW HOLD | 2x: Home",
    };
  }

  if (state.mode === "fleet") {
    const fb = state.fleetBoard;
    const au = state.autonomy;
    const mLen = FLEET_MISSION_PRESETS.length;
    const mIdx = ((state.fleetMissionIndex % mLen) + mLen) % mLen;
    const mission = FLEET_MISSION_PRESETS[mIdx];
    const wearTag =
      state.glassesWearing === false
        ? "OFF-HEAD(PAUSED)"
        : state.glassesWearing === true
          ? "WORN"
          : "PREVIEW";
    const holdCount = fb.scopeHeldUris.length;
    return {
      header: `FLEET & AUTONOMY | ${au.stage} | HB ${au.heartbeatRemainingS}s | ${wearTag}${bat}`,
      body: [
        `Robots: ${fb.robots.length} | Open tasks: ${fb.tasks.length} | Scoped HOLDs: ${holdCount}`,
        `Runner: ${au.running ? "RUNNING" : "STOPPED"} (${au.dryRun ? "SIM dry_run" : "LIVE"}) cycles=${au.cyclesCompleted}`,
        `Mission [${mIdx + 1}/${mLen}]: ${mission.title.slice(0, 48)}`,
        au.lastEvent,
      ].join("\n"),
      footer: "Ring scroll: mission | Click: step/dispatch | Hold: SW HOLD | 2x: Home",
    };
  }

  if (state.mode === "microduck") {
    const snap = activeMicroduckSnapshot(state);
    const th = snap.thermal;
    const modeTag =
      snap.source === "live"
        ? "LIVE"
        : `SIM ${state.microduckIndex + 1}/${MICRODUCK_PRACTICE_SCENARIOS.length}`;
    const battStr =
      snap.batteryV !== null
        ? `${snap.batteryV.toFixed(1)}V${snap.batteryBelowFloor ? " LOW" : ""}`
        : "n/a";
    const tempStr =
      th.trustworthy && th.maxTempC !== null
        ? `Peak ${th.maxTempC.toFixed(1)}C | Mean ${th.meanTempC !== null ? th.meanTempC.toFixed(1) : "?"}C`
        : `Status: ${th.status.toUpperCase()} (UNTRUSTED)`;
    const locStr =
      th.trustworthy && th.hotspotAzDeg !== null
        ? `AZ ${th.hotspotAzDeg >= 0 ? "+" : ""}${Math.round(th.hotspotAzDeg)}deg | ToF ${th.fusedHotspotDistM !== null ? `${th.fusedHotspotDistM.toFixed(2)}m` : "n/a"}`
        : th.unusableReason ?? "No trusted bearing";
    const alertFlags = [
      th.hotSpotDetected ? "HOTSPOT" : "",
      th.coldLeakDetected ? "COLD_LEAK" : "",
      th.humanPresenceDetected ? "HUMAN" : "",
      snap.held || state.practiceHoldLatched ? "HELD(standing)" : "",
      snap.hardGateViolations.length > 0 ? snap.hardGateViolations[0] : "",
    ]
      .filter(Boolean)
      .join(" | ");

    return {
      header: `MICRODUCK | ${modeTag} | Rail ${battStr}${bat}`,
      body: [
        `${snap.scenarioLabel} | ${tempStr}`,
        `${renderAzimuthRadarBar(th)}  ${locStr}`,
        `${formatThermalHistoryTrend(snap.thermalHistoryPeakC)} | 0 px`,
        alertFlags ? `ALERT: ${alertFlags}` : snap.note,
      ].join("\n"),
      footer: "Ring: next/refresh | Long press: standing HOLD | 2x: Home",
    };
  }

  if (state.mode === "duck_moves") {
    const len = MICRODUCK_MOVE_PRESETS.length;
    const idx = ((state.duckMoveIndex % len) + len) % len;
    const preset = MICRODUCK_MOVE_PRESETS[idx];
    const prop = state.lastDuckProposal;
    const twistLine = `vx=${preset.twist.vx.toFixed(2)} vy=${preset.twist.vy.toFixed(2)} yaw=${preset.twist.vyaw.toFixed(2)} t=${preset.twist.duration_s.toFixed(1)}s`;
    const confirmHint = state.ringHoldingConfirm
      ? "HOLDING RING >=1.0s TO CONFIRM..."
      : prop && prop.decision === "ALLOW" && state.liveDispatchArmed
        ? `ARMED: Hold Ring >=1s${state.imuNodEnabled ? " or NOD" : ""} to execute`
        : prop
          ? `${prop.decision} [${prop.code}] id=${prop.proposalId ?? "none"}`
          : "Click Ring to dry-run propose (zero actuation)";
    return {
      header: `DUCK DRIVE [${idx + 1}/${len}] | ${dispatchTag}${bat}`,
      body: [
        `Preset: ${preset.label}`,
        `Clamped: ${twistLine}`,
        confirmHint,
        state.lastExecutionStatus || "Standing stop uses robot.stop (never cuts torque).",
      ].join("\n"),
      footer: "Ring scroll: preset | Click: propose | Hold >=1s: go | 2x: Home",
    };
  }

  if (state.mode === "arm") {
    const g = state.liveGate;
    const sc =
      PRACTICE_SCENARIOS[
        ((state.practiceIndex % PRACTICE_SCENARIOS.length) +
          PRACTICE_SCENARIOS.length) %
          PRACTICE_SCENARIOS.length
      ];
    const armLine = state.lastArmProposal
      ? `Arm dry-run: ${state.lastArmProposal.decision} (${state.lastArmProposal.pose})`
      : `${sc.title}: ${sc.verdict} (${sc.clearanceMm} mm)`;
    return {
      header: `ARM & GATE | ${g.reachable ? g.trustTier : "PRACTICE L0"}${bat}`,
      body: [
        `Cell: ${g.reachable ? g.cellName : sc.cellName} | Stop: ${g.reachable ? g.stopMeans : "ISO 13850"}`,
        armLine,
        g.reachable ? g.activitySummary : sc.summary,
        state.lastExecutionStatus || "Two-step: dry-run then >=1s Ring hold (when armed).",
      ].join("\n"),
      footer: "Ring: next pose | Click: dry-run | Hold: SW HOLD | 2x: Home",
    };
  }

  if (state.mode === "hearaura") {
    const card =
      HEARAURA_QUICK_CARDS[
        ((state.cardIndex % HEARAURA_QUICK_CARDS.length) +
          HEARAURA_QUICK_CARDS.length) %
          HEARAURA_QUICK_CARDS.length
      ];
    const captionBlock =
      state.localCaptions.length > 0
        ? `LAN captions:\n${state.localCaptions.slice(-2).join("\n")}`
        : card.glassesText;
    return {
      header: `HEARAURA | ${card.label.toUpperCase()}${bat}`,
      body: [
        `Card ${state.cardIndex + 1}/${HEARAURA_QUICK_CARDS.length}: ${card.label}`,
        captionBlock,
        "Zero cloud audio. Speech stays on your phone or LAN.",
      ].join("\n"),
      footer: "Ring: next card | Menu: modes | 2x tap: Home",
    };
  }

  // Safety & Boundary view
  return {
    header: `GRAFT HUB | 0 PL/SIL BOUNDARY${bat}`,
    body: [
      "Software HOLD (0 PL/SIL). Use red E-stop for emergencies.",
      "Microduck: no HW E-stop. Select cuts power. HOLD keeps duck standing.",
      "Autonomy heartbeat pauses automatically when glasses are taken off.",
      "HOLD release stays at robot terminal. Zero cloud audio / 0 raw px.",
    ].join("\n"),
    footer: "Tap: Home Hub | Long press: SW HOLD | 2x tap: Home",
  };
}

function buildContainersForState(state: HudState): {
  containerTotalNum: number;
  textObject: TextContainerProperty[];
  listObject?: ListContainerProperty[];
} {
  const rendered = formatHudText(state);
  const headerObj = new TextContainerProperty({
    xPosition: 8,
    yPosition: 4,
    width: 560,
    height: 40,
    borderWidth: 0,
    borderColor: 0,
    borderRadius: 0,
    paddingLength: 2,
    containerID: CONTAINER_IDS.HEADER,
    containerName: "graft-header",
    zOrderIndex: 1,
    textColor: 4,
    isEventCapture: 0,
    content: rendered.header,
  });
  const footerObj = new TextContainerProperty({
    xPosition: 8,
    yPosition: 246,
    width: 560,
    height: 38,
    borderWidth: 0,
    borderColor: 0,
    borderRadius: 0,
    paddingLength: 2,
    containerID: CONTAINER_IDS.FOOTER,
    containerName: "graft-footer",
    zOrderIndex: 3,
    textColor: 2,
    isEventCapture: 0,
    content: rendered.footer,
  });

  if (state.mode === "home") {
    const listObj = new ListContainerProperty({
      xPosition: 8,
      yPosition: 48,
      width: 560,
      height: 194,
      borderWidth: 1,
      borderColor: 2,
      borderRadius: 4,
      paddingLength: 4,
      containerID: CONTAINER_IDS.HOME_LIST,
      containerName: "graft-home-list",
      zOrderIndex: 2,
      isEventCapture: 1,
      itemContainer: new ListItemContainerProperty({
        itemCount: HOME_ITEMS.length,
        itemWidth: 544,
        isItemSelectBorderEn: 1,
        itemName: [...HOME_ITEMS],
      }),
    });
    return {
      containerTotalNum: 3,
      textObject: [headerObj, footerObj],
      listObject: [listObj],
    };
  }

  const bodyObj = new TextContainerProperty({
    xPosition: 8,
    yPosition: 48,
    width: 560,
    height: 194,
    borderWidth: 1,
    borderColor: 2,
    borderRadius: 4,
    paddingLength: 6,
    containerID: CONTAINER_IDS.BODY,
    containerName: "graft-body",
    zOrderIndex: 2,
    textColor: 4,
    isEventCapture: 1,
    content: rendered.body,
  });
  return {
    containerTotalNum: 3,
    textObject: [headerObj, bodyObj, footerObj],
  };
}

export function buildStartupPage(state: HudState): CreateStartUpPageContainer {
  const layout = buildContainersForState(state);
  const page = new CreateStartUpPageContainer({
    containerTotalNum: layout.containerTotalNum,
    textObject: layout.textObject,
    listObject: layout.listObject,
    menuObject: buildG2ContextualMenu(),
  });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 startup page: ${check.code} ${check.message}`);
  }
  return page;
}

export function buildRebuildPage(state: HudState): RebuildPageContainer {
  const layout = buildContainersForState(state);
  const page = new RebuildPageContainer({
    containerTotalNum: layout.containerTotalNum,
    textObject: layout.textObject,
    listObject: layout.listObject,
    menuObject: buildG2ContextualMenu(),
  });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 rebuild page: ${check.code} ${check.message}`);
  }
  return page;
}
