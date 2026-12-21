/**
 * Pure 576x288 monochrome G2 container layout builder for Graft Assist,
 * featuring dedicated Pollen Microduck thermal azimuth radar, dry-run proposal
 * preview, Practice Cell (L0), Live robot-gate monitor, and HearAura cards.
 *
 * Uses exact @evenrealities/even_hub_sdk 0.0.16 models and passes
 * validateEvenHubPageContainer() on every view mode.
 */

import {
  CreateStartUpPageContainer,
  MenuContainerProperty,
  MenuItemProperty,
  RebuildPageContainer,
  TextContainerProperty,
  validateEvenHubPageContainer,
} from "@evenrealities/even_hub_sdk";
import type { LiveGateSnapshot } from "./gate-client.ts";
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

export type HudMode =
  | "microduck"
  | "duck_moves"
  | "practice"
  | "live"
  | "hearaura"
  | "safety";

export const MENU_IDS = {
  HOLD: 1,
  MICRODUCK: 2,
  DUCK_MOVES: 3,
  PRACTICE: 4,
  LIVE: 5,
  HEARAURA: 6,
  SAFETY: 7,
} as const;

export const CONTAINER_IDS = {
  HEADER: 1,
  BODY: 2,
  FOOTER: 3,
} as const;

export interface HudState {
  mode: HudMode;
  microduckIndex: number;
  microduckUseLive: boolean;
  microduckLive: MicroduckTelemetrySnapshot;
  duckMoveIndex: number;
  lastDuckProposal: MicroduckProposalResult | null;
  practiceIndex: number;
  practiceHoldLatched: boolean;
  cardIndex: number;
  liveGate: LiveGateSnapshot;
  holdBanner: string;
  localCaptions: string[];
  glassesConnected: boolean;
  batteryLevel: number | null;
}

export interface RenderedHudText {
  header: string;
  body: string;
  footer: string;
}

export function buildG2ContextualMenu(): MenuContainerProperty {
  return new MenuContainerProperty({
    menuItems: [
      new MenuItemProperty({ itemID: MENU_IDS.HOLD, itemName: "Software HOLD (0 PL/SIL)" }),
      new MenuItemProperty({ itemID: MENU_IDS.MICRODUCK, itemName: "Microduck Thermal HUD" }),
      new MenuItemProperty({ itemID: MENU_IDS.DUCK_MOVES, itemName: "Microduck Dry-Run Moves" }),
      new MenuItemProperty({ itemID: MENU_IDS.PRACTICE, itemName: "Practice Cell (L0)" }),
      new MenuItemProperty({ itemID: MENU_IDS.LIVE, itemName: "Live robot-gate" }),
      new MenuItemProperty({ itemID: MENU_IDS.HEARAURA, itemName: "HearAura Cards" }),
      new MenuItemProperty({ itemID: MENU_IDS.SAFETY, itemName: "Safety & Boundary" }),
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

  if (state.holdBanner) {
    return {
      header: `GRAFT ASSIST | HOLD (0 PL/SIL)${bat}`,
      body: `${state.holdBanner}\nUse the red E-stop (or gamepad Select on Microduck).\nLive HOLD releases only at the robot.`,
      footer: "Tap: dismiss banner | Menu: switch | 2x tap: exit",
    };
  }

  if (state.mode === "microduck") {
    const snap = activeMicroduckSnapshot(state);
    const th = snap.thermal;
    const modeTag = snap.source === "live" ? "LIVE" : `SIM ${state.microduckIndex + 1}/${MICRODUCK_PRACTICE_SCENARIOS.length}`;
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
      footer: "Tap: next/refresh | Long press: standing HOLD | 2x tap: exit",
    };
  }

  if (state.mode === "duck_moves") {
    const len = MICRODUCK_MOVE_PRESETS.length;
    const idx = ((state.duckMoveIndex % len) + len) % len;
    const preset = MICRODUCK_MOVE_PRESETS[idx];
    const prop = state.lastDuckProposal;
    const propLine = prop
      ? `${prop.decision} [${prop.code}] id=${prop.proposalId ?? "none"}`
      : "Dry-run preview ready (zero motor actuation)";
    const twistLine = `vx=${preset.twist.vx.toFixed(2)} vy=${preset.twist.vy.toFixed(2)} yaw=${preset.twist.vyaw.toFixed(2)} t=${preset.twist.duration_s.toFixed(1)}s`;
    return {
      header: `MICRODUCK DRY-RUN [${idx + 1}/${len}]${bat}`,
      body: [
        `Preset: ${preset.label}`,
        `Clamped: ${twistLine}`,
        propLine,
        "APPROVE/EXECUTE AT PHONE OR OPERATOR TERMINAL ONLY.",
      ].join("\n"),
      footer: "Tap: next preset | Long press: standing HOLD | 2x tap: exit",
    };
  }

  if (state.mode === "practice") {
    const sc =
      PRACTICE_SCENARIOS[
        ((state.practiceIndex % PRACTICE_SCENARIOS.length) +
          PRACTICE_SCENARIOS.length) %
          PRACTICE_SCENARIOS.length
      ];
    const verdictTag = state.practiceHoldLatched
      ? "HOLD LATCHED (SIM)"
      : `${sc.verdict} (${sc.reasonCode})`;
    const header = `GRAFT ASSIST | PRACTICE L0${bat}`;
    const body = [
      `${sc.title} [${state.practiceIndex + 1}/${PRACTICE_SCENARIOS.length}]`,
      `${sc.cellName} | ${verdictTag}`,
      `Action: ${sc.action}`,
      `Clearance: ${sc.clearanceMm} mm | Peak: ${sc.jepaObservation.thermal_peak_c.toFixed(1)} C (0 px)`,
      sc.summary,
    ].join("\n");
    const footer = "Tap/Scroll: next check | Hold press: SW HOLD | 2x tap: exit";
    return { header, body, footer };
  }

  if (state.mode === "live") {
    const g = state.liveGate;
    const statusTag = !g.reachable
      ? "OFFLINE"
      : g.softwareHold
        ? "HOLD LATCHED"
        : g.pendingPhoneApproval
          ? "APPROVE ON PHONE"
          : g.trustTier;
    const thermalStr =
      g.thermalPeakC !== null
        ? `Thermal: ${g.thermalPeakC.toFixed(1)} C (${g.thermalTrustworthy ? "OK" : "UNTRUSTED"})`
        : "Thermal: none (0 px)";
    const header = `GRAFT ASSIST | LIVE ${statusTag}${bat}`;
    const body = [
      `Cell: ${g.cellName}  |  Tier: ${g.trustTier}`,
      `Stop means: ${g.stopMeans}`,
      thermalStr,
      g.activitySummary,
      g.error ? `Note: ${g.error}` : "Live approvals stay on HearAura phone Face ID.",
    ].join("\n");
    const footer = "Tap: refresh | Long press: SW HOLD (0 PL/SIL) | 2x tap: exit";
    return { header, body, footer };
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
    const header = `HEARAURA | ${card.label.toUpperCase()}${bat}`;
    const body = [
      `Card ${state.cardIndex + 1}/${HEARAURA_QUICK_CARDS.length}: ${card.label}`,
      captionBlock,
      "Zero cloud audio. Speech stays on your phone or LAN.",
    ].join("\n");
    const footer = "Tap/Scroll: next card | Menu: Graft modes | 2x tap: exit";
    return { header, body, footer };
  }

  // Safety & Boundary view
  return {
    header: `GRAFT ASSIST | 0 PL/SIL BOUNDARY${bat}`,
    body: [
      "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.",
      "Microduck: no HW E-stop. Select cuts power. HOLD keeps duck standing.",
      "Glasses never execute or arm live moves (phone Face ID / operator only).",
      "Zero raw pixels (<= 4096 B). Zero cloud ASR.",
    ].join("\n"),
    footer: "Tap: Microduck HUD | Long press: SW HOLD | 2x tap: exit",
  };
}

function buildTextContainers(text: RenderedHudText): TextContainerProperty[] {
  return [
    new TextContainerProperty({
      xPosition: 8,
      yPosition: 4,
      width: 560,
      height: 44,
      borderWidth: 0,
      borderColor: 0,
      borderRadius: 0,
      paddingLength: 2,
      containerID: CONTAINER_IDS.HEADER,
      containerName: "graft-header",
      zOrderIndex: 1,
      textColor: 4,
      isEventCapture: 0,
      content: text.header,
    }),
    new TextContainerProperty({
      xPosition: 8,
      yPosition: 52,
      width: 560,
      height: 186,
      borderWidth: 1,
      borderColor: 2,
      borderRadius: 4,
      paddingLength: 6,
      containerID: CONTAINER_IDS.BODY,
      containerName: "graft-body",
      zOrderIndex: 2,
      textColor: 4,
      isEventCapture: 1,
      content: text.body,
    }),
    new TextContainerProperty({
      xPosition: 8,
      yPosition: 244,
      width: 560,
      height: 40,
      borderWidth: 0,
      borderColor: 0,
      borderRadius: 0,
      paddingLength: 2,
      containerID: CONTAINER_IDS.FOOTER,
      containerName: "graft-footer",
      zOrderIndex: 3,
      textColor: 2,
      isEventCapture: 0,
      content: text.footer,
    }),
  ];
}

export function buildStartupPage(state: HudState): CreateStartUpPageContainer {
  const rendered = formatHudText(state);
  const page = new CreateStartUpPageContainer({
    containerTotalNum: 3,
    textObject: buildTextContainers(rendered),
    menuObject: buildG2ContextualMenu(),
  });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 startup page: ${check.code} ${check.message}`);
  }
  return page;
}

export function buildRebuildPage(state: HudState): RebuildPageContainer {
  const rendered = formatHudText(state);
  const page = new RebuildPageContainer({
    containerTotalNum: 3,
    textObject: buildTextContainers(rendered),
    menuObject: buildG2ContextualMenu(),
  });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 rebuild page: ${check.code} ${check.message}`);
  }
  return page;
}
