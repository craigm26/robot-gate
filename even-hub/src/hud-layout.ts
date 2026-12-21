/**
 * Pure 576x288 monochrome G2 container layout builder for Graft Assist.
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
  HEARAURA_QUICK_CARDS,
  PRACTICE_SCENARIOS,
} from "./practice-cell.ts";

export type HudMode = "practice" | "live" | "hearaura" | "safety";

export const MENU_IDS = {
  HOLD: 1,
  PRACTICE: 2,
  LIVE: 3,
  HEARAURA: 4,
  SAFETY: 5,
} as const;

export const CONTAINER_IDS = {
  HEADER: 1,
  BODY: 2,
  FOOTER: 3,
} as const;

export interface HudState {
  mode: HudMode;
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
      new MenuItemProperty({ itemID: MENU_IDS.PRACTICE, itemName: "Practice Cell (L0)" }),
      new MenuItemProperty({ itemID: MENU_IDS.LIVE, itemName: "Live robot-gate" }),
      new MenuItemProperty({ itemID: MENU_IDS.HEARAURA, itemName: "HearAura Cards" }),
      new MenuItemProperty({ itemID: MENU_IDS.SAFETY, itemName: "Safety & Boundary" }),
    ],
  });
}

export function formatHudText(state: HudState): RenderedHudText {
  const bat =
    typeof state.batteryLevel === "number" ? ` ${state.batteryLevel}%` : "";

  if (state.holdBanner) {
    return {
      header: `GRAFT ASSIST | HOLD (0 PL/SIL)${bat}`,
      body: `${state.holdBanner}\nUse the red E-stop for emergencies.\nLive HOLD releases only at the robot.`,
      footer: "Tap: cycle view  |  Menu: switch  |  2x tap: exit",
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
      "Glasses never arm, promote, or approve live robot moves.",
      "Live moves require HearAura phone hold + Face ID.",
      "Zero raw pixels cross JEPA boundary (<= 4096 B). Zero cloud ASR.",
    ].join("\n"),
    footer: "Tap: Practice Cell | Long press: SW HOLD | 2x tap: exit",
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
