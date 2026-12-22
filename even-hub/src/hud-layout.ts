/**
 * Every page of the G2 lens (576 x 288, one color), as plain text and as SDK containers.
 *
 * Cell and Details are the pages a person gets (src/lens.ts). The lab pages (Voice, Fleet, both
 * Microduck pages, Arm, HearAura cards, About) are only there while the switch on the phone page is
 * on. While a HOLD is on, being sent or failed, every page shows the Cell page instead.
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
import { cellPage, detailPages, footerOf, headerOf, type CellView } from "./lens.ts";
import { fits, oneLine, plainAscii, ROOM } from "./lens-font.ts";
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
import { parseVoiceCommand, QUICK_VOICE_PHRASES, renderAudioMeterBar } from "./voice-intent.ts";

/** "home" is the list of lab pages. */
export type LabMode =
  | "home"
  | "voice"
  | "fleet"
  | "microduck"
  | "duck_moves"
  | "arm"
  | "hearaura"
  | "safety";
export type HudMode = "cell" | "details" | LabMode;

export const HOME_ITEMS = [
  "Voice phrases",
  "Fleet",
  "Microduck heat view",
  "Microduck drive",
  "Arm checks",
  "HearAura cards",
  "Send HOLD (0 PL/SIL)",
] as const;

export const MENU_IDS = {
  HOLD: 1,
  CELL: 2,
  DETAILS: 3,
  LAB: 4,
} as const;

export const CONTAINER_IDS = {
  HEADER: 1,
  BODY: 2,
  FOOTER: 3,
  HOME_LIST: 4,
} as const;

export interface HudState {
  mode: HudMode;
  /** What the shared status rules say now. */
  cell: CellView | null;
  detailIndex: number;
  /** The switch "Lab pages" on the phone page. */
  labOn: boolean;
  homeIndex: number;
  // Voice, ring and nod
  voiceMicOpen: boolean;
  voiceSource: "glasses" | "phone";
  voiceAudioLevel: number;
  voiceSpeakerRole: string;
  voiceDirectionDeg: number | null;
  voicePhraseIndex: number;
  lastVoiceTranscript: string;
  lastVoiceSummary: string;
  imuNodEnabled: boolean;
  // Two switches a person sets on the phone page before any lab move (both off by default)
  liveDispatchArmed: boolean;
  stopMeansConfirmed: boolean;
  // Fleet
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
  // Arm and practice
  practiceIndex: number;
  lastArmProposal: ArmProposalResult | null;
  liveGate: LiveGateSnapshot;
  // HearAura
  cardIndex: number;
  localCaptions: string[];
  // Glasses
  glassesConnected: boolean;
  glassesWearing: boolean | null;
  batteryLevel: number | null;
}

/** One page of the lens as text. `items` makes the middle box a list. */
export interface RenderedPage {
  header: string;
  body: string;
  footer: string;
  items?: readonly string[];
  /** The menu offers the lab pages. */
  lab: boolean;
}

export function buildG2ContextualMenu(lab = false): MenuContainerProperty {
  const items: Array<[number, string]> = [
    [MENU_IDS.HOLD, "HOLD (0 PL/SIL)"],
    [MENU_IDS.CELL, "Cell"],
    [MENU_IDS.DETAILS, "Details"],
  ];
  if (lab) items.push([MENU_IDS.LAB, "Lab pages"]);
  return new MenuContainerProperty({
    menuItems: items.map(([itemID, itemName]) => new MenuItemProperty({ itemID, itemName })),
  });
}

export function activeMicroduckSnapshot(
  state: HudState
): MicroduckTelemetrySnapshot {
  if (state.microduckUseLive) {
    return state.microduckLive;
  }
  return at(MICRODUCK_PRACTICE_SCENARIOS, state.microduckIndex);
}

function at<T>(list: readonly T[], index: number): T {
  return list[((index % list.length) + list.length) % list.length];
}

/**
 * The page a person is on. A HOLD that is on, being sent or failed takes every lab page over, and a
 * HOLD that is being sent or failed takes Details over too: nobody can scroll or tap it away.
 */
export function shownMode(state: HudState): HudMode {
  const v = state.cell;
  if (!v || state.mode === "cell") return state.mode;
  if (v.hold === "sending" || v.status === "hold_failed") return "cell";
  return v.status === "hold" && state.mode !== "details" ? "cell" : state.mode;
}

/** At most 6 lines. When the text is too long, each line is cut to one line of the box. */
function labBody(lines: Array<string | null>): string {
  const kept = lines.filter((l): l is string => Boolean(l)).map(plainAscii);
  const whole = kept.join("\n");
  if (fits("body", whole)) return whole;
  return kept.slice(0, ROOM.body.lines).map((l) => oneLine(l, ROOM.body.px)).join("\n");
}

export function formatHudText(state: HudState): RenderedPage {
  const lab = state.labOn === true;
  const mode = shownMode(state);
  const cell = state.cell;
  if (mode === "cell" || mode === "details") {
    if (!cell) throw new Error("The Cell page needs a cell view.");
    return { ...(mode === "cell" ? cellPage(cell) : at(detailPages(cell), state.detailIndex)), lab };
  }
  const page = (title: string, lines: Array<string | null>, items?: readonly string[]): RenderedPage => ({
    header: cell ? headerOf(cell, title) : title,
    body: labBody(lines),
    footer: cell ? footerOf(cell) : "Long press: HOLD (0 PL/SIL). Emergency: robot's own stop",
    ...(items ? { items } : {}),
    lab,
  });
  const real = cell?.kind !== "practice";

  if (mode === "home") return page("Lab pages", [...HOME_ITEMS], HOME_ITEMS);

  if (mode === "voice") {
    const quick = at(QUICK_VOICE_PHRASES, state.voicePhraseIndex);
    const card = real && parseVoiceCommand(quick.phrase).kind === "arm_pose";
    return page("Voice (lab)", [
      `Loudness: ${renderAudioMeterBar(state.voiceAudioLevel)} Microphone ${state.voiceMicOpen ? "on" : "off"}`,
      "This shows loudness only. It does not hear words.",
      state.lastVoiceTranscript ? `Last phrase: ${state.lastVoiceTranscript}` : null,
      state.lastVoiceSummary ? oneLine(plainAscii(state.lastVoiceSummary), ROOM.body.px) : null,
      `Phrase ${QUICK_VOICE_PHRASES.indexOf(quick) + 1} of ${QUICK_VOICE_PHRASES.length}: "${quick.phrase}"`,
      card ? "Tap: check it. This can put a card on the phone." : "Tap: run this phrase. Scroll: next phrase.",
    ]);
  }

  if (mode === "fleet") {
    const fb = state.fleetBoard;
    const au = state.autonomy;
    const mission = at(FLEET_MISSION_PRESETS, state.fleetMissionIndex);
    return page("Fleet (lab)", [
      fb.reachable
        ? `Robots: ${fb.robots.length}. Open tasks: ${fb.tasks.length}. Held areas: ${fb.scopeHeldUris.length}.`
        : "The gate gave no fleet list.",
      `Runner: ${runnerState(au)}`,
      state.fleetUseLive && au.running && !heartbeatAllowed(state) ? "Heartbeats are paused: the glasses are not worn." : null,
      `Mission ${FLEET_MISSION_PRESETS.indexOf(mission) + 1} of ${FLEET_MISSION_PRESETS.length}: ${mission.title}`,
      au.lastEvent,
      state.fleetUseLive ? "Scroll: next mission. Start and stop on the phone." : "Tap: one practice step. Scroll: next mission.",
    ]);
  }

  if (mode === "microduck") {
    const snap = activeMicroduckSnapshot(state);
    const th = snap.thermal;
    const seen = [
      th.hotSpotDetected ? "hot spot" : "",
      th.coldLeakDetected ? "cold leak" : "",
      th.humanPresenceDetected ? "person" : "",
    ].filter(Boolean);
    if (!snap.reachable) {
      return page("Microduck heat view (lab)", ["The gate gave no Microduck status.", snap.note, "Tap: read again."]);
    }
    return page("Microduck heat view (lab)", [
      snap.scenarioLabel,
      th.trustworthy && th.maxTempC !== null
        ? `Hottest ${th.maxTempC.toFixed(1)} C${th.meanTempC !== null ? `, average ${th.meanTempC.toFixed(1)} C` : ""}`
        : "The heat sensor gives no usable picture.",
      th.trustworthy ? renderAzimuthRadarBar(th) : "Do not read this as cool.",
      th.trustworthy && th.hotspotAzDeg !== null
        ? `Bearing ${Math.round(th.hotspotAzDeg)} degrees${th.fusedHotspotDistM !== null ? `, ${th.fusedHotspotDistM.toFixed(2)} m away` : ""}. ${formatThermalHistoryTrend(snap.thermalHistoryPeakC)}`
        : null,
      seen.length > 0 ? `Seen: ${seen.join(", ")}.` : null,
      `${snap.held ? "The duck is held. " : ""}${snap.batteryV !== null ? `Battery ${snap.batteryV.toFixed(1)} V${snap.batteryBelowFloor ? ", too low" : ""}.` : "Battery not known."}`,
    ]);
  }

  if (mode === "duck_moves") {
    const preset = at(MICRODUCK_MOVE_PRESETS, state.duckMoveIndex);
    const prop = state.lastDuckProposal;
    return page("Microduck drive (lab)", [
      `Move ${MICRODUCK_MOVE_PRESETS.indexOf(preset) + 1} of ${MICRODUCK_MOVE_PRESETS.length}: ${preset.label}`,
      `${preset.twist.vx.toFixed(2)} m/s, turn ${preset.twist.vyaw.toFixed(2)} rad/s, ${preset.twist.duration_s.toFixed(1)} s`,
      prop ? prop.reason : "Not checked yet. Nothing moves on a check.",
      state.lastExecutionStatus || null,
      "Tap: check this move. Run it on the phone page.",
    ]);
  }

  if (mode === "arm") {
    const prop = state.lastArmProposal;
    if (real) {
      return page("Arm checks (lab)", [
        prop ? prop.summary : "No pose was checked yet.",
        state.lastExecutionStatus || null,
        "Check a pose on the phone page. With the motors on, a check puts a card on the phone.",
      ]);
    }
    const sc = at(PRACTICE_SCENARIOS, state.practiceIndex);
    return page("Arm checks (lab)", [
      `Sample ${PRACTICE_SCENARIOS.indexOf(sc) + 1} of ${PRACTICE_SCENARIOS.length}: ${sc.title}`,
      `Sample answer: ${sc.verdict}, ${sc.clearanceMm} mm from the limit`,
      sc.summary,
      prop ? prop.summary : null,
      "Scroll: next sample.",
    ]);
  }

  if (mode === "hearaura") {
    const card = at(HEARAURA_QUICK_CARDS, state.cardIndex);
    return page("HearAura cards (lab)", [
      `Card ${HEARAURA_QUICK_CARDS.indexOf(card) + 1} of ${HEARAURA_QUICK_CARDS.length}: ${card.label}`,
      ...(state.localCaptions.length > 0 ? state.localCaptions.slice(-2) : [card.glassesText]),
      "Tap or scroll: next card.",
    ]);
  }

  return page("About (lab)", [
    "Every check and HOLD here is software only (0 PL/SIL).",
    "HOLD stops the next move. It does not cut the arm's power.",
    "Only a person at the robot can release a HOLD.",
    "Microduck has no E-stop. Its gamepad cuts the power: hold Select.",
  ]);
}

export function runnerState(au: AutonomyRunnerSnapshot): string {
  if (au.stage === "unread") return "not known";
  return `${au.running ? "running" : "stopped"}${au.dryRun ? " (test run, nothing moves)" : ""}`;
}

/** The dead-man rule: heartbeats go out only while the glasses are connected, worn, and no HOLD is on. */
export function heartbeatAllowed(state: HudState): boolean {
  const v = state.cell;
  const held = Boolean(v) && (v?.hold === "sending" || v?.status === "hold" || v?.status === "hold_failed");
  return state.glassesConnected && state.glassesWearing === true && !held;
}

const BOXES = {
  header: { containerID: CONTAINER_IDS.HEADER, containerName: "graft-header" },
  body: { containerID: CONTAINER_IDS.BODY, containerName: "graft-body" },
  footer: { containerID: CONTAINER_IDS.FOOTER, containerName: "graft-footer" },
} as const;

/** The text boxes of a page and their text, for an update in place. */
export function textParts(p: RenderedPage): Array<{ containerID: number; containerName: string; content: string }> {
  const boxes = p.items ? (["header", "footer"] as const) : (["header", "body", "footer"] as const);
  return boxes.map((box) => ({ ...BOXES[box], content: p[box] }));
}

function buildContainers(rendered: RenderedPage): {
  containerTotalNum: number;
  textObject: TextContainerProperty[];
  listObject?: ListContainerProperty[];
} {
  const headerObj = new TextContainerProperty({
    xPosition: 8,
    yPosition: 4,
    width: 560,
    height: 40,
    borderWidth: 0,
    borderColor: 0,
    borderRadius: 0,
    paddingLength: 2,
    ...BOXES.header,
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
    ...BOXES.footer,
    zOrderIndex: 3,
    textColor: 4,
    isEventCapture: 0,
    content: rendered.footer,
  });

  if (rendered.items) {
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
        itemCount: rendered.items.length,
        itemWidth: 544,
        isItemSelectBorderEn: 1,
        itemName: [...rendered.items],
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
    ...BOXES.body,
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

export function startupPage(rendered: RenderedPage): CreateStartUpPageContainer {
  const page = new CreateStartUpPageContainer({ ...buildContainers(rendered), menuObject: buildG2ContextualMenu(rendered.lab) });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 startup page: ${check.code} ${check.message}`);
  }
  return page;
}

export function rebuildPage(rendered: RenderedPage): RebuildPageContainer {
  const page = new RebuildPageContainer({ ...buildContainers(rendered), menuObject: buildG2ContextualMenu(rendered.lab) });
  const check = validateEvenHubPageContainer(page);
  if (!check.valid) {
    throw new Error(`Invalid G2 rebuild page: ${check.code} ${check.message}`);
  }
  return page;
}

export const buildStartupPage = (state: HudState): CreateStartUpPageContainer => startupPage(formatHudText(state));
export const buildRebuildPage = (state: HudState): RebuildPageContainer => rebuildPage(formatHudText(state));
