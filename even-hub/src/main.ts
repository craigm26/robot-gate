import {
  AudioInputSource,
  DeviceConnectType,
  EventSourceType,
  ImuReportPace,
  OsEventTypeList,
  StartUpPageCreateResult,
  waitForEvenAppBridge,
  type EvenAppBridge,
  type EvenHubEvent,
} from "@evenrealities/even_hub_sdk";
import {
  createInitialAutonomySnapshot,
  createPracticeFleetBoard,
  FLEET_MISSION_PRESETS,
  stepPracticeAutonomy,
} from "./fleet-autonomy.ts";
import {
  controlAutonomyRunner,
  dispatchSwarmMission,
  executeArmPlan,
  executeMicroduckProposal,
  pollAutonomyRunner,
  pollFleetBoard,
  pollLocalCaptionFeed,
  pollLocalRobotGate,
  pollMicroduckTelemetry,
  proposeArmPose,
  proposeMicroduckMove,
  sendNaturalLanguageCommand,
  sendScopedFleetHold,
  sendSoftwareHoldToGate,
  type LiveGateSnapshot,
} from "./gate-client.ts";
import {
  activeMicroduckSnapshot,
  buildRebuildPage,
  buildStartupPage,
  formatHudText,
  HOME_ITEMS,
  MENU_IDS,
  type HudMode,
  type HudState,
} from "./hud-layout.ts";
import {
  formatThermalHistoryTrend,
  MICRODUCK_MOVE_PRESETS,
  MICRODUCK_PRACTICE_SCENARIOS,
  renderAzimuthRadarBar,
  simulatePracticeProposal,
  type MicroduckTelemetrySnapshot,
} from "./microduck.ts";
import {
  HEARAURA_QUICK_CARDS,
  PRACTICE_SCENARIOS,
} from "./practice-cell.ts";
import {
  MIN_HOLD_CONFIRM_MS,
  normalizeLocalEndpointUrl,
  SOFTWARE_HOLD_LABEL,
} from "./safety.ts";
import {
  computePcmRmsLevel,
  ImuNodDetector,
  parseVoiceCommand,
  QUICK_VOICE_PHRASES,
  renderAudioMeterBar,
} from "./voice-intent.ts";

const STORAGE_GATE_URL = "graft_assist_gate_url";
const STORAGE_GATE_TOKEN = "graft_assist_gate_token";
const STORAGE_CAPTION_URL = "graft_assist_caption_url";
const STORAGE_MODE = "graft_assist_mode";

function createInitialLiveGate(): LiveGateSnapshot {
  return {
    reachable: false,
    baseUrl: "",
    checkedAtIso: new Date().toISOString(),
    cellName: "Not configured",
    trustTier: "L0_OBSERVE",
    softwareHold: false,
    stopMeans: "Not checked",
    activitySummary: "Enter your local robot-gate URL on the Arm/Gate tab.",
    pendingPhoneApproval: false,
    thermalPeakC: null,
    thermalTrustworthy: null,
  };
}

function createInitialLiveMicroduck(): MicroduckTelemetrySnapshot {
  return {
    source: "live",
    reachable: false,
    connected: false,
    state: "disconnected",
    held: false,
    trustLevel: "L0_OBSERVE",
    batteryV: null,
    batteryBelowFloor: false,
    hardGatesPassed: false,
    hardGateViolations: [],
    thermal: {
      sensor: "mlx90640_qwiic_110deg",
      i2cAddr: "0x33",
      status: "unavailable",
      trustworthy: false,
      stale: true,
      validFraction: 0,
      unusableReason: "No local robot-gate URL configured",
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
    scenarioLabel: "Live Microduck (Unconfigured)",
    note: "Configure local robot-gate URL on Arm/Gate tab, or stay in Practice mode.",
  };
}

const state: HudState = {
  mode: "home",
  homeIndex: 0,
  voiceMicOpen: false,
  voiceSource: "glasses",
  voiceAudioLevel: 0,
  voiceSpeakerRole: "unknown",
  voiceDirectionDeg: null,
  voicePhraseIndex: 0,
  lastVoiceTranscript: "",
  lastVoiceSummary: "",
  imuNodEnabled: false,
  lastInputSource: "",
  ringHoldingConfirm: false,
  liveDispatchArmed: false,
  stopMeansConfirmed: false,
  fleetUseLive: false,
  fleetBoard: createPracticeFleetBoard(),
  fleetMissionIndex: 0,
  autonomy: createInitialAutonomySnapshot(),
  microduckIndex: 0,
  microduckUseLive: false,
  microduckLive: createInitialLiveMicroduck(),
  duckMoveIndex: 0,
  lastDuckProposal: null,
  lastExecutionStatus: "",
  practiceIndex: 0,
  practiceHoldLatched: false,
  lastArmProposal: null,
  liveGate: createInitialLiveGate(),
  cardIndex: 0,
  localCaptions: [],
  holdBanner: "",
  glassesConnected: false,
  glassesWearing: null,
  batteryLevel: null,
};

let bridge: EvenAppBridge | null = null;
let bridgeHostActive = false;
let startupPageCreated = false;
let gateUrl = "";
let gateToken = "";
let captionUrl = "";
let pollTimer: number | null = null;
let heartbeatTimer: number | null = null;
let renderQueued = false;
let ringPressStartMs: number | null = null;
let proposalCreatedAtMs = 0;
let lastAudioRenderMs = 0;
const nodDetector = new ImuNodDetector();

function hasFlutterBridge(): boolean {
  const w = window as unknown as {
    flutter_inappwebview?: { callHandler?: unknown };
  };
  return Boolean(
    w.flutter_inappwebview &&
      typeof w.flutter_inappwebview.callHandler === "function"
  );
}

async function readStored(key: string): Promise<string> {
  if (bridge && bridgeHostActive) {
    try {
      const val = await bridge.getLocalStorage(key);
      if (typeof val === "string" && val.length > 0) {
        return val;
      }
    } catch {
      // Fallback to browser localStorage.
    }
  }
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

async function writeStored(key: string, value: string): Promise<void> {
  try {
    if (value) {
      window.localStorage.setItem(key, value);
    } else {
      window.localStorage.removeItem(key);
    }
  } catch {
    // Ignore restricted storage contexts.
  }
  if (bridge && bridgeHostActive) {
    try {
      await bridge.setLocalStorage(key, value);
    } catch {
      // Ignore outside Even App.
    }
  }
}

function el<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) {
    throw new Error(`Missing DOM element #${id}`);
  }
  return found as T;
}

function setBridgePill(label: string): void {
  el<HTMLSpanElement>("bridge-pill").textContent = label;
}

function setHoldStatus(message: string): void {
  el<HTMLParagraphElement>("hold-status").textContent = message;
}

function formatEventSource(src?: EventSourceType): string {
  if (src === EventSourceType.TOUCH_EVENT_FROM_RING) return "RING";
  if (src === EventSourceType.TOUCH_EVENT_FROM_GLASSES_R) return "G2-R";
  if (src === EventSourceType.TOUCH_EVENT_FROM_GLASSES_L) return "G2-L";
  return "";
}

async function pushHudToGlasses(): Promise<void> {
  if (!bridge || !bridgeHostActive) {
    return;
  }
  try {
    if (!startupPageCreated) {
      const res = await bridge.createStartUpPageContainer(buildStartupPage(state));
      startupPageCreated = res === StartUpPageCreateResult.success;
    } else {
      await bridge.rebuildPageContainer(buildRebuildPage(state));
    }
  } catch {
    // Host bridge unavailable or glasses disconnected; phone mirror stays live.
  }
}

function renderPhoneUi(): void {
  const rendered = formatHudText(state);
  el<HTMLDivElement>("lens-header").textContent = rendered.header;
  el<HTMLPreElement>("lens-body").textContent = rendered.body;
  el<HTMLDivElement>("lens-footer").textContent = rendered.footer;

  const wearLabel =
    state.glassesWearing === false
      ? "Off-Head"
      : state.glassesWearing === true
        ? "Worn"
        : "";
  const deviceMeta = state.glassesConnected
    ? `G2 ${wearLabel}${state.batteryLevel !== null ? ` ${state.batteryLevel}%` : ""}`.trim()
    : `${state.mode.toUpperCase()} (${state.liveDispatchArmed ? "ARMED" : "SIM-L0"})`;
  el<HTMLSpanElement>("device-meta").textContent = deviceMeta;

  // Tabs & Panels
  document
    .querySelectorAll<HTMLButtonElement>(".tab[data-mode]")
    .forEach((tab) => {
      const active = tab.dataset.mode === state.mode;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });

  const allModes: HudMode[] = [
    "home",
    "voice",
    "fleet",
    "microduck",
    "duck_moves",
    "arm",
    "hearaura",
    "safety",
  ];
  for (const m of allModes) {
    el<HTMLElement>(`panel-${m}`).classList.toggle("hidden", m !== state.mode);
  }

  // Home list
  const homeList = el<HTMLDivElement>("home-list");
  homeList.replaceChildren();
  HOME_ITEMS.forEach((label, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.homeIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = `${idx + 1}. ${label}`;
    btn.append(title);
    btn.addEventListener("click", () => {
      state.homeIndex = idx;
      activateHomeIndex(idx);
    });
    homeList.append(btn);
  });

  el<HTMLButtonElement>("btn-toggle-nod").textContent = state.imuNodEnabled
    ? "Head-Nod Confirm: ON (IMU P200)"
    : "Head-Nod Confirm: OFF";

  // Voice panel
  el<HTMLButtonElement>("btn-voice-g2").textContent =
    state.voiceMicOpen && state.voiceSource === "glasses"
      ? "Stop G2 Mic"
      : "Start G2 Mic";
  el<HTMLButtonElement>("btn-voice-phone").textContent =
    state.voiceMicOpen && state.voiceSource === "phone"
      ? "Stop Phone Mic"
      : "Start Phone Mic";
  el<HTMLDivElement>("voice-details").textContent = [
    `Mic state:    ${state.voiceMicOpen ? `ACTIVE (${state.voiceSource})` : "idle"}`,
    `PCM meter:    ${renderAudioMeterBar(state.voiceAudioLevel)}  role=${state.voiceSpeakerRole}  dir=${state.voiceDirectionDeg ?? "n/a"}`,
    `Last heard:   ${state.lastVoiceTranscript || "(none yet)"}`,
    `Last action:  ${state.lastVoiceSummary || "Priority-0 STOP/HOLD always overrides."}`,
  ].join("\n");

  const voiceList = el<HTMLDivElement>("voice-phrase-list");
  voiceList.replaceChildren();
  QUICK_VOICE_PHRASES.forEach((item, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.voicePhraseIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = item.label;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = `"${item.phrase}"`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.voicePhraseIndex = idx;
      void executeVoiceUtterance(item.phrase, "quick_phrase");
    });
    voiceList.append(btn);
  });

  // Fleet & Autonomy panel
  el<HTMLButtonElement>("btn-fleet-source").textContent = state.fleetUseLive
    ? "Source: Live ShopSwarm (Switch to Practice)"
    : "Source: Practice Fleet (Switch to Live)";
  const fb = state.fleetBoard;
  const au = state.autonomy;
  const robotLines = fb.robots.map(
    (r) => `  - ${r.label} [${r.role}] ${r.state.toUpperCase()} (${r.zoneLease}): ${r.detail}`
  );
  const taskLines = fb.tasks
    .slice(0, 4)
    .map((t) => `  - [${t.status}/${t.priority}] ${t.title}`);
  el<HTMLDivElement>("fleet-details").textContent = [
    `Autonomy:   ${au.running ? "RUNNING" : "STOPPED"} | stage=${au.stage} | dry_run=${au.dryRun} | cycles=${au.cyclesCompleted}`,
    `Deadman HB: ${au.heartbeatRemainingS}s remaining | wearingPaused=${au.wearingPaused} | lease=${au.leaseValid ? "valid" : "unverified"}`,
    `Scoped HOLD:${fb.scopeHeldUris.length > 0 ? fb.scopeHeldUris.join(", ") : "none"} | hardGates=${fb.hardGatesPassed ? "PASS" : "BLOCKED"}`,
    `Robots (${fb.robots.length}):`,
    ...(robotLines.length > 0 ? robotLines : ["  (none reported)"]),
    `Open Tasks (${fb.tasks.length}):`,
    ...(taskLines.length > 0 ? taskLines : ["  (none queued)"]),
    `Last event: ${au.lastEvent}`,
  ].join("\n");

  const missionList = el<HTMLDivElement>("fleet-missions");
  missionList.replaceChildren();
  FLEET_MISSION_PRESETS.forEach((m, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.fleetMissionIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = m.title;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = `role=${m.role} | scope=${m.scopeUri} | priority=${m.priority}`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.fleetMissionIndex = idx;
      scheduleRender();
    });
    missionList.append(btn);
  });

  // Microduck panel
  const duckSnap = activeMicroduckSnapshot(state);
  const th = duckSnap.thermal;
  el<HTMLButtonElement>("btn-duck-source").textContent = state.microduckUseLive
    ? "Source: Live Microduck (Switch to Practice)"
    : "Source: Practice Microduck (Switch to Live)";
  el<HTMLDivElement>("microduck-details").textContent = [
    `Scenario:   ${duckSnap.scenarioLabel} (${duckSnap.source})`,
    `Bridge:     ${duckSnap.connected ? "connected" : "disconnected"} | state=${duckSnap.state} | tier=${duckSnap.trustLevel}`,
    `SW HOLD:    ${duckSnap.held || state.practiceHoldLatched ? "LATCHED (standing robot.stop)" : "clear"}`,
    `Servo Rail: ${duckSnap.batteryV !== null ? `${duckSnap.batteryV.toFixed(1)} V (7.0 V floor, sags under load)` : "n/a"}`,
    `Thermal:    ${th.sensor} (${th.i2cAddr}) status=${th.status} trustworthy=${th.trustworthy}`,
    `Temps:      peak=${th.maxTempC !== null ? `${th.maxTempC.toFixed(1)} C` : "n/a"} mean=${th.meanTempC !== null ? `${th.meanTempC.toFixed(1)} C` : "n/a"} min=${th.minTempC !== null ? `${th.minTempC.toFixed(1)} C` : "n/a"}`,
    `Radar:      ${renderAzimuthRadarBar(th)}`,
    `Bearing:    az=${th.hotspotAzDeg !== null ? `${th.hotspotAzDeg} deg` : "n/a"} el=${th.hotspotElDeg !== null ? `${th.hotspotElDeg} deg` : "n/a"} ToF=${th.fusedHotspotDistM !== null ? `${th.fusedHotspotDistM.toFixed(2)} m` : "n/a"}`,
    `Flags:      hotspot=${th.hotSpotDetected} cold_leak=${th.coldLeakDetected} human=${th.humanPresenceDetected}`,
    `${formatThermalHistoryTrend(duckSnap.thermalHistoryPeakC)} | hard_gates=${duckSnap.hardGatesPassed ? "PASS" : duckSnap.hardGateViolations.join(",")}`,
    `Note:       ${duckSnap.note}`,
  ].join("\n");

  const duckList = el<HTMLDivElement>("microduck-scenario-list");
  duckList.replaceChildren();
  MICRODUCK_PRACTICE_SCENARIOS.forEach((sc, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${!state.microduckUseLive && idx === state.microduckIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = sc.scenarioLabel;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = `${renderAzimuthRadarBar(sc.thermal)} | ${sc.note}`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.mode = "microduck";
      state.microduckUseLive = false;
      state.microduckIndex = idx;
      state.holdBanner = "";
      scheduleRender();
    });
    duckList.append(btn);
  });

  // Duck Drive panel
  const duckMovesList = el<HTMLDivElement>("duck-moves-list");
  duckMovesList.replaceChildren();
  MICRODUCK_MOVE_PRESETS.forEach((preset, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.duckMoveIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = preset.label;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = `vx=${preset.twist.vx} vy=${preset.twist.vy} yaw=${preset.twist.vyaw} t=${preset.twist.duration_s}s | ${preset.note}`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.mode = "duck_moves";
      state.duckMoveIndex = idx;
      state.holdBanner = "";
      scheduleRender();
    });
    duckMovesList.append(btn);
  });

  const prop = state.lastDuckProposal;
  el<HTMLDivElement>("duck-proposal-box").textContent = (
    prop
      ? [
          `Mode:        ${prop.source} | Live Dispatch: ${state.liveDispatchArmed ? "ARMED" : "OFF (dry-run only)"}`,
          `Preset:      ${prop.presetLabel}`,
          `Decision:    ${prop.decision} (${prop.code})`,
          `Proposal ID: ${prop.proposalId ?? "none"}`,
          `Clamped:     vx=${prop.clamped.vx} vy=${prop.clamped.vy} vyaw=${prop.clamped.vyaw} t=${prop.clamped.duration_s}s`,
          `Reason:      ${prop.reason}`,
          `Execution:   ${state.lastExecutionStatus || "Hold R1 Ring >= 1.0 s (or Nod) to confirm when Armed."}`,
        ]
      : [
          "1. Select a Microduck preset (or scroll with R1 Ring) and Dry-Run Propose.",
          "2. To dispatch live, enable Live Dispatch + Stop Means on Arm/Gate tab, then hold R1 Ring >= 1.0 s.",
        ]
  ).join("\n");

  // Arm & Gate panel
  const g = state.liveGate;
  el<HTMLDivElement>("live-details").textContent = [
    `Bridge URL:    ${g.baseUrl || "(not set)"}`,
    `Reachable:     ${g.reachable ? "yes" : "no"} | Token: ${gateToken ? "set (local only)" : "none"}`,
    `Cell / Tier:   ${g.cellName} | ${g.trustTier}`,
    `SW HOLD:       ${g.softwareHold ? "LATCHED (release at robot)" : "clear"}`,
    `Stop means:    ${g.stopMeans} | Confirmed: ${state.stopMeansConfirmed ? "yes" : "no"}`,
    `Live Dispatch: ${state.liveDispatchArmed ? "ARMED (0 PL/SIL)" : "OFF (L0_OBSERVE dry-run)"}`,
    `Arm proposal:  ${state.lastArmProposal ? `${state.lastArmProposal.decision} ${state.lastArmProposal.pose} (${state.lastArmProposal.planHash ?? "none"})` : "none"}`,
    `Activity:      ${g.activitySummary}`,
    g.error ? `Error:         ${g.error}` : state.lastExecutionStatus || "Ready.",
  ].join("\n");

  const practiceList = el<HTMLDivElement>("practice-list");
  practiceList.replaceChildren();
  PRACTICE_SCENARIOS.forEach((sc, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.practiceIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = `${sc.title} (${sc.verdict})`;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = `${sc.cellName} | ${sc.action} | clearance ${sc.clearanceMm} mm`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.practiceIndex = idx;
      state.holdBanner = "";
      scheduleRender();
    });
    practiceList.append(btn);
  });

  // HearAura cards
  const card = HEARAURA_QUICK_CARDS[state.cardIndex];
  el<HTMLDivElement>("hearaura-card-stage").textContent = card.phoneLargeText;
  const cardButtons = el<HTMLDivElement>("hearaura-card-buttons");
  cardButtons.replaceChildren();
  HEARAURA_QUICK_CARDS.forEach((c, idx) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `item-btn${idx === state.cardIndex ? " selected" : ""}`;
    const title = document.createElement("span");
    title.className = "item-title";
    title.textContent = c.label;
    const sub = document.createElement("span");
    sub.className = "item-sub";
    sub.textContent = c.glassesText;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.mode = "hearaura";
      state.cardIndex = idx;
      state.holdBanner = "";
      scheduleRender();
    });
    cardButtons.append(btn);
  });
}

function scheduleRender(): void {
  renderPhoneUi();
  if (renderQueued) {
    return;
  }
  renderQueued = true;
  queueMicrotask(async () => {
    renderQueued = false;
    await pushHudToGlasses();
  });
}

function ensureHeartbeatLoop(): void {
  if (heartbeatTimer !== null) {
    return;
  }
  heartbeatTimer = window.setInterval(() => {
    if (!state.autonomy.running) {
      return;
    }
    if (state.practiceHoldLatched || state.liveGate.softwareHold) {
      state.autonomy = {
        ...state.autonomy,
        running: false,
        stage: "HOLD_WATCHDOG",
        heartbeatRemainingS: 0,
        lastEvent: "HOLD_WATCHDOG: Software HOLD stopped autonomy.",
      };
      scheduleRender();
      return;
    }
    // Wearing-aware deadman: pause heartbeat immediately when glasses are taken off
    if (state.glassesWearing === false) {
      const nextRemaining = Math.max(0, state.autonomy.heartbeatRemainingS - 5);
      state.autonomy = {
        ...state.autonomy,
        wearingPaused: true,
        heartbeatRemainingS: nextRemaining,
        running: nextRemaining > 0,
        stage: nextRemaining === 0 ? "HOLD_WATCHDOG" : state.autonomy.stage,
        lastEvent:
          nextRemaining === 0
            ? "HOLD_WATCHDOG: glasses off-head >30s, deadman expired."
            : `Glasses off-head: heartbeat paused (${nextRemaining}s left).`,
      };
      scheduleRender();
      return;
    }

    state.autonomy = { ...state.autonomy, wearingPaused: false };
    if (state.fleetUseLive && gateUrl) {
      void controlAutonomyRunner(
        gateUrl,
        "heartbeat",
        !state.liveDispatchArmed,
        gateToken
      ).then((snap) => {
        state.autonomy = snap;
        scheduleRender();
      });
    } else {
      state.autonomy = stepPracticeAutonomy(state.autonomy, state.practiceHoldLatched);
      scheduleRender();
    }
  }, 5000);
}

async function triggerSoftwareHold(source: string): Promise<void> {
  state.practiceHoldLatched = true;
  state.autonomy = {
    ...state.autonomy,
    running: false,
    stage: "HOLD_WATCHDOG",
    heartbeatRemainingS: 0,
    lastEvent: `HOLD_WATCHDOG via ${source} (0 PL/SIL).`,
  };
  if (gateUrl) {
    state.holdBanner = `HOLD SENT (${source})...`;
    setHoldStatus("Sending Software HOLD (0 PL/SIL) to cell & fleet...");
    scheduleRender();
    const [cellRes, swarmRes] = await Promise.all([
      sendSoftwareHoldToGate(gateUrl, `even_g2_${source}`, gateToken),
      sendScopedFleetHold(gateUrl, "site://hall-a/all", `even_g2_${source}`, gateToken),
    ]);
    state.holdBanner = cellRes.confirmedByGate
      ? `${cellRes.message}`
      : swarmRes.confirmedByGate
        ? swarmRes.message
        : cellRes.message;
    setHoldStatus(state.holdBanner);
    if (cellRes.confirmedByGate) {
      state.liveGate = { ...state.liveGate, softwareHold: true };
      state.microduckLive = { ...state.microduckLive, held: true, state: "held" };
    }
    scheduleRender();
    return;
  }

  state.holdBanner = `PRACTICE HOLD LATCHED (${source}). ${SOFTWARE_HOLD_LABEL}`;
  setHoldStatus(`Practice cell & fleet HOLD latched. ${SOFTWARE_HOLD_LABEL}`);
  scheduleRender();
}

async function refreshAllLive(): Promise<void> {
  if (!gateUrl) {
    state.liveGate = createInitialLiveGate();
    state.microduckLive = createInitialLiveMicroduck();
    scheduleRender();
    return;
  }
  const [gateSnap, duckSnap, fleetSnap, autoSnap] = await Promise.all([
    pollLocalRobotGate(gateUrl, gateToken),
    pollMicroduckTelemetry(gateUrl, gateToken),
    pollFleetBoard(gateUrl, gateToken),
    pollAutonomyRunner(gateUrl, gateToken),
  ]);
  state.liveGate = gateSnap;
  state.microduckLive = duckSnap;
  if (state.fleetUseLive) {
    state.fleetBoard = fleetSnap;
    state.autonomy = autoSnap;
  }
  scheduleRender();
}

async function toggleAudioMic(source: "glasses" | "phone"): Promise<void> {
  const turningOff = state.voiceMicOpen && state.voiceSource === source;
  state.voiceSource = source;
  state.voiceMicOpen = !turningOff;
  if (!state.voiceMicOpen) {
    state.voiceAudioLevel = 0;
  }
  if (bridge && bridgeHostActive) {
    try {
      const sdkSource =
        source === "glasses" ? AudioInputSource.Glasses : AudioInputSource.Phone;
      await bridge.audioControl(state.voiceMicOpen, sdkSource);
    } catch {
      // Ignore outside Even App WebView.
    }
  }
  state.lastVoiceSummary = state.voiceMicOpen
    ? `Mic active (${source}). Speak or pick a quick phrase.`
    : "Mic closed.";
  scheduleRender();
}

function startWebSpeechOnce(): void {
  const w = window as unknown as {
    SpeechRecognition?: new () => {
      lang: string;
      interimResults: boolean;
      maxAlternatives: number;
      onresult: ((e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
      onerror: ((e: { error: string }) => void) | null;
      start: () => void;
    };
    webkitSpeechRecognition?: new () => {
      lang: string;
      interimResults: boolean;
      maxAlternatives: number;
      onresult: ((e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
      onerror: ((e: { error: string }) => void) | null;
      start: () => void;
    };
  };
  const Ctor = w.SpeechRecognition ?? w.webkitSpeechRecognition;
  if (!Ctor) {
    state.lastVoiceSummary =
      "Browser SpeechRecognition unavailable here; use G2 Mic, Quick Phrases, or type below.";
    scheduleRender();
    return;
  }
  try {
    const rec = new Ctor();
    rec.lang = "en-US";
    rec.interimResults = false;
    rec.maxAlternatives = 1;
    state.lastVoiceSummary = "Listening via on-device SpeechRecognition...";
    scheduleRender();
    rec.onresult = (ev) => {
      const transcript = ev.results?.[0]?.[0]?.transcript ?? "";
      if (transcript) {
        void executeVoiceUtterance(transcript, "speech_api");
      }
    };
    rec.onerror = (ev) => {
      state.lastVoiceSummary = `SpeechRecognition error: ${ev.error}`;
      scheduleRender();
    };
    rec.start();
  } catch (err) {
    state.lastVoiceSummary =
      err instanceof Error ? err.message : "Could not start SpeechRecognition.";
    scheduleRender();
  }
}

async function toggleImuNod(): Promise<void> {
  state.imuNodEnabled = !state.imuNodEnabled;
  nodDetector.reset();
  if (bridge && bridgeHostActive) {
    try {
      await bridge.imuControl(state.imuNodEnabled, ImuReportPace.P200);
    } catch {
      // Ignore outside Even App.
    }
  }
  setHoldStatus(
    state.imuNodEnabled
      ? "G2 IMU Head-Nod confirm enabled (requires Live Dispatch + >=1s proposal age)."
      : "G2 IMU Head-Nod confirm disabled."
  );
  scheduleRender();
}

async function runAutonomyAction(
  action: "start" | "step" | "stop"
): Promise<void> {
  const dryRun = !(state.liveDispatchArmed && state.stopMeansConfirmed);
  if (state.fleetUseLive && gateUrl) {
    state.autonomy = await controlAutonomyRunner(
      gateUrl,
      action,
      dryRun,
      gateToken
    );
  } else if (action === "stop") {
    state.autonomy = {
      ...state.autonomy,
      running: false,
      stage: "IDLE",
      lastEvent: "Practice autonomy stopped.",
    };
  } else {
    state.autonomy = {
      ...state.autonomy,
      dryRun,
      running: true,
    };
    state.autonomy = stepPracticeAutonomy(state.autonomy, state.practiceHoldLatched);
  }
  if (state.autonomy.running) {
    ensureHeartbeatLoop();
  }
  scheduleRender();
}

async function dispatchSelectedMission(customTitle?: string, customScope?: string): Promise<void> {
  const preset = FLEET_MISSION_PRESETS[state.fleetMissionIndex];
  const mission = customTitle
    ? {
        ...preset,
        title: customTitle,
        scopeUri: customScope ?? preset.scopeUri,
      }
    : preset;

  if (state.fleetUseLive && gateUrl) {
    const res = await dispatchSwarmMission(gateUrl, mission, gateToken);
    state.autonomy = { ...state.autonomy, lastEvent: res.message };
    await refreshAllLive();
    return;
  }

  state.fleetBoard = {
    ...state.fleetBoard,
    tasks: [
      {
        id: `sim-${Date.now().toString().slice(-4)}`,
        title: mission.title,
        role: mission.role,
        scopeUri: mission.scopeUri,
        status: "open",
        priority: mission.priority,
      },
      ...state.fleetBoard.tasks.slice(0, 5),
    ],
  };
  state.autonomy = {
    ...state.autonomy,
    lastEvent: `Practice mission dispatched: ${mission.title.slice(0, 44)}`,
  };
  scheduleRender();
}

async function runSelectedDuckProposal(): Promise<void> {
  const preset = MICRODUCK_MOVE_PRESETS[state.duckMoveIndex];
  state.lastExecutionStatus = "";
  if (gateUrl && state.microduckUseLive) {
    state.lastDuckProposal = await proposeMicroduckMove(
      gateUrl,
      preset,
      gateToken
    );
  } else {
    state.lastDuckProposal = simulatePracticeProposal(
      preset,
      state.practiceHoldLatched
    );
  }
  proposalCreatedAtMs = Date.now();
  scheduleRender();
}

async function confirmAndExecutePending(
  method: "ring_hold" | "head_nod" | "phone_hold",
  holdDurationMs?: number
): Promise<void> {
  const guard = {
    liveDispatchArmed: state.liveDispatchArmed,
    stopMeansConfirmed: state.stopMeansConfirmed,
    softwareHoldLatched: state.practiceHoldLatched || state.liveGate.softwareHold,
    proposalIdOrHash:
      state.mode === "arm"
        ? state.lastArmProposal?.planHash ?? null
        : state.lastDuckProposal?.proposalId ?? null,
    confirmationMethod: method,
    holdDurationMs,
  };

  if (state.mode === "arm" && state.lastArmProposal) {
    if (!gateUrl || !state.liveDispatchArmed) {
      state.lastExecutionStatus = `SIM confirmed (${method}) for arm pose "${state.lastArmProposal.pose}" (Live Dispatch OFF).`;
      scheduleRender();
      return;
    }
    try {
      const res = await executeArmPlan(
        gateUrl,
        state.lastArmProposal.planHash,
        guard,
        gateToken
      );
      state.lastExecutionStatus = res.message;
    } catch (err) {
      state.lastExecutionStatus =
        err instanceof Error ? err.message : "Arm execution blocked.";
    }
    scheduleRender();
    return;
  }

  if (state.lastDuckProposal) {
    if (!gateUrl || !state.microduckUseLive || !state.liveDispatchArmed) {
      state.lastExecutionStatus = `SIM confirmed (${method}) for ${state.lastDuckProposal.presetLabel} (Live Dispatch OFF).`;
      scheduleRender();
      return;
    }
    try {
      const res = await executeMicroduckProposal(
        gateUrl,
        state.lastDuckProposal,
        guard,
        gateToken
      );
      state.lastExecutionStatus = res.message;
    } catch (err) {
      state.lastExecutionStatus =
        err instanceof Error ? err.message : "Microduck execution blocked.";
    }
    scheduleRender();
  }
}

async function executeVoiceUtterance(
  rawText: string,
  origin: string
): Promise<void> {
  const parsed = parseVoiceCommand(rawText);
  state.lastVoiceTranscript = parsed.normalized;
  state.lastVoiceSummary = parsed.summary;

  if (parsed.kind === "hold_all") {
    await triggerSoftwareHold(`voice_${origin}`);
    return;
  }
  if (parsed.kind === "fleet_hold_scope") {
    const scope = parsed.scopeUri ?? "site://hall-a/aisle-a";
    const res = await sendScopedFleetHold(gateUrl, scope, `voice_${origin}`, gateToken);
    state.fleetBoard = {
      ...state.fleetBoard,
      scopeHeldUris: Array.from(new Set([...state.fleetBoard.scopeHeldUris, scope])),
    };
    state.holdBanner = res.message;
    setHoldStatus(res.message);
    scheduleRender();
    return;
  }
  if (parsed.kind === "autonomy_start") {
    state.mode = "fleet";
    await runAutonomyAction("start");
    return;
  }
  if (parsed.kind === "autonomy_step") {
    state.mode = "fleet";
    await runAutonomyAction("step");
    return;
  }
  if (parsed.kind === "autonomy_stop") {
    state.mode = "fleet";
    await runAutonomyAction("stop");
    return;
  }
  if (parsed.kind === "fleet_dispatch") {
    state.mode = "fleet";
    await dispatchSelectedMission(parsed.missionTitle, parsed.scopeUri);
    return;
  }
  if (parsed.kind === "fleet_status") {
    switchMode("fleet");
    return;
  }
  if (parsed.kind === "duck_thermal") {
    switchMode("microduck");
    return;
  }
  if (parsed.kind === "duck_preset" && parsed.presetId) {
    const idx = MICRODUCK_MOVE_PRESETS.findIndex((p) => p.id === parsed.presetId);
    if (idx >= 0) {
      state.duckMoveIndex = idx;
    }
    state.mode = "duck_moves";
    await runSelectedDuckProposal();
    return;
  }
  if (parsed.kind === "arm_pose" && parsed.pose) {
    state.mode = "arm";
    state.lastArmProposal = await proposeArmPose(gateUrl, parsed.pose, gateToken);
    proposalCreatedAtMs = Date.now();
    scheduleRender();
    return;
  }
  if (parsed.kind === "hearaura_card") {
    state.mode = "hearaura";
    if (typeof parsed.cardIndex === "number") {
      state.cardIndex = parsed.cardIndex;
    }
    scheduleRender();
    return;
  }
  if (parsed.kind === "chat_command") {
    const res = await sendNaturalLanguageCommand(gateUrl, parsed.normalized, gateToken);
    state.lastVoiceSummary = res.reply;
    scheduleRender();
    return;
  }
  scheduleRender();
}

function activateHomeIndex(idx: number): void {
  if (idx === 0) switchMode("voice");
  else if (idx === 1) switchMode("fleet");
  else if (idx === 2) switchMode("microduck");
  else if (idx === 3) switchMode("duck_moves");
  else if (idx === 4) switchMode("arm");
  else if (idx === 5) switchMode("hearaura");
  else if (idx === 6) void triggerSoftwareHold("home_list_hold");
}

function stepForward(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "home") {
    state.homeIndex = (state.homeIndex + 1) % HOME_ITEMS.length;
    scheduleRender();
  } else if (state.mode === "voice") {
    state.voicePhraseIndex =
      (state.voicePhraseIndex + 1) % QUICK_VOICE_PHRASES.length;
    scheduleRender();
  } else if (state.mode === "fleet") {
    state.fleetMissionIndex =
      (state.fleetMissionIndex + 1) % FLEET_MISSION_PRESETS.length;
    scheduleRender();
  } else if (state.mode === "microduck") {
    if (state.microduckUseLive) {
      void refreshAllLive();
    } else {
      state.microduckIndex =
        (state.microduckIndex + 1) % MICRODUCK_PRACTICE_SCENARIOS.length;
      scheduleRender();
    }
  } else if (state.mode === "duck_moves") {
    state.duckMoveIndex =
      (state.duckMoveIndex + 1) % MICRODUCK_MOVE_PRESETS.length;
    scheduleRender();
  } else if (state.mode === "arm") {
    state.practiceIndex = (state.practiceIndex + 1) % PRACTICE_SCENARIOS.length;
    scheduleRender();
  } else if (state.mode === "hearaura") {
    state.cardIndex = (state.cardIndex + 1) % HEARAURA_QUICK_CARDS.length;
    scheduleRender();
  } else {
    state.mode = "home";
    scheduleRender();
  }
}

function stepBackward(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "home") {
    state.homeIndex = (state.homeIndex - 1 + HOME_ITEMS.length) % HOME_ITEMS.length;
    scheduleRender();
  } else if (state.mode === "voice") {
    state.voicePhraseIndex =
      (state.voicePhraseIndex - 1 + QUICK_VOICE_PHRASES.length) %
      QUICK_VOICE_PHRASES.length;
    scheduleRender();
  } else if (state.mode === "fleet") {
    state.fleetMissionIndex =
      (state.fleetMissionIndex - 1 + FLEET_MISSION_PRESETS.length) %
      FLEET_MISSION_PRESETS.length;
    scheduleRender();
  } else if (state.mode === "microduck" && !state.microduckUseLive) {
    state.microduckIndex =
      (state.microduckIndex - 1 + MICRODUCK_PRACTICE_SCENARIOS.length) %
      MICRODUCK_PRACTICE_SCENARIOS.length;
    scheduleRender();
  } else if (state.mode === "duck_moves") {
    state.duckMoveIndex =
      (state.duckMoveIndex - 1 + MICRODUCK_MOVE_PRESETS.length) %
      MICRODUCK_MOVE_PRESETS.length;
    scheduleRender();
  } else if (state.mode === "arm") {
    state.practiceIndex =
      (state.practiceIndex - 1 + PRACTICE_SCENARIOS.length) %
      PRACTICE_SCENARIOS.length;
    scheduleRender();
  } else if (state.mode === "hearaura") {
    state.cardIndex =
      (state.cardIndex - 1 + HEARAURA_QUICK_CARDS.length) %
      HEARAURA_QUICK_CARDS.length;
    scheduleRender();
  } else {
    state.mode = "home";
    scheduleRender();
  }
}

function handleClickAction(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "home") {
    activateHomeIndex(state.homeIndex);
  } else if (state.mode === "voice") {
    const phrase = QUICK_VOICE_PHRASES[state.voicePhraseIndex].phrase;
    void executeVoiceUtterance(phrase, "ring_click");
  } else if (state.mode === "fleet") {
    void runAutonomyAction("step");
  } else if (state.mode === "microduck") {
    stepForward();
  } else if (state.mode === "duck_moves") {
    void runSelectedDuckProposal();
  } else if (state.mode === "arm") {
    void proposeArmPose(gateUrl, "home", gateToken).then((res) => {
      state.lastArmProposal = res;
      proposalCreatedAtMs = Date.now();
      scheduleRender();
    });
  } else if (state.mode === "hearaura") {
    stepForward();
  } else {
    switchMode("home");
  }
}

async function handleDoubleClickBackOrExit(): Promise<void> {
  if (state.mode !== "home") {
    switchMode("home");
    return;
  }
  if (bridge && bridgeHostActive) {
    try {
      await bridge.shutDownPageContainer(1);
      return;
    } catch {
      // Ignore outside Even App.
    }
  }
  setHoldStatus(
    "Exit dialog requested (on Even G2 main screen this opens the Even OS exit prompt)."
  );
}

function switchMode(next: HudMode): void {
  state.mode = next;
  state.holdBanner = "";
  void writeStored(STORAGE_MODE, next);
  if ((next === "arm" || next === "fleet" || next === "microduck") && gateUrl) {
    void refreshAllLive();
  } else {
    scheduleRender();
  }
}

function handleEvenHubEvent(event: EvenHubEvent): void {
  // Audio PCM frames from G2 / Phone Mic
  if (event.audioEvent) {
    state.voiceAudioLevel = computePcmRmsLevel(event.audioEvent.audioPcm);
    state.voiceSpeakerRole = event.audioEvent.speakerRole ?? "unknown";
    state.voiceDirectionDeg = event.audioEvent.direction ?? null;
    const now = Date.now();
    if (state.mode === "voice" && now - lastAudioRenderMs > 300) {
      lastAudioRenderMs = now;
      scheduleRender();
    }
    return;
  }

  // Contextual OS Menu clicks
  if (event.menuItemClickEvent) {
    const id = event.menuItemClickEvent.itemID;
    if (id === MENU_IDS.HOLD) void triggerSoftwareHold("g2_menu");
    else if (id === MENU_IDS.HOME) switchMode("home");
    else if (id === MENU_IDS.VOICE_TOGGLE) void toggleAudioMic(state.voiceSource);
    else if (id === MENU_IDS.FLEET) switchMode("fleet");
    else if (id === MENU_IDS.MICRODUCK) switchMode("microduck");
    else if (id === MENU_IDS.DUCK_MOVES) switchMode("duck_moves");
    else if (id === MENU_IDS.ARM) switchMode("arm");
    else if (id === MENU_IDS.HEARAURA) switchMode("hearaura");
    return;
  }

  // Native Even OS List selection (Home Hub via R1 Ring!)
  if (event.listEvent) {
    const idx = event.listEvent.currentSelectItemIndex;
    if (typeof idx === "number" && idx >= 0 && idx < HOME_ITEMS.length) {
      state.homeIndex = idx;
      if (event.listEvent.eventType === OsEventTypeList.CLICK_EVENT) {
        activateHomeIndex(idx);
        return;
      }
      scheduleRender();
      return;
    }
  }

  // IMU Head-Nod confirmation (optional, debounced >= 1.0 s after proposal)
  if (
    event.sysEvent?.eventType === OsEventTypeList.IMU_DATA_REPORT &&
    event.sysEvent.imuData &&
    state.imuNodEnabled
  ) {
    const now = Date.now();
    const z = event.sysEvent.imuData.z;
    if (
      typeof z === "number" &&
      nodDetector.ingest(z, now) &&
      now - proposalCreatedAtMs >= MIN_HOLD_CONFIRM_MS &&
      (state.mode === "duck_moves" || state.mode === "arm")
    ) {
      state.lastInputSource = "NOD";
      void confirmAndExecutePending("head_nod");
    }
    return;
  }

  const src = formatEventSource(event.sysEvent?.eventSource);
  if (src) {
    state.lastInputSource = src;
  }

  const eventType =
    event.sysEvent?.eventType ??
    event.textEvent?.eventType ??
    event.listEvent?.eventType;

  if (eventType === OsEventTypeList.DOUBLE_CLICK_EVENT) {
    void handleDoubleClickBackOrExit();
    return;
  }

  if (eventType === OsEventTypeList.LONG_PRESS_EVENT) {
    const isLeftTemple =
      event.sysEvent?.eventSource === EventSourceType.TOUCH_EVENT_FROM_GLASSES_L;
    const canConfirmPending =
      !isLeftTemple &&
      state.liveDispatchArmed &&
      state.stopMeansConfirmed &&
      ((state.mode === "duck_moves" && state.lastDuckProposal?.decision === "ALLOW") ||
        (state.mode === "arm" && state.lastArmProposal?.decision === "ALLOW"));

    if (canConfirmPending) {
      ringPressStartMs = Date.now();
      state.ringHoldingConfirm = true;
      scheduleRender();
    } else {
      void triggerSoftwareHold(src ? `hold_${src.toLowerCase()}` : "g2_long_press");
    }
    return;
  }

  if (eventType === OsEventTypeList.LONG_PRESS_RELEASE_EVENT) {
    if (ringPressStartMs !== null) {
      const heldMs = Date.now() - ringPressStartMs;
      ringPressStartMs = null;
      state.ringHoldingConfirm = false;
      if (heldMs >= MIN_HOLD_CONFIRM_MS) {
        void confirmAndExecutePending("ring_hold", heldMs);
      } else {
        state.lastExecutionStatus = `Hold too short (${heldMs} ms < ${MIN_HOLD_CONFIRM_MS} ms). Not executed.`;
        scheduleRender();
      }
    }
    return;
  }

  if (eventType === OsEventTypeList.CLICK_EVENT) {
    handleClickAction();
  } else if (eventType === OsEventTypeList.SCROLL_BOTTOM_EVENT) {
    stepForward();
  } else if (eventType === OsEventTypeList.SCROLL_TOP_EVENT) {
    stepBackward();
  } else if (eventType === OsEventTypeList.FOREGROUND_ENTER_EVENT) {
    scheduleRender();
  }
}

async function refreshLocalCaptions(): Promise<void> {
  const statusEl = el<HTMLParagraphElement>("caption-status");
  if (!captionUrl) {
    state.localCaptions = [];
    statusEl.textContent =
      "No local caption URL set. On-device notifications from HearAura still work through the Even app.";
    scheduleRender();
    return;
  }
  const snap = await pollLocalCaptionFeed(captionUrl);
  if (snap.ok) {
    state.localCaptions = snap.lines;
    statusEl.textContent =
      snap.lines.length > 0
        ? `Loaded ${snap.lines.length} local caption line(s) (zero cloud).`
        : "Connected to local caption host (0 lines yet).";
  } else {
    statusEl.textContent = snap.error ?? "Could not reach local caption host.";
  }
  scheduleRender();
}

function toggleLivePolling(): void {
  const btn = el<HTMLButtonElement>("btn-toggle-poll");
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
    btn.textContent = "Start Live Poll (5s)";
    return;
  }
  if (!gateUrl) {
    setHoldStatus("Save a local robot-gate URL first before starting live polling.");
    return;
  }
  void refreshAllLive();
  pollTimer = window.setInterval(() => {
    if (gateUrl) {
      void refreshAllLive();
    }
    if (state.mode === "hearaura" && captionUrl) {
      void refreshLocalCaptions();
    }
  }, 5000);
  btn.textContent = "Stop Live Poll";
}

function wirePhoneEvents(): void {
  el<HTMLButtonElement>("btn-hold").addEventListener("click", () => {
    void triggerSoftwareHold("phone_button");
  });
  el<HTMLButtonElement>("sim-up").addEventListener("click", () => {
    state.lastInputSource = "RING";
    stepBackward();
  });
  el<HTMLButtonElement>("sim-down").addEventListener("click", () => {
    state.lastInputSource = "RING";
    stepForward();
  });
  el<HTMLButtonElement>("sim-click").addEventListener("click", () => {
    state.lastInputSource = "RING";
    handleClickAction();
  });
  el<HTMLButtonElement>("sim-hold-confirm").addEventListener("click", () => {
    state.lastInputSource = "RING";
    if (
      (state.mode === "duck_moves" && state.lastDuckProposal?.decision === "ALLOW") ||
      (state.mode === "arm" && state.lastArmProposal?.decision === "ALLOW")
    ) {
      void confirmAndExecutePending("ring_hold", 1200);
    } else {
      void triggerSoftwareHold("ring_hold_sim");
    }
  });
  el<HTMLButtonElement>("sim-nod").addEventListener("click", () => {
    state.lastInputSource = "NOD";
    void confirmAndExecutePending("head_nod");
  });
  el<HTMLButtonElement>("sim-exit").addEventListener("click", () => {
    void handleDoubleClickBackOrExit();
  });

  el<HTMLButtonElement>("btn-reset-practice").addEventListener("click", () => {
    state.practiceHoldLatched = false;
    state.holdBanner = "";
    state.fleetBoard = { ...state.fleetBoard, scopeHeldUris: [] };
    setHoldStatus("Practice HOLD reset (live robot HOLD releases only at the robot).");
    scheduleRender();
  });
  el<HTMLButtonElement>("btn-toggle-nod").addEventListener("click", () => {
    void toggleImuNod();
  });

  // Voice buttons
  el<HTMLButtonElement>("btn-voice-g2").addEventListener("click", () => {
    void toggleAudioMic("glasses");
  });
  el<HTMLButtonElement>("btn-voice-phone").addEventListener("click", () => {
    void toggleAudioMic("phone");
  });
  el<HTMLButtonElement>("btn-voice-speech").addEventListener("click", () => {
    startWebSpeechOnce();
  });
  el<HTMLFormElement>("voice-form").addEventListener("submit", (evt) => {
    evt.preventDefault();
    const input = el<HTMLInputElement>("voice-input");
    const text = input.value.trim();
    if (text) {
      input.value = "";
      void executeVoiceUtterance(text, "typed");
    }
  });

  // Fleet & Autonomy buttons
  el<HTMLButtonElement>("btn-fleet-source").addEventListener("click", () => {
    state.fleetUseLive = !state.fleetUseLive;
    if (!state.fleetUseLive) {
      state.fleetBoard = createPracticeFleetBoard();
      state.autonomy = createInitialAutonomySnapshot();
      scheduleRender();
    } else {
      void refreshAllLive();
    }
  });
  el<HTMLButtonElement>("btn-auto-start").addEventListener("click", () => {
    void runAutonomyAction("start");
  });
  el<HTMLButtonElement>("btn-auto-step").addEventListener("click", () => {
    void runAutonomyAction("step");
  });
  el<HTMLButtonElement>("btn-auto-stop").addEventListener("click", () => {
    void runAutonomyAction("stop");
  });
  el<HTMLButtonElement>("btn-fleet-hold").addEventListener("click", () => {
    void executeVoiceUtterance("hold aisle a", "fleet_btn");
  });
  el<HTMLButtonElement>("btn-dispatch-mission").addEventListener("click", () => {
    void dispatchSelectedMission();
  });

  // Microduck buttons
  el<HTMLButtonElement>("btn-duck-source").addEventListener("click", () => {
    state.microduckUseLive = !state.microduckUseLive;
    if (state.microduckUseLive && gateUrl) {
      void refreshAllLive();
    } else {
      scheduleRender();
    }
  });
  el<HTMLButtonElement>("btn-duck-refresh").addEventListener("click", () => {
    if (state.microduckUseLive) {
      void refreshAllLive();
    } else {
      state.microduckIndex =
        (state.microduckIndex + 1) % MICRODUCK_PRACTICE_SCENARIOS.length;
      scheduleRender();
    }
  });
  el<HTMLButtonElement>("btn-duck-propose").addEventListener("click", () => {
    void runSelectedDuckProposal();
  });
  el<HTMLButtonElement>("btn-duck-execute").addEventListener("click", () => {
    void confirmAndExecutePending("phone_hold", 1200);
  });

  // Tabs
  document
    .querySelectorAll<HTMLButtonElement>(".tab[data-mode]")
    .forEach((tab) => {
      tab.addEventListener("click", () => {
        const mode = tab.dataset.mode as HudMode | undefined;
        if (mode) {
          switchMode(mode);
        }
      });
    });

  // Gate & Arm setup
  el<HTMLInputElement>("chk-stop-means").addEventListener("change", (evt) => {
    state.stopMeansConfirmed = (evt.target as HTMLInputElement).checked;
    if (!state.stopMeansConfirmed) {
      state.liveDispatchArmed = false;
      el<HTMLInputElement>("chk-live-dispatch").checked = false;
    }
    scheduleRender();
  });
  el<HTMLInputElement>("chk-live-dispatch").addEventListener("change", (evt) => {
    const want = (evt.target as HTMLInputElement).checked;
    if (want && !state.stopMeansConfirmed) {
      (evt.target as HTMLInputElement).checked = false;
      setHoldStatus("Confirm the physical stop means checkbox first before arming Live Dispatch.");
      return;
    }
    state.liveDispatchArmed = want;
    setHoldStatus(
      want
        ? "Live Dispatch ARMED (0 PL/SIL). Two-step propose + >=1s Ring hold or Nod still required."
        : "Live Dispatch OFF (L0_OBSERVE dry-run mode)."
    );
    scheduleRender();
  });

  el<HTMLFormElement>("gate-form").addEventListener("submit", (evt) => {
    evt.preventDefault();
    const urlInput = el<HTMLInputElement>("gate-url");
    const tokInput = el<HTMLInputElement>("gate-token");
    try {
      gateUrl = normalizeLocalEndpointUrl(urlInput.value);
      urlInput.value = gateUrl;
      gateToken = tokInput.value.trim();
      void writeStored(STORAGE_GATE_URL, gateUrl);
      void writeStored(STORAGE_GATE_TOKEN, gateToken);
      setHoldStatus(
        gateUrl
          ? `Saved local robot-gate URL: ${gateUrl}`
          : "Cleared local robot-gate URL (Practice mode active)."
      );
      void refreshAllLive();
    } catch (err) {
      setHoldStatus(err instanceof Error ? err.message : "Invalid URL.");
    }
  });

  el<HTMLButtonElement>("btn-toggle-poll").addEventListener("click", toggleLivePolling);
  el<HTMLButtonElement>("btn-arm-home").addEventListener("click", () => {
    void proposeArmPose(gateUrl, "home", gateToken).then((res) => {
      state.lastArmProposal = res;
      proposalCreatedAtMs = Date.now();
      scheduleRender();
    });
  });
  el<HTMLButtonElement>("btn-arm-ready").addEventListener("click", () => {
    void proposeArmPose(gateUrl, "ready", gateToken).then((res) => {
      state.lastArmProposal = res;
      proposalCreatedAtMs = Date.now();
      scheduleRender();
    });
  });
  el<HTMLButtonElement>("btn-arm-exec").addEventListener("click", () => {
    void confirmAndExecutePending("phone_hold", 1200);
  });

  // HearAura caption form
  el<HTMLFormElement>("caption-form").addEventListener("submit", (evt) => {
    evt.preventDefault();
    const input = el<HTMLInputElement>("caption-url");
    try {
      captionUrl = normalizeLocalEndpointUrl(input.value);
      input.value = captionUrl;
      void writeStored(STORAGE_CAPTION_URL, captionUrl);
      void refreshLocalCaptions();
    } catch (err) {
      el<HTMLParagraphElement>("caption-status").textContent =
        err instanceof Error ? err.message : "Invalid URL.";
    }
  });
  el<HTMLButtonElement>("btn-clear-caption").addEventListener("click", () => {
    captionUrl = "";
    el<HTMLInputElement>("caption-url").value = "";
    void writeStored(STORAGE_CAPTION_URL, "");
    void refreshLocalCaptions();
  });
}

async function boot(): Promise<void> {
  wirePhoneEvents();
  renderPhoneUi();

  try {
    bridge = await waitForEvenAppBridge();
    bridgeHostActive = hasFlutterBridge();
  } catch {
    bridge = null;
    bridgeHostActive = false;
  }

  gateUrl = await readStored(STORAGE_GATE_URL);
  gateToken = await readStored(STORAGE_GATE_TOKEN);
  captionUrl = await readStored(STORAGE_CAPTION_URL);
  const savedMode = await readStored(STORAGE_MODE);
  if (
    savedMode === "home" ||
    savedMode === "voice" ||
    savedMode === "fleet" ||
    savedMode === "microduck" ||
    savedMode === "duck_moves" ||
    savedMode === "arm" ||
    savedMode === "hearaura" ||
    savedMode === "safety"
  ) {
    state.mode = savedMode;
  }
  el<HTMLInputElement>("gate-url").value = gateUrl;
  el<HTMLInputElement>("gate-token").value = gateToken;
  el<HTMLInputElement>("caption-url").value = captionUrl;

  if (bridge && bridgeHostActive) {
    setBridgePill("Even Bridge Active");
    bridge.onEvenHubEvent(handleEvenHubEvent);
    bridge.onDeviceStatusChanged((status) => {
      state.glassesConnected = status.connectType === DeviceConnectType.Connected;
      state.glassesWearing =
        typeof status.isWearing === "boolean" ? status.isWearing : state.glassesWearing;
      state.batteryLevel =
        typeof status.batteryLevel === "number" ? status.batteryLevel : null;
      if (!state.glassesConnected && state.autonomy.running) {
        state.autonomy = {
          ...state.autonomy,
          wearingPaused: true,
          lastEvent: "Glasses disconnected: deadman heartbeat paused.",
        };
      }
      scheduleRender();
    });
    try {
      const info = await bridge.getDeviceInfo();
      if (info?.status) {
        state.glassesConnected =
          info.status.connectType === DeviceConnectType.Connected;
        state.glassesWearing =
          typeof info.status.isWearing === "boolean"
            ? info.status.isWearing
            : null;
        state.batteryLevel =
          typeof info.status.batteryLevel === "number"
            ? info.status.batteryLevel
            : null;
      }
    } catch {
      // Optional device info query.
    }
    await pushHudToGlasses();
  } else {
    setBridgePill("Browser Preview");
  }

  if (gateUrl) {
    await refreshAllLive();
  } else {
    scheduleRender();
  }
}

void boot();
