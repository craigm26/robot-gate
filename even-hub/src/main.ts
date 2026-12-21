import {
  DeviceConnectType,
  OsEventTypeList,
  StartUpPageCreateResult,
  waitForEvenAppBridge,
  type EvenAppBridge,
  type EvenHubEvent,
} from "@evenrealities/even_hub_sdk";
import {
  pollLocalCaptionFeed,
  pollLocalRobotGate,
  pollMicroduckTelemetry,
  proposeMicroduckMove,
  sendSoftwareHoldToGate,
  type LiveGateSnapshot,
} from "./gate-client.ts";
import {
  activeMicroduckSnapshot,
  buildRebuildPage,
  buildStartupPage,
  formatHudText,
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
import { normalizeLocalEndpointUrl, SOFTWARE_HOLD_LABEL } from "./safety.ts";

const STORAGE_GATE_URL = "graft_assist_gate_url";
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
    activitySummary: "Enter your local robot-gate URL on the Live Gate tab.",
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
    note: "Configure local robot-gate URL on Live Gate tab, or stay in Practice Microduck.",
  };
}

const state: HudState = {
  mode: "microduck",
  microduckIndex: 0,
  microduckUseLive: false,
  microduckLive: createInitialLiveMicroduck(),
  duckMoveIndex: 0,
  lastDuckProposal: null,
  practiceIndex: 0,
  practiceHoldLatched: false,
  cardIndex: 0,
  liveGate: createInitialLiveGate(),
  holdBanner: "",
  localCaptions: [],
  glassesConnected: false,
  batteryLevel: null,
};

let bridge: EvenAppBridge | null = null;
let bridgeHostActive = false;
let startupPageCreated = false;
let gateUrl = "";
let captionUrl = "";
let pollTimer: number | null = null;
let renderQueued = false;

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
      // Ignore host storage write error outside Even App.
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

  const deviceMeta = state.glassesConnected
    ? `G2 Connected${state.batteryLevel !== null ? ` (${state.batteryLevel}%)` : ""}`
    : state.mode === "microduck"
      ? state.microduckUseLive
        ? `Microduck Live (${state.microduckLive.connected ? "Connected" : "Offline"})`
        : "Microduck Practice L0"
      : state.mode === "live"
        ? `Live bridge: ${state.liveGate.reachable ? "Reachable" : "Offline"}`
        : "Practice L0_OBSERVE";
  el<HTMLSpanElement>("device-meta").textContent = deviceMeta;

  // Update active tabs and panels
  const tabs = document.querySelectorAll<HTMLButtonElement>(".tab[data-mode]");
  tabs.forEach((tab) => {
    const active = tab.dataset.mode === state.mode;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", active ? "true" : "false");
  });

  const allModes: HudMode[] = [
    "microduck",
    "duck_moves",
    "practice",
    "live",
    "hearaura",
    "safety",
  ];
  for (const m of allModes) {
    el<HTMLElement>(`panel-${m}`).classList.toggle("hidden", m !== state.mode);
  }

  // Microduck panel
  const duckSnap = activeMicroduckSnapshot(state);
  const th = duckSnap.thermal;
  el<HTMLButtonElement>("btn-duck-source").textContent = state.microduckUseLive
    ? "Source: Live Microduck (Switch to Practice)"
    : "Source: Practice Microduck (Switch to Live)";

  const duckDetails = [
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
  ];
  el<HTMLDivElement>("microduck-details").textContent = duckDetails.join("\n");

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

  // Duck Moves panel (Dry-run proposals only)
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
  const propLines = prop
    ? [
        `Mode:        ${prop.source} dry-run (0 motor actuation, 0 PL/SIL)`,
        `Preset:      ${prop.presetLabel}`,
        `Decision:    ${prop.decision} (${prop.code})`,
        `Proposal ID: ${prop.proposalId ?? "none"}`,
        `Clamped:     vx=${prop.clamped.vx} m/s, vy=${prop.clamped.vy} m/s, vyaw=${prop.clamped.vyaw} rad/s, t=${prop.clamped.duration_s} s`,
        `Reason:      ${prop.reason}`,
        `Execution:   Glasses NEVER execute. Approve on HearAura phone or operator terminal.`,
      ]
    : [
        "Select a Microduck preset above and tap Dry-Run Selected Preset.",
        "If a local robot-gate URL is set, this calls POST /v1/microduck/propose (dry-run only).",
        "Without a URL, it evaluates locally against microduck_facts limits.",
      ];
  el<HTMLDivElement>("duck-proposal-box").textContent = propLines.join("\n");

  // Arm & Fleet Practice list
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
    sub.textContent = `${sc.cellName} | ${sc.action} | clearance ${sc.clearanceMm} mm | peak ${sc.jepaObservation.thermal_peak_c.toFixed(1)} C`;
    btn.append(title, sub);
    btn.addEventListener("click", () => {
      state.mode = "practice";
      state.practiceIndex = idx;
      state.holdBanner = "";
      scheduleRender();
    });
    practiceList.append(btn);
  });

  // Live Gate details box
  const g = state.liveGate;
  const liveLines = [
    `Bridge URL: ${g.baseUrl || "(not set)"}`,
    `Reachable:  ${g.reachable ? "yes" : "no"}`,
    `Cell:       ${g.cellName}`,
    `Trust tier: ${g.trustTier}`,
    `SW HOLD:    ${g.softwareHold ? "LATCHED (release at robot)" : "clear"}`,
    `Stop means: ${g.stopMeans}`,
    `Thermal:    ${g.thermalPeakC !== null ? `${g.thermalPeakC.toFixed(1)} C (${g.thermalTrustworthy ? "trustworthy" : "untrusted"})` : "none"}`,
    `Activity:   ${g.activitySummary}`,
    g.error ? `Error:      ${g.error}` : "Approvals:  HearAura phone Face ID card only",
  ];
  el<HTMLDivElement>("live-details").textContent = liveLines.join("\n");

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

async function triggerSoftwareHold(source: string): Promise<void> {
  state.practiceHoldLatched = true;
  if (gateUrl) {
    state.holdBanner = `HOLD SENT (${source})...`;
    setHoldStatus("Sending Software HOLD (0 PL/SIL) to local robot-gate...");
    scheduleRender();
    const res = await sendSoftwareHoldToGate(gateUrl, `even_g2_${source}`);
    state.holdBanner = res.message;
    setHoldStatus(res.message);
    if (res.confirmedByGate) {
      state.liveGate = { ...state.liveGate, softwareHold: true };
      state.microduckLive = { ...state.microduckLive, held: true, state: "held" };
    }
    scheduleRender();
    return;
  }

  state.holdBanner = `PRACTICE HOLD LATCHED (${source}). ${SOFTWARE_HOLD_LABEL}`;
  setHoldStatus(`Practice cell HOLD latched. ${SOFTWARE_HOLD_LABEL}`);
  scheduleRender();
}

async function refreshLiveGate(): Promise<void> {
  if (!gateUrl) {
    state.liveGate = createInitialLiveGate();
    state.microduckLive = createInitialLiveMicroduck();
    scheduleRender();
    return;
  }
  const [gateSnap, duckSnap] = await Promise.all([
    pollLocalRobotGate(gateUrl),
    pollMicroduckTelemetry(gateUrl),
  ]);
  state.liveGate = gateSnap;
  state.microduckLive = duckSnap;
  scheduleRender();
}

async function runSelectedDuckProposal(): Promise<void> {
  const preset = MICRODUCK_MOVE_PRESETS[state.duckMoveIndex];
  if (gateUrl && state.microduckUseLive) {
    state.lastDuckProposal = await proposeMicroduckMove(gateUrl, preset);
  } else {
    state.lastDuckProposal = simulatePracticeProposal(
      preset,
      state.practiceHoldLatched
    );
  }
  scheduleRender();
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

function stepForward(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "microduck") {
    if (state.microduckUseLive) {
      void refreshLiveGate();
    } else {
      state.microduckIndex =
        (state.microduckIndex + 1) % MICRODUCK_PRACTICE_SCENARIOS.length;
      scheduleRender();
    }
  } else if (state.mode === "duck_moves") {
    state.duckMoveIndex =
      (state.duckMoveIndex + 1) % MICRODUCK_MOVE_PRESETS.length;
    void runSelectedDuckProposal();
  } else if (state.mode === "practice") {
    state.practiceIndex = (state.practiceIndex + 1) % PRACTICE_SCENARIOS.length;
    scheduleRender();
  } else if (state.mode === "hearaura") {
    state.cardIndex = (state.cardIndex + 1) % HEARAURA_QUICK_CARDS.length;
    scheduleRender();
  } else if (state.mode === "live") {
    void refreshLiveGate();
  } else {
    state.mode = "microduck";
    scheduleRender();
  }
}

function stepBackward(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "microduck") {
    if (!state.microduckUseLive) {
      state.microduckIndex =
        (state.microduckIndex - 1 + MICRODUCK_PRACTICE_SCENARIOS.length) %
        MICRODUCK_PRACTICE_SCENARIOS.length;
      scheduleRender();
    }
  } else if (state.mode === "duck_moves") {
    state.duckMoveIndex =
      (state.duckMoveIndex - 1 + MICRODUCK_MOVE_PRESETS.length) %
      MICRODUCK_MOVE_PRESETS.length;
    void runSelectedDuckProposal();
  } else if (state.mode === "practice") {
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
    state.mode = "microduck";
    scheduleRender();
  }
}

async function requestExitDialog(): Promise<void> {
  if (bridge && bridgeHostActive) {
    try {
      await bridge.shutDownPageContainer(1);
      return;
    } catch {
      // Ignore outside Even App WebView.
    }
  }
  setHoldStatus(
    "Exit dialog requested (on G2 glasses this opens the Even OS exit prompt)."
  );
}

function switchMode(next: HudMode): void {
  state.mode = next;
  state.holdBanner = "";
  void writeStored(STORAGE_MODE, next);
  if ((next === "live" || (next === "microduck" && state.microduckUseLive)) && gateUrl) {
    void refreshLiveGate();
  } else {
    scheduleRender();
  }
}

function handleEvenHubEvent(event: EvenHubEvent): void {
  if (event.menuItemClickEvent) {
    const id = event.menuItemClickEvent.itemID;
    if (id === MENU_IDS.HOLD) {
      void triggerSoftwareHold("g2_menu");
    } else if (id === MENU_IDS.MICRODUCK) {
      switchMode("microduck");
    } else if (id === MENU_IDS.DUCK_MOVES) {
      switchMode("duck_moves");
    } else if (id === MENU_IDS.PRACTICE) {
      switchMode("practice");
    } else if (id === MENU_IDS.LIVE) {
      switchMode("live");
    } else if (id === MENU_IDS.HEARAURA) {
      switchMode("hearaura");
    } else if (id === MENU_IDS.SAFETY) {
      switchMode("safety");
    }
    return;
  }

  const eventType =
    event.sysEvent?.eventType ??
    event.textEvent?.eventType ??
    event.listEvent?.eventType;

  if (eventType === OsEventTypeList.DOUBLE_CLICK_EVENT) {
    void requestExitDialog();
  } else if (eventType === OsEventTypeList.LONG_PRESS_EVENT) {
    void triggerSoftwareHold("g2_long_press");
  } else if (
    eventType === OsEventTypeList.CLICK_EVENT ||
    eventType === OsEventTypeList.SCROLL_BOTTOM_EVENT
  ) {
    stepForward();
  } else if (eventType === OsEventTypeList.SCROLL_TOP_EVENT) {
    stepBackward();
  } else if (eventType === OsEventTypeList.FOREGROUND_ENTER_EVENT) {
    scheduleRender();
  }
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
  void refreshLiveGate();
  pollTimer = window.setInterval(() => {
    if ((state.mode === "live" || state.mode === "microduck") && gateUrl) {
      void refreshLiveGate();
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
  el<HTMLButtonElement>("sim-tap").addEventListener("click", stepForward);
  el<HTMLButtonElement>("sim-prev").addEventListener("click", stepBackward);
  el<HTMLButtonElement>("sim-clear-practice").addEventListener("click", () => {
    state.practiceHoldLatched = false;
    state.holdBanner = "";
    setHoldStatus(
      "Practice simulation reset (live robot HOLD can only be released at the robot)."
    );
    scheduleRender();
  });
  el<HTMLButtonElement>("sim-exit").addEventListener("click", () => {
    void requestExitDialog();
  });

  el<HTMLButtonElement>("btn-duck-source").addEventListener("click", () => {
    state.microduckUseLive = !state.microduckUseLive;
    if (state.microduckUseLive && gateUrl) {
      void refreshLiveGate();
    } else {
      scheduleRender();
    }
  });
  el<HTMLButtonElement>("btn-duck-refresh").addEventListener("click", () => {
    if (state.microduckUseLive) {
      void refreshLiveGate();
    } else {
      state.microduckIndex =
        (state.microduckIndex + 1) % MICRODUCK_PRACTICE_SCENARIOS.length;
      scheduleRender();
    }
  });
  el<HTMLButtonElement>("btn-duck-propose").addEventListener("click", () => {
    void runSelectedDuckProposal();
  });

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

  el<HTMLFormElement>("gate-form").addEventListener("submit", (evt) => {
    evt.preventDefault();
    const input = el<HTMLInputElement>("gate-url");
    try {
      gateUrl = normalizeLocalEndpointUrl(input.value);
      input.value = gateUrl;
      void writeStored(STORAGE_GATE_URL, gateUrl);
      setHoldStatus(
        gateUrl
          ? `Saved local robot-gate URL: ${gateUrl}`
          : "Cleared local robot-gate URL (Practice mode active)."
      );
      void refreshLiveGate();
    } catch (err) {
      setHoldStatus(err instanceof Error ? err.message : "Invalid URL.");
    }
  });

  el<HTMLButtonElement>("btn-toggle-poll").addEventListener(
    "click",
    toggleLivePolling
  );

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
  captionUrl = await readStored(STORAGE_CAPTION_URL);
  const savedMode = await readStored(STORAGE_MODE);
  if (
    savedMode === "microduck" ||
    savedMode === "duck_moves" ||
    savedMode === "practice" ||
    savedMode === "live" ||
    savedMode === "hearaura" ||
    savedMode === "safety"
  ) {
    state.mode = savedMode;
  }
  el<HTMLInputElement>("gate-url").value = gateUrl;
  el<HTMLInputElement>("caption-url").value = captionUrl;

  if (bridge && bridgeHostActive) {
    setBridgePill("Even Bridge Active");
    bridge.onEvenHubEvent(handleEvenHubEvent);
    bridge.onDeviceStatusChanged((status) => {
      state.glassesConnected = status.connectType === DeviceConnectType.Connected;
      state.batteryLevel =
        typeof status.batteryLevel === "number" ? status.batteryLevel : null;
      scheduleRender();
    });
    try {
      const info = await bridge.getDeviceInfo();
      if (info?.status) {
        state.glassesConnected =
          info.status.connectType === DeviceConnectType.Connected;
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

  if ((state.mode === "live" || state.microduckUseLive) && gateUrl) {
    await refreshLiveGate();
  } else {
    scheduleRender();
  }
}

void boot();
