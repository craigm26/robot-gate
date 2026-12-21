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
  sendSoftwareHoldToGate,
  type LiveGateSnapshot,
} from "./gate-client.ts";
import {
  buildRebuildPage,
  buildStartupPage,
  formatHudText,
  MENU_IDS,
  type HudMode,
  type HudState,
} from "./hud-layout.ts";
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
    activitySummary: "Enter your local robot-gate URL on the phone view.",
    pendingPhoneApproval: false,
    thermalPeakC: null,
    thermalTrustworthy: null,
  };
}

const state: HudState = {
  mode: "practice",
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
  return Boolean(w.flutter_inappwebview && typeof w.flutter_inappwebview.callHandler === "function");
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
      // Ignore host storage write error when running outside Even App.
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

  const allModes: HudMode[] = ["practice", "live", "hearaura", "safety"];
  for (const m of allModes) {
    el<HTMLElement>(`panel-${m}`).classList.toggle("hidden", m !== state.mode);
  }

  // Practice list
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

  // Live details box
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
    scheduleRender();
    return;
  }
  state.liveGate = await pollLocalRobotGate(gateUrl);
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
  if (state.mode === "practice") {
    state.practiceIndex = (state.practiceIndex + 1) % PRACTICE_SCENARIOS.length;
    scheduleRender();
  } else if (state.mode === "hearaura") {
    state.cardIndex = (state.cardIndex + 1) % HEARAURA_QUICK_CARDS.length;
    scheduleRender();
  } else if (state.mode === "live") {
    void refreshLiveGate();
  } else {
    state.mode = "practice";
    scheduleRender();
  }
}

function stepBackward(): void {
  if (state.holdBanner) {
    state.holdBanner = "";
    scheduleRender();
    return;
  }
  if (state.mode === "practice") {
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
    state.mode = "practice";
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
  setHoldStatus("Exit dialog requested (on G2 glasses this opens the Even OS exit prompt).");
}

function switchMode(next: HudMode): void {
  state.mode = next;
  state.holdBanner = "";
  void writeStored(STORAGE_MODE, next);
  if (next === "live" && gateUrl) {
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
    if (state.mode === "live" && gateUrl) {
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
    setHoldStatus("Practice simulation reset (live robot HOLD can only be released at the robot).");
    scheduleRender();
  });
  el<HTMLButtonElement>("sim-exit").addEventListener("click", () => {
    void requestExitDialog();
  });

  document.querySelectorAll<HTMLButtonElement>(".tab[data-mode]").forEach((tab) => {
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

  // Restore saved user settings
  gateUrl = await readStored(STORAGE_GATE_URL);
  captionUrl = await readStored(STORAGE_CAPTION_URL);
  const savedMode = await readStored(STORAGE_MODE);
  if (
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

  if (state.mode === "live" && gateUrl) {
    await refreshLiveGate();
  } else {
    scheduleRender();
  }
}

void boot();
