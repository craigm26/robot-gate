/**
 * Graft Assist: starts the app, listens to the glasses and the phone page, and keeps both drawn.
 *
 * What the cell is doing comes from src/cell.ts, the lens pages from src/hud-layout.ts, and the
 * phone page from src/phone.ts. A long press on the ring or a temple is always HOLD, on every page,
 * and does nothing else.
 */
import {
  AudioInputSource,
  DeviceConnectType,
  EventSourceType,
  ImuReportPace,
  OsEventTypeList,
  waitForEvenAppBridge,
  type DeviceStatus,
  type EvenAppBridge,
  type EvenHubEvent,
} from "@evenrealities/even_hub_sdk";
import { CellLink, READ_EVERY_MS } from "./cell.ts";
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
  liveGateFrom,
  pollAutonomyRunner,
  pollFleetBoard,
  pollLocalCaptionFeed,
  pollMicroduckTelemetry,
  proposeArmPose,
  proposeMicroduckMove,
  sendNaturalLanguageCommand,
} from "./gate-client.ts";
import {
  formatHudText,
  heartbeatAllowed,
  HOME_ITEMS,
  MENU_IDS,
  shownMode,
  type HudMode,
  type HudState,
} from "./hud-layout.ts";
import { detailPages } from "./lens.ts";
import { LensSender } from "./lens-sender.ts";
import { MICRODUCK_MOVE_PRESETS, MICRODUCK_PRACTICE_SCENARIOS, simulatePracticeProposal } from "./microduck.ts";
import { createPhonePage } from "./phone.ts";
import { HEARAURA_QUICK_CARDS, PRACTICE_SCENARIOS } from "./practice-cell.ts";
import { MIN_HOLD_CONFIRM_MS, normalizeLocalEndpointUrl } from "./safety.ts";
import { computePcmRmsLevel, ImuNodDetector, parseVoiceCommand, QUICK_VOICE_PHRASES } from "./voice-intent.ts";

const KEYS = {
  url: "graft_assist_gate_url",
  token: "graft_assist_gate_token",
  caption: "graft_assist_caption_url",
  mode: "graft_assist_mode",
  /** A gate address was saved at some time: from then on this is never a practice cell. */
  seen: "graft_assist_gate_seen",
  lab: "graft_assist_lab",
} as const;
const BRIDGE_LIMIT_MS = 2000;
const START_LIMIT_MS = 3000;
const LAB_EVERY_MS = 5000;

let bridge: EvenAppBridge | null = null;
let sender: LensSender | null = null;
let deviceSeen = false;
let gateUrl = "";
let gateToken = "";
let captionUrl = "";
let labReading = false;
/** Heartbeats only keep alive a run that a person started on this page. */
let startedHere = false;
let proposalAtMs = 0;
let lastAudioDrawMs = 0;
const nod = new ImuNodDetector();

// --- Storage ------------------------------------------------------------------------------------

const within = <T>(call: Promise<T>, ms: number, otherwise: T): Promise<T> =>
  Promise.race([call.catch(() => otherwise), new Promise<T>((resolve) => setTimeout(() => resolve(otherwise), ms))]);

function readHere(key: string): string {
  try {
    return window.localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

async function readStored(key: string): Promise<string> {
  const kept = bridge ? await within(bridge.getLocalStorage(key), BRIDGE_LIMIT_MS, "") : "";
  return kept || readHere(key);
}

async function writeStored(key: string, value: string): Promise<void> {
  try {
    if (value) window.localStorage.setItem(key, value);
    else window.localStorage.removeItem(key);
  } catch {
    // No storage in this view. The Even app keeps its own copy below.
  }
  if (bridge) await within(bridge.setLocalStorage(key, value), BRIDGE_LIMIT_MS, false);
}

// --- State --------------------------------------------------------------------------------------

const cell = new CellLink({ read: readStored, write: writeStored }, () => draw());

const state: HudState = {
  mode: "cell",
  cell: cell.view(),
  detailIndex: 0,
  labOn: false,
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
  liveDispatchArmed: false,
  stopMeansConfirmed: false,
  fleetUseLive: false,
  fleetBoard: createPracticeFleetBoard(),
  fleetMissionIndex: 0,
  autonomy: createInitialAutonomySnapshot(),
  microduckIndex: 0,
  microduckUseLive: false,
  microduckLive: { ...MICRODUCK_PRACTICE_SCENARIOS[0], source: "live", reachable: false, scenarioLabel: "Microduck", note: "Not read yet." },
  duckMoveIndex: 0,
  lastDuckProposal: null,
  lastExecutionStatus: "",
  practiceIndex: 0,
  lastArmProposal: null,
  liveGate: liveGateFrom("", null, "", new Date().toISOString()),
  cardIndex: 0,
  localCaptions: [],
  glassesConnected: false,
  glassesWearing: null,
  batteryLevel: null,
};

const real = (): boolean => cell.kind !== "practice";
const labOpen = (): boolean => state.labOn && state.mode !== "cell" && state.mode !== "details";

const phone = createPhonePage(state, {
  hold: () => void cell.hold("Graft Assist phone page"),
  resetPractice: () => cell.resetPracticeHold(),
  saveGate,
  setLab,
  openMode: setMode,
  up: () => step(-1),
  down: () => step(1),
  tap,
  back: () => void back(),
  longPress: () => void cell.hold("Graft Assist phone page"),
  practiceNod: () => {
    if (real()) say("The practice nod works only without a gate.");
    else void confirmMove("head_nod");
  },
  toggleNod: () => void toggleNod(),
  toggleMic: (source) => void toggleMic(source),
  listen,
  phrase: (text) => void runPhrase(text, true),
  runner: (action) => void runner(action),
  mission: () => void sendMission(),
  readAgain: () => void readLab(),
  checkDuck: () => void checkDuck(),
  checkArm: (pose) => void checkArm(pose),
  confirm: (heldMs) => void confirmMove("phone_hold", heldMs),
  saveCaption,
  redraw: () => draw(),
});

const say = (text: string): void => phone.say(text);

/** Draw both screens from what is known now. Nothing is sent to the glasses when nothing changed. */
function draw(): void {
  const view = cell.view();
  state.cell = view;
  state.fleetUseLive = real();
  state.microduckUseLive = real();
  if (real() && state.fleetBoard.source === "practice") {
    // Sample robots never stand on the page of a real gate, not even before its first answer.
    state.fleetBoard = { ...state.fleetBoard, source: "live", reachable: false, robots: [], tasks: [], note: "Not read yet." };
    state.autonomy = { ...createInitialAutonomySnapshot(), source: "live", stage: "unread", lastEvent: "Not read yet." };
  }
  state.liveGate = liveGateFrom(cell.address, view.fresh ? view.last?.glance ?? null : null, view.name, view.last?.at.toISOString() ?? "");
  if (!real() && view.status === "hold" && state.autonomy.running) {
    state.autonomy = stepPracticeAutonomy(state.autonomy, true);
  }
  const page = formatHudText(state);
  if (sender && (!deviceSeen || state.glassesConnected)) void sender.show(page);
  phone.draw({
    bridge: Boolean(bridge),
    sender,
    token: Boolean(gateToken),
    kind: cell.kind,
    address: cell.address,
    page,
  });
}

// --- Pages --------------------------------------------------------------------------------------

function setMode(next: HudMode): void {
  if (state.voiceMicOpen && next !== "voice") void toggleMic(state.voiceSource);
  state.mode = next;
  state.detailIndex = 0;
  void writeStored(KEYS.mode, next);
  draw();
  if (labOpen()) void readLab();
}

function setLab(on: boolean): void {
  state.labOn = on;
  void writeStored(KEYS.lab, on ? "on" : "");
  if (!on) {
    if (state.imuNodEnabled) void toggleNod();
    state.liveDispatchArmed = false;
    if (state.mode !== "details") setMode("cell");
  }
  draw();
}

function activateHomeItem(index: number): void {
  const pages: HudMode[] = ["voice", "fleet", "microduck", "duck_moves", "arm", "hearaura"];
  if (index === HOME_ITEMS.length - 1) void cell.hold("Even G2 list");
  else if (pages[index]) setMode(pages[index]);
}

function step(by: 1 | -1): void {
  const move = (index: number, count: number): number => (index + by + count) % count;
  const mode = shownMode(state);
  if (mode === "details" && state.cell) state.detailIndex = move(state.detailIndex, detailPages(state.cell).length);
  else if (mode === "home") state.homeIndex = move(state.homeIndex, HOME_ITEMS.length);
  else if (mode === "voice") state.voicePhraseIndex = move(state.voicePhraseIndex, QUICK_VOICE_PHRASES.length);
  else if (mode === "fleet") state.fleetMissionIndex = move(state.fleetMissionIndex, FLEET_MISSION_PRESETS.length);
  else if (mode === "microduck" && !real()) state.microduckIndex = move(state.microduckIndex, MICRODUCK_PRACTICE_SCENARIOS.length);
  else if (mode === "duck_moves") {
    state.duckMoveIndex = move(state.duckMoveIndex, MICRODUCK_MOVE_PRESETS.length);
    // A check belongs to the move it was made for.
    state.lastDuckProposal = null;
    state.lastExecutionStatus = "";
  } else if (mode === "arm" && !real()) state.practiceIndex = move(state.practiceIndex, PRACTICE_SCENARIOS.length);
  else if (mode === "hearaura") state.cardIndex = move(state.cardIndex, HEARAURA_QUICK_CARDS.length);
  draw();
}

/** One tap. On Cell and Details it only turns the page: it never sends anything. */
function tap(): void {
  const mode = shownMode(state);
  const v = state.cell;
  if (mode === "cell") {
    if (v && (v.hold === "sending" || v.status === "hold_failed")) return;
    setMode("details");
  } else if (mode === "details") setMode("cell");
  else if (mode === "home") activateHomeItem(state.homeIndex);
  else if (mode === "voice") void runPhrase(QUICK_VOICE_PHRASES[state.voicePhraseIndex].phrase, false);
  else if (mode === "fleet") {
    if (real()) void readLab();
    else void runner("step");
  } else if (mode === "microduck") {
    if (real()) void readLab();
    else step(1);
  } else if (mode === "duck_moves") void checkDuck();
  else if (mode === "arm") {
    if (!real()) void checkArm("home");
  } else if (mode === "hearaura") step(1);
  else setMode("home");
}

/** Two taps: back, and on the Cell page the glasses ask if the app should close. */
async function back(): Promise<void> {
  const mode = shownMode(state);
  if (mode !== "cell") return setMode(mode === "details" || mode === "home" ? "cell" : "home");
  if (state.mode !== "cell") return setMode("cell");
  if (state.cell?.hold === "sending") return;
  if (bridge) await within(bridge.shutDownPageContainer(1), BRIDGE_LIMIT_MS, false);
  else say("On the glasses, two taps here ask if the app should close.");
}

// --- Events from the glasses --------------------------------------------------------------------

function pressedWith(source: EventSourceType | undefined): string {
  if (source === EventSourceType.TOUCH_EVENT_FROM_RING) return "Even G2 ring, long press";
  if (source === EventSourceType.TOUCH_EVENT_FROM_GLASSES_R) return "Even G2 right temple, long press";
  if (source === EventSourceType.TOUCH_EVENT_FROM_GLASSES_L) return "Even G2 left temple, long press";
  return "Even G2, long press";
}

function onEvent(event: EvenHubEvent): void {
  // First of all: a long press is HOLD, in whichever form and on whichever page it comes.
  const parts = [event.sysEvent, event.textEvent, event.listEvent];
  if (parts.some((p) => p?.eventType === OsEventTypeList.LONG_PRESS_EVENT)) {
    void cell.hold(pressedWith(event.sysEvent?.eventSource));
    return;
  }
  if (event.menuItemClickEvent) {
    const id = event.menuItemClickEvent.itemID;
    if (id === MENU_IDS.HOLD) void cell.hold("Even G2 menu");
    else if (id === MENU_IDS.CELL) setMode("cell");
    else if (id === MENU_IDS.DETAILS) setMode("details");
    else if (id === MENU_IDS.LAB && state.labOn) setMode("home");
    return;
  }
  if (event.audioEvent) {
    state.voiceAudioLevel = computePcmRmsLevel(event.audioEvent.audioPcm);
    state.voiceSpeakerRole = event.audioEvent.speakerRole ?? "unknown";
    state.voiceDirectionDeg = event.audioEvent.direction ?? null;
    if (shownMode(state) === "voice" && Date.now() - lastAudioDrawMs > 500) {
      lastAudioDrawMs = Date.now();
      draw();
    }
    return;
  }
  if (event.sysEvent?.imuData) {
    onImu(event.sysEvent.imuData.z);
    return;
  }
  const part = event.sysEvent ?? event.textEvent ?? event.listEvent;
  if (!part) return;
  // The number of a tap, and of the first list row, is 0. The app leaves a 0 out of its message.
  const type = part.eventType ?? OsEventTypeList.CLICK_EVENT;
  if (event.listEvent && shownMode(state) === "home") {
    const index = event.listEvent.currentSelectItemIndex ?? 0;
    if (index < 0 || index >= HOME_ITEMS.length) return;
    state.homeIndex = index;
    if (type === OsEventTypeList.CLICK_EVENT) return activateHomeItem(index);
    if (type !== OsEventTypeList.DOUBLE_CLICK_EVENT) return draw();
  }
  if (type === OsEventTypeList.DOUBLE_CLICK_EVENT) void back();
  else if (type === OsEventTypeList.CLICK_EVENT) tap();
  else if (type === OsEventTypeList.SCROLL_BOTTOM_EVENT) step(1);
  else if (type === OsEventTypeList.SCROLL_TOP_EVENT) step(-1);
  else if (type === OsEventTypeList.FOREGROUND_ENTER_EVENT) {
    sender?.forget();
    cell.awake();
    draw();
  }
}

function onImu(z: number | undefined): void {
  const mode = shownMode(state);
  if (!state.imuNodEnabled || typeof z !== "number" || !nod.ingest(z, Date.now())) return;
  if (Date.now() - proposalAtMs >= MIN_HOLD_CONFIRM_MS && (mode === "duck_moves" || mode === "arm")) void confirmMove("head_nod");
}

function onDevice(status: DeviceStatus): void {
  const connected = status.connectType === DeviceConnectType.Connected;
  if (connected && deviceSeen && !state.glassesConnected) sender?.forget();
  deviceSeen = true;
  state.glassesConnected = connected;
  // Worn counts only when the glasses say so now.
  if (!connected) state.glassesWearing = null;
  else if (typeof status.isWearing === "boolean") state.glassesWearing = status.isWearing;
  state.batteryLevel = typeof status.batteryLevel === "number" ? status.batteryLevel : null;
  draw();
}

// --- The gate address ---------------------------------------------------------------------------

function saveGate(url: string, token: string): string {
  try {
    gateUrl = normalizeLocalEndpointUrl(url);
  } catch (err) {
    say(err instanceof Error ? err.message : "This address does not work.");
    return url;
  }
  gateToken = token.trim();
  void writeStored(KEYS.url, gateUrl);
  void writeStored(KEYS.token, gateToken);
  if (gateUrl) void writeStored(KEYS.seen, "yes");
  forgetLab();
  say(gateUrl ? "Saved on this phone. Asking the gate now." : "The address is removed. No robot is connected.");
  void (async () => {
    await cell.connect(gateUrl, gateToken, Boolean(await readStored(KEYS.seen)));
    await cell.read();
  })();
  return gateUrl;
}

/** Another gate: nothing that was checked or read before counts for it. */
function forgetLab(): void {
  startedHere = false;
  state.lastDuckProposal = null;
  state.lastArmProposal = null;
  state.lastExecutionStatus = "";
  state.liveDispatchArmed = false;
  state.stopMeansConfirmed = false;
}

// --- Lab pages ----------------------------------------------------------------------------------

/** The lab pages' own reads: only for the lab page that is open now. */
async function readLab(): Promise<void> {
  if (labReading || !labOpen()) return;
  labReading = true;
  const url = gateUrl;
  try {
    if (state.mode === "fleet" && real()) {
      const [board, runnerNow] = await Promise.all([pollFleetBoard(url, gateToken), pollAutonomyRunner(url, gateToken)]);
      if (url !== gateUrl) return;
      state.fleetBoard = board;
      state.autonomy = runnerNow.error ? { ...state.autonomy, lastEvent: runnerNow.lastEvent } : runnerNow;
      if (!runnerNow.error && !runnerNow.running) startedHere = false;
    } else if ((state.mode === "microduck" || state.mode === "duck_moves") && real()) {
      const duck = await pollMicroduckTelemetry(url, gateToken);
      if (url !== gateUrl) return;
      state.microduckLive = duck;
    } else if (state.mode === "hearaura" && captionUrl) await readCaptions();
  } finally {
    labReading = false;
  }
  draw();
}

async function toggleMic(source: "glasses" | "phone"): Promise<void> {
  const open = !(state.voiceMicOpen && state.voiceSource === source);
  state.voiceSource = source;
  state.voiceMicOpen = false;
  state.voiceAudioLevel = 0;
  if (!bridge) state.lastVoiceSummary = "The microphone works only in the Even app.";
  else {
    const input = source === "glasses" ? AudioInputSource.Glasses : AudioInputSource.Phone;
    const ok = await within(bridge.audioControl(open, input), BRIDGE_LIMIT_MS, false);
    state.voiceMicOpen = open && ok;
    state.lastVoiceSummary = ok ? "" : "The Even app did not change the microphone.";
  }
  draw();
}

interface Recognizer {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
  onerror: ((e: { error: string }) => void) | null;
  start: () => void;
}

/** The phone's own speech service. Where it works out the words is up to its maker. */
function listen(): void {
  const w = window as unknown as Record<string, (new () => Recognizer) | undefined>;
  const Speech = w.SpeechRecognition ?? w.webkitSpeechRecognition;
  const note = (text: string): void => {
    state.lastVoiceSummary = text;
    draw();
  };
  if (!Speech) return note("This phone page has no speech service. Type the phrase.");
  try {
    const rec = new Speech();
    rec.lang = "en-US";
    rec.interimResults = false;
    rec.maxAlternatives = 1;
    rec.onresult = (ev) => {
      const heard = ev.results?.[0]?.[0]?.transcript ?? "";
      if (heard) void runPhrase(heard, false);
    };
    rec.onerror = () => note("The speech service gave no words. Type the phrase.");
    rec.start();
    note("Listening.");
  } catch {
    note("The speech service did not start. Type the phrase.");
  }
}

async function toggleNod(): Promise<void> {
  const on = !state.imuNodEnabled;
  nod.reset();
  const ok = bridge ? await within(bridge.imuControl(on, ImuReportPace.P200), BRIDGE_LIMIT_MS, false) : false;
  state.imuNodEnabled = on && ok;
  say(state.imuNodEnabled ? "A nod now runs a move that was checked." : on ? "The glasses did not switch the nod on." : "The nod is off.");
  draw();
}

/** Start, step or stop the runner. On a real gate this comes only from the phone page's buttons. */
async function runner(action: "start" | "step" | "stop"): Promise<void> {
  if (!real()) {
    state.autonomy =
      action === "stop"
        ? { ...state.autonomy, running: false, stage: "IDLE", lastEvent: "The practice run stopped." }
        : stepPracticeAutonomy({ ...state.autonomy, running: true }, state.cell?.status === "hold");
    return draw();
  }
  if (action !== "stop" && !cell.mayAskForMoves) {
    state.autonomy = { ...state.autonomy, lastEvent: "Not sent. HOLD is on, or the gate was not read in the last 10 seconds." };
    return draw();
  }
  const dryRun = !(state.liveDispatchArmed && state.stopMeansConfirmed);
  const now = await controlAutonomyRunner(gateUrl, action, dryRun, gateToken);
  state.autonomy = now.error ? { ...state.autonomy, lastEvent: now.lastEvent } : now;
  if (!now.error) startedHere = now.running && action !== "stop";
  draw();
}

async function heartbeat(): Promise<void> {
  if (!state.autonomy.running) return;
  if (!real()) {
    if (state.glassesWearing === false) return;
    state.autonomy = stepPracticeAutonomy(state.autonomy, state.cell?.status === "hold");
    return draw();
  }
  if (!startedHere || !gateUrl || !heartbeatAllowed(state)) return;
  const dryRun = !(state.liveDispatchArmed && state.stopMeansConfirmed);
  const now = await controlAutonomyRunner(gateUrl, "heartbeat", dryRun, gateToken);
  state.autonomy = now.error ? { ...state.autonomy, lastEvent: now.lastEvent } : now;
  if (!now.error && !now.running) startedHere = false;
  draw();
}

async function sendMission(title?: string, scopeUri?: string): Promise<void> {
  const preset = FLEET_MISSION_PRESETS[state.fleetMissionIndex];
  const mission = title ? { ...preset, title, scopeUri: scopeUri ?? preset.scopeUri } : preset;
  if (real()) {
    const res = await dispatchSwarmMission(gateUrl, mission, gateToken);
    state.autonomy = { ...state.autonomy, lastEvent: res.message };
    draw();
    return readLab();
  }
  const { role, priority } = mission;
  const task = { id: `sample-${Date.now()}`, title: mission.title, role, scopeUri: mission.scopeUri, status: "open", priority };
  state.fleetBoard = { ...state.fleetBoard, tasks: [task, ...state.fleetBoard.tasks.slice(0, 5)] };
  state.autonomy = { ...state.autonomy, lastEvent: "Practice: the mission is on the sample list." };
  draw();
}

async function checkDuck(): Promise<void> {
  const preset = MICRODUCK_MOVE_PRESETS[state.duckMoveIndex];
  const index = state.duckMoveIndex;
  state.lastExecutionStatus = "";
  const res = real()
    ? await proposeMicroduckMove(gateUrl, preset, gateToken)
    : simulatePracticeProposal(preset, state.cell?.status === "hold");
  if (index !== state.duckMoveIndex) return;
  state.lastDuckProposal = res;
  proposalAtMs = Date.now();
  draw();
}

async function checkArm(pose: string): Promise<void> {
  state.lastExecutionStatus = "";
  state.lastArmProposal = null;
  draw();
  state.lastArmProposal = await proposeArmPose(cell.kind === "none" ? "" : gateUrl, pose, gateToken);
  if (cell.kind === "none" || cell.kind === "starting") {
    state.lastArmProposal = { ...state.lastArmProposal, ok: false, decision: "NO_ANSWER", planHash: null, summary: "No gate address is saved. Nothing was checked." };
  }
  proposalAtMs = Date.now();
  draw();
}

/** A person confirmed a checked move: the phone button held for a second, or a nod. Never a long press. */
async function confirmMove(method: "phone_hold" | "head_nod", holdDurationMs?: number): Promise<void> {
  const arm = state.mode === "arm";
  const armPlan = state.lastArmProposal?.ok ? state.lastArmProposal : null;
  const duckPlan = state.lastDuckProposal?.decision === "ALLOW" ? state.lastDuckProposal : null;
  if (!real()) {
    state.lastExecutionStatus = (arm ? armPlan : duckPlan) ? "Practice: nothing was sent. No robot is connected." : "Check the move first.";
    return draw();
  }
  const guard = {
    liveDispatchArmed: state.liveDispatchArmed,
    stopMeansConfirmed: state.stopMeansConfirmed,
    softwareHoldLatched: !cell.mayAskForMoves,
    proposalIdOrHash: (arm ? armPlan?.planHash : duckPlan?.proposalId) ?? null,
    confirmationMethod: method,
    holdDurationMs,
  };
  try {
    if (arm) state.lastExecutionStatus = (await executeArmPlan(gateUrl, armPlan?.planHash ?? null, guard, gateToken)).message;
    else if (duckPlan) state.lastExecutionStatus = (await executeMicroduckProposal(gateUrl, duckPlan, guard, gateToken)).message;
    else state.lastExecutionStatus = "Not sent. Check the move first.";
  } catch (err) {
    state.lastExecutionStatus = err instanceof Error ? err.message : "Not sent.";
  }
  draw();
}

/** Run a phrase. On a real gate, only a phrase typed or picked on the phone page may start something. */
async function runPhrase(text: string, onPhone: boolean): Promise<void> {
  const p = parseVoiceCommand(text);
  state.lastVoiceTranscript = p.normalized;
  state.lastVoiceSummary = p.summary;
  if (p.kind === "hold_all" || p.kind === "fleet_hold_scope") return cell.hold("Graft Assist phrase");
  if (real() && !onPhone && ["autonomy_start", "autonomy_step", "fleet_dispatch"].includes(p.kind)) {
    state.lastVoiceSummary = "With a real gate, do this on the phone page.";
    return draw();
  }
  if (p.kind === "autonomy_start" || p.kind === "autonomy_step" || p.kind === "autonomy_stop") {
    setMode("fleet");
    return runner(p.kind === "autonomy_start" ? "start" : p.kind === "autonomy_step" ? "step" : "stop");
  }
  if (p.kind === "fleet_dispatch") {
    setMode("fleet");
    return sendMission(p.missionTitle, p.scopeUri);
  }
  if (p.kind === "fleet_status") return setMode("fleet");
  if (p.kind === "duck_thermal") return setMode("microduck");
  if (p.kind === "duck_preset") {
    state.duckMoveIndex = Math.max(0, MICRODUCK_MOVE_PRESETS.findIndex((m) => m.id === p.presetId));
    setMode("duck_moves");
    return checkDuck();
  }
  if (p.kind === "arm_pose" && p.pose) {
    setMode("arm");
    return checkArm(p.pose);
  }
  if (p.kind === "hearaura_card") {
    state.cardIndex = p.cardIndex ?? state.cardIndex;
    return setMode("hearaura");
  }
  if (p.kind === "chat_command") {
    state.lastVoiceSummary = (await sendNaturalLanguageCommand(gateUrl, p.normalized, gateToken)).reply;
  }
  draw();
}

function saveCaption(url: string): string {
  try {
    captionUrl = normalizeLocalEndpointUrl(url);
  } catch (err) {
    phone.captionStatus(err instanceof Error ? err.message : "This address does not work.");
    return url;
  }
  void writeStored(KEYS.caption, captionUrl);
  state.localCaptions = [];
  if (captionUrl) void readCaptions().then(draw);
  else phone.captionStatus("No caption address is saved.");
  return captionUrl;
}

async function readCaptions(): Promise<void> {
  const snap = await pollLocalCaptionFeed(captionUrl);
  if (snap.ok) state.localCaptions = snap.lines;
  phone.captionStatus(snap.ok ? `Caption lines read: ${snap.lines.length}.` : snap.error ?? "The caption page does not answer.");
}

// --- Start --------------------------------------------------------------------------------------

function inEvenApp(): boolean {
  const host = (window as unknown as { flutter_inappwebview?: { callHandler?: unknown } }).flutter_inappwebview;
  return typeof host?.callHandler === "function";
}

async function loadSaved(): Promise<void> {
  const [url, token, caption, seen, lab] = await Promise.all(
    [KEYS.url, KEYS.token, KEYS.caption, KEYS.seen, KEYS.lab].map(readStored),
  );
  // A person who saved an address meanwhile wins.
  if (cell.kind === "real" && gateUrl && url !== gateUrl && readHere(KEYS.url) === gateUrl) return;
  gateUrl = url;
  gateToken = token;
  captionUrl = caption;
  state.labOn = lab === "on";
  phone.fill(url, token, caption);
  if (url && !seen) void writeStored(KEYS.seen, "yes");
  await cell.connect(url, token, Boolean(seen));
  void cell.read();
}

async function boot(): Promise<void> {
  draw();
  setInterval(() => void cell.read(), READ_EVERY_MS);
  setInterval(() => {
    cell.tick();
    draw();
  }, 1000);
  setInterval(() => void heartbeat(), 5000);
  setInterval(() => void readLab(), LAB_EVERY_MS);
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) cell.awake();
  });

  // An address kept in this page can be watched at once. The Even app's own storage comes later.
  if (readHere(KEYS.url)) await loadSaved();
  const connecting = waitForEvenAppBridge().then(async (found) => {
    if (!inEvenApp()) return;
    bridge = found;
    sender = new LensSender(found, () => draw());
    found.onEvenHubEvent(onEvent);
    found.onDeviceStatusChanged(onDevice);
    draw();
    void loadSaved();
    const info = await within(found.getDeviceInfo(), BRIDGE_LIMIT_MS, null);
    if (info?.status && !deviceSeen) onDevice(info.status);
  });
  await within(connecting, START_LIMIT_MS, undefined);
  if (cell.kind === "starting" && !bridge) await loadSaved();
}

void boot();
