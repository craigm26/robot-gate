/**
 * The phone page: the shared status block, the gate address, details, what the glasses show, and
 * the lab pages behind their switch. It draws and listens; it decides nothing and sends nothing.
 */
import { GraftGlance, type GlanceView } from "../../ui/glance-card.js";
import { FLEET_MISSION_PRESETS } from "./fleet-autonomy.ts";
import { activeMicroduckSnapshot, HOME_ITEMS, runnerState, type HudMode, type HudState, type RenderedPage } from "./hud-layout.ts";
import { clockWords, detailLines } from "./lens.ts";
import type { LensSender } from "./lens-sender.ts";
import { formatThermalHistoryTrend, MICRODUCK_MOVE_PRESETS, MICRODUCK_PRACTICE_SCENARIOS, renderAzimuthRadarBar } from "./microduck.ts";
import { HEARAURA_QUICK_CARDS, PRACTICE_SCENARIOS } from "./practice-cell.ts";
import { SOFTWARE_HOLD_LABEL } from "./safety.ts";
import { QUICK_VOICE_PHRASES, renderAudioMeterBar } from "./voice-intent.ts";

export interface PhoneActions {
  hold(): void;
  resetPractice(): void;
  saveGate(url: string, token: string): string;
  setLab(on: boolean): void;
  openMode(mode: HudMode): void;
  up(): void;
  down(): void;
  tap(): void;
  back(): void;
  longPress(): void;
  practiceNod(): void;
  toggleNod(): void;
  toggleMic(source: "glasses" | "phone"): void;
  listen(): void;
  phrase(text: string): void;
  runner(action: "start" | "step" | "stop"): void;
  mission(): void;
  readAgain(): void;
  checkDuck(): void;
  checkArm(pose: string): void;
  confirm(heldMs: number): void;
  saveCaption(url: string): string;
  redraw(): void;
}

export interface PhoneInfo {
  bridge: boolean;
  sender: Pick<LensSender, "shown" | "shownAt" | "refused"> | null;
  token: boolean;
  address: string;
  kind: "starting" | "practice" | "none" | "real";
  /** The page the glasses should show now. */
  page: RenderedPage;
}

export function el<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Missing DOM element #${id}`);
  return found as T;
}

/** Text is written only when it differs, so nothing is read out twice and a selection stays. */
function put(id: string, text: string): void {
  const node = el(id);
  if (node.textContent !== text) node.textContent = text;
}

/** The step says "Open Graft Assist and ..." on the glasses. This page is Graft Assist. */
function hereView(v: GlanceView): GlanceView {
  const open = "Open Graft Assist and ";
  if (!v.action?.text.startsWith(open)) return v;
  const rest = v.action.text.slice(open.length);
  return { ...v, action: { ...v.action, place: "On this page", text: rest[0].toUpperCase() + rest.slice(1) } };
}

const LAB_PANELS: HudMode[] = ["home", "voice", "fleet", "microduck", "duck_moves", "arm", "hearaura", "safety"];

export function createPhonePage(state: HudState, on: PhoneActions) {
  let kind: PhoneInfo["kind"] = "starting";
  const card = GraftGlance.mount({
    bar: el("glance-bar"),
    body: el("glance-body"),
    onHold: on.hold,
    extra: (v) => (v.code === "practice_hold" ? { label: "Reset practice HOLD", run: on.resetPractice } : null),
  });
  const dark = window.matchMedia("(prefers-color-scheme: dark)");
  card.theme(dark.matches);
  dark.addEventListener("change", () => card.theme(dark.matches));
  put("hold-label", SOFTWARE_HOLD_LABEL);
  const origin = window.location.origin;
  put("page-origin", /^https?:\/\//.test(origin) ? origin : "(no address)");
  const none = document.getElementById("no-origin");
  if (none) none.hidden = /^https?:\/\//.test(origin);

  const click = (id: string, run: () => void): void => el(id).addEventListener("click", run);

  el("gate-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const url = el<HTMLInputElement>("gate-url");
    url.value = on.saveGate(url.value, el<HTMLInputElement>("gate-token").value);
  });
  const lab = el<HTMLInputElement>("chk-lab");
  lab.addEventListener("change", () => on.setLab(lab.checked));
  document.querySelectorAll<HTMLButtonElement>(".tab[data-mode]").forEach((tab) => {
    tab.addEventListener("click", () => on.openMode(tab.dataset.mode as HudMode));
  });

  click("sim-up", on.up);
  click("sim-down", on.down);
  click("sim-click", on.tap);
  click("sim-hold", on.longPress);
  click("sim-exit", on.back);
  click("sim-nod", on.practiceNod);
  click("btn-toggle-nod", on.toggleNod);
  click("btn-voice-g2", () => on.toggleMic("glasses"));
  click("btn-voice-phone", () => on.toggleMic("phone"));
  click("btn-voice-speech", on.listen);
  el("voice-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = el<HTMLInputElement>("voice-input");
    const text = input.value.trim();
    input.value = "";
    if (text) on.phrase(text);
  });
  click("btn-auto-start", () => on.runner("start"));
  click("btn-auto-step", () => on.runner("step"));
  click("btn-auto-stop", () => on.runner("stop"));
  click("btn-dispatch-mission", on.mission);
  click("btn-duck-refresh", on.readAgain);
  click("btn-duck-propose", on.checkDuck);
  click("btn-arm-home", () => on.checkArm("home"));
  click("btn-arm-ready", () => on.checkArm("ready"));

  /** A button that counts only when a person holds it: the time is measured, never assumed. */
  function holdToRun(id: string): void {
    const button = el(id);
    let since: number | null = null;
    const down = (): void => {
      since ??= performance.now();
      button.classList.add("pressed");
    };
    const up = (): void => {
      if (since === null) return;
      const held = performance.now() - since;
      cancel();
      on.confirm(held);
    };
    const cancel = (): void => {
      since = null;
      button.classList.remove("pressed");
    };
    button.addEventListener("pointerdown", down);
    button.addEventListener("pointerup", up);
    button.addEventListener("pointercancel", cancel);
    button.addEventListener("pointerleave", cancel);
    button.addEventListener("blur", cancel);
    button.addEventListener("contextmenu", (e) => e.preventDefault());
    button.addEventListener("keydown", (e) => {
      if (e.key === " " || e.key === "Enter") {
        e.preventDefault();
        down();
      }
    });
    button.addEventListener("keyup", (e) => {
      if (e.key === " " || e.key === "Enter") up();
    });
  }
  holdToRun("btn-duck-execute");
  holdToRun("btn-arm-exec");

  const stop = el<HTMLInputElement>("chk-stop-means");
  const moves = el<HTMLInputElement>("chk-live-dispatch");
  stop.addEventListener("change", () => {
    state.stopMeansConfirmed = stop.checked;
    if (!stop.checked) state.liveDispatchArmed = false;
    on.redraw();
  });
  moves.addEventListener("change", () => {
    state.liveDispatchArmed = moves.checked && state.stopMeansConfirmed;
    if (moves.checked && !state.stopMeansConfirmed) put("lab-status", "Tick the box about the robot's own stop first.");
    on.redraw();
  });

  el("caption-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = el<HTMLInputElement>("caption-url");
    input.value = on.saveCaption(input.value);
  });
  click("btn-clear-caption", () => {
    el<HTMLInputElement>("caption-url").value = on.saveCaption("");
  });

  /** A list of buttons. It is built again only when its words change, so the focus stays. */
  function choices(id: string, items: Array<[string, string]>, selected: number, pick: (index: number) => void): void {
    const box = el(id);
    const key = JSON.stringify(items);
    if (box.dataset.key !== key) {
      box.dataset.key = key;
      box.replaceChildren(
        ...items.map(([title, sub], index) => {
          const button = document.createElement("button");
          button.type = "button";
          button.className = "item-btn";
          for (const [cls, text] of [["item-title", title], ["item-sub", sub]]) {
            if (!text) continue;
            const span = document.createElement("span");
            span.className = cls;
            span.textContent = text;
            button.append(span);
          }
          button.addEventListener("click", () => pick(index));
          return button;
        }),
      );
    }
    Array.from(box.children).forEach((child, index) => child.classList.toggle("selected", index === selected));
  }

  function drawLab(): void {
    const mode = LAB_PANELS.includes(state.mode) ? state.mode : "home";
    document.querySelectorAll<HTMLButtonElement>(".tab[data-mode]").forEach((tab) => {
      tab.classList.toggle("active", tab.dataset.mode === mode);
      tab.setAttribute("aria-selected", tab.dataset.mode === mode ? "true" : "false");
    });
    for (const m of LAB_PANELS) el(`panel-${m}`).hidden = m !== mode;
    const real = kind !== "practice";
    put("lab-source", real ? "These pages use your gate." : "These pages show sample data. No robot is connected.");
    stop.checked = state.stopMeansConfirmed;
    moves.checked = state.liveDispatchArmed;
    put("btn-toggle-nod", state.imuNodEnabled ? "Nod to run a checked move: on" : "Nod to run a checked move: off");

    choices("home-list", HOME_ITEMS.slice(0, -1).map((label) => [label, ""]), state.homeIndex, (i) =>
      on.openMode((["voice", "fleet", "microduck", "duck_moves", "arm", "hearaura"] as const)[i]));

    const mic = (source: "glasses" | "phone"): boolean => state.voiceMicOpen && state.voiceSource === source;
    put("btn-voice-g2", mic("glasses") ? "Stop glasses microphone" : "Start glasses microphone");
    put("btn-voice-phone", mic("phone") ? "Stop phone microphone" : "Start phone microphone");
    put("voice-details", [
      `Loudness: ${renderAudioMeterBar(state.voiceAudioLevel)}`,
      `Last phrase: ${state.lastVoiceTranscript || "none"}`,
      state.lastVoiceSummary,
    ].filter(Boolean).join("\n"));
    choices("voice-phrase-list", QUICK_VOICE_PHRASES.map((p) => [p.label, `"${p.phrase}"`]), state.voicePhraseIndex, (i) => {
      state.voicePhraseIndex = i;
      on.phrase(QUICK_VOICE_PHRASES[i].phrase);
    });

    const fb = state.fleetBoard;
    const au = state.autonomy;
    put("fleet-details", [
      `Runner: ${runnerState(au)}`,
      `Last answer: ${au.lastEvent}`,
      fb.reachable ? `Robots: ${fb.robots.length}` : fb.note,
      ...fb.robots.map((r) => `  ${r.label}: ${r.state}`),
      `Open tasks: ${fb.tasks.length}`,
      ...fb.tasks.slice(0, 4).map((t) => `  ${t.title}`),
    ].join("\n"));
    choices("fleet-missions", FLEET_MISSION_PRESETS.map((m) => [m.title, ""]), state.fleetMissionIndex, (i) => {
      state.fleetMissionIndex = i;
      on.redraw();
    });

    const duck = activeMicroduckSnapshot(state);
    const th = duck.thermal;
    const celsius = (t: number | null): string => (t === null ? "not known" : `${t.toFixed(1)} C`);
    put("microduck-details", duck.reachable
      ? [
          duck.scenarioLabel,
          `HOLD on the duck: ${duck.held ? "on" : "not on"}`,
          `Battery: ${duck.batteryV === null ? "not known" : `${duck.batteryV.toFixed(1)} V${duck.batteryBelowFloor ? ", too low" : ""}`}`,
          th.trustworthy ? `Hottest: ${celsius(th.maxTempC)}. Average: ${celsius(th.meanTempC)}.` : "The heat sensor gives no usable picture. Do not read this as cool.",
          th.trustworthy ? renderAzimuthRadarBar(th) : "",
          th.trustworthy ? formatThermalHistoryTrend(duck.thermalHistoryPeakC) : "",
          duck.note,
        ].filter(Boolean).join("\n")
      : duck.note);
    el("microduck-scenario-list").hidden = real;
    choices("microduck-scenario-list", MICRODUCK_PRACTICE_SCENARIOS.map((s) => [s.scenarioLabel, s.note]), state.microduckIndex, (i) => {
      state.microduckIndex = i;
      on.redraw();
    });

    choices("duck-moves-list", MICRODUCK_MOVE_PRESETS.map((m) => [m.label, `${m.twist.vx.toFixed(2)} m/s, ${m.twist.duration_s.toFixed(1)} s`]), state.duckMoveIndex, (i) => {
      state.duckMoveIndex = i;
      state.lastDuckProposal = null;
      state.lastExecutionStatus = "";
      on.redraw();
    });
    put("duck-proposal-box", [state.lastDuckProposal?.reason ?? "Not checked yet.", state.lastExecutionStatus].filter(Boolean).join("\n"));
    put("live-details", [state.lastArmProposal?.summary ?? "No pose was checked yet.", state.lastExecutionStatus].filter(Boolean).join("\n"));
    el("practice-list").hidden = real;
    el("sim-nod").hidden = real;
    choices("practice-list", PRACTICE_SCENARIOS.map((s) => [`Sample: ${s.title}`, s.summary]), state.practiceIndex, (i) => {
      state.practiceIndex = i;
      on.redraw();
    });

    put("hearaura-card-stage", HEARAURA_QUICK_CARDS[state.cardIndex].phoneLargeText);
    choices("hearaura-card-buttons", HEARAURA_QUICK_CARDS.map((c) => [c.label, c.glassesText]), state.cardIndex, (i) => {
      state.cardIndex = i;
      on.redraw();
    });
  }

  function drawLens(info: PhoneInfo, now: Date): void {
    const { sender } = info;
    const live = Boolean(sender?.shown) && state.glassesConnected;
    const page = live && sender?.shown ? sender.shown : info.page;
    put("lens-header", page.header);
    put("lens-body", page.items ? page.items.join("\n") : page.body);
    put("lens-footer", page.footer);
    const at = live && sender?.shownAt ? clockWords(sender.shownAt, now) : "";
    put("lens-status", live && sender?.refused
      ? "The glasses did not take the new page. They show an old one."
      : live ? `The glasses took this page at ${at}.`
        : info.bridge && state.glassesConnected && sender?.refused ? "The glasses did not take the page. They show nothing new."
          : "The glasses are not connected. This is the page they would show.");
    el("lens-status").classList.toggle("bad", Boolean(sender?.refused) && state.glassesConnected);
    const worn = state.glassesWearing === true ? ", worn" : state.glassesWearing === false ? ", not worn" : "";
    put("device-meta", state.glassesConnected ? `Glasses connected${worn}${state.batteryLevel === null ? "" : `, battery ${state.batteryLevel}%`}` : "");
  }

  return {
    say: (text: string): void => put("page-status", text),
    captionStatus: (text: string): void => put("caption-status", text),
    /** Put the saved values into the form. */
    fill(url: string, token: string, caption: string): void {
      el<HTMLInputElement>("gate-url").value = url;
      el<HTMLInputElement>("gate-token").value = token;
      el<HTMLInputElement>("caption-url").value = caption;
    },
    draw(info: PhoneInfo): void {
      const v = state.cell;
      if (!v) return;
      kind = info.kind;
      card.draw(hereView(v));
      put("gate-state", info.kind === "real"
        ? `Saved: ${info.address}${info.token ? ", with a token" : ", no token"}`
        : info.kind === "starting" ? "" : "No gate address is saved.");
      // True until this gate has answered this page.
      el("gate-warning").hidden = Boolean(v.last);
      lines("details-list", detailLines(v));
      lab.checked = state.labOn;
      el("lab").hidden = !state.labOn;
      if (state.labOn) drawLab();
      drawLens(info, v.now);
    },
  };
}

function lines(id: string, items: string[]): void {
  const box = el(id);
  const key = JSON.stringify(items);
  if (box.dataset.key === key) return;
  box.dataset.key = key;
  box.replaceChildren(
    ...items.map((line) => {
      const li = document.createElement("li");
      li.textContent = line;
      return li;
    }),
  );
}
