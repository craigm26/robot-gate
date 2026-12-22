import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { validateEvenHubPageContainer } from "@evenrealities/even_hub_sdk";
import { lib, ready, vectors } from "./helpers/app.mjs";
import { glanceOf } from "../../scripts/glance.mjs";
import { asModule, CARD_FILE, EXPORT_LINE } from "../scripts/glance-card-module.mjs";

const { GraftGlance } = await import("../../ui/glance-card.js");
const lens = await lib("lens.ts");
const font = await lib("lens-font.ts");
const hud = await lib("hud-layout.ts");
const { createPracticeFleetBoard, createInitialAutonomySnapshot } = await lib("fleet-autonomy.ts");
const { MICRODUCK_PRACTICE_SCENARIOS } = await lib("microduck.ts");
const { QUICK_VOICE_PHRASES } = await lib("voice-intent.ts");

const NOW = new Date(2026, 11, 21, 21, 41);

/** The view of a recorded reply, `age` ms after it was read. `also(model)` can press HOLD. */
function viewOf(reply, { age = 0, also = () => {}, name } = {}) {
  let clock = 0;
  const model = GraftGlance.model({ clock: () => clock, wall: () => NOW });
  const glance = glanceOf(reply);
  model.answered(model.asking(), glance, { kind: "real", name: name ?? reply.robot?.cell_id ?? "" });
  clock = age;
  also(model);
  return { ...model.view(), last: { glance, ready: reply, at: NOW }, fresh: age <= 10000, stopKind: glance.stop_kind, now: NOW };
}
const failed = (m) => m.holdAnswered(m.holdSent(), "failed");
const incomplete = (m) => m.holdAnswered(m.holdSent(), "incomplete");
const STATES = { fresh: {}, "no answer": { age: 60000 }, sending: { also: (m) => m.holdSent() }, "HOLD FAILED": { also: failed }, incomplete: { also: incomplete }, "HOLD FAILED, no answer": { age: 60000, also: failed } };

const squash = (t) => t.replace(/\s+/g, " ");
function checkPage(page, where) {
  assert.ok(font.fits("header", page.header), `${where}: header too long: ${page.header}`);
  assert.ok(font.fits("footer", page.footer), `${where}: footer too long: ${page.footer}`);
  if (page.items) for (const item of page.items) assert.ok(font.fits("item", item), `${where}: item too long: ${item}`);
  else assert.ok(font.fits("body", page.body), `${where}: body too long:\n${font.wrap(page.body, font.ROOM.body.px).join("\n")}`);
  const all = `${page.header}\n${page.body}\n${page.footer}`;
  assert.match(all, /^[\x20-\x7e\n]*$/, `${where}: plain ASCII only`);
  assert.doesNotMatch(all, /\b(safe|safely|certified|guaranteed|safety-rated)\b|!(?!\]|!\])/i, `${where}: ${all}`);
  assert.doesNotMatch(all.replaceAll("so_arm101", ""), /\b[A-Z0-9]+_[A-Z0-9_]+\b|\b[a-z]+_[a-z_]+\b/, `${where}: raw code in\n${all}`);
  assert.match(page.footer, /^Long press: HOLD \(0 PL\/SIL\)\. /, where);
}

test("Cell page: every recorded state, in every situation, fits and keeps reason, step and stop whole", () => {
  assert.ok(vectors.length >= 41);
  for (const { name, ready: reply } of vectors) {
    for (const [what, how] of Object.entries(STATES)) {
      const v = viewOf(reply, how);
      const page = lens.cellPage(v);
      const where = `${name}, ${what}`;
      checkPage(page, where);
      const body = squash(page.body);
      if (v.urgent) assert.ok(body.includes(squash(v.urgent)), `${where}: stop now`);
      assert.ok(body.includes(squash(v.reason)), `${where}: reason`);
      if (v.hold !== "sending" && v.status !== "hold_failed" && v.action?.text) assert.ok(body.includes(squash(v.action.text)), `${where}: step`);
      assert.match(body, /9:41 pm/, `${where}: when it was read`);
      const mark = { green: "[OK] GREEN  ", amber: "[!] AMBER  ", hold: "[X] ON HOLD  ", hold_failed: "[!!] HOLD FAILED  " }[v.status];
      assert.ok(page.header.startsWith(mark), `${where}: ${page.header}`);
    }
  }
});

test("Cell page: the longest cell name is cut, never the status", () => {
  const page = lens.cellPage(viewOf(ready("ready"), { name: "Werkstatt Süd, the second arm by the long window next to the door" }));
  checkPage(page, "long name");
  assert.match(page.header, /^\[OK\] GREEN {2}Werkstatt Sud.*\.\.\.$/);
});

test("Details: every recorded state fits, and says what HOLD does", () => {
  for (const { name, ready: reply } of vectors) {
    for (const [what, how] of Object.entries(STATES)) {
      const pages = lens.detailPages(viewOf(reply, how));
      pages.forEach((p, i) => checkPage(p, `${name}, ${what}, details ${i + 1}`));
      const all = pages.map((p) => squash(p.body)).join(" ");
      assert.match(all, /HOLD stops the next move\. It does not cut the arm's power\./);
      assert.match(all, /Live check: /);
      // The short reply for a phone that is not confirmed yet says nothing about these.
      const short = reply.hold_latched === undefined;
      if (!short) assert.match(all, /Gate version/);
      if (short) assert.doesNotMatch(all, /No HOLD is on/, name);
    }
  }
  const held = lens.detailPages(viewOf(ready("hold_phone"))).map((p) => squash(p.body)).join(" ");
  assert.match(held, /pressed HOLD|HOLD .* at \d/);
  assert.match(held, /Only a person at the robot can release it\./);
});

test("the footer names the stop the robot has, and no E-stop where none is declared", () => {
  const foot = (name) => lens.cellPage(viewOf(ready(name))).footer;
  assert.match(foot("ready"), /red E-stop$/);
  assert.match(foot("hold_power_switch"), /power switch$/);
  assert.match(foot("hold_battery_or_unplug"), /unplug it$/);
  assert.match(foot("hold_none"), /No stop device: stay clear$/);
  assert.match(lens.footerOf({ ...viewOf(ready("ready")), stopKind: null }), /Emergency: robot's own stop$/);
});

test("the shared status block is loaded as it is, with one export line", () => {
  const source = fs.readFileSync(CARD_FILE, "utf8");
  assert.equal(asModule(source), source + EXPORT_LINE);
});

function labState(over = {}) {
  return {
    mode: "home", cell: viewOf(ready("ready")), detailIndex: 0, labOn: true, homeIndex: 0, voiceMicOpen: true, voiceSource: "glasses", voiceAudioLevel: 1,
    voiceSpeakerRole: "self", voiceDirectionDeg: 0, voicePhraseIndex: 0, lastVoiceTranscript: "check the long rack in the second aisle now", lastVoiceSummary: "Ask the gate for a plan.",
    imuNodEnabled: false, liveDispatchArmed: false, stopMeansConfirmed: false, fleetUseLive: true, fleetBoard: createPracticeFleetBoard(), fleetMissionIndex: 0,
    autonomy: { ...createInitialAutonomySnapshot(), running: true, lastEvent: "The gate refused: it wants a token it knows. Nothing was started." }, microduckIndex: 0, microduckUseLive: false,
    microduckLive: MICRODUCK_PRACTICE_SCENARIOS[0], duckMoveIndex: 0, lastDuckProposal: null, lastExecutionStatus: "", practiceIndex: 0, lastArmProposal: null,
    cardIndex: 0, localCaptions: [], glassesConnected: true, glassesWearing: false, batteryLevel: 80, ...over,
  };
}
const LAB = ["home", "voice", "fleet", "microduck", "duck_moves", "arm", "hearaura", "safety"];

test("lab pages: each one, with each item picked, fits and passes the SDK's own check", () => {
  for (const mode of LAB) {
    for (let i = 0; i < 12; i += 1) {
      const pick = { voicePhraseIndex: i % QUICK_VOICE_PHRASES.length, fleetMissionIndex: i, microduckIndex: i, duckMoveIndex: i, practiceIndex: i, cardIndex: i };
      const s = labState({ mode, ...pick, lastArmProposal: { summary: 'The gate allows "ready". Nothing moved. A card is waiting on the phone.' }, lastExecutionStatus: "The gate refused. The arm did not move. It needs approval on the phone first." });
      checkPage(hud.formatHudText(s), `${mode} ${i}`);
      assert.equal(validateEvenHubPageContainer(hud.buildStartupPage(s)).valid, true);
      assert.equal(validateEvenHubPageContainer(hud.buildRebuildPage(s)).valid, true);
    }
  }
});

test("a HOLD that is on, being sent or failed takes every lab page over", () => {
  const hold = viewOf(ready("hold_phone"));
  for (const mode of LAB) {
    for (const cell of [hold, viewOf(ready("ready"), { also: failed }), viewOf(ready("ready"), { also: (m) => m.holdSent() })]) {
      assert.deepEqual(hud.formatHudText(labState({ mode, cell })), { ...lens.cellPage(cell), lab: true });
    }
  }
  assert.match(hud.formatHudText(labState({ mode: "details", cell: hold })).header, /Details/);
  assert.doesNotMatch(hud.formatHudText(labState({ mode: "details", cell: viewOf(ready("ready"), { also: failed }) })).header, /Details/);
});

test("the menu: HOLD first, and Lab pages only with the switch on", () => {
  const names = (lab) => hud.buildG2ContextualMenu(lab).menuItems.map((i) => i.itemName);
  assert.deepEqual(names(false), ["HOLD (0 PL/SIL)", "Cell", "Details"]);
  assert.deepEqual(names(true), ["HOLD (0 PL/SIL)", "Cell", "Details", "Lab pages"]);
});
