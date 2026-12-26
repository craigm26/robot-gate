// The JavaScript glance (scripts/glance.mjs) on replies a real gate gave.
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";
import { glanceForOlderGate, glanceLines, glanceNextLine, glanceNoAnswer, glanceOf } from "../glance.mjs";

const doc = JSON.parse(fs.readFileSync(new URL("../../robot-gate/tests/fixtures/glance/vectors.json", import.meta.url), "utf8"));
const ready = Object.fromEntries(doc.vectors.map((v) => [v.name, v.ready]));
const without = (r, ...keys) => Object.fromEntries(Object.entries(r).filter(([k]) => !keys.includes(k)));

test("a gate's own glance is passed on as it was sent", () => {
  assert.ok(doc.vectors.length >= 34);
  for (const [name, r] of Object.entries(ready)) assert.deepEqual(glanceOf(r), { ...r.glance, worked_out: false }, name);
});

test("an older gate gets the same glance, less who pressed HOLD and what is moving", () => {
  for (const [name, r] of Object.entries(ready)) {
    const sent = r.glance, g = glanceOf(without(r, "glance"));
    assert.equal(g.worked_out, true, name);
    for (const key of ["status", "trust", "stop_kind", "stop_line", "stop_now", "also"]) assert.deepEqual(g[key], sent[key], `${name} ${key}`);
    if (name === "moving") {
      assert.equal(g.code, "ready");
      assert.equal(g.moving, null);
      continue;
    }
    for (const key of ["code", "short", "action"]) assert.deepEqual(g[key], sent[key], `${name} ${key}`);
    if (g.code === "hold_latched") assert.equal(g.reason, "HOLD is on. The gate refuses every move.");
    else for (const key of ["reason", "variant"]) assert.equal(g[key], sent[key], `${name} ${key}`);
  }
});

test("a gate before the checklist (0.9.0 to 0.11) gets the same status and next step", () => {
  for (const [name, r] of Object.entries(ready)) {
    if (name === "change_hold" || name === "moving") continue; // only a later gate says these
    const g = glanceOf(without(r, "glance", "now", "checklist", "plain", "change_hold"));
    assert.equal(g.status, r.glance.status, name);
    assert.equal(g.code, r.glance.code, name);
    assert.equal(g.action.text, r.glance.action.text, name);
    assert.equal(g.action.place, r.glance.action.place, name);
  }
});

test("what cannot be read is Amber, and a HOLD is never hidden", () => {
  for (const bad of [undefined, null, "green", 7, [], {}, { hold_latched: "no" }]) {
    assert.equal(glanceOf(bad).status, "amber");
    assert.equal(glanceOf(bad).code, "unknown");
  }
  for (const name of ["ready", "arm", "full_auto"]) {
    assert.equal(glanceOf({ ...ready[name], hold_latched: null }).status, "amber", name);
    assert.equal(glanceOf({ ...ready[name], hold_latched: true }).status, "hold", name);
  }
  assert.equal(glanceOf({ ...without(ready.ready, "glance"), now: "toString" }).status, "amber");
  assert.equal(glanceOf({ ...without(ready.ready, "glance"), tier: "constructor" }).trust.label, "Trust level unknown");
  assert.equal(glanceOf({ ...without(ready.ready, "glance"), checklist: "x", steps: 4, card: 1 }).status, "green");
  assert.equal(glanceForOlderGate(ready.hold_console).status, "hold");
});

test("no answer claims nothing about the robot", () => {
  const g = glanceNoAnswer({ since: "9:41 pm" });
  assert.equal(g.status, "amber");
  assert.equal(g.reason, "No answer from the gate since 9:41 pm.");
  assert.equal(g.trust.motors, null);
  assert.equal(g.hold, null);
});

test("the plain lines", () => {
  assert.deepEqual(glanceLines(glanceOf(ready.motors_on_expired), { name: "bob" }), [
    "[!] AMBER  bob: The motors are on, but the live check is out of date.",
    "  Next, on the phone (HearAura, Robot tab, Go live): Drop to L0 and disarm, or press HOLD.",
    "  L1 · ATOMIC ASSIST: motors on",
    "  Software only (0 PL/SIL). In an emergency, use the red E-stop.",
  ]);
  // A card that waits behind another problem is never hidden.
  assert.equal(glanceLines(glanceOf(ready.motors_on_card_plan))[2], "  Also: An AI plan is waiting for approval.");
  assert.equal(glanceNextLine(glanceOf(ready.pair)), "Next, on the Pi: Pair a phone, then scan the code with it.");
  assert.equal(glanceLines(glanceOf(ready.pair))[2], "    robot-gate phone pair");
});

test("a glance without its trust line or stop lines is worked out again, so it can be drawn", () => {
  const r = ready.ready;
  for (const part of ["trust", "stop_line", "stop_now"]) {
    const g = glanceOf({ ...r, glance: without(r.glance, part) });
    assert.equal(g.worked_out, true, part);
    assert.equal(g.status, "green", part);
    assert.ok(g.trust.line && g.stop_line && g.stop_now, part);
    assert.ok(glanceLines(g).every((l) => typeof l === "string" && !l.includes("undefined")), part);
  }
});
