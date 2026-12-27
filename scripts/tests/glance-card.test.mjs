// What the shared status block shows (ui/glance-card.js), on replies a real gate gave.
import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

const read = (p) => fs.readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");
const G = new Function(`${read("ui/glance-card.js")}; return GraftGlance;`)();
const ready = Object.fromEntries(JSON.parse(read("robot-gate/tests/fixtures/glance/vectors.json")).vectors.map((v) => [v.name, v.ready]));
const glance = (name) => ready[name].glance;
const REAL = { kind: "real", name: "bob-spec-b-pick-place" };

/** A model on a clock the test moves. It starts at 9:41 pm. */
function bench() {
  const t0 = new Date(2026, 11, 21, 21, 41, 0).getTime();
  let ms = 0;
  const m = G.model({ clock: () => ms, wall: () => new Date(t0 + ms) });
  return {
    m,
    after: (s) => { ms += s * 1000; },
    good: (name, cell = REAL) => m.answered(m.asking(), glance(name), cell),
    view: () => m.view(),
  };
}

test("a fresh answer is shown in the gate's own words", () => {
  for (const name of Object.keys(ready)) {
    const b = bench(), g = glance(name);
    b.good(name);
    const v = b.view();
    assert.equal(v.status, g.status, name);
    assert.equal(v.reason, g.reason, name);
    // The stop to reach for is one large line; the next step does not say it again.
    assert.equal([v.urgent, v.action.text].filter(Boolean).join(" "), g.action.text, name);
    assert.equal(v.trust, g.trust.line, name);
    assert.equal(v.stop, g.stop_line, name);
    assert.equal(v.also, g.also ? `Also: ${g.also}` : null, name);
    assert.equal(v.urgent, g.code === "hold_incomplete" && g.action.text.startsWith(g.stop_now) ? g.stop_now : null, name);
  }
});

test("before the first answer nothing is claimed", () => {
  const b = bench();
  assert.deepEqual([b.view().status, b.view().reason, b.view().trust], ["amber", "Waiting for the gate.", "Trust level and motors: not known"]);
  b.after(11);
  assert.equal(b.view().reason, "The gate does not answer.");
  assert.equal(b.view().action.command, "robot-gate status");
});

test("a Green never outlives its answer", () => {
  const b = bench();
  b.good("ready");
  b.after(10);
  assert.equal(b.view().status, "green");
  assert.equal(b.view().checked, "Checked 10 seconds ago.");
  b.after(1);
  const v = b.view();
  assert.equal(v.status, "amber");
  assert.equal(v.reason, "No answer from the gate since 9:41 pm.");
  assert.equal(v.trust, "At 9:41 pm: L1 · ATOMIC ASSIST: motors on");
  assert.ok(v.stop.startsWith("HOLD may not reach the gate. Software only (0 PL/SIL)."));
  b.good("ready");
  assert.equal(b.view().status, "green", "it recovers with the next answer");
});

test("an old Hold stays Hold", () => {
  const b = bench();
  b.good("hold_console");
  b.after(60);
  const v = b.view();
  assert.equal(v.status, "hold");
  assert.equal(v.reason, "HOLD was on at 9:41 pm. No answer from the gate since then.");
});

test("a page that slept asks again before it says no answer", () => {
  const b = bench();
  b.good("ready");
  b.after(3600);
  b.m.awake();
  assert.deepEqual([b.view().status, b.view().reason], ["amber", "Waiting for the gate."]);
  b.after(11);
  assert.equal(b.view().reason, "No answer from the gate since 9:41 pm.");
  const h = bench();
  h.good("hold_phone");
  h.after(3600);
  h.m.awake();
  assert.deepEqual([h.view().status, h.view().reason], ["hold", "HOLD was on at 9:41 pm. Reading the gate again."]);
});

test("HOLD: sending changes nothing, a good answer shows Hold", () => {
  const b = bench();
  b.good("ready");
  const h = b.m.holdSent();
  assert.deepEqual([b.view().status, b.view().hold], ["green", "sending"]);
  b.m.holdAnswered(h, "on");
  assert.deepEqual([b.view().status, b.view().hold], ["hold", "idle"]);
  assert.equal(b.view().reason, "HOLD is on since 9:41 pm. The gate refuses every move.");
  b.after(1);
  b.good("hold_console");
  assert.equal(b.view().reason, glance("hold_console").reason, "then the gate's own words");
});

test("a read that was asked before the HOLD cannot bring the Green back", () => {
  const b = bench();
  b.good("ready");
  const asked = b.m.asking();
  b.after(1);
  b.m.holdAnswered(b.m.holdSent(), "on");
  b.after(1);
  b.m.answered(asked, glance("ready"), REAL);
  assert.equal(b.view().status, "hold");
  b.after(1);
  b.good("ready");
  assert.equal(b.view().status, "green", "a later read shows that a person released it");
});

test("HOLD FAILED says what to reach for, on every kind of cell", () => {
  const words = {
    ready: "Press the red E-stop now.",
    estop_statement_power_switch: "Switch off the robot's power now.",
    estop_statement_battery_or_unplug: "Unplug the robot or take out its battery now.",
    estop_statement_none: "Stay out of the robot's reach.",
    pair: "Press the red E-stop now.",
  };
  for (const [name, now] of Object.entries(words)) {
    const b = bench();
    b.good(name);
    b.m.holdAnswered(b.m.holdSent(), "failed");
    const v = b.view();
    assert.equal(v.status, "hold_failed", name);
    assert.equal(v.urgent, now, name);
    assert.equal(v.reason, "HOLD was sent, but the gate did not confirm it. The robot may still move.");
    assert.equal(v.action.text, "Then press HOLD again.");
  }
  const never = bench();
  never.m.holdAnswered(never.m.holdSent(), "failed");
  assert.equal(never.view().urgent, "Use the robot's own stop now: press the red E-stop, or cut its power.");
});

test("HOLD FAILED ends only when the HOLD is seen on", () => {
  const b = bench();
  b.good("ready");
  b.m.holdAnswered(b.m.holdSent(), "failed");
  b.after(2);
  b.good("ready");
  assert.equal(b.view().status, "hold_failed", "a read that shows no HOLD does not end it");
  b.after(60);
  assert.equal(b.view().status, "hold_failed", "time does not end it");
  b.good("hold_console");
  assert.equal(b.view().status, "hold", "a lost reply is not a lost HOLD");
  b.after(2);
  b.good("ready");
  assert.equal(b.view().status, "green");
});

test("a second press: the failure stays until the new one is confirmed", () => {
  const b = bench();
  b.good("ready");
  b.m.holdAnswered(b.m.holdSent(), "failed");
  const again = b.m.holdSent();
  assert.deepEqual([b.view().status, b.view().hold], ["hold_failed", "sending"]);
  b.m.holdAnswered(again, "on");
  assert.equal(b.view().status, "hold");
  // Two quick presses: a yes to the first one says nothing about the second one. A read that was asked after it does.
  const c = bench();
  c.good("ready");
  const first = c.m.holdSent(), second = c.m.holdSent();
  c.m.holdAnswered(first, "on");
  assert.equal(c.view().status, "hold");
  c.m.holdAnswered(second, "failed");
  assert.equal(c.view().status, "hold_failed");
  c.good("hold_console");
  assert.equal(c.view().status, "hold");
  const d = bench();
  d.good("ready");
  d.m.holdAnswered(d.m.holdSent(), "failed");
  d.m.holdSent();
  d.after(1);
  d.good("hold_console");
  assert.equal(d.view().status, "hold");
});

test("a HOLD that is on but not complete still says what to reach for", () => {
  const b = bench();
  b.good("ready");
  b.m.holdAnswered(b.m.holdSent(), "incomplete");
  assert.deepEqual([b.view().status, b.view().urgent], ["hold", "Press the red E-stop now."]);
  assert.equal(b.view().reason, "HOLD is on, but one of its stop steps failed.");
});

test("a HOLD that is on but was not saved asks for the gate's disk, not for the stop", () => {
  // Cutting the power can restart the gate, and this HOLD would be lost then.
  const g = glance("hold_console");
  for (const [variant, reason, text] of [
    ["not_saved", "HOLD is on, but it was not saved. A restart of the gate could lose it.", "Do not restart the gate. Check its disk before you release the HOLD."],
    ["not_recorded", "HOLD is on, but its record was not fully written.", "Check the gate's disk and log before you release the HOLD."],
  ]) {
    const b = bench();
    b.m.answered(b.m.asking(), { ...g, code: "hold_incomplete", variant, reason, action: { ...g.action, text } }, REAL);
    const v = b.view();
    assert.deepEqual([v.status, v.urgent, v.reason, v.action.text], ["hold", null, reason, text]);
  }
});

test("pressing HOLD while the gate already shows one: only a read that was asked after the press says that it is on", () => {
  const b = bench();
  b.good("hold_console");
  b.after(1);
  const press = b.m.holdSent();
  b.after(1);
  b.good("hold_console");
  b.m.holdAnswered(press, "failed");
  assert.equal(b.view().status, "hold");
  // The network was gone before the press. Meanwhile a person at the robot may have released the older HOLD.
  const c = bench();
  c.good("hold_console");
  const asked = c.m.asking();
  c.after(1);
  const lost = c.m.holdSent();
  c.after(3);
  c.m.holdAnswered(lost, "failed");
  assert.equal(c.view().status, "hold_failed");
  c.m.answered(asked, glance("hold_console"), REAL);
  assert.equal(c.view().status, "hold_failed", "this read was asked before the press");
  c.good("ready");
  assert.equal(c.view().status, "hold_failed", "never Green: this HOLD did not reach the gate");
  c.good("hold_console");
  assert.equal(c.view().status, "hold");
});

test("a yes that comes late, to an older HOLD, does not cover the newer one that failed", () => {
  const b = bench();
  b.good("ready");
  const first = b.m.holdSent();
  b.after(3);
  b.m.holdAnswered(first, "failed");
  const second = b.m.holdSent();
  b.after(3);
  b.m.holdAnswered(second, "failed");
  b.m.holdAnswered(first, "on");
  assert.equal(b.view().status, "hold_failed");
  b.good("ready");
  assert.equal(b.view().status, "hold_failed");
});

test("pressing HOLD again and again never hides that an earlier one got no answer", () => {
  // The gate answers reads, but no HOLD. A press every 2 seconds, each given up on after 3.
  const b = bench(), given = [];
  b.good("ready");
  for (let s = 0; s <= 16; s += 1) {
    while (given.length && given[0].due <= s) b.m.holdAnswered(given.shift().id, "failed");
    if (s % 2 === 0 && s <= 10) given.push({ id: b.m.holdSent(), due: s + 3 });
    b.good("ready");
    assert.equal(b.view().status, s < 3 ? "green" : "hold_failed", `after ${s} s`);
    assert.equal(b.view().hold, s < 13 ? "sending" : "idle", `after ${s} s`);
  }
  assert.equal(b.view().urgent, "Press the red E-stop now.");
  b.good("hold_console");
  assert.equal(b.view().status, "hold");
});

test("an older HOLD that failed: only a HOLD seen or confirmed after it covers it", () => {
  const start = () => {
    const b = bench();
    b.good("ready");
    b.ids = [0, 1, 2].map(() => { const id = b.m.holdSent(); b.after(1); return id; });
    return b;
  };
  let b = start();
  b.good("hold_console");
  b.after(1);
  b.good("ready"); // a person released it
  b.m.holdAnswered(b.ids[0], "failed");
  assert.equal(b.view().status, "green", "a read that was asked after it showed the HOLD on");

  b = start();
  b.m.holdAnswered(b.ids[1], "on");
  b.m.holdAnswered(b.ids[0], "failed");
  assert.equal(b.view().status, "hold", "a newer press was confirmed");
  b.after(1);
  b.good("ready");
  assert.equal(b.view().status, "green", "and later released");

  b = start();
  b.m.holdAnswered(b.ids[1], "on");
  b.after(1);
  b.good("ready");
  b.m.holdAnswered(b.ids[0], "failed");
  assert.equal(b.view().status, "green", "confirmed and released before the older one was given up on");

  b = start();
  b.m.holdAnswered(b.ids[1], "failed");
  b.m.holdAnswered(b.ids[0], "on");
  assert.equal(b.view().status, "hold_failed", "a late yes to the oldest one says nothing about the next one");
  b.m.holdAnswered(b.ids[2], "on");
  assert.equal(b.view().status, "hold");
});

test("a read asked before a HOLD was confirmed does not hide it while the next press is sent", () => {
  const b = bench();
  b.good("ready");
  const first = b.m.holdSent(), asked = b.m.asking();
  b.after(1);
  b.m.holdSent();
  b.m.holdAnswered(first, "on");
  b.m.answered(asked, glance("ready"), REAL);
  assert.deepEqual([b.view().status, b.view().hold], ["hold", "sending"]);
});

test("the button that locks the motors is offered only for the states that say so", () => {
  const offered = Object.keys(ready).filter((name) => {
    const b = bench();
    b.good(name);
    return b.view().lockMotors;
  });
  assert.deepEqual(offered.sort(), ["approvals_motors_on", "change_hold_motors_on", "l3_not_offered", "manifest_invalid_motors_on", "motors_on_card_plan", "motors_on_expired", "watchdog_motors_on"]);
});

test("a practice cell always says so", () => {
  const b = bench();
  b.good("ready", { kind: "practice", name: "demo" });
  assert.equal(b.view().kind, "practice");
});

test("an answer from another day carries its date", () => {
  const b = bench();
  b.good("ready");
  b.after(3600 * 24);
  assert.equal(b.view().reason, "No answer from the gate since Dec 21 at 9:41 pm.");
});

test("no line uses a word the contract rules out", () => {
  const src = read("ui/glance-card.js").replace(/^\s*(\/\*|\*|\/\/).*$/gm, "");
  assert.doesNotMatch(src, /\u2014|\bsafe\b|safely|certified|guarantee/i);
});
