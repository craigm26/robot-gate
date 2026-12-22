import assert from "node:assert/strict";
import test from "node:test";
import { GATE, LONG_PRESS, ready, replies, startApp, URL_KEY } from "./helpers/app.mjs";

const saved = { [URL_KEY]: GATE };
const LAB_ON = { graft_assist_lab: "on" };
const ok = (body) => ({ status: 200, body });
/** A gate that says `state` and confirms a HOLD. `over` answers other paths. */
const gateOf = (state, over = {}) => {
  let held = false;
  return (method, path, req) => {
    const own = over[`${method} ${path}`];
    if (own) return typeof own === "function" ? own(req) : own;
    if (path === "/v1/ready") return ok(ready(held ? "hold_phone" : state));
    if (path === "/v1/hold") return (held = true), { status: 200, body: replies.hold_on.body };
    return { status: 404, body: { detail: "Not Found" } };
  };
};
const readyWas = (state, hold) => gateOf(state, { "POST /v1/hold": hold });
const FAILED = "[!!] HOLD FAILED";

test("start: the Cell page comes first, with one HOLD request form, and only GET /v1/ready is asked", async () => {
  // An older version saved a lab page as the last one: it opens the Cell page.
  const app = await startApp({ gate: gateOf("ready"), stored: { ...saved, graft_assist_gate_token: "tok", graft_assist_mode: "duck_moves" } });
  await app.advance(6000);
  assert.match(app.lens().header, /^\[OK\] GREEN {2}so_arm101$/);
  assert.match(app.lens().body, /Every check is good\. The motors are on\./);
  assert.deepEqual([...new Set(app.requests.map((r) => `${r.method} ${r.path}`))], ["GET /v1/ready"]);
  assert.ok(app.requests.length >= 3 && app.requests.length <= 5, `${app.requests.length} reads in 6 s`);
  assert.equal(app.requests[0].headers.Authorization, "Bearer tok");
  assert.deepEqual(app.menu(), ["HOLD (0 PL/SIL)", "Cell", "Details"]);
});

test("reads: one at a time, and one that hangs is given up after 4 s", async () => {
  const app = await startApp({ gate: () => "silent", stored: saved });
  await app.advance(13000);
  const at = app.requests.map((r) => r.at - app.requests[0].at);
  assert.ok(at.slice(1).every((t, i) => t - at[i] >= 4000), `reads at ${at}`);
  assert.ok(at.length >= 3);
  assert.match(app.lens().body, /The gate does not answer\./);
});

test("no address was ever saved: practice, marked on every page, and nothing is requested", async () => {
  const app = await startApp({ stored: LAB_ON });
  assert.match(app.lens().header, /^\[PRACTICE\] \[OK\] GREEN {2}Practice cell$/);
  await app.event({ textEvent: {} });
  assert.match(app.lens().header, /^\[PRACTICE\] .*Details/);
  for (const mode of ["home", "voice", "fleet", "microduck", "duck_moves", "arm", "hearaura", "safety"]) {
    app.tabs.find((t) => t.dataset.mode === mode).fire("click");
    await app.settle();
    assert.match(app.lens().header, /^\[PRACTICE\] /, mode);
  }
  await app.event({ sysEvent: { eventType: LONG_PRESS, eventSource: 2 } });
  assert.match(app.lens().header, /^\[PRACTICE\] \[X\] ON HOLD/);
  assert.match(app.lens().body, /HOLD is on in this practice cell\./);
  app.nodes["glance-body"].all().find((n) => n.textContent === "Reset practice HOLD").fire("click");
  await app.settle();
  assert.doesNotMatch(app.lens().header, /ON HOLD/);
  assert.equal(app.requests.length, 0);
});

test("an address and no answer: never practice, and it says since when", async () => {
  let up = true;
  const app = await startApp({ gate: (m, p) => (up ? ok(ready("ready")) : "down"), stored: saved });
  await app.advance(1000);
  up = false;
  await app.advance(14000);
  assert.match(app.lens().header, /^\[!\] AMBER {2}so_arm101$/);
  assert.match(app.lens().body, /No answer from the gate since \d+:\d\d [ap]m\./);
  assert.match(app.lens().body, /On the Pi: Check that the gate is running\./);
  assert.match(app.lens().body, /HOLD may not reach the gate\./);
  assert.match(app.lens().body, /At \d+:\d\d [ap]m: L1, motors on/);
  assert.doesNotMatch(JSON.stringify(app.lens()) + app.phoneText(), /practice/i);
});

test("the address was removed: no robot connected, not practice, and HOLD says it was not sent", async () => {
  const app = await startApp({ gate: gateOf("ready"), stored: { ...saved } });
  app.nodes["gate-url"].value = "";
  app.nodes["gate-form"].fire("submit");
  await app.settle();
  assert.match(app.lens().header, /^\[!\] AMBER {2}No robot connected$/);
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  assert.ok(app.lens().header.startsWith(FAILED));
  assert.match(app.lens().body, /HOLD was not sent\. No gate address is saved\./);
  const again = await startApp({ stored: Object.fromEntries(app.kept) });
  assert.match(again.lens().header, /No robot connected/);
});

test("401: it asks for the token, and HOLD goes out without one", async () => {
  const app = await startApp({
    gate: (m, p) => (p === "/v1/hold" ? { status: 200, body: replies.hold_no_token.body } : { status: 401, body: replies.ready_no_token.body }),
    stored: saved,
  });
  assert.match(app.lens().header, /^\[!\] AMBER/);
  assert.match(app.lens().body, /The gate wants a token to answer\./);
  assert.match(app.lens().body, /On the phone: Open Graft Assist and add the token\./);
  await app.event({ sysEvent: { eventType: LONG_PRESS, eventSource: 2 } });
  const [post] = app.posts();
  assert.equal(post.headers.Authorization, undefined);
  assert.match(post.headers["Content-Type"], /^text\/plain/);
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
});

const FORMS = {
  "ring, system event": [{ sysEvent: { eventType: LONG_PRESS, eventSource: 2 } }, /ring/],
  "right temple": [{ sysEvent: { eventType: LONG_PRESS, eventSource: 1 } }, /right temple/],
  "left temple": [{ sysEvent: { eventType: LONG_PRESS, eventSource: 3 } }, /left temple/],
  "text event": [{ textEvent: { eventType: LONG_PRESS, containerID: 2 } }, /long press/],
  "list event": [{ listEvent: { eventType: LONG_PRESS, containerID: 4, currentSelectItemIndex: 3 } }, /long press/],
};

test("a long press, in every form and on every page, sends one HOLD and nothing else", async () => {
  for (const mode of ["cell", "details", "home", "voice", "fleet", "microduck", "duck_moves", "arm", "hearaura", "safety"]) {
    for (const [form, [event, by]] of Object.entries(FORMS)) {
      const app = await startApp({ gate: gateOf("ready"), stored: { ...saved, ...LAB_ON } });
      if (mode === "details") await app.event({ textEvent: {} });
      else if (mode !== "cell") app.tabs.find((t) => t.dataset.mode === mode).fire("click");
      await app.settle();
      await app.event(event);
      await app.event({ sysEvent: { eventType: 10, eventSource: event.sysEvent?.eventSource } });
      assert.deepEqual(app.posts().map((r) => r.path), ["/v1/hold"], `${mode}, ${form}`);
      const body = JSON.parse(app.posts()[0].body);
      assert.match(body.reason, by);
      assert.ok(body.reason.length <= 44);
      assert.match(app.lens().header, /^\[X\] ON HOLD/, `${mode}, ${form}`);
    }
  }
});

test("a long press never runs a checked move, also when moves are allowed", async () => {
  const app = await startApp({ gate: gateOf("ready", { "POST /v1/plan/dry-run": { status: 200, body: replies.dry_run_ready.body } }), stored: { ...saved, ...LAB_ON } });
  await openArm(app);
  await app.click("btn-arm-ready");
  await app.event({ sysEvent: { eventType: LONG_PRESS, eventSource: 2 } });
  await app.advance(1500);
  await app.event({ sysEvent: { eventType: 10, eventSource: 2 } });
  assert.deepEqual(app.posts().map((r) => r.path), ["/v1/plan/dry-run", "/v1/hold"]);
});

test("while HOLD is sent the status stays, and the step makes room", async () => {
  const app = await startApp({ gate: readyWas("ready", { status: 200, body: replies.hold_on.body, after: 2000 }), stored: saved });
  await app.event({ sysEvent: { eventType: LONG_PRESS, eventSource: 2 } });
  assert.match(app.lens().header, /^\[OK\] GREEN/);
  assert.match(app.lens().body, /^Sending HOLD\.\.\./);
  assert.doesNotMatch(app.lens().body, /Ask for a move/);
  assert.match(app.phoneText(), /Sending HOLD\.\.\./);
  await app.advance(2250);
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
});

test("an incomplete HOLD is a HOLD, and names the stop to use now", async () => {
  const app = await startApp({ gate: readyWas("ready", { status: 200, body: replies.hold_incomplete.body }), stored: saved });
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
  assert.match(app.lens().body, /red E-stop/);
});

const NOT_CONFIRMED = {
  "no answer": () => "silent",
  "no connection": () => "down",
  "an error": () => ({ status: 500, body: { detail: "error" } }),
  "200 without a HOLD": () => ({ status: 200, body: { ok: true } }),
  "200 that is not JSON": () => ({ status: 200, body: "<html>" }),
};

test("HOLD FAILED: within 3 s, on every page, and no tap, scroll or page takes it away", async () => {
  for (const [what, hold] of Object.entries(NOT_CONFIRMED)) {
    const app = await startApp({ gate: gateOf("ready", { "POST /v1/hold": hold }), stored: { ...saved, ...LAB_ON } });
    await app.event({ sysEvent: { eventType: LONG_PRESS } });
    await app.advance(3000);
    const still = (when) => {
      assert.ok(app.lens().header.startsWith(FAILED), `${what}, ${when}: ${app.lens().header}`);
      assert.match(app.lens().body, /^Press the red E-stop now\./, `${what}, ${when}`);
      assert.match(app.lens().body, /the gate did not confirm it/, `${what}, ${when}`);
    };
    still("at once");
    await app.event({ textEvent: {} });
    await app.event({ textEvent: { eventType: 2 } });
    await app.event({ textEvent: { eventType: 1 } });
    await app.event({ menuItemClickEvent: { itemID: 3 } });
    still("after taps and Details");
    for (const tab of app.tabs) { tab.fire("click"); await app.settle(); still(tab.dataset.mode); }
    await app.advance(20000);
    still("20 s later, and the gate shows no HOLD");
  }
});

test("HOLD FAILED outlives a restart, and ends when a read shows a HOLD", async () => {
  const app = await startApp({ gate: gateOf("ready", { "POST /v1/hold": () => "down" }), stored: saved });
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  assert.ok(app.lens().header.startsWith(FAILED));

  const closedEarly = await startApp({ gate: gateOf("ready", { "POST /v1/hold": () => "silent" }), stored: saved });
  await closedEarly.event({ sysEvent: { eventType: LONG_PRESS } });

  for (const before of [app, closedEarly]) {
    let state = "ready";
    const after = await startApp({ gate: () => ok(ready(state)), stored: Object.fromEntries(before.kept) });
    await after.advance(4000);
    assert.ok(after.lens().header.startsWith(FAILED), after.lens().header);
    assert.equal(after.posts().length, 0);
    state = "hold_phone";
    await after.advance(2500);
    assert.match(after.lens().header, /^\[X\] ON HOLD/);
    const later = await startApp({ gate: () => ok(ready("ready")), stored: Object.fromEntries(after.kept) });
    await later.advance(1000);
    assert.match(later.lens().header, /^\[OK\] GREEN/);
  }
});

test("a yes that comes after 3 s still counts", async () => {
  const app = await startApp({ gate: readyWas("ready", { status: 200, body: replies.hold_on.body, after: 5000 }), stored: saved });
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  await app.advance(3250);
  assert.ok(app.lens().header.startsWith(FAILED));
  await app.advance(2000);
  assert.doesNotMatch(app.lens().header, /HOLD FAILED/);
});

test("a HOLD a person released later is not shown any more", async () => {
  let state = "ready";
  const app = await startApp({ gate: (m, p) => (p === "/v1/hold" ? ((state = "hold_phone"), { status: 200, body: replies.hold_on.body }) : ok(ready(state))), stored: saved });
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  await app.advance(4000);
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
  state = "ready";
  await app.advance(4000);
  assert.match(app.lens().header, /^\[OK\] GREEN/);
});

test("a read that was asked before the HOLD does not take it away", async () => {
  let slow = false;
  const app = await startApp({ gate: (m, p) => (p === "/v1/hold" ? { status: 200, body: replies.hold_on.body } : { ...ok(ready("ready")), after: slow ? 1500 : 0 }), stored: saved });
  slow = true;
  await app.advance(2250);
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  await app.advance(1750);
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
});

test("an old HOLD stays a HOLD when the gate goes quiet", async () => {
  let up = true;
  const app = await startApp({ gate: () => (up ? ok(ready("hold_phone")) : "down"), stored: saved });
  up = false;
  await app.advance(15000);
  assert.match(app.lens().header, /^\[X\] ON HOLD/);
  assert.match(app.lens().body, /HOLD was on at .*No answer from the gate since then\./s);
});

test("Cell and Details: no tap, scroll, double tap or menu page sends a POST", async () => {
  const app = await startApp({ gate: gateOf("card_move"), stored: saved });
  for (const e of [{ textEvent: {} }, { textEvent: { eventType: 2 } }, { textEvent: { eventType: 0 } }, { sysEvent: { eventSource: 2 } }, { textEvent: { eventType: 1 } }, { textEvent: { eventType: 3 } }, { menuItemClickEvent: { itemID: 2 } }, { menuItemClickEvent: { itemID: 3 } }, { menuItemClickEvent: { itemID: 4 } }]) {
    await app.event(e);
    await app.advance(500);
  }
  assert.equal(app.posts().length, 0);
  assert.deepEqual([...new Set(app.requests.map((r) => r.path))], ["/v1/ready"]);
  await app.event({ menuItemClickEvent: { itemID: 1 } });
  assert.deepEqual(app.posts().map((r) => r.path), ["/v1/hold"]);
});

test("the lens: nothing is sent when nothing changed, and text is changed in place", async () => {
  const app = await startApp({ gate: gateOf("ready"), stored: saved });
  await app.advance(3000);
  const before = app.sent.length;
  await app.advance(20000);
  assert.equal(app.sent.length, before);
  await app.event({ textEvent: {} });
  assert.ok(app.sent.slice(before).every((s) => s.kind === "text"), "a new page of the same shape");
  assert.equal(app.sent.filter((s) => s.kind === "create").length, 1);
});

test("the glasses refuse a page: one more try, then the phone page says so", async () => {
  let takes = true;
  const app = await startApp({ gate: gateOf("ready"), stored: saved, take: () => takes });
  await app.advance(1000);
  const before = app.sent.length;
  takes = false;
  await app.event({ textEvent: {} });
  assert.deepEqual(app.sent.slice(before).map((s) => s.kind), ["text", "rebuild"]);
  assert.equal(app.nodes["lens-status"].textContent, "The glasses did not take the new page. They show an old one.");
  await app.advance(5000);
  assert.equal(app.sent.length, before + 2);
  takes = true;
  await app.advance(6000);
  assert.match(app.nodes["lens-status"].textContent, /^The glasses took this page at/);
  assert.match(app.lens().header, /Details/);
});

async function openArm(app, allow = true) {
  app.tabs.find((t) => t.dataset.mode === "arm").fire("click");
  if (allow) for (const id of ["chk-stop-means", "chk-live-dispatch"]) { app.nodes[id].checked = true; app.nodes[id].fire("change"); }
  await app.settle();
}
const arm = (dry, run) => gateOf("ready", { "POST /v1/plan/dry-run": { status: dry.status, body: dry.body }, "POST /v1/plan/execute": run });

test("a check says that nothing moved, and that a card waits", async () => {
  const app = await startApp({ gate: arm(replies.dry_run_ready), stored: { ...saved, ...LAB_ON } });
  await openArm(app, false);
  assert.match(app.lens().body, /puts a card on the phone/);
  await app.click("btn-arm-ready");
  assert.deepEqual(JSON.parse(app.posts()[0].body).args, { pose: "ready" });
  assert.match(app.nodes["live-details"].textContent, /The gate allows "ready"\. Nothing moved\. A card is waiting on the phone\./);
});

test("a check: a refusal, no answer and a missing token are three different things", async () => {
  const cases = [
    [{ status: replies.dry_run_unknown_pose.status, body: replies.dry_run_unknown_pose.body }, /^The gate refused "/],
    [{ status: 401, body: replies.dry_run_no_token.body }, /wants a token it knows\. Nothing was checked\./],
    ["down", /^No answer from the gate\. Nothing was checked\./],
  ];
  for (const [reply, words] of cases) {
    const app = await startApp({ gate: gateOf("ready", { "POST /v1/plan/dry-run": () => reply }), stored: { ...saved, ...LAB_ON } });
    await openArm(app, false);
    await app.click("btn-arm-ready");
    assert.match(app.nodes["live-details"].textContent, words);
    assert.doesNotMatch(app.nodes["live-details"].textContent, /[A-Z]+_[A-Z]+/);
  }
});

test('"The arm moved." only when the gate says it moved the hardware', async () => {
  const cases = [
    [{ status: 200, body: replies.execute_moved.body }, /The arm moved\./],
    [{ status: 200, body: replies.execute_not_approved.body }, /The gate refused\. The arm did not move\. It needs approval on the phone first\./],
    [{ status: 200, body: { decision: "ALLOW", ok: true } }, /passed its checks\. The arm did not move\./],
    [{ status: 401, body: { detail: "x" } }, /Nothing was confirmed\./],
    ["down", /No answer from the gate\. Nothing was confirmed\. The arm may move\./],
  ];
  for (const [reply, words] of cases) {
    const app = await startApp({ gate: arm(replies.dry_run_ready, () => reply), stored: { ...saved, ...LAB_ON } });
    await openArm(app);
    await app.click("btn-arm-ready");
    await app.press("btn-arm-exec", 1250);
    assert.match(app.nodes["live-details"].textContent, words);
    if (!words.source.includes("The arm moved")) assert.doesNotMatch(app.nodes["live-details"].textContent, /The arm moved\./);
  }
});

test("the run button: too short, moves not allowed, or a HOLD, and nothing is sent", async () => {
  const run = async (ms, allow, state = "ready") => {
    const app = await startApp({ gate: (m, p) => (p === "/v1/ready" ? ok(ready(state)) : { status: 200, body: replies.dry_run_ready.body }), stored: { ...saved, ...LAB_ON } });
    await openArm(app, allow);
    await app.click("btn-arm-ready");
    await app.press("btn-arm-exec", ms);
    return app.posts().filter((r) => r.path === "/v1/plan/execute").length;
  };
  assert.equal(await run(500, true), 0);
  assert.equal(await run(1250, false), 0);
  assert.equal(await run(1250, true, "hold_phone"), 0);
  assert.equal(await run(1250, true), 1);
});

test("on a real gate, no tap on the glasses starts the runner or a mission", async () => {
  const app = await startApp({ gate: gateOf("ready"), stored: { ...saved, ...LAB_ON } });
  app.tabs.find((t) => t.dataset.mode === "fleet").fire("click");
  await app.event({ textEvent: {} });
  app.tabs.find((t) => t.dataset.mode === "voice").fire("click");
  for (let i = 0; i < 12; i += 1) {
    if (!/stop all robots/.test(app.lens().body) && /autonom|dispatch/.test(app.lens().body)) await app.event({ textEvent: {} });
    await app.event({ textEvent: { eventType: 2 } });
    if (!app.lens().header.includes("Voice")) app.tabs.find((t) => t.dataset.mode === "voice").fire("click");
    await app.settle();
  }
  const paths = app.posts().filter((r) => !/"action":"stop"/.test(r.body)).map((r) => r.path);
  assert.deepEqual(paths, []);
});

test("heartbeats go out only for a run started here, with the glasses connected and worn", async () => {
  const runnerReply = (req) => (JSON.parse(req.body).action === "stop" ? replies.runner_stop : replies.runner_heartbeat);
  const app = await startApp({ gate: gateOf("ready", { "POST /v1/autonomy/runner": (r) => ({ status: 200, body: runnerReply(r).body }), "GET /v1/autonomy/runner": { status: 200, body: replies.runner_heartbeat.body } }), stored: { ...saved, ...LAB_ON } });
  const beats = () => app.posts().filter((r) => /heartbeat/.test(r.body)).length;
  app.tabs.find((t) => t.dataset.mode === "fleet").fire("click");
  await app.advance(11000);
  assert.equal(beats(), 0, "a run that somebody else started");
  await app.click("btn-auto-start");
  await app.advance(10000);
  assert.equal(beats(), 2);
  await app.device({ connectType: "connected", isWearing: false });
  await app.advance(10000);
  assert.equal(beats(), 2, "not worn");
  assert.match(app.lens().body, /Heartbeats are paused/);
  await app.device({ connectType: "connected", isWearing: true });
  await app.advance(5000);
  assert.equal(beats(), 3);
  await app.device({ connectType: "disconnected" });
  await app.advance(10000);
  assert.equal(beats(), 3, "not connected");
  await app.device({ connectType: "connected" });
  await app.advance(10000);
  assert.equal(beats(), 3, "connected, and nothing says that they are worn");
  await app.device({ connectType: "connected", isWearing: true });
  await app.event({ sysEvent: { eventType: LONG_PRESS } });
  await app.advance(10000);
  assert.equal(beats(), 3, "HOLD is on");
});

test("a real gate's fleet page never shows the sample robots", async () => {
  for (const reply of ["silent", "down", { status: 404, body: {} }, { status: 200, body: {} }]) {
    const app = await startApp({ gate: gateOf("ready", { "GET /v1/swarm/board": () => reply, "GET /v1/autonomy/runner": () => reply }), stored: { ...saved, ...LAB_ON } });
    app.tabs.find((t) => t.dataset.mode === "fleet").fire("click");
    await app.settle();
    assert.doesNotMatch(app.nodes["fleet-details"].textContent, /Sample|Microduck/);
    assert.match(app.lens().body, /The gate gave no fleet list\./);
  }
});

test("the runner: a refusal starts nothing and is not shown as running", async () => {
  const app = await startApp({ gate: gateOf("ready", { "POST /v1/autonomy/runner": { status: 401, body: replies.runner_start_no_token.body } }), stored: { ...saved, ...LAB_ON } });
  app.tabs.find((t) => t.dataset.mode === "fleet").fire("click");
  await app.settle();
  await app.click("btn-auto-start");
  assert.match(app.nodes["fleet-details"].textContent, /Runner: not known/);
  assert.match(app.nodes["fleet-details"].textContent, /wants a token it knows\. Nothing was started\./);
});

test("the phone sleeps and wakes: it asks again before it says no answer", async () => {
  let up = true;
  const app = await startApp({ gate: () => (up ? ok(ready("ready")) : "silent"), stored: saved });
  up = false;
  await app.sleep(60000);
  await app.advance(1250);
  assert.match(app.lens().header, /^\[!\] AMBER/);
  assert.match(app.lens().body, /Waiting for the gate\./);
  up = true;
  await app.advance(6000);
  assert.match(app.lens().header, /^\[OK\] GREEN/);
});

test("in a browser: the phone page works without glasses, and HOLD works at once", async () => {
  const app = await startApp({ gate: gateOf("ready"), phoneStored: saved, glasses: false });
  assert.match(app.phoneText(), /GREEN/);
  assert.match(app.nodes["lens-status"].textContent, /^The glasses are not connected\./);
  assert.equal(app.holdButton().title, "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.");
  assert.equal(app.nodes["hold-label"].textContent, "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.");
  app.holdButton().fire("click");
  await app.settle();
  assert.deepEqual(app.posts().map((r) => r.path), ["/v1/hold"]);
  assert.match(app.phoneText(), /ON HOLD/);

  // HOLD before the saved address was read: it waits for the address, and nobody calls it practice.
  const early = await startApp({ glasses: false });
  assert.match(early.phoneText(), /Reading the saved gate address\./);
  assert.doesNotMatch(early.phoneText(), /PRACTICE/);
  await early.advance(3250);
  assert.match(early.phoneText(), /PRACTICE/);
});
