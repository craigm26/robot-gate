// The Cell Console page (robot-gate/src/robot_gate/ui.py), run with the replies a real gate gave
// (robot-gate/tests/fixtures/console/replies.json, recorded by tests/test_console_replies.py).
//
// The page's own script runs here in a small stand-in for a browser: a tree of elements, a clock
// that the test moves, and a fetch that answers with the recorded replies. No network, no gate.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const source = fs.readFileSync(path.join(root, "robot-gate/src/robot_gate/ui.py"), "utf8");
const PAGE = source.slice(source.indexOf('r"""') + 4, source.lastIndexOf('"""'));
const BODY = PAGE.slice(PAGE.indexOf("<body>") + 6, PAGE.indexOf("<script>"));
const SCRIPT = PAGE.slice(PAGE.indexOf("<script>") + 8, PAGE.lastIndexOf("</script>"));
const RECORDED = JSON.parse(fs.readFileSync(path.join(root, "robot-gate/tests/fixtures/console/replies.json"), "utf8"));
const { states: STATES, posts: POSTS } = RECORDED;

// --- A small browser ---------------------------------------------------------------------------

const VOID = new Set(["input", "img", "br", "meta", "link", "path", "circle", "rect", "line"]);
const unescape = (t) => t.replace(/&(amp|lt|gt|quot|#39|middot);/g, (_, n) => ({ amp: "&", lt: "<", gt: ">", quot: '"', "#39": "'", middot: "·" })[n]);
const camel = (n) => n.replace(/-(\w)/g, (_, c) => c.toUpperCase());

function browser() {
  const doc = { hidden: false, title: "", activeElement: null, listeners: {} };
  class El {
    constructor(tag) {
      Object.assign(this, { tagName: tag.toUpperCase(), attrs: {}, kids: [], parentElement: null, dataset: {}, listeners: {}, style: { setProperty() {} }, value: "", checked: false, disabled: false });
    }
    get classList() {
      const all = () => new Set((this.attrs.class || "").split(/\s+/).filter(Boolean));
      const set = (s) => { this.attrs.class = [...s].join(" "); };
      return {
        add: (...c) => set(new Set([...all(), ...c])), contains: (c) => all().has(c),
        remove: (c) => { const s = all(); s.delete(c); set(s); },
        toggle: (c, on) => { const s = all(); if (on ?? !s.has(c)) s.add(c); else s.delete(c); set(s); },
      };
    }
    get className() { return this.attrs.class || ""; } set className(v) { this.attrs.class = v; }
    get id() { return this.attrs.id || ""; } set id(v) { this.attrs.id = v; }
    get hidden() { return "hidden" in this.attrs; } set hidden(v) { if (v) this.attrs.hidden = ""; else delete this.attrs.hidden; }
    get open() { return "open" in this.attrs; }
    set open(v) {
      const was = this.open;
      if (v) this.attrs.open = ""; else delete this.attrs.open;
      if (was !== this.open) this.fire("toggle");
    }
    get textContent() { return this.kids.map((k) => (typeof k === "string" ? k : k.textContent)).join(""); }
    set textContent(v) { this.kids = v === "" ? [] : [String(v)]; }
    get innerHTML() { return this.html ?? ""; }
    set innerHTML(v) { this.html = v; this.kids = []; parse(v, this); }
    get offsetHeight() { return 80; } get offsetWidth() { return 300; } get scrollHeight() { return 0; }
    getBoundingClientRect() { return { left: 0, top: 0, bottom: 20, width: 320, height: 220 }; }
    setAttribute(n, v) { this.attrs[n] = String(v); if (n.startsWith("data-")) this.dataset[camel(n.slice(5))] = String(v); if (n === "value") this.value = v; if (n === "disabled") this.disabled = true; }
    getAttribute(n) { return this.attrs[n] ?? (n.startsWith("data-") ? this.dataset[camel(n.slice(5))] : undefined) ?? null; }
    removeAttribute(n) { delete this.attrs[n]; }
    append(...more) { for (const k of more) { if (k instanceof El) k.parentElement = this; this.kids.push(k); } }
    appendChild(k) { this.append(k); return k; }
    remove() { if (this.parentElement) this.parentElement.kids = this.parentElement.kids.filter((k) => k !== this); }
    contains(e) { for (; e; e = e.parentElement) if (e === this) return true; return false; }
    *all() { for (const k of this.kids) if (k instanceof El) { yield k; yield* k.all(); } }
    matches(sel) { return sel.split(",").some((one) => fits(this, one.trim().split(/\s+(?![^[]*\])/))); }
    querySelectorAll(sel) { return [...this.all()].filter((e) => e.matches(sel)); }
    querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
    closest(sel) { for (let e = this; e; e = e.parentElement) if (e.matches(sel)) return e; return null; }
    addEventListener(n, f) { (this.listeners[n] ||= []).push(f); }
    fire(n, ev = {}) { for (const f of this.listeners[n] || []) f({ target: this, ...ev }); }
    focus() { doc.activeElement = this; }
    scrollIntoView() {} select() {}
    /** What a person can read: no hidden parts, and nothing inside a closed group but its title. */
    get seen() {
      if (this.hidden) return "";
      const kids = this.tagName === "DETAILS" && !this.open ? this.kids.filter((k) => k.tagName === "SUMMARY") : this.kids;
      return kids.map((k) => (typeof k === "string" ? k : ` ${k.seen} `)).join("").replace(/\s+/g, " ").trim();
    }
  }
  function fits(e, parts) {
    const one = parts[parts.length - 1];
    const tag = /^[a-z][\w-]*/i.exec(one)?.[0];
    if (tag && e.tagName !== tag.toUpperCase()) return false;
    for (const m of one.matchAll(/#([\w-]+)|\.([\w-]+)|\[([\w-]+)(?:="([^"]*)")?\]/g)) {
      if (m[1] && e.id !== m[1]) return false;
      if (m[2] && !e.classList.contains(m[2])) return false;
      if (m[3] && (m[4] === undefined ? e.getAttribute(m[3]) === null : e.getAttribute(m[3]) !== m[4])) return false;
    }
    if (parts.length === 1) return true;
    for (let p = e.parentElement; p; p = p.parentElement) if (fits(p, parts.slice(0, -1))) return true;
    return false;
  }
  function parse(html, into) {
    let at = into;
    for (const m of html.replace(/<!--[\s\S]*?-->/g, "").matchAll(/<\/([\w-]+)>|<([\w-]+)((?:\s+[\w:-]+(?:="[^"]*")?)*)\s*(\/?)>|([^<]+)/g)) {
      if (m[1]) { if (at !== into) at = at.parentElement; } else if (m[5]) { if (m[5].trim() || /\S/.test(html)) at.append(unescape(m[5])); } else {
        const e = new El(m[2]);
        for (const a of m[3].matchAll(/([\w:-]+)(?:="([^"]*)")?/g)) e.setAttribute(a[1], unescape(a[2] ?? ""));
        at.append(e);
        if (!m[4] && !VOID.has(m[2])) at = e;
      }
    }
    return into;
  }
  const html = new El("html"), head = new El("head"), body = new El("body");
  html.append(head, body);
  parse(BODY, body);
  assert.equal(body.querySelectorAll("#toast").length, 1, "the stand-in reads the page to its end");
  return Object.assign(doc, {
    documentElement: html, head, body, El,
    createElement: (t) => new El(t), getElementById: (id) => [...html.all()].find((e) => e.id === id) || null,
    querySelector: (s) => html.querySelector(s), querySelectorAll: (s) => html.querySelectorAll(s),
    addEventListener: (n, f) => (doc.listeners[n] ||= []).push(f),
    fire: (n, ev = {}) => { for (const f of doc.listeners[n] || []) f({ target: body, ...ev }); },
    execCommand: () => true,
  });
}

/** Open the page on a recorded state. `post` maps a path to {status, body}, a function, or "hang". */
async function open(name, { post = {}, get = {}, hash = "", host = "127.0.0.1", confirm = () => true, prompt = () => "typed-token" } = {}) {
  const doc = browser(), calls = [], timers = new Map(), errors = [];
  const page = { doc, calls, state: STATES[name], post, get, asked: [], now: 0, wall: new Date(STATES[name].ready.ts_ms).getTime() };
  let nextTimer = 1;
  const reply = (r) => ({ ok: r.status < 400, status: r.status, headers: { get: () => null }, json: async () => structuredClone(r.body), blob: async () => ({}) });
  const recorded = (url) => {
    const s = page.state;
    // The gate's clock runs with the test's clock.
    if (url === "/v1/ready") return { ...s.ready, ts_ms: s.ready.ts_ms + page.now };
    if (url === "/v1/pending") return s.pending;
    if (url === "/v1/console/state") return s.state;
    if (url.startsWith("/v1/audit/receipts?event_prefix=bob.")) return s.moves;
    if (url.startsWith("/v1/audit/receipts?event_prefix")) return { receipts: [] };
    if (url.startsWith("/v1/audit/receipts")) return s.audit;
    return s[{ "/v1/camera/status": "camera", "/v1/pair/enrollments": "enrollments", "/v1/autonomy/full-auto": "full_auto", "/v1/interop/status": "interop", "/v1/sensors/fabric": "fabric" }[url]];
  };
  const fetch = (url, opts = {}) => {
    const method = opts.method || "GET", at = url.split("?")[0];
    calls.push({ url, method, at: page.now, body: opts.body ? JSON.parse(opts.body) : null, headers: opts.headers || {} });
    let r = (method === "POST" ? page.post : page.get)[at];
    if (typeof r === "function") r = r(calls[calls.length - 1]);
    if (r === "hang") return new Promise(() => {});
    if (r === "drop") return Promise.reject(new TypeError("Failed to fetch"));
    if (r) return Promise.resolve(reply(r));
    const body = method === "GET" ? recorded(url) : null;
    return Promise.resolve(reply(body ? { status: 200, body } : { status: 404, body: { detail: "not recorded" } }));
  };
  const store = () => { const m = new Map(); return { getItem: (k) => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: (k) => m.delete(k) }; };
  const timer = (f, ms, every) => { timers.set(nextTimer, { f, at: page.now + (ms || 0), every }); return nextTimer++; };
  class FakeDate extends Date { constructor(...a) { super(...(a.length ? a : [page.wall + page.now])); } static now() { return page.wall + page.now; } }
  const window = {
    document: doc, fetch, AbortController, URL: { createObjectURL: () => "blob:x", revokeObjectURL() {} }, Blob, TextEncoder, console,
    setTimeout: (f, ms) => timer(f, ms, 0), setInterval: (f, ms) => timer(f, ms, ms), clearTimeout: (i) => timers.delete(i), clearInterval: (i) => timers.delete(i),
    performance: { now: () => page.now }, Date: FakeDate, navigator: { clipboard: { writeText: async (t) => { page.copied = t; } } },
    location: { hash, hostname: host, origin: `http://${host}:8785`, pathname: "/", search: "" }, history: { replaceState: (_a, _b, to) => { window.location.hash = to.startsWith("#") ? to : ""; } },
    localStorage: store(), sessionStorage: store(), innerWidth: 1440, innerHeight: 900, scrollTo() {}, matchMedia: () => ({ matches: true }),
    addEventListener() {}, getSelection: () => ({ removeAllRanges() {}, addRange() {} }),
    confirm: (q) => { page.asked.push(q); return confirm(q); }, prompt: (q) => { page.asked.push(q); return prompt(q); },
  };
  window.window = window;
  page.window = window;
  const settle = async () => { for (let i = 0; i < 12; i++) await new Promise((done) => setImmediate(done)); };
  /** Let time pass, running each timer at its moment. */
  page.pass = async (ms) => {
    const end = page.now + ms;
    await settle();
    for (;;) {
      const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      const [id, t] = due;
      page.now = Math.max(page.now, t.at);
      if (t.every) t.at += t.every; else timers.delete(id);
      try { t.f(); } catch (e) { errors.push(e); }
      await settle();
    }
    page.now = end;
    assert.deepEqual(errors, []);
  };
  page.$ = (id) => doc.getElementById(id);
  page.click = async (what) => {
    const e = typeof what === "string" ? page.$(what) || doc.querySelector(what) : what;
    assert.ok(e, `there is no ${what}`);
    assert.ok(!e.disabled, `${what} is disabled`);
    e.fire("click");
    doc.fire("click", { target: e });
    if (e.attrs.onclick) vm.runInContext(`(function(){${e.attrs.onclick}})`, page.context).call(e);
    await settle();
  };
  page.sent = (at, method = "POST") => calls.filter((c) => c.url.split("?")[0] === at && c.method === method);
  page.bar = () => page.$("ggBar").seen;
  page.block = () => page.$("ggBody").seen;
  page.seen = () => doc.body.seen;
  page.context = vm.createContext(window);
  vm.runInContext(SCRIPT, page.context);
  await page.pass(200);
  return page;
}
const holdButton = ".gg-hold";
const actButton = ".gg-act";

// --- The status block, the HOLD -----------------------------------------------------------------

test("before the first answer the page claims nothing about the cell (14)", async () => {
  const p = await open("ready", { get: { "/v1/ready": "hang" } });
  assert.match(p.bar(), /AMBER/);
  assert.match(p.block(), /Waiting for the gate/);
  assert.equal(p.$("nextStepCard").hidden, true);
  assert.equal(p.$("details").hidden, true);
  assert.doesNotMatch(p.seen(), /L0|L1|locked|motors on/i);
});

test("the first screen shows the gate's status, reason, step, trust and stop line (51)", async () => {
  for (const name of Object.keys(STATES)) {
    const p = await open(name), g = p.state.ready.glance;
    assert.match(p.bar(), new RegExp(g.status.toUpperCase()), name);
    for (const words of [g.reason, g.trust.line, g.stop_line]) assert.ok(p.block().replace(/ +/g, " ").replace(/ ([-.,])/g, "$1").includes(words) || p.block().includes(words), `${name}: ${words}`);
    assert.match(p.doc.title, /^\[(OK|!|X)\] /);
  }
});

test("a HOLD the gate confirms is on, one it does not confirm is HOLD FAILED (2, 3)", async () => {
  // The gate answers the HOLD, and its next reading has not come yet.
  const thenSilent = async (reply) => {
    const page = await open("ready");
    page.post["/v1/hold"] = () => { page.get["/v1/ready"] = "hang"; return reply; };
    return page;
  };
  let p = await thenSilent(POSTS.hold_ok);
  await p.click(holdButton);
  assert.equal(p.sent("/v1/hold").length, 1);
  assert.match(p.bar(), /HOLD/);
  assert.match(p.block(), /HOLD is on since/);

  p = await thenSilent(POSTS.hold_incomplete);
  await p.click(holdButton);
  assert.match(p.block(), /one of its stop steps failed/);
  assert.match(p.block(), /Press the red E-stop now/);

  for (const no of [{ status: 500, body: {} }, { status: 200, body: { hold_latched: false } }, "drop"]) {
    p = await open("ready", { post: { "/v1/hold": no } });
    await p.click(holdButton);
    assert.match(p.bar(), /HOLD FAILED/);
    assert.match(p.block(), /did not confirm it\. The robot may still move/);
  }
  // No answer at all: 3 seconds, no more.
  p = await open("ready", { post: { "/v1/hold": "hang" } });
  await p.click(holdButton);
  assert.match(p.bar(), /Sending HOLD/);
  await p.pass(3100);
  assert.match(p.bar(), /HOLD FAILED/);
});

test("HOLD FAILED names a stop that this cell has (9)", async () => {
  const p = await open("hold_no_stop_device", { post: { "/v1/hold": { status: 500, body: {} } } });
  p.state = { ...p.state, ready: { ...p.state.ready, hold_latched: false, glance: { ...p.state.ready.glance, status: "amber", code: "pair" } } };
  await p.pass(2100);
  await p.click(holdButton);
  assert.match(p.bar(), /HOLD FAILED/);
  assert.doesNotMatch(p.seen(), /red E-stop/);
});

test("the HOLD button is only ever HOLD: a second press sends HOLD, never a release (6)", async () => {
  const p = await open("hold", { post: { "/v1/hold": POSTS.hold_ok } });
  const label = p.doc.querySelector(holdButton).textContent;
  await p.click(holdButton);
  await p.click(holdButton);
  assert.equal(label, "HOLD");
  assert.equal(p.doc.querySelector(holdButton).textContent, "HOLD");
  assert.equal(p.sent("/v1/hold").length, 2);
  assert.equal(p.sent("/v1/release").length, 0);
  assert.equal(p.$("gChecks").open, false, "the release stays in a closed group");
});

test("releasing asks the question every time, then the token, and believes only the reply (6)", async () => {
  let p = await open("hold", { confirm: () => false });
  p.$("gChecks").open = true;
  await p.pass(100);
  await p.click("releaseBtn");
  assert.equal(p.sent("/v1/release").length, 0);
  assert.match(p.asked[0], /Is the red E-stop within your reach/);

  p = await open("hold", { post: { "/v1/release": { status: 200, body: { hold_latched: false, mode: "sim" } } } });
  p.$("gChecks").open = true;
  await p.pass(100);
  await p.click("releaseBtn");
  const [sent] = p.sent("/v1/release");
  assert.equal(sent.headers["X-Graft-Clear-Token"], "typed-token");
  assert.equal(sent.body.physical_estop_verified, true);
  assert.match(p.$("releaseOut").textContent, /^The HOLD is released/);
  await p.click("releaseBtn");
  assert.equal(p.asked.filter((q) => /within your reach/.test(q)).length, 2);

  // A cell with no stop device: its own question, and never a claim about a red E-stop.
  p = await open("hold_no_stop_device", { post: { "/v1/release": { status: 401, body: { detail: "wrong clear token" } } } });
  p.$("gChecks").open = true;
  await p.pass(100);
  await p.click("releaseBtn");
  assert.doesNotMatch(p.asked[0], /red E-stop/);
  assert.deepEqual([p.sent("/v1/release")[0].body.stop_means_confirmed, "physical_estop_verified" in p.sent("/v1/release")[0].body], ["none", false]);
  assert.match(p.$("releaseOut").textContent, /Wrong clear token\. The HOLD may still be on/);
});

test("when the gate stops answering, Green ends and says since when (12, 13)", async () => {
  const p = await open("ready");
  assert.match(p.bar(), /GREEN/);
  p.get["/v1/ready"] = "hang";
  await p.pass(16000);
  assert.match(p.bar(), /AMBER/);
  assert.match(p.block(), /No answer from the gate since/);
  assert.equal(p.$("oldNote").hidden, false);
  // One hung request blocks neither the next read nor the HOLD.
  p.post["/v1/hold"] = POSTS.hold_ok;
  await p.click(holdButton);
  assert.match(p.bar(), /HOLD/);
  p.get["/v1/ready"] = undefined;
  await p.pass(8000);
  assert.match(p.bar(), /GREEN|HOLD/);
  assert.equal(p.$("oldNote").hidden, true);
});

test("a reply that a part of the page cannot draw ends neither the status nor the reading (13)", async () => {
  const p = await open("ready"), logged = [];
  p.window.console = { error: (e) => logged.push(e) };
  p.get["/v1/ready"] = { status: 200, body: { ...STATES.hold.ready, checklist: [null] } };
  await p.pass(4500);
  assert.ok(logged.length > 0, "the broken reply reached the page");
  assert.match(p.bar(), /HOLD/);
  p.calls.length = 0;
  await p.pass(6000);
  assert.ok(p.sent("/v1/ready", "GET").length >= 2);
  p.get["/v1/ready"] = undefined;
  await p.pass(3000);
  assert.match(p.bar(), /GREEN/);
});

test("the HOLD details show what the gate wrote about its stop steps (3)", async () => {
  const p = await open("torn_log");
  assert.match(p.block(), /Open the HOLD details/);
  await p.click(actButton);
  await p.pass(500);
  assert.equal(p.$("gChecks").open, true);
  assert.equal(p.$("holdErrors").hidden, true, "no step error is in this reply");
  // The recorded reply, with one line in the form that _latch_hold_locked() in server.py writes.
  const last = { ...p.state.state.last_hold, step_errors: ["hold_file: OSError: [Errno 28] No space left on device"] };
  p.state = { ...p.state, state: { ...p.state.state, last_hold: last } };
  await p.pass(4000);
  assert.equal(p.$("holdErrors").hidden, false);
  assert.match(p.$("holdErrors").textContent, /No space left on device/);
});

test("one read at a time, every 2 seconds, and every 10 while the page is hidden", async () => {
  const p = await open("ready");
  p.calls.length = 0;
  await p.pass(20000);
  const n = p.sent("/v1/ready", "GET").length;
  assert.ok(n >= 9 && n <= 11, String(n));
  p.doc.hidden = true;
  await p.pass(2000);
  p.calls.length = 0;
  await p.pass(30000);
  assert.ok(p.sent("/v1/ready", "GET").length <= 4);
  p.doc.hidden = false;
  p.doc.fire("visibilitychange");
  await p.pass(100);
  assert.match(p.bar(), /GREEN/);
});

test("locking the motors reports only what the gate answered (23)", async () => {
  const cases = [
    [POSTS.disarm_ok, /^The motors are locked\.$/],
    [{ status: 500, body: { detail: "bus error" } }, /Nothing was confirmed.*motors may still be on\. Press HOLD/],
    [{ status: 200, body: { armed: true } }, /may still be on/],
    ["drop", /^Nothing was confirmed\. The motors may still be on\. Press HOLD\.$/],
  ];
  for (const [reply, words] of cases) {
    const p = await open("motors_on", { post: { "/v1/disarm": reply } });
    assert.equal(p.doc.querySelector(actButton).textContent, "Disarm (lock the motors)");
    await p.click(actButton);
    assert.match(p.$("toastText").textContent, words);
  }
});

test("with the motors on, no word sends hands to the arm (10)", async () => {
  const p = await open("motors_on");
  p.$("gChecks").open = true;
  await p.pass(100);
  assert.match(p.$("liveCheckWhy").textContent, /motors are on\. Lock the motors first/);
  assert.equal(p.$("liveCheckBtn").disabled, true);
  assert.doesNotMatch(p.seen(), /put the arm|by hand/i);
});

test("the page asks the phone for the motors and says what the gate said (42)", async () => {
  let p = await open("arm", { post: { "/v1/trust/request-promotion": POSTS.ask_motors_ok } });
  assert.equal(p.doc.querySelector(actButton).textContent, "Ask the phone to turn on the motors");
  await p.click(actButton);
  assert.deepEqual(p.sent("/v1/trust/request-promotion")[0].body, { arm: true, to_level: "L1" });
  assert.match(p.$("toastText").textContent, /waiting on the phone\. Nothing changes until a person approves/);
  p = await open("arm", { post: { "/v1/trust/request-promotion": POSTS.ask_motors_refused } });
  await p.click(actButton);
  assert.equal(p.$("toastText").textContent, "Refused. There is no live check yet. Run the live check.");
  for (const never of ["/v1/arm'", "/v1/trust/promote", "/v1/confirm", "execute_if_approved: true"]) assert.ok(!SCRIPT.includes(never), never);
  assert.doesNotMatch(BODY, /Arm Robot|Promote/);
});

// --- Now and next -------------------------------------------------------------------------------

test("a waiting card says what it is, who asked, until when, and what to do", async () => {
  let p = await open("card_move");
  assert.match(p.$("waitWhat").textContent, /^Move the arm to the pose "home", at most 30% speed\. It is 32 mm inside the nearest limit\.$/);
  assert.match(p.$("waitWho").textContent, /^Asked by the program claude\. It runs out in \d+ seconds\.$/);
  assert.equal(p.$("waitDo").textContent, "Approve or deny it on the phone.");
  await p.pass(31000);
  assert.equal(p.$("waitBox").hidden, true, "a card that ran out does not wait");
  p = await open("card_motors");
  assert.match(p.$("waitWhat").textContent, /^Turn on the motors at L1 \(30% speed, 50% force, approve each move\)\.$/);
});

test("the last move says that the arm moved only when the record does", async () => {
  let p = await open("ready");
  assert.match(p.$("lastWhat").textContent, /^Pose "inspect mat", [A-Z][a-z]{2} \d+ at \d+:\d\d [ap]m\.$/);
  assert.equal(p.$("lastHow").textContent, "The arm moved. Arrival was not measured.");
  p = await open("ready_checked_only");
  assert.equal(p.$("lastHow").textContent, "It was only checked. The arm did not move.");
  assert.equal((await open("arm")).$("lastBox").hidden, true);
  const words = p.window.moveWords;
  const row = (decision, details) => words({ event: "bob.move", decision, details, ts: "2026-12-22T07:36:55Z" }).how;
  assert.equal(row("ALLOW", {}), "The record does not say if the arm moved.");
  assert.equal(row("DENY", { reason: "HITL_AUTHORIZATION_REQUIRED: no signed approval" }), "It was refused. No signed approval.");
});

test("getting ready follows the gate's list and does not repeat the next step (50)", async () => {
  let p = await open("arm");
  const rows = p.$("stepsList").querySelectorAll("li");
  assert.deepEqual(rows.map((r) => r.dataset.s), p.state.ready.checklist.map((s) => s.status));
  assert.equal(p.$("stepsList").querySelectorAll("li[aria-current]").length, 1);
  assert.equal(p.$("stepsBox").open, true);
  const step = p.state.ready.glance.action.text;
  assert.equal(p.seen().split(step).length - 1, 1, "the next step stands once on the page");
  p = await open("ready");
  assert.equal(p.$("stepsBox").open, false);
  assert.equal(p.$("stepsSum").textContent, "Getting ready: every step is done");
});

// --- Details ------------------------------------------------------------------------------------

test("closed groups read nothing, and opening one never reads the servo bus (37, 51)", async () => {
  const p = await open("ready");
  await p.pass(12000);
  assert.equal(p.sent("/v1/console/state", "GET").length, 0);
  for (const id of ["bobControlsDrawer", "gChecks", "gSetup", "gRecords", "gDeveloper"]) p.$(id).open = true;
  await p.pass(12000);
  assert.ok(p.sent("/v1/console/state", "GET").length >= 2);
  assert.equal(p.sent("/v1/servos/read", "GET").length, 0);
  assert.match(p.$("profileMeta").textContent, /Read [A-Z][a-z]{2} \d+ at .* They are old\. Read again/);
  assert.doesNotMatch(p.seen(), /\blive bus\b|ONLINE|LIVE ·/i);
});

test("setup opens by itself when a phone must be paired, and stays closed once closed", async () => {
  const p = await open("pair");
  assert.equal(p.$("gSetup").open, true);
  p.$("gSetup").open = false;
  await p.pass(6000);
  assert.equal(p.$("gSetup").open, false);
  assert.equal((await open("ready")).$("gSetup").open, false);
});

test("files count as changed only when they changed (32)", async () => {
  const p = await open("motors_on"); // its live check ran out, its files are the same
  p.$("gChecks").open = true;
  await p.pass(100);
  assert.equal(p.$("policyDiffCard").hidden, true);
  p.state = { ...p.state, state: { ...p.state.state, live_fingerprint: "0".repeat(64) } };
  await p.pass(4000);
  assert.equal(p.$("policyDiffCard").hidden, false);
});

test("a cell held for a change says so, in the gate's words (33)", async () => {
  const p = await open("ready"), base = p.state.state;
  p.state = { ...p.state, state: { ...base, change_hold: { enabled: true, held: true, ok: false, reason: "CHANGE_HOLD: a part was swapped and not recorded", next_step: "Run: robot-gate change record", checked_at_ms: null } } };
  p.$("gChecks").open = true;
  await p.pass(100);
  assert.match(p.$("changeSay").textContent, /held for a change\. A part was swapped and not recorded\./);
  assert.doesNotMatch(p.$("changeSay").textContent, /\bok\b/i);
  p.state = { ...p.state, state: base };
  await p.pass(4000);
  assert.equal(p.$("changePart").hidden, true);
});

test("a real cell shows no demo sensors, hazards or how-to; a practice cell says PRACTICE (34)", async () => {
  let p = await open("ready");
  p.$("gChecks").open = true;
  p.$("bobControlsDrawer").open = true;
  await p.pass(100);
  for (const id of ["sensorPart", "ratchetCard", "howtoDrawer", "lidarMeta"]) assert.equal(p.$(id).hidden, true, id);
  assert.doesNotMatch(p.bar(), /PRACTICE/);
  p = await open("practice");
  p.$("gChecks").open = true;
  await p.pass(100);
  assert.match(p.bar(), /PRACTICE/);
  for (const id of ["sensorPart", "ratchetCard", "howtoDrawer"]) assert.equal(p.$(id).hidden, false, id);
});

test("the how-to never releases a HOLD, and leaves one that is on alone (7)", async () => {
  const p = await open("practice", { post: { "/v1/hold": POSTS.hold_ok } });
  await p.click(p.$("howtoDrawer").querySelectorAll("button")[2]);
  assert.equal(p.sent("/v1/hold").length, 1);
  assert.equal(p.sent("/v1/release").length, 0);
  p.state = { ...p.state, ready: { ...p.state.ready, hold_latched: true } };
  await p.pass(2100);
  await p.click(p.$("howtoDrawer").querySelectorAll("button")[2]);
  assert.equal(p.sent("/v1/hold").length, 1, "no second HOLD, no release");
  assert.match(p.$("howtoHold").textContent, /on already\. This step leaves it alone/);
  assert.equal(p.sent("/v1/release").length, 0);
});

test("the record viewer shows only what the record holds (35)", async () => {
  const p = await open("ready");
  p.$("gRecords").open = true;
  await p.pass(200);
  const list = p.state.audit.receipts.slice().reverse();
  const at = (event) => list.findIndex((r) => r.event === event);
  vm.runInContext(`openFlightRecorder(${at("gate.check")})`, p.context);
  const stage = (n) => { vm.runInContext(`setFlightRecorderStage(${n})`, p.context); return p.$("frStageContent").textContent; };
  assert.equal(stage(1), "This record has no sensor readings.");
  assert.equal(stage(2), "This record has no position.");
  assert.equal(stage(3), "This record has no margin, speed or force.");
  assert.match(stage(4), /The record gives no reason/);
  vm.runInContext(`openFlightRecorder(${at("bob.move")})`, p.context);
  assert.match(stage(2), /0\.274, 0\.0103, 0\.0777 m/);
  assert.match(stage(2), /The record does not hold the path/);
  assert.match(stage(4), /Did the arm moveYes/);
  await p.click("frCloseBtn");
  assert.equal(p.$("flightRecorderDrawer").hidden, true);
  assert.equal(p.doc.activeElement.getAttribute("data-key"), list[at("bob.move")].hash, "the focus goes back to the record");
});

test("a line cut off by a power loss is explained, with the repair command (38)", async () => {
  const p = await open("torn_log");
  p.$("gRecords").open = true;
  await p.pass(200);
  assert.match(p.$("auditStatus").textContent, /line that is not complete/);
  assert.match(p.$("auditStatus").querySelector("code").textContent, /^robot-gate audit repair --dir /);
  assert.doesNotMatch(p.seen(), /TAMPER/i);
});

test("the watchdog is shown only when one is set up (39)", async () => {
  const p = await open("hold");
  p.state = { ...STATES.ready, ready: STATES.hold.ready };
  p.$("gDeveloper").open = true;
  await p.pass(4000);
  assert.equal(p.$("watchdogPart").hidden, true);
  assert.doesNotMatch(p.seen().replace(/"[^"]*"/g, ""), /TRIPPED/);
});

test("the live check is one button that can work, and a sim check is not called a live one (41)", async () => {
  const p = await open("live_check", { post: { "/v1/check": POSTS.check_ok } });
  await p.click(actButton);
  assert.equal(p.$("gChecks").open, true);
  await p.pass(100);
  await p.click("liveCheckBtn");
  assert.deepEqual(p.sent("/v1/check")[0].body, { live: true });
  assert.equal(p.$("liveCheckOut").textContent, "The live check passed.");
  p.post["/v1/check"] = { status: 200, body: { ...POSTS.check_ok.body, passed: false, sim_only_passed: true } };
  await p.click("liveCheckBtn");
  assert.match(p.$("liveCheckOut").textContent, /servos were not measured, so this is not a live check/);
  p.post["/v1/check"] = POSTS.check_refused;
  await p.click("liveCheckBtn");
  assert.match(p.$("liveCheckOut").textContent, /^Refused\. .*motors are armed/);
});

test("a pose from the page is a question: live_hardware stays false below full auto (36)", async () => {
  const p = await open("ready", { post: { "/v1/bob/move": POSTS.pose_checked } });
  p.$("bobControlsDrawer").open = true;
  await p.pass(100);
  assert.equal(p.$("liveBox").hidden, true);
  await p.click(p.$("armPart").querySelectorAll("button").find((b) => b.textContent === "Inspect Mat"));
  assert.equal(p.sent("/v1/bob/move")[0].body.live_hardware, false);
  assert.match(p.$("bobArmOut").textContent, /allowed\. It is 66 mm inside the nearest limit\. The arm did not move\.$/);
  // A test point can end an armed cell, so it waits until the motors are locked.
  assert.ok(p.$("quickChips").querySelectorAll("button").every((b) => b.disabled));
});

test("a level or a disarm is reported only from the reply", async () => {
  const p = await open("ready", { post: { "/v1/trust/demote": POSTS.demote_ok } });
  p.$("gSetup").open = true;
  await p.pass(100);
  await p.click("btnDemoteL0");
  assert.equal(p.$("trustOut").textContent, "The trust level is L0 now. It was L1.");
  p.post["/v1/trust/demote"] = "drop";
  await p.click("btnDemoteL0");
  assert.match(p.$("trustOut").textContent, /^Nothing was confirmed/);
});

// --- Words, keyboard, big view ------------------------------------------------------------------

test("no word of the page calls software safe, or claims a compliance nobody checked (47, 48, 49)", async () => {
  for (const name of Object.keys(STATES)) {
    const p = await open(name);
    for (const id of ["bobControlsDrawer", "gChecks", "gSetup", "gRecords", "gDeveloper"]) p.$(id).open = true;
    await p.pass(300);
    // Commands, file names and the raw reply of the gate are not the page's words.
    p.$("readyJson").textContent = "";
    const seen = p.seen();
    assert.doesNotMatch(seen, /\bsafe\b|SIM SAFE|ITAR|guarantee|\blatched\b|motors (are )?off\b|\u2014|!(?!\w)/i, name);
    assert.doesNotMatch(seen, /\bARMED\b/, name);
    assert.doesNotMatch(p.doc.querySelector("#viewRow").seen + p.$("nextStepCard").seen, /\d{4}-\d\d-\d\dT|\d ms\b/, name);
  }
});

test("a poll does not take the focus, and changes nothing that did not change (53)", async () => {
  const p = await open("practice");
  p.$("gChecks").open = true;
  await p.pass(100);
  const btn = p.$("ratchetInboxList").querySelector("button");
  btn.focus();
  await p.pass(6000);
  assert.equal(p.doc.activeElement, btn);
  p.state = { ...p.state, state: { ...p.state.state, semantic_ratchet: { ...p.state.state.semantic_ratchet, pending: p.state.state.semantic_ratchet.pending.map((n, i) => (i ? { ...n, reason: "changed" } : n)) } } };
  await p.pass(4000);
  assert.notEqual(p.doc.activeElement, btn);
  assert.equal(p.doc.activeElement.getAttribute("data-key"), btn.getAttribute("data-key"), "the same button, drawn again");
});

test("the big view opens from the address, shows the block alone, and HOLD works in it", async () => {
  const p = await open("ready", { hash: "#big", post: { "/v1/hold": POSTS.hold_ok } });
  assert.ok(p.doc.body.classList.contains("big"));
  assert.ok(p.$("ggBar").classList.contains("gg-wall"));
  await p.click(holdButton);
  assert.equal(p.sent("/v1/hold").length, 1);
  p.doc.fire("keydown", { key: "Escape" });
  assert.ok(!p.doc.body.classList.contains("big"));
  assert.equal(p.window.location.hash, "");
  p.doc.fire("keydown", { key: "b" });
  assert.ok(p.doc.body.classList.contains("big"));
  p.doc.fire("keydown", { key: "b" });
  p.doc.fire("keydown", { key: "b", target: p.$("chatInput") });
  assert.ok(!p.doc.body.classList.contains("big"), "typing a b does not open it");
});

test("the camera part exists only while a camera answers", async () => {
  const p = await open("ready");
  assert.equal(p.$("camBox").hidden, true);
  assert.equal(p.$("camImg").getAttribute("src"), null);
  p.state = { ...p.state, camera: { ...p.state.camera, connected: true, device_name: "USB camera", last_frame_age_s: 9 } };
  await p.pass(33000);
  assert.equal(p.$("camBox").hidden, false);
  assert.match(p.$("camTime").textContent, /nothing new for 9 seconds/);
});

test("the page carries the shared status block as it is, and loads nothing else", () => {
  for (const part of ["glance-card.css", "glance-card.js"]) assert.ok(PAGE.includes(fs.readFileSync(path.join(root, "ui", part), "utf8").trimEnd()), part);
  assert.doesNotMatch(PAGE, /https?:\/\/(?!www\.w3\.org|graftrobotics\.ai\/vault|\$)/, "it loads nothing from the internet");
});
