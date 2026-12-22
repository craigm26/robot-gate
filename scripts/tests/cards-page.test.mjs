// The two cards in the chat (ui/motion-approval.html, ui/cell-scaffolder.html) say only what the server's reply says.
// Each opens in headless Chromium with a stand-in chat app (skipped when there is no Chromium). The replies in
// fixtures/cards-replies.json are cut from ones this plugin's server gave for a new practice folder.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

const read = (p) => fs.readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");
const PAGES = { move: read("ui/motion-approval.html"), setup: read("ui/cell-scaffolder.html") };
const REPLIES = JSON.parse(read("scripts/tests/fixtures/cards-replies.json"));
const glances = Object.fromEntries(JSON.parse(read("robot-gate/tests/fixtures/glance/vectors.json")).vectors.map((v) => [v.name, v.ready.glance]));
const CHROMIUM = [process.env.CHROMIUM, "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"].find((p) => p && fs.existsSync(p));

const HOST = String.raw`
window.CALLS = []; window.ERRS = [];
addEventListener("error", (e) => ERRS.push(e.message)); addEventListener("unhandledrejection", (e) => ERRS.push(String(e.reason && e.reason.message || e.reason)));
const wait = (ms) => new Promise((r) => setTimeout(r, ms)), $id = (id) => document.getElementById(id);
const shown = (e) => Boolean(e && e.getClientRects().length && getComputedStyle(e).visibility !== "hidden");
const words = (id = "cardRoot") => $id(id).innerText.replace(/\s+/g, " ").trim();
const n = (tool) => CALLS.filter((c) => c.name === tool).length, argsOf = (tool) => CALLS.filter((c) => c.name === tool).map((c) => c.args);
const button = (label) => [...document.querySelectorAll("main button")].find((b) => shown(b) && b.textContent.startsWith(label));
/** A recorded reply, with the status the gate gives now. */
const now = (r) => { const x = JSON.parse(JSON.stringify(r)); if (at !== "practice") { x.structuredContent.glance = G[at]; x.structuredContent.glanceCell = { kind: "real", name: "so_arm101", read_at: new Date().toISOString() }; } return x; };
const card = (state, words, more) => now({ content: [], structuredContent: { ok: true, ...more, approval: { state, words, card: state === "waiting" ? {} : null } } });
const count = {};
window.parent = { postMessage(m) {
  const say = (data) => setTimeout(() => dispatchEvent(new MessageEvent("message", { data })), 5);
  if (!m || m.jsonrpc !== "2.0") return;
  if (m.method === "ui/initialize") return say({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2026-01-26", hostInfo: { name: "stand-in", version: "1" }, hostCapabilities: { message: {} }, hostContext: { theme: THEME } } });
  if (m.method === "ui/notifications/initialized") return OPEN && say({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: now(L[OPEN]) });
  if (m.method === "tools/call") {
    const name = m.params.name, args = m.params.arguments || {}; count[name] = (count[name] || 0) + 1; CALLS.push({ name, args });
    const r = (T[name] || T["*"])(args, count[name]);
    if (r === "hang") return;
    if (r === "error") return say({ jsonrpc: "2.0", id: m.id, error: { code: -32000, message: "the server is not answering" } });
    return say({ jsonrpc: "2.0", id: m.id, result: r });
  }
  if (m.id !== undefined && m.method) say({ jsonrpc: "2.0", id: m.id, result: {} });
} };
window.T = { app_get_state: () => now(L.state), app_probe_hardware: () => now(L.probe), "*": () => "error",
  scaffold_robot_cell: (a) => { const r = now(L.setup); r.structuredContent.scaffoldPreview.preset = a.preset; return r; } };
`;

/** Open a card with the reply `start`, the gate saying `at`, run `scenario` in it, and give back what it returned. */
function open(page, start, at, scenario, { ms = 12000, width = 760, theme = "light" } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cards-page-")), file = path.join(dir, "page.html");
  const json = (v) => JSON.stringify(v).replace(/<\//g, "<\\/");
  const head = `<script>window.G=${json(glances)};window.L=${json(REPLIES)};window.OPEN=${json(start)};window.at=${json(at)};window.THEME=${json(theme)};${HOST}</script>`;
  const tail = `<script>(async()=>{let r;try{await wait(1000);r=await (${scenario})();}catch(e){r={threw:String(e&&e.stack||e)}}
    const p=document.createElement("pre");p.id="__out";p.textContent=JSON.stringify({...r,errs:ERRS});document.body.appendChild(p);})();</script>`;
  fs.writeFileSync(file, PAGES[page].replace("<head>", () => `<head>${head}`).replace("</body>", () => `${tail}</body>`));
  const args = ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--disable-background-networking", "--disable-component-update", "--no-first-run",
    `--user-data-dir=${path.join(dir, "profile")}`, `--virtual-time-budget=${ms}`, `--window-size=${width},1000`, "--dump-dom", pathToFileURL(file).href];
  return new Promise((resolve, reject) => {
    execFile(CHROMIUM, args, { timeout: 90000, maxBuffer: 1 << 26 }, (err, stdout) => {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      const m = /<pre id="__out"[^>]*>([\s\S]*?)<\/pre>/.exec(stdout || "");
      if (!m) return reject(err || new Error("the page gave no result"));
      const out = JSON.parse(m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&nbsp;/g, " ").replace(/&amp;/g, "&"));
      if (out.threw) return reject(new Error(out.threw));
      assert.deepEqual(out.errs, [], "script errors in the page");
      resolve(out);
    });
  });
}
const browser = (name, fn) => test(name, { skip: CHROMIUM ? false : "no Chromium here" }, fn);

/* ---------- both cards: status and HOLD ---------- */
for (const [page, start] of [["move", "allow"], ["setup", "setup"]]) {
  browser(`${page} card: HOLD is on only when the gate says so`, async () => {
    const out = await open(page, start, "ready", `async () => { const got = {}, bar = () => words("ggBar"), hold = document.querySelector(".gg-hold"); got.start = bar(); got.label = hold.getAttribute("aria-label");
      T.app_software_hold = () => { at = "hold_console"; return now(L.hold); }; hold.click(); got.sending = bar(); await wait(100); got.on = bar(); got.still = shown(hold) && !hold.disabled && hold.textContent;
      at = "ready"; await wait(9000); T.app_software_hold = () => "hang"; hold.click(); await wait(3300); got.silent = bar(); got.body = words("ggBody"); got.sent = n("app_software_hold"); return got; }`, { ms: 25000 });
    assert.match(out.start, /^GREEN/); assert.match(out.sending, /Sending HOLD/); assert.match(out.on, /^ON HOLD/); assert.equal(out.still, "HOLD", "never a Release button");
    assert.equal(out.label, "Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.");
    assert.match(out.silent, /^HOLD FAILED/); assert.match(out.body, /E-stop now/); assert.equal(out.sent, 2);
  });
}
browser("a gate that stops answering is never green, and no move can be sent", async () => {
  const out = await open("move", "allow", "ready", `async () => { T.app_get_state = () => "hang"; await wait(14000); return { bar: words("ggBar"), verdict: words("verdict"), send: Boolean(button("Send")), dry: Boolean(button("Dry run")) }; }`, { ms: 25000 });
  assert.match(out.bar, /^AMBER/); assert.match(out.verdict, /Not now/); assert.equal(out.send, false); assert.equal(out.dry, false);
});

/* ---------- the approval card ---------- */
browser("before the check has an answer there is no verdict, no number and no button", async () => {
  const out = await open("move", null, "ready", `async () => ({ text: words("cardRoot").split("E-stop.").pop(), buttons: document.querySelectorAll("#actions button").length })`);
  assert.match(out.text, /Checking this move Nothing is allowed until the check has an answer/); assert.doesNotMatch(out.text, /Allow\b|\d+ mm/); assert.equal(out.buttons, 0);
});
browser("an allowed move: the numbers of the reply, one tick by the person, and Done only when the arm moved", async () => {
  const out = await open("move", "allow", "ready", `async () => { const got = { why: words("why"), ticked: $id("tick").checked, off: button("Send").disabled };
    T.app_execute_motion = (a, i) => i < 3 ? card("waiting", "Approve the card on the phone.") : card("moved", "The arm moved.", { executedOnHardware: true });
    button("Send").click(); got.early = n("app_execute_motion"); $id("tick").click(); button("Send").click(); await wait(100); got.first = words("result"); await wait(8500); got.last = words("result"); got.args = argsOf("app_execute_motion"); return got; }`, { ms: 20000 });
  assert.match(out.why, /81 mm from the nearest keep-out \(parts tray\) and 80 mm inside the work area/);
  assert.equal(out.ticked, false); assert.equal(out.off, true); assert.equal(out.early, 0);
  assert.match(out.first, /^Waiting for approval on the phone/); assert.match(out.last, /^Done/); assert.equal(out.args.length, 3);
  assert.deepEqual(out.args[0], { planHash: REPLIES.allow.structuredContent.planHash, dry_run: false, humanConfirmed: true, estopVerified: true, workspaceDir: "/home/shop/cell" });
});
browser("a move that was not confirmed is never Done", async () => {
  for (const [how, label] of [['() => "error"', /^No answer/], ['() => now(L.run)', /^Refused/], ['() => now(L.dry)', /^(Not confirmed|Simulated only)/], ['() => card("refused_on_phone", "Refused on the phone.")', /^Refused on the phone/], ['() => card("expired", "Nobody approved it in 30 seconds.")', /^Not approved in time/], ['() => card("refused_by_gate", "The gate refused the move.")', /^Refused by the gate/]]) {
    const out = await open("move", "allow", "ready", `async () => { T.app_execute_motion = ${how}; $id("tick").click(); button("Send").click(); await wait(200); return { s: words("result") }; }`);
    assert.match(out.s, label, how); assert.doesNotMatch(out.s, /Done|arm moved/, how);
  }
});
browser("a dry run says passed only on a pass, and claims no tick by a person", async () => {
  const out = await open("move", "allow", "practice", `async () => { T.app_execute_motion = () => now(L.dry); button("Dry run").click(); await wait(200); const good = words("result"); T.app_execute_motion = () => now(L.mismatch); button("Dry run").click(); await wait(200); return { good, bad: words("result"), args: argsOf("app_execute_motion"), send: Boolean(button("Send") || button("Practice")) }; }`);
  assert.match(out.good, /^Simulated only The check passed\. The arm did not move\./); assert.match(out.bad, /^Refused/); assert.equal(out.send, false, "practice at L0 runs no moves");
  assert.equal(out.args[0].dry_run, true); assert.ok(!("humanConfirmed" in out.args[0]) && !("estopVerified" in out.args[0]));
});
browser("on hold: no way to send a move, and a card that was waiting is no longer followed", async () => {
  const out = await open("move", "allow", "ready", `async () => { T.app_execute_motion = () => card("waiting", "Approve the card on the phone."); $id("tick").click(); button("Send").click(); await wait(200); at = "hold_phone"; await wait(9000);
    return { bar: words("ggBar"), verdict: words("verdict"), result: words("result"), send: Boolean(button("Send")), dry: Boolean(button("Dry run")), sent: n("app_execute_motion"), step: words("ggBody") }; }`, { ms: 20000 });
  assert.match(out.bar, /^ON HOLD/); assert.match(out.verdict, /Not now/); assert.match(out.result, /^Not sent/); assert.equal(out.send, false); assert.equal(out.dry, false); assert.ok(out.sent <= 3);
  assert.match(out.step, /robot-gate hold release/);
});
browser("a refused move: the reason with its number, and the next step fits the reason", async () => {
  const deny = await open("move", "deny", "ready", `async () => { T.app_preview_motion = () => now(L.allow); const got = { verdict: words("verdict"), why: words("why"), send: Boolean(button("Send")) }; button("Check a path at").click(); await wait(100); got.after = words("verdict"); got.args = argsOf("app_preview_motion"); return got; }`);
  assert.equal(deny.verdict, "Deny"); assert.equal(deny.why, "The path goes 60 mm into the keep-out parts tray."); assert.equal(deny.send, false); assert.equal(deny.after, "Allow"); assert.equal(deny.args[0].target[2], 0.17);
  const breach = await open("move", "breach", "ready", `async () => ({ why: words("why"), lift: Boolean(button("Check a path at")) })`);
  assert.equal(breach.why, "The path goes 80 mm out of the work area."); assert.equal(breach.lift, false);
  const bad = await open("move", "badargs", "ready", `async () => ({ why: words("why"), plan: shown($id("plan")), send: Boolean(button("Send") || button("Dry run")) })`);
  assert.match(bad.why, /Scene mark 'nothing-here' not found/); assert.equal(bad.plan, false, "no drawing of a move nobody checked"); assert.equal(bad.send, false);
});

/* ---------- the set-up card ---------- */
browser("the limits on the card are the ones the server will sign, and SO-ARM101 comes first", async () => {
  const out = await open("setup", "setup", "practice", `async () => { $id("chooser").open = true; const names = [...$id("arms").children].map((e) => e.innerText.trim()); return { limits: words("limits"), names, others: $id("otherRobots").checkVisibility(), far: [...$id("otherRobots").children].map((e) => e.textContent), found: words("found") }; }`);
  const l = REPLIES.setup.structuredContent.scaffoldPreview.limitsToSign.limits;
  assert.ok(out.limits.includes(`Top speed ${l.maxVelocityMps} m/s Top force ${l.maxForceN} N`), out.limits); assert.equal(l.maxVelocityMps, 0.15); assert.equal(l.maxForceN, 15);
  assert.equal(out.names[0], "SO-ARM101"); assert.equal(out.others, false); assert.ok(out.far.includes("Unitree G1")); assert.match(out.found, /1 USB serial port \(\/dev\/ttyACM0\)/); assert.doesNotMatch(out.found, /Google/);
});
browser("no limits, no signing; and a failed scan is not a result", async () => {
  const out = await open("setup", "setup", "practice", `async () => { T.scaffold_robot_cell = () => "error"; T.app_probe_hardware = () => "error"; $id("mountHeight").value = "100"; $id("mountHeight").dispatchEvent(new Event("change")); $id("btnScan").click(); await wait(600);
    return { make: $id("btnMake").disabled, limits: shown($id("limits")), note: words("limitsNote"), found: words("found") }; }`);
  assert.equal(out.make, true); assert.equal(out.limits, false); assert.match(out.note, /nothing can be signed/); assert.equal(out.found, "The computer could not be checked. Press Re-scan.");
});
browser("a cell is signed only when the reply says it was written", async () => {
  for (const how of ['"error"', 'now({ content: [{ type: "text", text: "The disk is full." }], isError: true, structuredContent: {} })', 'now({ content: [], structuredContent: { ok: true } })']) {
    const out = await open("setup", "setup", "practice", `async () => { T.app_scaffold_cell = () => ${how}; button("Write and sign").click(); await wait(100); return { a: words("answer"), made: shown($id("made")) }; }`);
    assert.equal(out.made, false, how); assert.match(out.a, /Not confirmed|was not written/, how);
  }
  const out = await open("setup", "setup", "practice", `async () => { T.app_scaffold_cell = () => now(L.created); button("Write and sign").click(); await wait(100); return { made: words("made"), args: argsOf("app_scaffold_cell"), files: [...$id("signedFiles").children].map((e) => e.textContent) }; }`);
  const r = REPLIES.created.structuredContent.scaffoldResult;
  assert.match(out.made, /^Signed: bench-cell-01 It starts at L0/); assert.deepEqual(out.files, r.signedFiles); assert.ok(!r.signedFiles.includes("gate.yaml"));
  assert.equal(out.args.length, 1); assert.ok(!("replaceExisting" in out.args[0]));
});
browser("a signed cell is replaced only after a question that shows what changes", async () => {
  const out = await open("setup", "setup", "practice", `async () => { T.app_scaffold_cell = (a) => a.replaceExisting ? now(L.created) : now(L.exists); button("Write and sign").click(); await wait(100); const q = words("question"); button("Keep").click(); await wait(50); const kept = words("answer"), after = n("app_scaffold_cell");
    button("Write and sign").click(); await wait(100); button("Replace it").click(); await wait(100); return { q, kept, after, made: shown($id("made")), args: argsOf("app_scaffold_cell") }; }`);
  assert.match(out.q, /already has a signed cell: bench-cell-01/); assert.match(out.q, /Top speed 0\.15 m\/s 0\.5 m\/s/); assert.match(out.q, /Keep-out operator front .* removed/);
  assert.match(out.kept, /Nothing was written/); assert.equal(out.after, 1); assert.equal(out.made, true); assert.deepEqual(out.args.map((a) => a.replaceExisting === true), [false, false, true]);
});

/* ---------- reading and pressing ---------- */
// The contrast of every shown text against the nearest solid color behind it.
const CONTRAST = `() => {
  const px = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const rgb = (c) => { px.clearRect(0, 0, 1, 1); px.fillStyle = c; px.fillRect(0, 0, 1, 1); const d = px.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (t, b) => [0, 1, 2].map((i) => t[i] * t[3] + b[i] * (1 - t[3])).concat(1);
  const lum = (c) => { const f = (v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); };
  const bad = [];
  for (const e of document.querySelectorAll("#cardRoot *")) {
    if (!shown(e) || e.disabled || e.closest("svg, option") || ![...e.childNodes].some((c) => c.nodeType === 3 && c.data.trim())) continue;
    const layers = []; for (let x = e; x; x = x.parentElement) { const c = rgb(getComputedStyle(x).backgroundColor); if (c[3]) layers.push(c); if (c[3] === 1) break; }
    let bg = [255, 255, 255, 1]; for (const c of layers.reverse()) bg = over(c, bg);
    const fg = over(rgb(getComputedStyle(e).color), bg), a = lum(fg), b = lum(bg), ratio = (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    if (ratio < 4.5) bad.push((e.id || e.className || e.tagName) + " '" + e.textContent.trim().slice(0, 30) + "' " + ratio.toFixed(2));
  }
  return bad;
}`;
// Controls under 44 px, and text under 14 px.
const SIZES = `() => {
      const small = [], little = [];
      for (const e of document.querySelectorAll("#cardRoot *")) { if (!shown(e)) continue;
        if (e.matches("button, select, summary, input:not([type=range]):not([type=checkbox]):not([type=radio])")) { const r = e.getBoundingClientRect(); if (r.height < 43.5 || r.width < 43.5) small.push((e.id || e.textContent.trim().slice(0, 20)) + " " + Math.round(r.width) + "x" + Math.round(r.height)); }
        if ([...e.childNodes].some((c) => c.nodeType === 3 && c.data.trim()) && parseFloat(getComputedStyle(e).fontSize) < 14) little.push((e.id || e.className) + " " + getComputedStyle(e).fontSize); }
  return { small, little };
}`;
browser("every text can be read and every control pressed, on a phone and in the chat, light and dark", async () => {
  for (const [page, start, at, then] of [["move", "allow", "ready", ""], ["move", "deny", "hold_console", ""], ["setup", "setup", "motors_on_expired", ""], ["setup", "setup", "ready", 'T.app_scaffold_cell = () => now(L.exists); button("Write and sign").click(); await wait(100);']]) {
    for (const [theme, width] of [["light", 390], ["dark", 760]]) {
      const out = await open(page, start, at, `async () => { document.querySelectorAll("details").forEach((d) => { d.open = true; }); ${then} await wait(100); const look = ${CONTRAST}, sizes = ${SIZES}, z = sizes();
        return { bad: [...new Set([...look(), ...z.small, ...z.little])], wide: document.documentElement.scrollWidth - innerWidth }; }`, { theme, width });
      assert.deepEqual(out.bad, [], `${page} ${start} ${theme}`); assert.ok(out.wide <= 0, `${page} ${start}: ${out.wide} px too wide`);
    }
  }
});
test("the cards never say safe, certified or a level they do not have", () => {
  for (const [name, page] of Object.entries(PAGES)) for (const bad of [/\bsafe(ly|ty)?\b/i, /certified/i, /\u2014/, /motors (are )?off/i]) assert.doesNotMatch(page.replace(/safe-?area/gi, ""), bad, `${name}: ${bad}`);
});
