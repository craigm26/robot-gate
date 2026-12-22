// The Workbench page (ui/workbench.html) says only what the server's reply says.
// Part 1 runs the page's own rules in Node. Part 2 opens the page in headless Chromium with a stand-in chat app that
// answers its postMessage calls (skipped when there is no Chromium). The replies are cut from ones a real gate gave.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { PRESETS } from "../geometry-kernel.mjs";

const read = (p) => fs.readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");
const PAGE = read("ui/workbench.html");
const glances = Object.fromEntries(JSON.parse(read("robot-gate/tests/fixtures/glance/vectors.json")).vectors.map((v) => [v.name, v.ready.glance]));
const between = (a, b) => { const i = PAGE.indexOf(a), j = PAGE.indexOf(b, i); assert.ok(i >= 0 && j > i, a); return PAGE.slice(i, j); };

/* ---------- 1. the rules, on recorded replies ---------- */
const Rules = new Function(`${between("const PageRules", "/* end page rules */")}; return PageRules;`)();

const HOLD_REFUSED = { ok: true, holdAction: { ok: true, softwareHold: true, bridgeForwarded: false, bridgeResponse: { ok: false, reachable: true, status: 500, data: { raw: "Internal Server Error" }, error: "HTTP 500" } } };
const HOLD_TAKEN = { ok: true, holdAction: { ok: true, softwareHold: true, bridgeForwarded: true, bridgeResponse: { ok: true, status: 200, data: { hold_latched: true, hold_complete: true } } } };
const DRY_RUN = { ok: true, execution: { executed: true, dryRun: true, verdict: "ALLOW", denyCodes: [], forwardedToBridge: false, bridgeResponse: null } };
const GATE_DOWN_MOVE = { ok: true, execution: { executed: true, dryRun: false, verdict: "ALLOW", denyCodes: [], forwardedToBridge: false, bridgeResponse: null } };
const LIVE_REFUSED = { isError: true, execution: { executed: false, verdict: "DENY", denyCodes: ["BRIDGE_EXECUTION_DENIED"], bridgeError: "bridge rejected motion", forwardedToBridge: false } };
const POSE_REFUSED = { isError: true, moved: false, denyCodes: ["BRIDGE_EXECUTION_DENIED"], reason: "TARGET_MISMATCH: 36.6 mm away (at most 5 mm).", liveDispatched: false };
const NO_REPLY = { ok: false, noReply: true };

test("HOLD is on only when the gate said so", () => {
  const state = (r) => Rules.hold(r).state;
  assert.equal(state(HOLD_REFUSED), "failed", "the gate answered HTTP 500");
  assert.equal(state(HOLD_TAKEN), "on");
  assert.equal(state(NO_REPLY), "failed");
  assert.equal(state(null), "failed");
  assert.equal(state({ ok: true }), "failed", "an empty yes is not a HOLD");
  for (const s of ["on", "incomplete", "failed", "practice"]) assert.equal(state({ holdAction: { state: s } }), s);
  assert.equal(state({ isError: true, holdAction: { state: "on" } }), "failed");
});

test("the arm moved only when the reply says the hardware ran", () => {
  const state = (r, sent) => Rules.motion(r, sent).state;
  assert.notEqual(state(GATE_DOWN_MOVE), "moved", "the old 'simulation' answer, with the gate gone");
  assert.equal(state(DRY_RUN, "check"), "practice");
  assert.equal(state(LIVE_REFUSED), "refused");
  assert.equal(state(POSE_REFUSED), "refused");
  assert.match(Rules.motion(POSE_REFUSED).text, /TARGET_MISMATCH/);
  assert.equal(state(NO_REPLY), "no_reply");
  assert.match(Rules.motion(NO_REPLY).text, /Nothing was confirmed\./);
  assert.equal(state({ ok: true, liveDispatched: true, gripperPct: 95 }), "sent", "sent is not moved");
  assert.equal(state({ ok: true, executedOnHardware: true }), "moved");
  assert.equal(state({ ok: true, executed_on_hardware: false }), "told");
  const card = (s, more) => ({ ok: s === "waiting" || s === "moved", approval: { state: s, words: `words for ${s}`, card: null }, ...more });
  assert.deepEqual(Rules.motion(card("waiting")), { state: "waiting", label: "Waiting for approval", text: "words for waiting", again: true });
  assert.equal(state(card("moved", { executedOnHardware: true })), "moved");
  assert.equal(state({ ok: false, executedOnHardware: true, approval: { state: "refused_by_gate", moved: 1, words: "Step 2 was refused." } }), "partly", "step 1 ran");
  for (const s of ["refused_by_gate", "refused_on_phone", "expired", "hold", "locked", "busy", "cannot"]) {
    assert.equal(state(card(s)), "refused", s);
    assert.equal(Rules.motion(card(s)).text, `words for ${s}`);
  }
});

test("the motors are locked only when the gate said so", () => {
  assert.equal(Rules.motorsLocked({ ok: true, armed: false, liveDispatched: true }), true);
  assert.equal(Rules.motorsLocked({ ok: true, armed: false }), false);
  assert.equal(Rules.motorsLocked({ isError: true, armed: false, liveDispatched: true }), false);
  assert.equal(Rules.motorsLocked(NO_REPLY), false);
  assert.equal(Rules.motorsLocked({ ok: true, armed: false, liveDispatched: true, glance: { trust: { motors: "on" } } }), false, "the glance wins");
});

test("a receipt stage that was not run is not a tick", () => {
  const r = Rules.receipt({ passed: true, stages: [{ name: "audit", passed: true }, { name: "drift", passed: false }, { name: "regression" }] });
  assert.deepEqual(r.stages.map((s) => s.state), ["passed", "failed", "not checked"]);
});

test("each number that would change is listed, and wider is wider", () => {
  const box = (x) => ({ min: [0, -0.3, 0], max: [x, 0.3, 0.3] });
  const out = Rules.boundsChanges({ workspace: box(0.3), keepOuts: [{ id: "vise", ...box(0.1) }], maxSpeed: 0.35 }, { workspace: box(0.4), keepOuts: [], maxSpeed: 0.15 });
  assert.deepEqual(out.map((c) => [c.what, c.from, c.to, c.wider]), [
    ["Work area X max", "300 mm", "400 mm", true], ["Keep-out vise", "0 to 100, -300 to 300, 0 to 300 mm", "removed", true], ["Top speed", "0.35 m/s", "0.15 m/s", false]]);
});

test("the page has one HOLD, one status, and nothing that arms or releases", () => {
  assert.doesNotMatch(PAGE, /release_hold|clearHold|releaseHold|action:\s*"(?:arm|release|clear_hold)"/);
  assert.doesNotMatch(PAGE, /REAL SERVOS MOVED|VERIFIED MOTION EXECUTED|Go Live|\u2014/);
  assert.equal(PAGE.match(/callTool\("app_software_hold"/g).length, 2, "this cell, and a group of cells");
  assert.doesNotMatch(between('id="mainNavTabs"', "</nav>"), /demo|DuckOps/i);
  assert.match(PAGE, /id="btnOpenDemoTab"/);
});

/* ---------- 2. the page in a browser ---------- */
const CHROMIUM = [process.env.CHROMIUM, "/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"].find((p) => p && fs.existsSync(p));
const CLIP = "Write permission denied"; // headless Chromium has no clipboard
// The two glances the server itself makes for a practice cell.
const practice = { ...glances.baseline, status: "green", code: "practice", short: "Practice cell", reason: "This is a practice cell. No robot is connected, and nothing moves.", stop_line: "Software only (0 PL/SIL). This practice cell cannot stop a real robot.", stop_now: null, also: null,
  action: { ...glances.baseline.action, text: "Try a move. It is checked against this cell's bounds.", command: null }, trust: { tier: "L0", label: "OBSERVE", motors: null, line: "Practice trust level: L0" } };
glances.practice = practice;
glances.practice_hold = { ...practice, status: "hold", code: "practice_hold", short: "Practice HOLD", reason: "HOLD is on in this practice cell. No robot is connected." };
const SIGNS = Object.values(PRESETS).map(({ id, workspace, keepOuts, v_max, f_max }) => ({ id, workspace, keepOuts, v_max, f_max })); // as open_workbench sends them
const CELL = {"initialized":true,"cellName":"so_arm101","preset":"demo-arm","mode":"live_bridge","trust":{"level":"L1_ATOMIC","levelNumber":1,"label":"L1 Atomic (30% Speed / 50% Force)","motionAllowed":true,"speedScale":0.3,"forceScale":0.5,"leaseExpiresAt":null,"cleanRuns":0,"authority":"robot-gate"},"estop":{"hardwareStatus":"UNVERIFIED_REQUIRED","softwareHold":false,"holdReason":null},"bounds":{"workspace":{"min":[-0.2,-0.34,0],"max":[0.34,0.34,0.25]},"keepOuts":[{"id":"table_surface_keepout","label":"table_surface_keepout","min":[-0.5,-0.5,-0.2],"max":[0.5,0.5,0]}]},"envelope":{"workspace":{"min_m":[-0.2,-0.34,0],"max_m":[0.34,0.34,0.25]},"keepOuts":[{"id":"table_surface_keepout","min_m":[-0.5,-0.5,-0.2],"max_m":[0.5,0.5,0]}]},"limits":{"maxVelocityMps":0.35,"maxForceN":25},"tcp_m":[0,-0.12,0.2],"hardware":{"serialPorts":[],"cameras":[],"bridgeReachable":true,"gatewayReachable":false},"bridge":{"cellUrl":"http://127.0.0.1:18785","gatewayUrl":"http://127.0.0.1:9","reachable":true,"matchesWorkspace":true,"latencyMs":2.99,"version":"0.14.0","gatewayReachable":false,"gatewayLatencyMs":null,"gatewayEndpoint":null,"gatewayService":null,"gatewayVersion":null,"gatewayAttestationKid":null,"gatewayBearerTier":null,"spocStatus":"CLEAR","activeEmbodiment":"so_arm101","cameraConnected":false,"cameraDevice":null},"auditChainValid":true,"lastProposal":null,"armed":true,"gripperPct":50,"mount":{"type":"tabletop","elevated":false,"floorZ_m":0,"baseTopZ_m":0,"ceilingZ_m":0.3,"elevation_m":0,"elevationMm":0,"floorLabel":"TABLETOP Z=0","deckBox":null,"isSignedKeepOut":false},"servoTelemetry":{"connected":true,"source":"live_servos","onlineCount":6,"totalCount":6,"gripperPct":50,"maxLoadPct":5,"maxLoadJoint":"shoulder_pan","maxTempC":28,"minVoltageV":12,"contactResistanceDetected":false,"contactResistanceThresholdPct":35,"contactResistanceJoints":[],"gripperObjectDetected":false,"servos":[{"id":1,"name":"shoulder_pan","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true},{"id":2,"name":"shoulder_lift","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true},{"id":3,"name":"elbow_flex","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true},{"id":4,"name":"wrist_flex","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true},{"id":5,"name":"wrist_roll","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true},{"id":6,"name":"gripper","deg":0,"loadPct":5,"loadRatio":0.05,"tempC":28,"voltageV":12,"followingErrorDeg":null,"resistanceDetected":false,"online":true}],"safetyNotice":"0 PL/SIL software load sensing only; never replaces hardware torque limits, mechanical stops, or a hardwired ISO 13850 E-stop."},"workspaceDir":"/cell","charter":{"signed":true,"kid":"hitl-test-1","signatureProfile":"pqc-hybrid-v1","signatureProfileLabel":"pqc-hybrid-v1 (ML-DSA-65 + Ed25519)","sha256":"77ba80dbee01b6edcebcf2f59dbefc17679fddd08332acedf4ccf3a30fe45b5d"},"receipts":[{"passed":true,"ts_utc":"2026-12-22T06:38:06Z","embodiment":"so_arm101","stages":[{"name":"manifest_provenance","passed":true},{"name":"hardware_drift","passed":true},{"name":"regression_suite","passed":true},{"name":"audit_integrity","passed":true}]}],"kinematics":{"armLinks3D":{"presetId":"demo-arm","convention":"so_arm101_plus_y_down","linkLengths":{"d1":0.08,"L1":0.13,"L2":0.13,"L3":0.1},"joints":{"base":[0,0,0],"shoulder":[0,0,0.08],"elbow":[0.13,0,0.08],"wrist":[0.26,0,0.08],"tcp":[0.36,0,0.08]},"tcp_m":[0.36,0,0.08],"jointPositions":[{"name":"base","xyz_m":[0,0,0]},{"name":"shoulder","xyz_m":[0,0,0.08]},{"name":"elbow","xyz_m":[0.13,0,0.08]},{"name":"wrist","xyz_m":[0.26,0,0.08]},{"name":"tcp","xyz_m":[0.36,0,0.08]}],"points":[[0,0,0],[0,0,0.08],[0.13,0,0.08],[0.26,0,0.08],[0.36,0,0.08]],"jointsDeg":{"shoulder_pan":0,"shoulder_lift":0,"elbow_flex":0,"wrist_flex":0,"wrist_roll":0},"toolPitchDeg":0,"toolYawDeg":0,"toolRollDeg":0,"gripperPct":50,"gripperJaws":{"openingPct":50,"openingM":0.0385,"leftTip_m":[0.36,0.0193,0.08],"rightTip_m":[0.36,-0.0192,0.08],"leftBase_m":[0.32,0.0125,0.08],"rightBase_m":[0.32,-0.0125,0.08],"axis_unit":[0,-1,0]},"cameraFrustum":{"origin_m":[0.305,0,0.095],"forward_unit":[1,0,0],"up_unit":[0,0,1],"right_unit":[0,-1,0],"fovDeg":62,"near_m":0.03,"far_m":0.38},"violatedJoints":[],"allWithinSafeLimits":true,"allWithinHardLimits":true,"minJointHeadroomDeg":75}}};
const HOST = String.raw`
window.CALLS = []; window.ERRS = [];
addEventListener("error", (e) => ERRS.push(e.message)); addEventListener("unhandledrejection", (e) => ERRS.push(String(e.reason && e.reason.message || e.reason)));
const wait = (ms) => new Promise((r) => setTimeout(r, ms)), $id = (id) => document.getElementById(id);
const shown = (e) => Boolean(e && e.getClientRects().length && getComputedStyle(e).visibility !== "hidden");
const words = () => document.body.innerText.replace(/\s+/g, " ");
const clean = (o) => ({ content: [], structuredContent: o });
const said = (name) => { const g = G[name]; return { glance: g, glanceCell: { kind: "real", name: "so_arm101", read_at: new Date().toISOString() } }; };
const cell = (name) => ({ ...JSON.parse(JSON.stringify(CELL)), ...said(name), armed: G[name].trust.motors === "on" });
const status = () => { const b = document.querySelector("#ggBar"); return b.innerText.replace(/\s+/g, " "); };
const n = (tool) => CALLS.filter((c) => c.name === tool).length;
const count = {};
window.parent = { postMessage(m) {
  const say = (data) => setTimeout(() => dispatchEvent(new MessageEvent("message", { data })), 5);
  if (!m || m.jsonrpc !== "2.0") return;
  if (m.method === "ui/initialize") return say({ jsonrpc: "2.0", id: m.id, result: { protocolVersion: "2026-01-26", hostInfo: { name: "stand-in", version: "1" }, hostCapabilities: { message: {} }, hostContext: { theme: window.THEME, displayMode: "inline" } } });
  if (m.method === "ui/notifications/initialized") return say({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: clean(now ? { ...cell(now), presets: SIGNS } : CELL) });
  if (m.method === "tools/call") {
    const name = m.params.name, args = m.params.arguments || {}; count[name] = (count[name] || 0) + 1; CALLS.push({ name, args });
    const r = (T[name] || T["*"])(args, count[name]);
    if (r === "hang") return;
    if (r === "error") return say({ jsonrpc: "2.0", id: m.id, error: { code: -32000, message: "the server is not answering" } });
    return say({ jsonrpc: "2.0", id: m.id, result: r });
  }
  if (m.id !== undefined && m.method) say({ jsonrpc: "2.0", id: m.id, result: {} });
} };
window.T = { app_get_state: () => clean(now ? cell(now) : CELL), "*": () => clean({ ok: true }) };
`;

/** Open the page with the gate saying `start`, run `scenario` in it, and give back what it returned. */
function open(start, scenario, { ms = 20000, width = 760, theme = "light" } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "workbench-page-")), file = path.join(dir, "page.html");
  const json = (v) => JSON.stringify(v).replace(/<\//g, "<\\/");
  const head = `<script>window.G=${json(glances)};window.CELL=${json(CELL)};window.SIGNS=${json(SIGNS)};window.now=${json(start)};window.THEME=${json(theme)};${HOST}</script>`;
  const tail = `<script>(async()=>{let r;try{await wait(1500);r=await (${scenario})();}catch(e){r={threw:String(e&&e.stack||e)}}
    const p=document.createElement("pre");p.id="__out";p.textContent=JSON.stringify({...r,errs:ERRS});document.body.appendChild(p);})();</script>`;
  fs.writeFileSync(file, PAGE.replace("<head>", () => `<head>${head}`).replace("</body>", () => `${tail}</body>`));
  const args = ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--disable-background-networking", "--disable-component-update", "--no-first-run",
    `--user-data-dir=${path.join(dir, "profile")}`, `--virtual-time-budget=${ms}`, `--window-size=${width},1000`, "--dump-dom", pathToFileURL(file).href];
  return new Promise((resolve, reject) => {
    execFile(CHROMIUM, args, { timeout: 90000, maxBuffer: 1 << 26 }, (err, stdout) => {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
      const m = /<pre id="__out"[^>]*>([\s\S]*?)<\/pre>/.exec(stdout || "");
      if (!m) return reject(err || new Error("the page gave no result"));
      const out = JSON.parse(m[1].replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&nbsp;/g, " ").replace(/&amp;/g, "&"));
      if (out.threw) return reject(new Error(out.threw));
      assert.deepEqual(out.errs.filter((e) => !e.includes(CLIP)), [], "script errors in the page");
      resolve(out);
    });
  });
}
const browser = (name, fn) => test(name, { skip: CHROMIUM ? false : "no Chromium here" }, fn);

const HOLD_CASES = [ // the answer, the gate's own status after it, what the bar must say, what it must not say
  ["on", "hold_console", () => ({ ok: true, holdAction: { ok: true, state: "on", words: "HOLD is on.", do_now: null } }), /^ON HOLD/, /FAILED|GREEN/],
  ["incomplete", "hold_watchdog_not_told", () => ({ ok: true, holdAction: { ok: false, state: "incomplete", words: "HOLD is on, but it did not finish.", do_now: "Press the red E-stop." } }), /^ON HOLD/, /GREEN/],
  ["failed", "ready", () => ({ isError: true, holdAction: { ok: false, state: "failed", words: "HOLD failed.", do_now: "Press the red E-stop." } }), /FAILED/, /GREEN/],
];
for (const [name, after, reply, yes, no] of HOLD_CASES) {
  browser(`HOLD, and the answer is "${name}"`, async () => {
    const out = await open("ready", `async () => { const r = ${JSON.stringify(reply())};
      T.app_software_hold = () => { now = "${after}"; return { content: [], structuredContent: r, isError: r.isError }; };
      document.querySelector("#ggBar .gg-hold").click(); await wait(60); const s = status(), body = $id("ggBody").innerText; return { s, body, sent: n("app_software_hold") }; }`);
    assert.equal(out.sent, 1, "one press, one call");
    assert.match(out.s, yes); assert.doesNotMatch(out.s, no);
    if (name !== "on") assert.match(out.body, /E-stop/);
  });
}

browser("HOLD, and no answer: failed after 3 s, and a late yes is not a HOLD", async () => {
  const out = await open("ready", `async () => { T.app_software_hold = () => "hang"; T.app_get_state = () => "hang";
    document.querySelector("#ggBar .gg-hold").click(); await wait(500); const early = status(); await wait(3200); return { early, late: status(), body: $id("ggBody").innerText, sent: n("app_software_hold") }; }`);
  assert.doesNotMatch(out.early, /FAILED/);
  assert.match(out.late, /FAILED/);
  assert.match(out.body, /E-stop/);
  assert.equal(out.sent, 1);
});

browser("HOLD in practice says practice", async () => {
  const out = await open("ready", `async () => { const p = () => ({ ...cell("practice"), glanceCell: { kind: "practice", name: "bench", read_at: null } });
    T.app_get_state = () => clean(p()); await wait(4500);
    T.app_software_hold = () => { T.app_get_state = () => clean({ ...p(), glance: G.practice_hold }); return clean({ ok: true, holdAction: { ok: true, state: "practice", words: "Practice HOLD.", do_now: null } }); };
    document.querySelector("#ggBar .gg-hold").click(); await wait(200); return { s: status(), kind: $id("appRoot").dataset.kind, demo: shown($id("btnRunDemo")) }; }`);
  assert.match(out.s, /PRACTICE/); assert.doesNotMatch(out.s, /FAILED/);
  assert.equal(out.kind, "practice"); assert.equal(out.demo, true);
});

browser("a HOLD pressed on the phone shows by itself, and so does its release", async () => {
  const out = await open("ready", `async () => { const a = status(); now = "hold_phone"; await wait(4600); const b = status(), btn = $id("ggBody").innerText;
    const busy = document.querySelector("#btnCockpitHoldExec") && shown($id("btnCockpitHoldExec")); now = "ready"; await wait(4600); return { a, b, btn, busy, c: status(), sent: n("app_software_hold"), polls: n("app_get_state") }; }`, { ms: 25000 });
  assert.match(out.a, /GREEN/); assert.doesNotMatch(out.b, /GREEN/); assert.match(out.b, /HOLD/); assert.match(out.c, /GREEN/);
  assert.match(out.btn, /robot-gate hold release/, "the release is at the robot, by a person");
  assert.equal(out.sent, 0); assert.ok(out.polls >= 2 && out.polls <= 6, `${out.polls} reads in about 9 s`);
});

browser("the gate goes away with the motors on: never green, and never 'locked'", async () => {
  for (const how of ['() => "hang"', '() => "error"']) {
    const out = await open("ready", `async () => { T.app_get_state = ${how}; await wait(14000); const strip = $id("cmdStatusBar").innerText; document.querySelector('#bobPoseBtns [data-pose="home"]').click(); await wait(100);
      return { s: status(), body: $id("ggBody").innerText, strip, where: $id("tcpSource").innerText, asked: !$id("askBox").hidden, sent: n("app_bob_move_pose"), after: $id("cmdStatusBar").innerText, polls: n("app_get_state") }; }`, { ms: 30000 });
    assert.doesNotMatch(out.s, /GREEN/, how); assert.doesNotMatch(out.body + out.strip, /motors (are )?locked/i, how);
    assert.ok(out.polls >= 2, "it keeps asking");
    assert.match(out.strip, /No answer/); assert.match(out.where, /^Read at .*No answer from the gate since then/, "how old the position is");
    assert.equal(out.asked, false); assert.equal(out.sent, 0); assert.match(out.after, /Not sent/);
  }
});

browser("an old server without a glance: it waits, and no status is guessed", async () => {
  const out = await open(null, `async () => { await wait(4500); return { s: status(), body: $id("ggBody").innerText, strip: $id("cmdStatusBar").innerText }; }`);
  assert.doesNotMatch(out.s, /GREEN/); assert.match(out.s + out.body, /Waiting for the gate\./); assert.doesNotMatch(out.body + out.strip, /motors (are )?(on|locked)/i);
});

// Every button, with every app_* tool failing. (A line with a tab in it is a row of a table: a file, or a change not signed yet.) The page may say that nothing happened. It may not say that something did.
const CLAIM = /\b(done|moved|executed|signed|disarmed|released|saved|written|created|locked|verified|promoted|removed|is set up|is in use)\b/i;
const DENIAL = /\b(not|no|nothing|never|nobody|cannot|did not|was not|until|if|before|when)\b/i;
for (const [start, how] of [["ready", "isError"], ["arm", "error"]]) {
  browser(`every button on a real cell (${start}), and every tool fails (${how})`, async () => {
    const out = await open(start, `async () => {
      const fail = () => ${how === "error" ? '"error"' : '({ content: [{ type: "text", text: "REFUSED BY THE TEST" }], structuredContent: { ok: false, error: "REFUSED BY THE TEST" }, isError: true })'};
      T["*"] = fail; T.app_get_state = () => clean(cell(now)); T.app_software_hold = fail;
      const lines = () => new Set(document.body.innerText.split(/\\n|(?<=\\.) /).map((s) => s.trim()).filter(Boolean));
      const skip = /^(copy|btnCopy|btnOpenDemoTab)/i, found = [], pressed = new Set();
      document.querySelector('[data-exp="engineer"]').click(); $id("btnToggleWatchSpace").click(); $id("btnToggleFleetDrawer").click();
      document.querySelectorAll("details").forEach((d) => { if (d.id !== "rawDetails") d.open = true; });
      for (const tab of ["cell", "bounds", "charter", "receipts", "bench"]) {
        document.querySelector('#mainNavTabs [data-tab="' + tab + '"]').click(); await wait(200);
        const before = lines();
        for (let round = 0; round < 2; round++) for (const b of [...document.querySelectorAll("#tab-" + tab + " button, #benchLivePopover button, #cellProfilePopover button")]) {
          const key = b.id || b.outerHTML.slice(0, 90);
          if (pressed.has(key + round) || b.disabled || skip.test(b.id) || b.dataset.copy) continue;
          pressed.add(key + round); b.click(); await wait(15);
          if (!$id("askBox").hidden) { if (!$id("askTickRow").hidden) { $id("askTick").checked = true; $id("askTick").dispatchEvent(new Event("change", { bubbles: true })); } $id("askYes").click(); await wait(25); }
          for (const l of lines()) if (!before.has(l)) { before.add(l); found.push([b.id || b.textContent.trim().slice(0, 30), l]); }
        }
      }
      return { found, pressed: pressed.size, tools: [...new Set(CALLS.map((c) => c.name))], armed: CALLS.filter((c) => c.args.armed === true || /promote|release/.test(String(c.args.action || ""))).length }; }`, { ms: 60000 });
    assert.ok(out.pressed > 60, `${out.pressed} buttons`);
    assert.ok(out.tools.filter((t) => t.startsWith("app_")).length >= 8, out.tools.join(", "));
    assert.deepEqual(out.found.filter(([, l]) => CLAIM.test(l) && !DENIAL.test(l) && !l.includes("\t")), [], "claims after a failed call");
    assert.equal(out.armed, 0);
  });
}

browser("a signed cell is replaced only after a question that shows the numbers the server signs", async () => {
  const signs = SIGNS.find((p) => p.id === "so-arm101");
  const out = await open("arm", `async () => { document.querySelector('[data-tab="charter"]').click(); await wait(50);
    const p = SIGNS.find((x) => x.id === "so-arm101"), before = $id("charterPresetLimits").innerText;
    T.app_scaffold_cell = () => { const s = { ...cell("arm"), cellName: "bench-cell-01", preset: p.id, limits: { maxVelocityMps: p.v_max, maxForceN: p.f_max },
        envelope: { workspace: p.workspace, keepOuts: p.keepOuts }, bounds: { workspace: { min: p.workspace.min_m, max: p.workspace.max_m }, keepOuts: p.keepOuts.map((k) => ({ id: k.id, label: k.id, min: k.min_m, max: k.max_m })) } };
      T.app_get_state = () => clean(s); return clean({ ...s, ok: true }); };
    $id("btnScaffoldHere").click(); await wait(50); const ask = $id("askBox").innerText, hold = shown(document.querySelector(".gg-hold")); $id("askNo").click(); await wait(50); const after = n("app_scaffold_cell");
    $id("btnScaffoldHere").click(); await wait(50); $id("askYes").click(); await wait(200); document.querySelector('[data-tab="bounds"]').click(); await wait(100);
    return { before, ask, hold, after, args: CALLS.filter((c) => c.name === "app_scaffold_cell").map((c) => c.args), boxes: $id("boundsBoxList").innerText, limits: $id("boundsLimits").innerText, bar: status() }; }`);
  assert.ok(out.before.includes(`Top speed ${signs.v_max} m/s. Top force ${signs.f_max} N.`), out.before);
  assert.match(out.ask, /A signed cell is already here\. Replace its Signed Bounds\?/);
  assert.match(out.ask, /Keep-out operator_front[\s\S]*none[\s\S]*-300 to -180/, "what changes, from and to");
  assert.equal(out.hold, true, "HOLD stays on the page during a question"); assert.equal(out.after, 0, "Cancel sends nothing");
  assert.equal(out.args.length, 1); assert.equal(out.args[0].replaceExisting, true);
  assert.match(out.boxes, /operator_front/, "the Bounds tab shows what was signed"); assert.ok(out.limits.includes(`${signs.v_max} m/s`), out.limits);
});

browser("with the motors on, no set-up and no new bounds are sent", async () => {
  const out = await open("ready", `async () => { document.querySelector('[data-tab="charter"]').click(); $id("btnScaffoldHere").click(); await wait(50);
    return { asked: !$id("askBox").hidden, text: $id("scaffoldHereStatus").innerText, sent: n("app_scaffold_cell") }; }`);
  assert.equal(out.asked, false); assert.equal(out.sent, 0); assert.match(out.text, /motors are on/i);
});

browser("a move waits for the phone, then says moved, with one question first", async () => {
  const out = await open("ready", `async () => { const card = (s, w, x) => clean({ ok: true, approval: { state: s, words: w, card: null }, ...x });
    T.app_bob_move_pose = (a, i) => i < 3 ? card("waiting", "Approve the card on the phone.") : card("moved", "The arm moved.", { executedOnHardware: true });
    const btn = document.querySelector('#bobPoseBtns [data-pose="ready"]'); btn.click(); await wait(50);
    const asked = !$id("askBox").hidden, ticked = $id("askTick").checked, early = n("app_bob_move_pose"); $id("askTick").click(); $id("askYes").click(); await wait(300);
    const first = $id("cmdStatusBar").innerText; await wait(4600); return { asked, ticked, early, first, last: $id("cmdStatusBar").innerText, args: CALLS.filter((c) => c.name === "app_bob_move_pose").map((c) => c.args) }; }`);
  assert.equal(out.asked, true); assert.equal(out.ticked, false, "nobody ticks the box for the person"); assert.equal(out.early, 0);
  assert.match(out.first, /Waiting for approval/); assert.doesNotMatch(out.first, /moved/i); assert.match(out.last, /Moved/);
  assert.equal(out.args.length, 3);
});

// The contrast of every shown text against the nearest solid color behind it.
const CONTRAST = `() => {
  const px = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const rgb = (c) => { px.clearRect(0, 0, 1, 1); px.fillStyle = c; px.fillRect(0, 0, 1, 1); const d = px.getImageData(0, 0, 1, 1).data; return [d[0], d[1], d[2], d[3] / 255]; };
  const over = (t, b) => [0, 1, 2].map((i) => t[i] * t[3] + b[i] * (1 - t[3])).concat(1);
  const lum = (c) => { const f = (v) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * f(c[0]) + 0.7152 * f(c[1]) + 0.0722 * f(c[2]); };
  const bad = [];
  for (const e of document.querySelectorAll("#appRoot *")) {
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
      for (const e of document.querySelectorAll("#appRoot *")) { if (!shown(e)) continue;
        if (e.matches("button, select, summary, input:not([type=range]):not([type=checkbox])")) { const r = e.getBoundingClientRect(); if (r.height < 43.5 || r.width < 43.5) small.push((e.id || e.textContent.trim().slice(0, 20)) + " " + Math.round(r.width) + "x" + Math.round(r.height)); }
        if ([...e.childNodes].some((c) => c.nodeType === 3 && c.data.trim()) && parseFloat(getComputedStyle(e).fontSize) < 14) little.push((e.id || e.className) + " " + getComputedStyle(e).fontSize); }
  return { small, little };
}`;
browser("every text can be read and every control pressed, on every tab, in light on a phone and in dark in the chat", async () => {
  for (const theme of ["light", "dark"]) {
    const out = await open("ready", `async () => { const look = ${CONTRAST}, sizes = ${SIZES}, bad = []; document.querySelector('[data-exp="engineer"]').click(); $id("btnToggleWatchSpace").click(); $id("btnToggleFleetDrawer").click();
      document.querySelectorAll("details").forEach((d) => { d.open = true; });
      for (const tab of ["cell", "bounds", "charter", "receipts", "bench"]) { document.querySelector('#mainNavTabs [data-tab="' + tab + '"]').click(); await wait(400); const z = sizes(); bad.push(...[...look(), ...z.small, ...z.little].map((b) => tab + ": " + b)); if (document.documentElement.scrollWidth > innerWidth) bad.push(tab + ": wider than the page"); }
      return { bad: [...new Set(bad)] }; }`, { theme, width: theme === "light" ? 390 : 760 });
    assert.deepEqual(out.bad, [], theme);
  }
});

browser("a real cell shows no demo, no stored position, and readable sizes at every width", async () => {
  for (const width of [390, 760, 1280]) {
    const out = await open("ready", `async () => { T.app_get_state = () => clean({ ...cell(now), servoTelemetry: { connected: false, source: "none" } }); await wait(4600);
      const { small, little } = (${SIZES})();
      return { small, little, wide: document.documentElement.scrollWidth - innerWidth, x: $id("tcpX").innerText, why: $id("tcpSource").innerText, demo: shown($id("btnRunDemo")), s: status(), body: $id("ggBody").innerText }; }`, { width, theme: width === 760 ? "dark" : "light" });
    assert.deepEqual(out.small, [], `targets under 44 px at ${width}`); assert.deepEqual(out.little, [], `text under 14 px at ${width}`);
    assert.ok(out.wide <= 0, `${out.wide} px too wide at ${width}`);
    assert.match(out.x, /--/); assert.match(out.why, /not read|did not send/i); assert.equal(out.demo, false);
    assert.match(out.s, /GREEN so_arm101/); assert.match(out.body, /motors on/i);
  }
});
