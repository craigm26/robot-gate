// Runs the real app (src/main.ts) without a browser and without glasses: a small stand-in for the
// page, a scripted Even app, and a scripted gate. Time is the test's: advance(ms) moves it.
import fs from "node:fs";
import path from "node:path";
import { registerHooks } from "node:module";
import { mock } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { asModule, CARD_FILE } from "../../scripts/glance-card-module.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const CARD_URL = pathToFileURL(CARD_FILE).href;
const FAKE_SDK = "fake:even-hub-sdk";

registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@evenrealities/even_hub_sdk" && context.parentURL?.includes("/src/main.ts")) return { url: FAKE_SDK, shortCircuit: true };
    if (specifier === "real-sdk") return next("@evenrealities/even_hub_sdk", { ...context, parentURL: pathToFileURL(path.join(ROOT, "src/x.ts")).href });
    return next(specifier, context);
  },
  load(url, context, next) {
    if (url === FAKE_SDK) {
      return { format: "module", shortCircuit: true, source: 'export * from "real-sdk"; export const waitForEvenAppBridge = () => globalThis.__waitForBridge();' };
    }
    if (url === CARD_URL) return { format: "module", shortCircuit: true, source: asModule(fs.readFileSync(CARD_FILE, "utf8")) };
    return next(url, context);
  },
});

export const lib = async (name) => import(pathToFileURL(path.join(ROOT, "src", name)).href);
export const vectors = JSON.parse(fs.readFileSync(path.join(ROOT, "../robot-gate/tests/fixtures/glance/vectors.json"), "utf8")).vectors;
export const replies = JSON.parse(fs.readFileSync(path.join(ROOT, "tests/fixtures/gate-replies.json"), "utf8")).replies;
export const ready = (name) => structuredClone(vectors.find((v) => v.name === name).ready);

class El {
  constructor(tag = "div") {
    this.tag = tag; this.text = ""; this.children = []; this.dataset = {}; this.listeners = {};
    this.hidden = false; this.value = ""; this.checked = false; this.className = ""; this.attrs = {}; this.id = "";
    const names = new Set();
    this.classList = { add: (...n) => n.forEach((x) => names.add(x)), remove: (...n) => n.forEach((x) => names.delete(x)), contains: (n) => names.has(n), toggle: (n, on = !names.has(n)) => (on ? names.add(n) : names.delete(n), on) };
  }
  get textContent() { return this.children.length ? this.children.map((c) => (typeof c === "string" ? c : c.textContent)).join("") : this.text; }
  set textContent(t) { this.children = []; this.text = t; }
  append(...n) { this.children.push(...n); }
  appendChild(n) { this.children.push(n); return n; }
  replaceChildren(...n) { this.text = ""; this.children = n; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  fire(type, event = {}) { for (const fn of this.listeners[type] ?? []) fn({ preventDefault() {}, target: this, ...event }); }
  /** Every element below this one. */
  all() { return this.children.flatMap((c) => (c instanceof El ? [c, ...c.all()] : [])); }
}

const settle = async () => { for (let i = 0; i < 12; i += 1) await new Promise((r) => setImmediate(r)); };
let runs = 0;

/**
 * Start the app.
 *   gate(method, path, init)  the gate: { status, body }, "silent" (never answers) or "down"
 *   stored, phoneStored       what the Even app's storage and the page's storage hold
 *   glasses                   false: the page runs in a browser, without the Even app
 */
export async function startApp({ gate = () => "down", stored = {}, phoneStored = {}, glasses = true, status = { connectType: "connected", isWearing: true }, take = () => true, now = Date.UTC(2026, 11, 21, 21, 41) } = {}) {
  mock.timers.reset();
  mock.timers.enable({ apis: ["setTimeout", "setInterval", "Date"], now });
  performance.now = () => Date.now();
  const html = fs.readFileSync(path.join(ROOT, "index.html"), "utf8");
  const nodes = {};
  for (const m of html.matchAll(/<(\w+)[^>]*\bid="([^"]+)"/g)) { nodes[m[2]] = new El(m[1]); nodes[m[2]].id = m[2]; }
  const tabs = [...html.matchAll(/data-mode="([^"]+)"/g)].map((m) => Object.assign(new El("button"), { dataset: { mode: m[1] } }));
  const local = new Map(Object.entries(phoneStored));
  const kept = new Map(Object.entries(stored));
  const docListeners = {};
  const g = globalThis;
  g.localStorage = { getItem: (k) => local.get(k) ?? null, setItem: (k, v) => local.set(k, v), removeItem: (k) => local.delete(k) };
  g.window = g;
  g.location = { origin: "http://app.test" };
  g.matchMedia = () => ({ matches: false, addEventListener() {} });
  g.document = {
    hidden: false, getElementById: (id) => nodes[id] ?? null, createElement: (t) => new El(t), querySelectorAll: () => tabs,
    addEventListener: (t, fn) => { docListeners[t] = fn; },
  };

  const requests = [];
  g.fetch = (url, init = {}) => {
    const u = new URL(url);
    const method = init.method ?? "GET";
    const req = { method, path: u.pathname, url, headers: init.headers ?? {}, body: init.body, at: Date.now() };
    requests.push(req);
    const reply = gate(method, u.pathname, req);
    return new Promise((resolve, reject) => {
      init.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      if (reply === "down") return reject(new TypeError("Failed to fetch"));
      if (reply === "silent") return undefined;
      const answer = () => resolve(new Response(typeof reply.body === "string" ? reply.body : JSON.stringify(reply.body), { status: reply.status ?? 200, headers: { "Content-Type": "application/json" } }));
      return reply.after ? void setTimeout(answer, reply.after) : answer();
    });
  };

  const sent = [];
  let onEvent = null, onDevice = null;
  const send = (kind, value) => { const ok = take(kind, value); sent.push({ kind, value, ok }); return ok; };
  const bridge = {
    getLocalStorage: async (k) => kept.get(k) ?? "",
    setLocalStorage: async (k, v) => { kept.set(k, v); return true; },
    createStartUpPageContainer: async (p) => (send("create", p) ? 0 : 1),
    rebuildPageContainer: async (p) => send("rebuild", p),
    textContainerUpgrade: async (p) => send("text", p),
    onEvenHubEvent: (fn) => { onEvent = fn; },
    onDeviceStatusChanged: (fn) => { onDevice = fn; },
    getDeviceInfo: async () => ({ status }),
    shutDownPageContainer: async () => { sent.push({ kind: "exit" }); return true; },
    audioControl: async () => true,
    imuControl: async () => true,
  };
  g.flutter_inappwebview = glasses ? { callHandler() {} } : undefined;
  g.__waitForBridge = () => (glasses ? Promise.resolve(bridge) : new Promise(() => {}));

  await import(`${pathToFileURL(path.join(ROOT, "src/main.ts")).href}?run=${(runs += 1)}`);
  await settle();

  /** The page the glasses show now, put together from what they took. */
  const lens = () => {
    const box = {};
    for (const s of sent) {
      if (!s.ok) continue;
      if (s.kind === "create" || s.kind === "rebuild") {
        for (const k of Object.keys(box)) delete box[k];
        for (const t of s.value.textObject ?? []) box[t.containerName] = t.content;
        for (const l of s.value.listObject ?? []) box.list = l.itemContainer.itemName;
      } else if (s.kind === "text") box[s.value.containerName] = s.value.content;
    }
    return { header: box["graft-header"], body: box["graft-body"], footer: box["graft-footer"], list: box.list };
  };
  const app = {
    nodes, tabs, sent, requests, local, kept, lens, settle,
    posts: () => requests.filter((r) => r.method === "POST"),
    advance: async (ms) => { for (let t = 0; t < ms; t += 250) { mock.timers.tick(Math.min(250, ms - t)); await settle(); } },
    /** The clock jumps, as when the phone slept: timers run late. */
    sleep: async (ms) => { mock.timers.setTime(Date.now() + ms); await settle(); },
    event: async (e) => { onEvent(e); await settle(); },
    device: async (s) => { onDevice(s); await settle(); },
    click: async (id) => { nodes[id].fire("click"); await settle(); },
    holdButton: () => nodes["glance-bar"].all().find((n) => n.tag === "button"),
    phoneText: () => `${nodes["glance-bar"].textContent}\n${nodes["glance-body"].textContent}`,
    menu: () => [...sent].reverse().find((s) => s.ok && s.value?.menuObject).value.menuObject.menuItems.map((i) => i.itemName),
  };
  app.press = async (id, ms) => { nodes[id].fire("pointerdown"); await app.advance(ms); nodes[id].fire("pointerup"); await settle(); };
  return app;
}

export const URL_KEY = "graft_assist_gate_url";
export const GATE = "http://192.168.1.50:8785";
export const LONG_PRESS = 9;
