/**
 * What this app knows about the one cell it shows: the reads, the HOLD, and what to draw.
 *
 * The rules are the shared ones (GraftGlance.model): a read older than 10 seconds is no answer, an
 * old HOLD stays a HOLD, and HOLD FAILED ends only when a later read shows that a HOLD is on.
 * This file adds the requests, the memory across a restart, and what the shared rules cannot know:
 * a practice cell, no gate address, and a gate that wants a token.
 */
import { glanceOf, type Glance } from "../../scripts/glance.mjs";
import { GraftGlance, type GlanceModel, type GlanceView } from "../../ui/glance-card.js";
import { clockWords, type CellView, type LastRead } from "./lens.ts";
import { assertAllowedGateRequest } from "./safety.ts";

export const READ_EVERY_MS = 2000;
const FAILED_KEY = "graft_assist_hold_failed";
const FAILED_FOR_MS = 12 * 60 * 60 * 1000;

export interface Store {
  read(key: string): Promise<string>;
  write(key: string, value: string): Promise<void>;
}
export type HoldState = "on" | "incomplete" | "failed";
/** Why the gate answered but gave no reading. */
type Refusal = "no_token" | "token_refused" | "not_a_gate";

interface StoredFailure {
  url: string;
  at: number;
  name: string;
  stopKind: string | null;
  stopNow: string | null;
}

const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

/** One request with a hard limit: a request that hangs never keeps the next one waiting. */
async function ask(url: string, init: RequestInit, limitMs: number): Promise<{ status: number; body: Record<string, unknown> }> {
  const stop = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error("no answer in time"));
      stop.abort();
    }, limitMs);
  });
  const answer = (async () => {
    const res = await fetch(url, { ...init, signal: stop.signal });
    const text = await res.text();
    try {
      return { status: res.status, body: obj(JSON.parse(text)) };
    } catch {
      return { status: res.status, body: {} };
    }
  })();
  answer.catch(() => undefined);
  try {
    return await Promise.race([answer, limit]);
  } finally {
    clearTimeout(timer);
  }
}

/** What a reply to POST /v1/hold says. Only the gate's own words count, never the HTTP status. */
export function holdStateOf(status: number, body: Record<string, unknown>): HoldState {
  const latched = body.hold_latched === true || (body.hold_latched === undefined && body.estop_latched === true);
  if (status < 200 || status >= 300 || !latched) return "failed";
  return body.hold_complete === false ? "incomplete" : "on";
}

/**
 * The one HOLD request of this app. It carries no token and no special header, so a web page's
 * pre-check cannot keep it from the gate: a gate honours a HOLD from anyone.
 */
async function sendHold(url: string, reason: string): Promise<HoldState> {
  assertAllowedGateRequest("POST", "/v1/hold");
  const res = await fetch(`${url}/v1/hold`, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=UTF-8" },
    body: JSON.stringify({ reason, source: "even_hub_g2" }),
    keepalive: true,
  });
  return holdStateOf(res.status, obj(await res.json().catch(() => ({}))));
}

/** A clock for ages. It never steps back, and it counts time the phone slept if either clock did. */
export function ageClock(mono: () => number = () => performance.now(), wall: () => number = () => Date.now()): () => number {
  let m = mono();
  let w = wall();
  let total = 0;
  return () => {
    const m2 = mono();
    const w2 = wall();
    total += Math.max(0, m2 - m, w2 - w);
    m = m2;
    w = w2;
    return total;
  };
}

const PRACTICE_STOP = "Software only (0 PL/SIL). This practice cell cannot stop a real robot.";

/** The same words as the practice cell of the Workbench. */
function practiceView(held: boolean): GlanceView {
  return {
    status: held ? "hold" : "green",
    kind: "practice",
    name: "Practice cell",
    code: held ? "practice_hold" : "practice",
    urgent: null,
    reason: held
      ? "HOLD is on in this practice cell. No robot is connected."
      : "This is a practice cell. No robot is connected, and nothing moves.",
    also: null,
    moving: null,
    action: {
      place: "On the phone",
      text: held ? "Open Graft Assist and reset the practice HOLD." : "Open Graft Assist and add your robot's gate.",
      screen: null,
      command: null,
    },
    lockMotors: false,
    trust: "Practice cell: no trust level, no motors",
    stop: PRACTICE_STOP,
    checked: "",
    hold: "idle",
  };
}

export class CellLink {
  private readonly store: Store;
  private readonly onChange: () => void;
  private readonly clock: () => number;
  private readonly wall: () => Date;
  private model: GlanceModel;
  /** The saved address was read. Before that nobody can say if this is a practice cell. */
  private started = false;
  private onStarted: Array<() => void> = [];
  private url = "";
  private token = "";
  /** A gate address was saved at some time, so this app is never a practice cell again. */
  private everReal = false;
  private practiceHeld = false;
  private last: LastRead | null = null;
  private lastAt = 0;
  private holdOnAt = -1;
  private refusal: Refusal | null = null;
  private reading = false;
  private round = 0;
  private lastTick: number;
  /** Stored after a restart, for the footer and the name before the first read. */
  private remembered: StoredFailure | null = null;
  private failureStored = false;

  constructor(store: Store, onChange: () => void, clock = ageClock(), wall = () => new Date()) {
    this.store = store;
    this.onChange = onChange;
    this.clock = clock;
    this.wall = wall;
    this.lastTick = clock();
    this.model = GraftGlance.model({ clock, wall });
  }

  get kind(): "starting" | "practice" | "none" | "real" {
    if (!this.started) return "starting";
    return this.url ? "real" : this.everReal ? "none" : "practice";
  }

  get address(): string {
    return this.url;
  }

  /** Watch this gate from now on. The same address keeps what is known, also a failed HOLD. */
  async connect(url: string, token: string, everReal: boolean): Promise<void> {
    this.started = true;
    for (const go of this.onStarted.splice(0)) go();
    this.token = token;
    this.everReal = everReal || Boolean(url);
    this.refusal = null;
    if (url === this.url && this.round > 0) {
      this.onChange();
      return;
    }
    this.url = url;
    this.round += 1;
    this.model = GraftGlance.model({ clock: this.clock, wall: this.wall });
    this.last = null;
    this.holdOnAt = -1;
    this.reading = false;
    this.remembered = null;
    const round = this.round;
    const stored = url ? await this.storedFailure() : null;
    if (round !== this.round) return;
    if (stored && this.view().status !== "hold") {
      this.remembered = stored;
      this.failureStored = true;
      this.model.holdAnswered(this.model.holdSent(), "failed", stored.stopNow);
    }
    this.onChange();
  }

  private async storedFailure(): Promise<StoredFailure | null> {
    try {
      const s = JSON.parse((await this.store.read(FAILED_KEY)) || "null") as StoredFailure | null;
      const age = s ? this.wall().getTime() - s.at : 0;
      return s && s.url === this.url && age < FAILED_FOR_MS ? s : null;
    } catch {
      return null;
    }
  }

  /** GET /v1/ready, one at a time. */
  async read(): Promise<void> {
    if (!this.url || this.reading) return;
    assertAllowedGateRequest("GET", "/v1/ready");
    this.reading = true;
    const round = this.round;
    const askedAt = this.model.asking();
    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (this.token) headers.Authorization = `Bearer ${this.token}`;
      const { status, body } = await ask(`${this.url}/v1/ready`, { method: "GET", headers }, GraftGlance.READ_LIMIT_MS);
      if (round !== this.round) return;
      if (status === 200 && typeof body.schema === "string" && body.schema.startsWith("robot-gate.ready/")) {
        this.keep(askedAt, body);
      } else if (status === 401 || status === 403) {
        this.refusal = this.token ? "token_refused" : "no_token";
      } else if (status === 200 || status === 404) {
        this.refusal = "not_a_gate";
      }
    } catch {
      if (round === this.round) this.refusal = null; // Silence. Its age says the rest.
    } finally {
      if (round === this.round) this.reading = false;
    }
    if (round === this.round) this.onChange();
  }

  private keep(askedAt: number, ready: Record<string, unknown>): void {
    const glance: Glance = glanceOf(ready);
    this.refusal = null;
    // Asked before the gate confirmed a HOLD: older than that answer.
    if (glance.status !== "hold" && askedAt < this.holdOnAt) return;
    const id = obj(ready.robot).cell_id;
    const name = typeof id === "string" ? id : "";
    this.model.answered(askedAt, glance, { kind: "real", name });
    this.last = { glance, ready, at: this.wall() };
    this.lastAt = this.clock();
    if (this.failureStored && glance.status === "hold") this.forgetFailure();
  }

  private forgetFailure(): void {
    this.failureStored = false;
    this.remembered = null;
    void this.store.write(FAILED_KEY, "");
  }

  /** Call often. After a sleep it asks again before it says that nobody answers. */
  tick(): void {
    const now = this.clock();
    if (now - this.lastTick > GraftGlance.OLD_AFTER_MS) this.awake();
    this.lastTick = now;
  }

  awake(): void {
    this.model.awake();
    void this.read();
  }

  /** Send one HOLD. Always possible, in every state, and it does nothing else. */
  async hold(source: string): Promise<void> {
    if (!this.started) {
      // Pressed before the saved address was read: send it as soon as it is.
      const id = this.model.holdSent();
      this.onChange();
      await Promise.race([
        new Promise<void>((resolve) => this.onStarted.push(resolve)),
        new Promise<void>((resolve) => setTimeout(resolve, GraftGlance.HOLD_LIMIT_MS)),
      ]);
      if (this.started) return this.hold(source);
      this.model.holdAnswered(id, "failed");
      this.onChange();
      return;
    }
    if (this.kind === "practice") {
      this.practiceHeld = true;
      this.onChange();
      return;
    }
    const id = this.model.holdSent();
    if (!this.url) {
      this.model.holdAnswered(id, "failed");
      this.onChange();
      return;
    }
    const model = this.model;
    const sent = sendHold(this.url, source).catch((): HoldState => "failed");
    this.rememberFailure();
    this.onChange();
    const settle = (state: HoldState): void => {
      if (state !== "failed") this.holdOnAt = this.clock();
      model.holdAnswered(id, state);
      if (model !== this.model) return;
      if (state !== "failed") this.forgetFailure();
      this.onChange();
    };
    let late = false;
    const limit = new Promise<"late">((resolve) => setTimeout(() => resolve("late"), GraftGlance.HOLD_LIMIT_MS));
    void sent.then((state) => {
      // A yes that comes after the limit still counts.
      if (late && state !== "failed") settle(state);
    });
    const first = await Promise.race([sent, limit]);
    late = first === "late";
    settle(first === "late" ? "failed" : first);
  }

  /** Written when the HOLD goes out: an app that is closed before the answer starts with HOLD FAILED. */
  private rememberFailure(): void {
    const g = this.last?.glance;
    this.failureStored = true;
    const failure: StoredFailure = {
      url: this.url,
      at: this.wall().getTime(),
      name: this.last ? String(obj(this.last.ready.robot).cell_id ?? "") : this.remembered?.name ?? "",
      stopKind: g?.stop_kind ?? this.remembered?.stopKind ?? null,
      stopNow: g?.stop_now ?? this.remembered?.stopNow ?? null,
    };
    void this.store.write(FAILED_KEY, JSON.stringify(failure));
  }

  /** The practice cell only: a real HOLD is released by a person at the robot. */
  resetPracticeHold(): void {
    this.practiceHeld = false;
    this.onChange();
  }

  /** The gate was read in the last 10 seconds, shows no HOLD, and no HOLD waits or failed. */
  get mayAskForMoves(): boolean {
    const v = this.view();
    return v.kind === "real" && v.fresh && v.hold === "idle" && (v.status === "green" || v.status === "amber");
  }

  view(): CellView {
    const now = this.wall();
    if (this.kind === "practice") {
      return { ...practiceView(this.practiceHeld), last: null, fresh: true, stopKind: null, now };
    }
    const v = this.model.view();
    const view: CellView = {
      ...v,
      name: v.name || this.remembered?.name || "",
      last: this.last,
      fresh: Boolean(this.last) && this.clock() - this.lastAt <= GraftGlance.OLD_AFTER_MS,
      stopKind: this.last?.glance.stop_kind ?? this.remembered?.stopKind ?? null,
      now,
    };
    if (this.kind === "starting") {
      return view.status === "hold_failed" ? view : { ...view, code: "starting", reason: "Reading the saved gate address." };
    }
    return this.kind === "none" ? noAddress(view) : this.refusal ? refused(view, this.refusal) : view;
  }
}

const onPhone = (text: string): GlanceView["action"] => ({ place: "On the phone", text, screen: null, command: null });

function noAddress(v: CellView): CellView {
  if (v.status === "hold_failed") {
    return { ...v, name: "No robot connected", reason: "HOLD was not sent. No gate address is saved." };
  }
  return {
    ...v,
    name: "No robot connected",
    code: "no_address",
    reason: "No robot is connected.",
    action: onPhone("Open Graft Assist and add your robot's gate."),
  };
}

const REFUSALS: Record<Refusal, { reason: string; short: string; step: string }> = {
  no_token: {
    reason: "The gate wants a token to answer. HOLD works without one.",
    short: "The gate wants a token to answer.",
    step: "Open Graft Assist and add the token.",
  },
  token_refused: {
    reason: "The gate does not take this token. HOLD works without one.",
    short: "The gate does not take this token.",
    step: "Open Graft Assist and check the token.",
  },
  not_a_gate: {
    reason: "This address answers, but it gives no robot status.",
    short: "This address gives no robot status now.",
    step: "Open Graft Assist and check the gate's address.",
  },
};

/** The gate answered, but it gave no reading. A HOLD and a failed HOLD stay what they are. */
function refused(v: CellView, why: Refusal): CellView {
  if (v.fresh || v.status === "hold_failed" || v.hold === "sending") return v;
  const { reason, short, step } = REFUSALS[why];
  if (v.status === "hold") {
    const at = v.last?.glance.status === "hold" ? `HOLD was on at ${clockWords(v.last.at, v.now)}.` : "The gate confirmed HOLD.";
    return { ...v, code: "refused", reason: `${at} ${short}`, action: onPhone(step) };
  }
  return { ...v, code: "refused", reason, action: onPhone(step) };
}
