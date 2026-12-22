/**
 * The two pages a person sees on the lens: Cell and Details. Text only, no page and no network.
 *
 * The words come from the shared status rules (scripts/glance.mjs, ui/glance-card.js). This file
 * puts them in order and makes them fit: 6 lines of about 60 letters, plain ASCII. The reason, the
 * next step and the stop to use now are never cut. The lens is a picture that cannot age by itself,
 * so every page says when the gate was last read.
 */
import type { Glance } from "../../scripts/glance.mjs";
import type { GlanceView, Status } from "../../ui/glance-card.js";
import { fits, oneLine, plainAscii, ROOM, textWidth, wrap } from "./lens-font.ts";

export interface LensPage {
  header: string;
  body: string;
  footer: string;
}

/** What the last good read said, and when. */
export interface LastRead {
  glance: Glance;
  ready: Record<string, unknown>;
  at: Date;
}

export interface CellView extends GlanceView {
  last: LastRead | null;
  /** The last good read is 10 seconds old or less. */
  fresh: boolean;
  /** The kind of stop the robot has, also after a restart; null when it is not known. */
  stopKind: string | null;
  now: Date;
}

/** One-color marks. ON HOLD and HOLD FAILED mean opposite things, so their marks differ. */
const MARKS: Record<Status, string> = {
  green: "[OK] GREEN",
  amber: "[!] AMBER",
  hold: "[X] ON HOLD",
  hold_failed: "[!!] HOLD FAILED",
};
const STOPS: Record<string, string> = {
  hardwired_estop: "Emergency: red E-stop",
  power_switch: "Emergency: power switch",
  battery_or_unplug: "Emergency: unplug it",
  none: "No stop device: stay clear",
};
const NOT_KNOWN = "Trust level and motors: not known";
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** "9:41 pm" today, "Dec 21 at 9:41 pm" on another day. */
export function clockWords(date: Date, now: Date): string {
  const h = date.getHours();
  const time = `${h % 12 || 12}:${String(date.getMinutes()).padStart(2, "0")} ${h < 12 ? "am" : "pm"}`;
  return date.toDateString() === now.toDateString() ? time : `${MONTHS[date.getMonth()]} ${date.getDate()} at ${time}`;
}

/** "L1, motors on", or null when it was never read. */
export function trustShort(glance: Glance | null): string | null {
  const t = glance?.trust;
  return t?.tier && t.motors ? `${t.tier.slice(0, 2)}, motors ${t.motors}` : null;
}

function trustLine(v: CellView): string {
  if (v.kind === "practice") return "Practice cell: no trust level, no motors";
  if (!v.last) return NOT_KNOWN;
  const at = clockWords(v.last.at, v.now);
  const t = trustShort(v.last.glance);
  if (!t) return `${NOT_KNOWN}. Read at ${at}`;
  return v.fresh ? `${t}. Read at ${at}` : `At ${at}: ${t}`;
}

export function footerOf(v: CellView): string {
  if (v.kind === "practice") return "Long press: HOLD (0 PL/SIL). Practice: no robot";
  return `Long press: HOLD (0 PL/SIL). ${STOPS[v.stopKind ?? ""] ?? "Emergency: robot's own stop"}`;
}

/** "[!] AMBER  bob-cell". A practice cell always carries its word. */
export function headerOf(v: CellView, title?: string): string {
  const mark = `${v.kind === "practice" ? "[PRACTICE] " : ""}${MARKS[v.status]}  `;
  return mark + oneLine(plainAscii(title ?? (v.name || "Robot cell")), ROOM.header.px - textWidth(mark));
}

const stepLine = (v: CellView): string | null =>
  v.action?.text ? `${v.action.place ? `${v.action.place}: ` : ""}${v.action.text}` : null;

/** The first page: status, stop to use now, reason, next step, trust and time. */
export function cellPage(v: CellView): LensPage {
  const sending = v.hold === "sending";
  const failed = v.status === "hold_failed";
  // While a HOLD is being sent the next step waits: the person has just done the one thing that matters.
  const step = sending ? null : failed ? "Then long press to send HOLD again." : stepLine(v);
  const must = [sending ? "Sending HOLD..." : null, v.urgent, v.reason, step];
  const note = v.code === "no_answer" && !sending ? "HOLD may not reach the gate." : null;
  const trust = trustLine(v);
  // What does not fit goes to Details: first "Also", then the move under way, then the note.
  const tries = [
    [...must, v.moving, v.also, note, trust],
    [...must, v.moving, note, trust],
    [...must, note, trust],
    [...must, trust],
  ].map((lines) => plainAscii(lines.filter(Boolean).join("\n")));
  return { header: headerOf(v), body: tries.find((t) => fits("body", t)) ?? tries[3], footer: footerOf(v) };
}

const obj = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

const CHECKS: Record<string, string> = {
  missing: "not run yet",
  expired: "out of date",
  workspace_changed: "a file of the cell changed after it",
  failed: "it did not pass",
  not_measured: "it did not read the servos",
};

function liveCheckLine(ready: Record<string, unknown>, now: Date): string {
  const check = obj(ready.live_check);
  if (check.running === true) return "Live check: running now.";
  if (check.valid === true) {
    const until = typeof check.valid_until_ms === "number" ? new Date(check.valid_until_ms) : null;
    return until ? `Live check: good until ${clockWords(until, now)}.` : "Live check: good.";
  }
  return `Live check: ${CHECKS[String(check.status)] ?? "not known"}.`;
}

/** Everything the first page has no room for, in full sentences. */
export function detailLines(v: CellView): string[] {
  if (v.kind === "practice") {
    return [
      v.status === "hold" ? "The practice HOLD is on. Reset it on the phone page." : "No robot is connected, and nothing moves.",
      "A long press here holds only this practice cell.",
      "With a robot, HOLD stops the next move. It does not cut the arm's power.",
      "To see your robot, add its gate on the phone page.",
    ];
  }
  const about = "HOLD stops the next move. It does not cut the arm's power.";
  if (!v.last) return [v.reason, about, "Nothing was read from the gate yet."];
  const { glance, ready, at } = v.last;
  const when = clockWords(at, v.now);
  const version = obj(ready.gate).version;
  const held = glance.status === "hold";
  const stop = glance.stop_line.replace(/^Software only \(0 PL\/SIL\)\. /, "");
  return [
    v.fresh ? null : `No new reading since ${when}. This was true then:`,
    held ? glance.hold?.words ?? glance.reason : v.status === "hold" || v.status === "hold_failed" ? v.reason
      : ready.hold_latched === false ? "No HOLD is on." : "The gate did not say whether a HOLD is on.",
    held && glance.hold?.by === "other" && !glance.hold.at ? "The gate did not say who pressed it, or when." : null,
    about,
    held ? "Only a person at the robot can release it." : null,
    glance.action.command ? `${glance.action.place_words}, run: ${glance.action.command}` : null,
    glance.action.screen ? `On the phone, open: ${glance.action.screen}` : null,
    glance.also ? `Also: ${glance.also}` : null,
    glance.moving ? `${glance.moving.words}. Stay clear of the arm.` : null,
    stop,
    liveCheckLine(ready, v.now),
    glance.trust.gloss ? `${trustShort(glance)}: ${glance.trust.gloss}.` : null,
    typeof version === "string" ? `Gate version ${version}. Read at ${when}` : `Read at ${when}`,
  ].filter((line): line is string => Boolean(line));
}

/** The Details pages: whole sentences, never cut in the middle of one. */
export function detailPages(v: CellView): LensPage[] {
  const pages: string[] = [];
  let body = "";
  for (const line of detailLines(v).map(plainAscii)) {
    const more = body ? `${body}\n${line}` : line;
    if (body && wrap(more, ROOM.body.px).length > ROOM.body.lines) {
      pages.push(body);
      body = line;
    } else body = more;
  }
  pages.push(body);
  return pages.map((text, i) => ({
    header: headerOf(v, pages.length > 1 ? `Details ${i + 1} of ${pages.length}` : "Details"),
    body: text,
    footer: footerOf(v),
  }));
}
