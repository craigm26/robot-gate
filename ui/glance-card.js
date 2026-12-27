/* One status block for every Graft Robotics page: one status, one reason, one next step, and HOLD.
 * This is the source. scripts/sync-glance-card.mjs copies it into the pages, which may load no
 * other file. Edit this file and run the script; never edit a copy.
 *
 * GraftGlance.model() decides what is shown. It has no page and no network, so it is tested with
 * the replies a real gate gave (scripts/tests/glance-card.test.mjs).
 * GraftGlance.mount() draws it. It sets text only, never HTML from a reply, and changes only what
 * is different, so the focus stays where it was and nothing is read out twice.
 */
const GraftGlance = (() => {
  "use strict";

  /** A read older than this is old: no answer, never Green. */
  const OLD_AFTER_MS = 10000;
  /** Give up on a read after this long, and on a HOLD after this long. */
  const READ_LIMIT_MS = 4000;
  const HOLD_LIMIT_MS = 3000;

  const STATUS = {
    green: { word: "GREEN", mark: "[OK]" },
    amber: { word: "AMBER", mark: "[!]" },
    hold: { word: "ON HOLD", mark: "[X]" },
    hold_failed: { word: "HOLD FAILED", mark: "[!!]" },
  };
  const NOT_CONFIRMED = "HOLD was sent, but the gate did not confirm it. The robot may still move.";
  const STOP_FIRST = "Use the robot's own stop now: press the red E-stop, or cut its power.";
  const STOP_LINE = "Software only (0 PL/SIL). In an emergency, use the robot's own stop: the red E-stop, or cut its power.";
  const TRUST_NOT_KNOWN = "Trust level and motors: not known";

  /** "9:41 pm" today, "Dec 21 at 9:41 pm" on another day. */
  function clockWords(date, now) {
    const h = date.getHours(), m = String(date.getMinutes()).padStart(2, "0");
    const time = `${h % 12 || 12}:${m} ${h < 12 ? "am" : "pm"}`;
    if (date.toDateString() === now.toDateString()) return time;
    const month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][date.getMonth()];
    return `${month} ${date.getDate()} at ${time}`;
  }

  function agoWords(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    return s < 2 ? "Checked just now." : `Checked ${s} seconds ago.`;
  }

  /**
   * What the page knows and what it shows.
   *
   *   const t = m.asking();              before a read
   *   m.answered(t, glance, cell);       its good reply: the gate's glance and {kind, name}
   *   m.awake();                         the page was asleep and asks again now
   *   const h = m.holdSent();            the person pressed HOLD
   *   m.holdAnswered(h, "on", stopNow);  "on", "incomplete" or "failed" (also after HOLD_LIMIT_MS)
   *   m.view();                          what to draw now
   *
   * A read that fails, or takes longer than READ_LIMIT_MS, needs no call: silence is what counts.
   * clock never steps back; wall is only for the words.
   */
  function model({ clock = () => performance.now(), wall = () => new Date() } = {}) {
    let started = clock(); // since when this page has been asking
    let last = null; // the newest good read: { glance, cell, askedAt, at, wall }
    let press = null; // the newest press: { id, state, sentAt, at, wall, stopNow }
    let presses = 0;
    let confirmed = 0; // the newest press a gate said yes to
    let seenOn = -Infinity; // when the newest read that showed a HOLD was asked
    const sent = new Map(); // when each press was sent, until it is answered

    const holdIsOn = () => Boolean(last) && last.glance.status === "hold";
    const fresh = () => Boolean(last) && clock() - last.at <= OLD_AFTER_MS;
    /** The newest press that has ended. While a press waits, what an earlier one ended in still counts. */
    const settledPress = () => (press && press.state === "sending" ? press.before : press);
    const silent = () => clock() - Math.max(started, last ? last.at : started) > OLD_AFTER_MS;

    return {
      asking: () => clock(),

      answered(askedAt, glance, cell = null) {
        if (!glance || !STATUS[glance.status]) return;
        const at = clock();
        const on = glance.status === "hold";
        // A read that was asked before the gate confirmed a HOLD is older than that answer.
        const ended = settledPress();
        if (!on && ended && ended.state === "on" && askedAt < ended.at) return;
        if (last && askedAt < last.askedAt) return;
        if (on) seenOn = askedAt;
        last = { glance, cell: cell || (last && last.cell), askedAt, at, wall: wall() };
        // A lost reply is not a lost HOLD: a read that shows the HOLD on ends HOLD FAILED, if it was
        // asked after that press. A read that shows none does not: the person pressed HOLD, and it is not on.
        const over = (p) => Boolean(p) && (p.state === "on" || (p.state === "failed" && on && askedAt >= p.sentAt));
        if (over(press)) press = null;
        else if (press && over(press.before)) press.before = null;
      },

      /** The page came back after it slept: it says "no answer" only after asking again. */
      awake() {
        started = clock();
      },

      holdSent() {
        const id = ++presses;
        const before = settledPress();
        sent.set(id, clock());
        press = { id, state: "sending", sentAt: clock(), at: clock(), wall: wall(), stopNow: null, before };
        return id;
      },

      holdAnswered(id, state, stopNow = null) {
        const at = clock();
        const sentAt = sent.get(id) ?? at;
        sent.delete(id);
        // Two older presses can end in any order. The newer one of them counts.
        const older = () => press.state === "sending" && (!press.before || press.before.id <= id);
        if (state === "on" || state === "incomplete") {
          confirmed = Math.max(confirmed, id);
          const yes = { id, state: "on", incomplete: state === "incomplete", sentAt, at, wall: wall(), stopNow };
          // A late yes to an older press says nothing about the newer one: a person may have released that HOLD.
          if (!press || press.id <= id) press = yes;
          else if (older()) press.before = yes;
        } else if (press && press.id === id) {
          // A read that was asked after this press shows a HOLD: it is on, whatever happened to the press.
          press = holdIsOn() && fresh() && last.askedAt >= sentAt ? null : { id, state: "failed", sentAt, at, wall: wall(), stopNow };
        } else if (press && press.id > id && older() && confirmed < id && seenOn < sentAt) {
          // An older press got no answer, and nothing since shows a HOLD. Pressing again must not hide that.
          press.before = { id, state: "failed", sentAt, at, wall: wall(), stopNow };
        }
      },

      view() {
        const now = wall();
        const glance = last ? last.glance : null;
        const cell = (last && last.cell) || {};
        const old = !fresh(), quiet = silent();
        const settled = settledPress();
        const stopNow = (settled && settled.stopNow) || (glance && glance.stop_now) || STOP_FIRST;
        const trustLine = (glance && glance.trust && glance.trust.line) || TRUST_NOT_KNOWN;
        const base = {
          kind: cell.kind === "practice" ? "practice" : "real",
          name: cell.name || "",
          code: glance ? glance.code : "",
          urgent: null, also: null, moving: null, action: null, lockMotors: false,
          trust: TRUST_NOT_KNOWN,
          stop: (glance && glance.stop_line) || STOP_LINE,
          checked: !last ? "" : old ? `Last answer at ${clockWords(last.wall, now)}.` : agoWords(clock() - last.at),
          hold: press && press.state === "sending" ? "sending" : "idle",
        };
        const at = last ? clockWords(last.wall, now) : "";
        const lastTrust = () => (glance && glance.trust && glance.trust.motors ? `At ${at}: ${glance.trust.line}` : TRUST_NOT_KNOWN);
        const checkGate = { place: "On the Pi", text: "Check that the gate is running.", screen: null, command: "robot-gate status" };

        if (settled && settled.state === "failed") {
          return {
            ...base, status: "hold_failed", code: "hold_failed", urgent: stopNow, reason: NOT_CONFIRMED,
            action: { place: "", text: "Then press HOLD again.", screen: null, command: null },
            trust: old ? lastTrust() : trustLine,
          };
        }
        if (settled && settled.state === "on" && !holdIsOn()) {
          return {
            ...base, status: "hold", code: settled.incomplete ? "hold_incomplete" : "hold_latched",
            urgent: settled.incomplete ? stopNow : null,
            reason: settled.incomplete ? "HOLD is on, but one of its stop steps failed."
              : quiet ? `The gate confirmed HOLD at ${clockWords(settled.wall, now)}. No answer since then.`
                : `HOLD is on since ${clockWords(settled.wall, now)}. The gate refuses every move.`,
            trust: old ? lastTrust() : trustLine,
          };
        }
        if (!glance) {
          return quiet
            ? { ...base, status: "amber", code: "no_answer", reason: "The gate does not answer.", action: checkGate, stop: `HOLD may not reach the gate. ${base.stop}` }
            : { ...base, status: "amber", code: "connecting", reason: "Waiting for the gate." };
        }
        if (old) {
          const held = glance.status === "hold";
          if (!quiet) {
            return {
              ...base, status: held ? "hold" : "amber", code: "connecting", trust: lastTrust(),
              reason: held ? `HOLD was on at ${at}. Reading the gate again.` : "Waiting for the gate.",
            };
          }
          return {
            ...base, status: held ? "hold" : "amber", code: "no_answer",
            reason: held ? `HOLD was on at ${at}. No answer from the gate since then.` : `No answer from the gate since ${at}.`,
            action: checkGate, trust: lastTrust(), stop: `HOLD may not reach the gate. ${base.stop}`,
          };
        }
        const a = glance.action || {};
        // Only when the gate asks for the stop. For a HOLD that was not saved it does not: a power cut could lose it.
        const said = glance.code === "hold_incomplete" && (a.text || "").startsWith(stopNow);
        const urgent = said ? stopNow : null;
        const moving = glance.moving && glance.code !== "moving" ? `${glance.moving.words}. Stay clear of the arm.` : null;
        return {
          ...base, status: glance.status, reason: glance.reason, also: glance.also ? `Also: ${glance.also}` : null, moving,
          urgent,
          action: {
            place: said ? "" : a.place_words || "",
            text: said ? a.text.slice(urgent.length).trim() : a.text || "",
            screen: a.screen || null, command: a.command || null,
          },
          // The page's own way to lock the motors, for the states whose next step says so.
          lockMotors: ["motors_on", "l3_not_offered"].includes(glance.code) || glance.variant === "motors_on",
          trust: trustLine,
        };
      },
    };
  }

  // --- Drawing ----------------------------------------------------------------------------------

  /** One shape per status, drawn on a 24 by 24 grid: the shape alone tells them apart. */
  const SHAPES = {
    green: '<circle cx="12" cy="12" r="10.5" fill="none" stroke="currentColor" stroke-width="2.4"/><path d="M7 12.4l3.4 3.5L17.2 8.6" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>',
    amber: '<path d="M12 2.4L22.6 21H1.4z" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/><path d="M12 9.2v5.2" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/><circle cx="12" cy="17.7" r="1.5" fill="currentColor"/>',
    hold: '<path d="M7.7 11.9V5.5a1.3 1.3 0 0 1 2.6 0v5h.6V3.4a1.3 1.3 0 0 1 2.6 0v7.1h.6V4.5a1.3 1.3 0 0 1 2.6 0v6.5h.6V7.3a1.25 1.25 0 0 1 2.5 0v8.1c0 4.3-2.8 7.3-6.9 7.3-2.9 0-4.7-1.2-6.3-3.7l-3.6-5.4a1.35 1.35 0 0 1 2.1-1.7l3.2 3.1z" fill="currentColor"/>',
    hold_failed: '<path d="M7.7 1.7h8.6l6 6v8.6l-6 6H7.7l-6-6V7.7z" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/><path d="M12 6.8v6.4" stroke="currentColor" stroke-width="2.8" stroke-linecap="round"/><circle cx="12" cy="17" r="1.65" fill="currentColor"/>',
  };
  const svg = (status) => `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${SHAPES[status]}</svg>`;

  function el(tag, cls, parent) {
    const e = document.createElement(tag);
    e.className = cls;
    if (parent) parent.appendChild(e);
    return e;
  }
  /** Set the text only when it differs, and hide what is empty. A short word with a hyphen
   * ("E-stop") stays on one line. */
  function put(node, text) {
    const t = text || "";
    if (node.textContent !== t) {
      node.textContent = "";
      for (const part of t.split(/(\b[A-Za-z]{1,8}-[A-Za-z]{1,8}\b)/)) {
        if (!/^[A-Za-z]+-[A-Za-z]+$/.test(part)) node.append(part);
        else el("span", "gg-one", node).textContent = part;
      }
    }
    if (node.hidden !== !t) node.hidden = !t;
  }

  /**
   * Draw a view into two places: `bar` (the colored strip and HOLD; it stays at the top) and `body`.
   *   onHold()      the person pressed HOLD. Always called, in every state.
   *   onLockMotors  optional: this page can lock the motors itself.
   *   extra(view)   optional: a next-step button of this page: { label, run } or null.
   */
  function mount({ bar, body, onHold, onLockMotors = null, extra = null, holdHint = "Software HOLD (0 PL/SIL)" }) {
    bar.classList.add("gg", "gg-bar");
    body.classList.add("gg", "gg-body");
    const strip = el("div", "gg-strip", bar);
    const mark = el("span", "gg-mark", strip);
    const word = el("strong", "gg-word", strip);
    const kind = el("span", "gg-kind", strip);
    const name = el("span", "gg-name", strip);
    const age = el("span", "gg-age", strip);
    const sending = el("span", "gg-sending", strip);
    const plate = el("div", "gg-plate", bar);
    const hold = el("button", "gg-hold", plate);
    hold.type = "button";
    hold.textContent = "HOLD";
    hold.addEventListener("click", () => onHold());

    const say = el("div", "gg-say", body);
    const urgent = el("p", "gg-urgent", say);
    const reason = el("p", "gg-reason", say);
    const moving = el("p", "gg-moving", say);
    const also = el("p", "gg-also", say);
    const next = el("div", "gg-next", body);
    const step = el("p", "gg-step", next);
    const place = el("b", "gg-place", step);
    const text = el("span", "gg-text", step);
    const screen = el("p", "gg-screen", next);
    const cmd = el("div", "gg-cmd", next);
    const code = el("code", "gg-code", cmd);
    const copy = el("button", "gg-copy", cmd);
    copy.type = "button";
    copy.textContent = "Copy";
    const act = el("button", "gg-act", next);
    act.type = "button";
    const trust = el("p", "gg-trust", body);
    const stop = el("p", "gg-stop", body);
    stop.id = stop.id || "ggStopLine";
    hold.setAttribute("aria-describedby", stop.id);
    // Two quiet lines for a screen reader: a change of status, and a HOLD that failed.
    const said = el("p", "gg-said", body);
    said.setAttribute("aria-live", "polite");
    const alarm = el("p", "gg-said", body);
    alarm.setAttribute("role", "alert");

    let run = null;
    act.addEventListener("click", () => run && run());
    copy.addEventListener("click", async () => {
      let done = false;
      try {
        await navigator.clipboard.writeText(code.textContent);
        done = true;
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const s = getSelection();
        s.removeAllRanges();
        s.addRange(range);
      }
      copy.textContent = done ? "Copied" : "Selected: press Ctrl+C";
      setTimeout(() => { copy.textContent = "Copy"; }, 2500);
    });

    let shown = "", was = "";
    return {
      draw(v) {
        // One soft flash when the status changes, for a person who does not hear an alarm.
        if (was && was !== v.status) {
          strip.classList.remove("gg-flash");
          void strip.offsetWidth;
          strip.classList.add("gg-flash");
        }
        was = v.status;
        for (const root of [bar, body]) {
          root.dataset.status = v.status;
          root.dataset.kind = v.kind;
        }
        if (mark.dataset.shape !== v.status) {
          mark.dataset.shape = v.status;
          mark.innerHTML = svg(v.status);
        }
        put(word, STATUS[v.status].word);
        put(kind, v.kind === "practice" ? "PRACTICE" : "");
        put(name, v.name);
        put(age, v.hold === "sending" ? "" : v.checked);
        put(sending, v.hold === "sending" ? "Sending HOLD..." : "");
        put(urgent, v.urgent);
        put(reason, v.reason);
        put(moving, v.moving);
        put(also, v.also);
        const a = v.action || {};
        put(place, a.place ? `${a.place}:` : "");
        put(text, a.text);
        put(screen, a.screen ? `Open ${a.screen}.` : "");
        if (code.textContent !== (a.command || "")) code.textContent = a.command || "";
        cmd.hidden = !a.command;
        const own = extra ? extra(v) : null;
        const button = own || (v.lockMotors && onLockMotors ? { label: "Disarm (lock the motors)", run: onLockMotors } : null);
        run = button ? button.run : null;
        put(act, button ? button.label : "");
        next.hidden = !a.text && !button;
        put(trust, v.trust);
        put(stop, v.stop);
        // The full label names the red E-stop only on a cell that has one.
        const label = /use the red E-stop\.$/.test(v.stop) ? `${holdHint}. Use the red E-stop for emergencies.` : holdHint;
        if (hold.title !== label) {
          hold.title = label;
          hold.setAttribute("aria-label", label);
        }
        const line = `${STATUS[v.status].word}. ${v.urgent ? `${v.urgent} ` : ""}${v.reason}`;
        if (line !== shown) {
          shown = line;
          said.textContent = v.status === "hold_failed" ? "" : line;
          alarm.textContent = v.status === "hold_failed" ? line : "";
        }
      },
      theme(dark) {
        for (const root of [bar, body]) root.dataset.theme = dark ? "dark" : "light";
      },
      /** Smaller, for a card inside a chat. HOLD keeps its height. */
      compact(on) {
        for (const root of [bar, body]) root.classList.toggle("gg-compact", Boolean(on));
      },
      /** Readable from across the room: the word fills the screen. */
      wall(on) {
        for (const root of [bar, body]) root.classList.toggle("gg-wall", Boolean(on));
      },
    };
  }

  /** The status in the browser tab, so a tab in the background still shows it. */
  const TAB_FILL = { green: "#1F6F4A", amber: "#9A4A06", hold: "#B3261E", hold_failed: "#181715" };
  function tab(v, doc = document) {
    const s = STATUS[v.status];
    const title = `${s.mark} ${s.word}${v.kind === "practice" ? " PRACTICE" : ""}${v.name ? ` ${v.name}` : ""}`;
    if (doc.title !== title) doc.title = title;
    let link = doc.querySelector('link[rel="icon"]');
    if (!link) {
      link = doc.createElement("link");
      link.rel = "icon";
      doc.head.appendChild(link);
    }
    if (link.dataset.status === v.status) return;
    link.dataset.status = v.status;
    const icon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="${TAB_FILL[v.status]}"/><g transform="translate(4 4)" color="#fff">${SHAPES[v.status]}</g></svg>`;
    link.href = `data:image/svg+xml,${encodeURIComponent(icon)}`;
  }

  return { model, mount, tab, svg, STATUS, OLD_AFTER_MS, READ_LIMIT_MS, HOLD_LIMIT_MS };
})();
