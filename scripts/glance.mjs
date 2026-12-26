// The one glance: one status, one plain reason, one next step.
//
// `GET /v1/ready` carries it as `glance` (schema robot-gate.glance/0.1). The Cell Console,
// `robot-gate status`, HearAura, the Workbench and the Even G2 app show it, so no two screens
// disagree. The rule a Captain can say out loud:
//
//   Green: nothing needs you. It never means "safe".
//   Amber: something needs you. Read the line and do it.
//   Hold:  no moves until a person at the cell clears it.
//
// A gate from robot-gate 0.14.0 or before sends no glance. `glanceOf` then works out the same one
// from the same reply (the rule and words of robot-gate/src/robot_gate/glance.py). The tests hold
// both to replies a real gate gave (robot-gate/tests/fixtures/glance/vectors.json).
//
// Pure: no network, no Node modules, so a page or the glasses app can load it too. It changes no
// rule. What the gate allows or refuses is decided in the gate.

export const GLANCE_SCHEMA_PREFIX = "robot-gate.glance/0.";
export const GLANCE_MARKS = { green: "[OK] GREEN", amber: "[!] AMBER", hold: "[X] ON HOLD" };
/** A HOLD was sent and no gate confirmed it. The robot may move, so the sign is not the one of ON HOLD. */
export const HOLD_FAILED_MARK = "[!!] HOLD FAILED";

const HOLD_CODES = new Set(["hold_incomplete", "hold_latched"]);
const BLOCKER_CODES = new Set(["approvals", "manifest_invalid", "watchdog", "change_hold", "motors_on", "l3_not_offered"]);
const STEP_CODES = new Set(["pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement", "evidence"]);
const GREEN_CODES = new Set(["arm", "full_auto", "moving", "ready"]);

const TIERS = {
  L0_OBSERVE: ["L0 · OBSERVE", "looks only, no moves"],
  L1_ATOMIC_ASSIST: ["L1 · ATOMIC ASSIST", "a person approves each move, up to 30 percent speed"],
  L2_SUPERVISED_CHAIN: ["L2 · SUPERVISED CHAIN", "a person approves each move, up to 60 percent speed"],
  L3_AUTONOMOUS_FROZEN: ["L3 · AUTONOMOUS FROZEN", "frozen skills run on their own, up to 100 percent speed"],
};
const PLACE_WORDS = { robot: "At the arm", terminal: "On the Pi", phone: "On the phone", console: "On the console page" };
const PHONE_SCREEN = "HearAura, Robot tab, Go live";
const ROBOT_TAB = "HearAura, Robot tab";

const STOP_LINES = {
  hardwired_estop: "In an emergency, use the red E-stop.",
  power_switch: "In an emergency, switch off the robot's power.",
  battery_or_unplug: "In an emergency, unplug the robot or take out its battery.",
  none: "This robot has no stop device. Stay out of its reach.",
  undeclared: "No stop device is declared yet. In an emergency, cut the robot's power.",
  unusable: "The stop means in ROBOT.md cannot be used. In an emergency, cut the robot's power.",
};
const STOP_NOW = {
  hardwired_estop: "Press the red E-stop now.",
  power_switch: "Switch off the robot's power now.",
  battery_or_unplug: "Unplug the robot or take out its battery now.",
  none: "Stay out of the robot's reach.",
  undeclared: "Cut the robot's power now.",
  unusable: "Cut the robot's power now.",
};
const REACH = {
  hardwired_estop: "with the red E-stop within reach",
  power_switch: "with the power switch within reach",
  battery_or_unplug: "with the plug or battery within reach",
};
const HOLD_FAILED = {
  watchdog: "HOLD is on, but the watchdog did not get the stop.",
  stop_step: "HOLD is on, but one of its stop steps failed.",
};
const CHECK_REASON = {
  missing: "No live check has been run yet.",
  expired: "The live check is out of date.",
  workspace_changed: "A file of the cell changed after the live check.",
  failed: "The last live check did not pass.",
  not_measured: "The last live check did not read the servos.",
};
const MOTORS_ON_REASON = {
  missing: "The motors are on, but no live check has been run.",
  expired: "The motors are on, but the live check is out of date.",
  workspace_changed: "The motors are on, but a file of the cell changed after the live check.",
  failed: "The motors are on, but the last live check did not pass.",
  not_measured: "The motors are on, but the last live check did not read the servos.",
};
/** Something is wrong with the cell itself while the motors are on: locking the motors comes first. */
const MOTORS_ON_BLOCKED = {
  approvals: "The motors are on, but the gate cannot check approvals.",
  manifest_invalid: "The motors are on, but ROBOT.md changed after it was signed.",
  watchdog: "The motors are on, but the watchdog does not answer.",
  change_hold: "The motors are on, but a change to the cell is not recorded.",
};
const LOCK_THE_MOTORS = "Drop to L0 and disarm, or press HOLD.";
const READ_CARD = "Read the card. Approve it or refuse it.";
const CARD_WORDS = {
  "plan.execute": ["A move needs approval", "A move is waiting for approval.", READ_CARD],
  "trust.promote": ["A card needs approval", "A trust level or motors card is waiting for approval.", READ_CARD],
  "skill.freeze": ["A skill needs approval", "A skill is waiting for approval.", READ_CARD],
  "safety.estop_attest": ["A statement to sign", "The stop statement is waiting to be signed.",
    "Read the statement on the phone. Sign it only if it is true."],
};
/** An AI plan is checked step by step; it is not a move. */
const PLAN_CARD = ["intent.plan", "A plan needs approval", "An AI plan is waiting for approval.", READ_CARD];
const RAN_OUT = "The stop statement is not signed, or it ran out.";
const STATEMENT_WORDS = {
  power_switch: ["Test and sign the stop", RAN_OUT, "Test the power switch at the arm. Then sign the stop statement."],
  battery_or_unplug: ["Test and sign the stop", RAN_OUT,
    "Test it: unplug the robot or take out its battery. Then sign the stop statement."],
  none: ["Sign the stop statement", RAN_OUT, "Read the recorded decision: no stop device. Then sign it."],
};
const FIXED_WORDS = {
  manifest_invalid: ["Sign ROBOT.md again", "ROBOT.md changed after it was signed.",
    "Check the change to ROBOT.md. Then sign it."],
  watchdog: ["Watchdog does not answer", "The watchdog does not answer.",
    "Start the watchdog the gate is set to use. Then run robot-gate go-live."],
  change_hold: ["Record the cell change", "The cell changed, and the change is not recorded.",
    "Record the change. The gate refuses moves until then."],
  l3_not_offered: ["Not offered at L3", "The motors cannot be turned on at L3.",
    "Drop to L0 and disarm. Then do the next step shown here."],
  checking: ["Live check running", "A live check is running.", "Do not touch the arm until the check ends."],
  pair: ["Pair a phone", "No phone is paired yet.", "Pair a phone, then scan the code with it."],
  enroll: ["Type the match code", "The phone is not confirmed yet.", "Type the match code the phone shows."],
  baseline: ["Record the rest pose", "No rest pose is recorded yet.",
    "Put the arm in its rest pose with servo power on. Then record it."],
  arm: ["Checks are good", "Every check is good. The motors are locked.",
    "Turn on the motors when you are ready to work."],
  full_auto: ["Full auto is on", "Full auto is on. The robot moves on its own.",
    "Stay clear of the arm. HOLD ends full auto."],
  ready: ["Ready for a move", "Every check is good. The motors are on.",
    "Ask for a move. Each one is a card to approve on the phone."],
  unknown: ["See the gate's list", "The gate did not say what to do next.", "Run robot-gate go-live to see the list."],
};

/** The place of each code that has no step of its own in the checklist. */
const FIXED_PLACE = {
  hold_incomplete: "robot", card_waiting: "phone", checking: "robot", full_auto: "robot",
  estop_statement: "phone", unknown: "terminal",
};
/** Where a step is done and its command, for a gate before 0.12.0, which sends no checklist. */
const DEFAULT_STEP = {
  hold_latched: ["terminal", "robot-gate hold release"],
  approvals: ["terminal", null], manifest_invalid: ["terminal", "robot-gate sign"], watchdog: ["terminal", null],
  motors_on: ["phone", null], l3_not_offered: ["phone", null],
  pair: ["terminal", "robot-gate phone pair"], enroll: ["terminal", "robot-gate phone pair"],
  estop_declare: ["terminal", "robot-gate estop add"], baseline: ["robot", "robot-gate go-live"],
  live_check: ["terminal", "robot-gate go-live"], evidence: ["terminal", "robot-gate go-live"],
  arm: ["phone", null], ready: ["phone", null],
};

const obj = (v) => (v && typeof v === "object" && !Array.isArray(v) ? v : {});
const str = (v) => (typeof v === "string" && v !== "" ? v : null);
const has = (table, key) => typeof key === "string" && Object.hasOwn(table, key);
const motorsOn = (r) => r.mode === "armed" || r.full_auto === true;

function stopKind(r) {
  const sm = obj(r.stop_means);
  if (str(sm.kind)) {
    if (sm.usable !== true || !has(STOP_LINES, sm.kind) || sm.kind === "undeclared" || sm.kind === "unusable") return "unusable";
    if (sm.kind !== "hardwired_estop") return sm.kind;
  }
  return obj(r.estop).declared === true ? "hardwired_estop" : "undeclared";
}

function trustView(r) {
  const tier = str(r.tier);
  const [label, gloss] = has(TIERS, tier) ? TIERS[tier] : ["Trust level unknown", null];
  const motors = motorsOn(r) ? "on" : "locked";
  return { tier, label, gloss, motors, line: `${label}: motors ${motors}` };
}

const UNKNOWN_TRUST = Object.freeze({
  tier: null, label: "Trust level unknown", gloss: null, motors: null, line: "Trust level and motors: not known",
});

/** For a reply that does not say which stop the robot has: both kinds, and no claim. */
const STOP_LINE_NOT_TOLD = "Software only (0 PL/SIL). In an emergency, use the robot's own stop: the red E-stop, or cut its power.";
const STOP_NOW_NOT_TOLD = "Use the robot's own stop now: press the red E-stop, or cut its power.";

/** The short reply a paired phone gets before its match code is typed at the robot. It says nothing
 * about HOLD, the motors, the trust level or the stop means, so its glance claims none of them. */
const phoneNotConfirmed = (r) => obj(r.phone).provisional === true && !("hold_latched" in r);
function glanceForUnconfirmedPhone() {
  return {
    schema: "robot-gate.glance/0.1", status: "amber", code: "enroll", variant: "this_phone",
    short: "Type the match code", reason: "This phone is not confirmed yet.",
    action: action("Type the match code at the robot.", "terminal", "robot-gate phone pair"),
    also: null, hold: null, moving: null, trust: { ...UNKNOWN_TRUST },
    stop_kind: null, stop_line: STOP_LINE_NOT_TOLD, stop_now: STOP_NOW_NOT_TOLD,
    worked_out: true,
  };
}

/** The gate's one step to do now: `now` (0.12.0 and later), else worked out from `next` and `blocked_by`. */
function nowId(r) {
  if (str(r.now)) return r.now;
  const gate = obj(r.gate);
  if (("gate" in r && gate.approvals_available !== true) || ["missing", "failed"].includes(gate.approvals_problem)) return "approvals";
  if (r.next === "manifest_invalid" || r.blocked_by === "manifest_signature") return "manifest_invalid";
  if (r.next === "watchdog" || r.blocked_by === "watchdog") return "watchdog";
  if (r.blocked_by === "change_hold") return "change_hold"; // `next` still says "ready" then
  const steps = Array.isArray(r.steps) ? r.steps : [];
  const notDone = (id) => steps.some((s) => obj(s).id === id && obj(s).done !== true);
  if (motorsOn(r)
    && (obj(r.live_check).valid !== true || notDone("live_check") || notDone("baseline"))) return "motors_on";
  if (r.next === "l3_not_offered") return "l3_not_offered";
  if (r.blocked_by === "l3_not_offered" && ["estop_statement", "arm"].includes(r.next)) return "l3_not_offered";
  // Blocked by something this does not know: never Green.
  if (str(r.blocked_by) && r.full_auto !== true && ["arm", "ready"].includes(r.next)) return "";
  return str(r.next) ?? "";
}

function holdFailure(r) {
  const h = obj(r.hold);
  if (h.complete !== false) return null;
  return h.watchdog_notified === false ? "watchdog" : "stop_step";
}

/** Which line wins: the first match. What cannot be read is `unknown` (Amber), never Green. */
function codeOf(r, now, failed) {
  if (r.hold_latched === true) return failed ? "hold_incomplete" : "hold_latched";
  if (r.hold_latched !== false) return "unknown";
  if (BLOCKER_CODES.has(now)) return now;
  if (obj(r.card).waiting === true) return "card_waiting";
  if (obj(r.live_check).running === true) return "checking";
  // The gate cannot see wiring. For the person both are one job: test it, then sign it.
  if (now === "estop_wire" || now === "estop_statement") return "estop_statement";
  if (STEP_CODES.has(now)) return now;
  if ((now === "arm" || now === "ready") && r.full_auto === true) return "full_auto";
  if (now === "ready" && r.mode === "armed") return "ready";
  return now === "arm" ? "arm" : "unknown";
}

/** [variant, short, reason, action] for the card that waits. */
function cardWords(r) {
  const card = str(obj(r.card).kind);
  if (card === "plan.execute" && obj(r.card).plan_kind === "intent.plan") return PLAN_CARD;
  return has(CARD_WORDS, card) ? [card, ...CARD_WORDS[card]]
    : [null, "A card needs approval", "A card is waiting for approval.", READ_CARD];
}

/** [variant, short, reason, action] for one code. */
function wordsOf(code, r, kind, failed) {
  const check = str(obj(r.live_check).status);
  if (has(MOTORS_ON_BLOCKED, code) && motorsOn(r)) {
    return ["motors_on", "Motors on, moves refused", MOTORS_ON_BLOCKED[code], LOCK_THE_MOTORS];
  }
  switch (code) {
    case "hold_incomplete":
      return [failed, "Part of HOLD failed", HOLD_FAILED[failed], `${STOP_NOW[kind]} Then read the HOLD details.`];
    case "hold_latched":
      return ["other", "Release it at the robot", "HOLD is on. The gate refuses every move.",
        `Wait for the arm to stop. Check that it is clear. Then release the HOLD ${REACH[kind] ?? "at the robot"}.`];
    case "approvals": {
      const gate = obj(r.gate);
      const problem = gate.approvals_available !== true ? "install" : gate.approvals_problem === "missing" ? "missing" : "failed";
      return [problem, "Approvals do not work", "The gate cannot check approvals, so no move can be approved.", {
        install: "Install the approvals, then restart the gate.",
        missing: "Let the gate read the cell's signing key, then restart the gate.",
        failed: "Check the audit log, then restart the gate.",
      }[problem]];
    }
    case "motors_on": {
      if (obj(r.live_check).valid === true || !has(MOTORS_ON_REASON, check)) {
        return ["baseline", "Motors on, no rest pose", "The motors are on, but no rest pose is recorded.", LOCK_THE_MOTORS];
      }
      return [check, check === "expired" ? "Motors on, check is old" : "Motors on, check not good", MOTORS_ON_REASON[check], LOCK_THE_MOTORS];
    }
    case "card_waiting":
      return cardWords(r);
    case "estop_declare":
      return kind === "unusable"
        ? ["unusable", "Set the stop means again", "The stop means in ROBOT.md cannot be used.", "Set the stop means again."]
        : [null, "Declare the stop means", "No stop device is declared yet.", "Declare the red E-stop: its name and where it is."];
    case "live_check":
      return [has(CHECK_REASON, check) ? check : null, "Run the live check",
        has(CHECK_REASON, check) ? CHECK_REASON[check] : "The live check does not count now.",
        "Put the arm at rest with servo power on. Then run the live check."];
    case "estop_statement":
      return [null, ...(STATEMENT_WORDS[kind] ?? ["Test and sign the E-stop", "The E-stop statement is not signed, or it ran out.",
        "The red E-stop must be wired to cut servo power. Press it to test that. Then sign the statement."])];
    case "evidence": {
      const { have, needed } = obj(r.evidence);
      const many = Number.isInteger(have) && have >= 0 && Number.isInteger(needed) && needed > 1;
      return [many ? "count" : null, "Record a check run",
        many ? `${have} of ${needed} check runs are recorded.` : "The check run is not recorded yet.",
        "Record one check run. The arm does not move."];
    }
    default:
      return [null, ...FIXED_WORDS[code]];
  }
}

function action(text, place, command, code) {
  const where = has(PLACE_WORDS, place) ? place : "terminal";
  return {
    text, place: where, place_words: PLACE_WORDS[where],
    screen: where !== "phone" ? null : code === "card_waiting" ? ROBOT_TAB : PHONE_SCREEN,
    command: command ?? null,
  };
}

/** The glance worked out from a reply that carries none (robot-gate 0.14.0 and before). Such a
 * reply does not say who pressed HOLD or whether a move is under way, so neither is claimed. */
export function glanceForOlderGate(ready) {
  const r = obj(ready);
  if (phoneNotConfirmed(r)) return glanceForUnconfirmedPhone();
  const kind = stopKind(r);
  const now = nowId(r);
  const failed = r.hold_latched === true ? holdFailure(r) : null;
  const code = codeOf(r, now, failed);
  const [variant, short, reason, text] = wordsOf(code, r, kind, failed);
  const item = (Array.isArray(r.checklist) ? r.checklist : []).map(obj).find((s) => s.id === now);
  const [place, command] = variant === "motors_on" ? ["phone", null] : has(FIXED_PLACE, code)
    ? [FIXED_PLACE[code], code === "unknown" ? "robot-gate go-live" : null]
    : item ? [str(item.place) ?? "terminal", str(item.command)] : DEFAULT_STEP[code] ?? ["terminal", null];
  return {
    schema: "robot-gate.glance/0.1",
    status: HOLD_CODES.has(code) ? "hold" : GREEN_CODES.has(code) ? "green" : "amber",
    code, variant, short, reason,
    action: action(text, place, command, code),
    // One more thing that waits while the line is about something else: today only a card.
    also: code === "card_waiting" || HOLD_CODES.has(code) || obj(r.card).waiting !== true ? null : cardWords(r)[2],
    hold: r.hold_latched === true ? { by: "other", name: null, given: null, at: null, failed, words: reason } : null,
    moving: null,
    trust: trustView(r),
    stop_kind: kind,
    stop_line: `Software only (0 PL/SIL). ${STOP_LINES[kind]}`,
    stop_now: STOP_NOW[kind],
    worked_out: true,
  };
}

/** The glance for one `GET /v1/ready` reply: the gate's own, else worked out here. The gate's own
 * is used only when it agrees with the reply: Green or Amber only next to "no HOLD". */
export function glanceOf(ready) {
  const r = obj(ready);
  const g = obj(r.glance);
  const readable = typeof g.schema === "string" && g.schema.startsWith(GLANCE_SCHEMA_PREFIX)
    && has(GLANCE_MARKS, g.status) && str(g.code) && str(g.short) && str(g.reason) && str(obj(g.action).text)
    && str(obj(g.trust).line) && str(g.stop_line) && str(g.stop_now);
  if (!readable) return glanceForOlderGate(r);
  if (phoneNotConfirmed(r)) return g.status === "amber" ? { ...g, worked_out: false } : glanceForOlderGate(r);
  if (g.status === "hold" ? r.hold_latched === false : r.hold_latched !== false) return glanceForOlderGate(r);
  return { ...g, worked_out: false };
}

/** The same shape for what only this side can know: the gate gave no answer, or none can be read.
 * It claims nothing about the trust level, the motors or a HOLD. */
export function glanceNoAnswer({ since = null, command = "robot-gate status" } = {}) {
  return {
    schema: "robot-gate.glance/0.1", status: "amber", code: "no_answer", variant: since ? "since" : null,
    short: "No answer from the gate",
    reason: since ? `No answer from the gate since ${since}.` : "The gate does not answer.",
    action: action("Check that the gate is running.", "terminal", command),
    also: null, hold: null, moving: null, trust: { ...UNKNOWN_TRUST }, stop_kind: "undeclared",
    stop_line: STOP_LINE_NOT_TOLD, stop_now: STOP_NOW_NOT_TOLD,
    worked_out: true,
  };
}

/** "Next, on the Pi: Pair a phone, then scan the code with it." */
export function glanceNextLine(g) {
  const a = obj(obj(g).action);
  const place = str(a.place_words) ?? PLACE_WORDS.terminal;
  return `Next, ${place[0].toLowerCase()}${place.slice(1)}${a.screen ? ` (${a.screen})` : ""}: ${a.text}`;
}

/** The glance as plain lines, the same ones `robot-gate status` prints first. */
export function glanceLines(g, { name = null } = {}) {
  const lines = [`${GLANCE_MARKS[g.status] ?? GLANCE_MARKS.amber}  ${name ? `${name}: ` : ""}${g.reason}`, `  ${glanceNextLine(g)}`];
  if (str(obj(g.action).command)) lines.push(`    ${g.action.command}`);
  if (str(obj(g.moving).words) && g.code !== "moving") lines.push(`  ${g.moving.words}. Stay clear of the arm.`);
  if (str(g.also)) lines.push(`  Also: ${g.also}`);
  lines.push(`  ${obj(g.trust).line}`, `  ${g.stop_line}`);
  return lines;
}
