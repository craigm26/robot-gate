// Locked, dropped, opened, turned on: the Workbench says it only when the gate's reply says it.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { DENY_RECOVERY_CATALOG } from "../geometry-kernel.mjs";
import { cardOut, readyVector, recorded, withArmedCell } from "./gate-mock.mjs";

const auditEvents = (ws) => {
  const file = path.join(ws, ".robot-gate", "audit_log.jsonl");
  return fs.existsSync(file) ? fs.readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [];
};

test("disarm: locked when the gate says so, NOT CONFIRMED when it does not", async () => {
  await withArmedCell(async (w, gate) => {
    gate.on["POST /v1/disarm"] = { status: 500, body: { detail: "bus error" } };
    const failed = await w.call("app_arm_hardware", { armed: false });
    assert.equal(failed.isError, true);
    assert.match(failed.text, /^NOT CONFIRMED\. The motors may still be on\. Press HOLD\. In an emergency: press the red E-stop now\./);
    assert.deepEqual([failed.sc.ok, failed.sc.confirmed, failed.sc.armed, failed.sc.state.armed], [false, false, true, true]);

    gate.on["POST /v1/disarm"] = () => { gate.on["GET /v1/ready"] = recorded("ready_disarmed_l1"); return recorded("disarm"); };
    const locked = await w.call("app_arm_hardware", { armed: false });
    assert.equal(locked.isError, false, locked.text);
    assert.match(locked.text, /^The gate says the motors are locked\./);
    assert.equal(locked.sc.armed, false);
    assert.equal(locked.sc.state.armed, false);
    assert.doesNotMatch(locked.text, /motors (are )?off|\bsim\b/i);
  });
});

test("disarm with no answer from the gate is not a simulation", async () => {
  await withArmedCell(async (w, gate) => {
    await w.call("get_cell_status");
    await gate.stop();
    gate.stop = async () => {};
    const r = await w.call("app_arm_hardware", { armed: false });
    assert.equal(r.isError, true);
    assert.match(r.text, /^NOT CONFIRMED\. The motors may still be on\./);
    assert.match(r.text, /When last read: L1 · ATOMIC ASSIST, motors on\./);
    assert.equal(r.sc.state.mode, "no_answer");
    const up = await w.call("app_arm_hardware", { armed: true, estopVerified: true });
    assert.equal(up.isError, true);
    assert.match(up.text, /^No answer from the gate\. The motors were not turned on\./);
  });
});

test("the stop means of the cell is the one that is named", async () => {
  await withArmedCell(async (w, gate) => {
    const ready = readyVector("estop_statement_power_switch");
    ready.body.mode = "armed";
    ready.body.glance.trust = { ...ready.body.glance.trust, motors: "on" };
    gate.on["GET /v1/ready"] = ready;
    const r = await w.call("app_arm_hardware", { armed: false });
    assert.match(r.text, /In an emergency: switch off the robot's power now\./);
    assert.doesNotMatch(r.text, /E-stop/);
  });
});

test("drop to L0: the level the gate answers, and NOT CONFIRMED when it does not answer", async () => {
  await withArmedCell(async (w, gate) => {
    const ladder = path.join(w.ws, ".robot-gate", "trust_ladder.json");
    const onDisk = JSON.parse(fs.readFileSync(ladder, "utf8"));
    onDisk.robots.so_arm101.level = 1;
    fs.writeFileSync(ladder, JSON.stringify({ ...onDisk, level: "L1_ATOMIC", levelNumber: 1 }));
    gate.on["POST /v1/trust/demote"] = { status: 500, body: { detail: "no" } };
    const failed = await w.call("app_set_trust_tier", { level: "L0_OBSERVE" });
    assert.equal(failed.isError, true);
    assert.match(failed.text, /^NOT CONFIRMED\. The gate did not say that the trust level dropped\./);
    assert.equal(failed.sc.trustChange.ok, false);
    assert.equal(failed.sc.trust.level, "L1_ATOMIC");
    // The gate takes a lower level from its own file, so the drop waits there, in the gate's format.
    const waiting = JSON.parse(fs.readFileSync(ladder, "utf8"));
    assert.deepEqual([waiting.authority, waiting.robots.so_arm101.level], ["robot-gate", 0]);

    gate.on["POST /v1/trust/demote"] = () => { gate.on["GET /v1/ready"] = recorded("ready_l0"); return recorded("demote"); };
    const ok = await w.call("app_set_trust_tier", { level: "L0_OBSERVE" });
    assert.equal(ok.isError, false, ok.text);
    assert.match(ok.text, /^Trust Tier: L1_ATOMIC -> L0_OBSERVE/);
    assert.equal(ok.sc.trust.level, "L0_OBSERVE");
    assert.equal(ok.sc.trustChange.confirmed, true);
  });
});

test("a promotion the gate refuses: the level stays, and the gate's next step is given", async () => {
  await withArmedCell(async (w, gate) => {
    gate.on["GET /v1/ready"] = recorded("ready_l0");
    gate.on["POST /v1/trust/promote"] = recorded("promote_refused");
    const r = await w.call("app_set_trust_tier", { level: "L1_ATOMIC", workspaceClear: true, estopVerified: true });
    assert.equal(r.isError, true);
    assert.match(r.text, /^The trust level stays at L0_OBSERVE\. The gate needs a person's OK on the phone for this\. Next, /);
    assert.equal(r.sc.trust.level, "L0_OBSERVE");
    assert.doesNotMatch(r.text, /POST \/v1/);
  });
});

test("gripper: a card first, and no ALLOW in the log for a command the gate refused", async () => {
  await withArmedCell(async (w, gate) => {
    gate.on["GET /v1/gripper/status"] = { status: 200, body: { last_command: null } };
    cardOut(gate, "dry_run_gripper_kind");
    const asked = await w.call("app_command_gripper", { action: "open", liveHardware: true });
    assert.equal(asked.sc.approval.state, "waiting", asked.text);
    assert.equal(asked.sc.moved, false);
    assert.equal(gate.sent("POST /v1/plan/dry-run")[0].body.kind, "gripper.command");
    assert.equal(gate.sent("POST /v1/gripper/command").length, 0);
    assert.equal(auditEvents(w.ws).some((e) => e.event === "GRIPPER_COMMAND"), false);
  });
  // An older gate has no cards. It refuses in a 200 reply, and that is a refusal.
  await withArmedCell(async (w, gate) => {
    const old = recorded("ready_l1_armed");
    for (const k of ["tier", "glance"]) delete old.body[k];
    gate.on["GET /v1/ready"] = old;
    gate.on["POST /v1/gripper/command"] = recorded("gripper_no_approval");
    fs.writeFileSync(path.join(w.ws, ".robot-gate", "trust_ladder.json"), JSON.stringify({ level: "L1_ATOMIC" }));
    const r = await w.call("app_command_gripper", { action: "open", liveHardware: true, estopVerified: true });
    assert.equal(gate.sent("POST /v1/gripper/command").length, 1, r.text);
    assert.equal(r.isError, true);
    assert.match(r.text, /^The gate refused this: .*The gripper did not move\./);
    assert.equal(r.sc.liveDispatched, false);
    assert.equal(auditEvents(w.ws).some((e) => e.event === "GRIPPER_COMMAND"), false);
  });
});

test("a named pose waits for the phone, like any move", async () => {
  await withArmedCell(async (w, gate) => {
    cardOut(gate);
    const r = await w.call("app_bob_move_pose", { pose: "ready", liveHardware: true, speedPct: 20 });
    assert.equal(r.sc.approval.state, "waiting", r.text);
    assert.equal(r.sc.moved, false);
    assert.equal(gate.sent("POST /v1/bob/move").length, 0);
    const sim = await w.call("app_bob_move_pose", { pose: "ready", liveHardware: false });
    assert.match(sim.text, /^SIMULATION ONLY\. Nothing moved\./);
    assert.equal(sim.sc.simulated, true);
    assert.equal(sim.sc.moved, false);
  });
});

test("nothing says that a person confirmed the stop when nobody was asked", async () => {
  await withArmedCell(async (w, gate) => {
    const p = await w.call("propose_motion", { pose: "home" });
    const dry = await w.call("app_execute_motion", { planHash: p.sc.planHash, dry_run: true, humanConfirmed: true, estopVerified: true });
    assert.match(dry.text, /^SIMULATION ONLY\. Nothing moved\./);
    assert.notEqual(dry.sc.estop.hardwareStatus, "VERIFIED_OPERATOR");
    assert.equal(dry.sc.simulated, true);
    assert.equal(dry.sc.executed, false);
    for (const r of gate.seen.filter((x) => x.body)) assert.equal(/"confirm_hardware_estop":true/.test(JSON.stringify(r.body)), false, r.key);
  });
});

test("status text is the glance and what to do, with no counts of its own", async () => {
  await withArmedCell(async (w) => {
    const r = await w.call("get_cell_status");
    assert.match(r.text, /^\[!\] AMBER {2}so_arm101: /);
    assert.match(r.text, /\n {2}Next, /);
    assert.match(r.text, /L1 · ATOMIC ASSIST: motors on/);
    assert.doesNotMatch(r.text, /HOLD clear|SPOC|\d+% speed|Sim\b|safe\b/i);
    assert.equal(r.sc.glance.worked_out, false);
  });
});

test("no picture: the camera is named when the gate answers, the gate when it does not", async () => {
  await withArmedCell(async (w, gate) => {
    const svg = (r) => Buffer.from(r.sc.dataUri.split(",")[1], "base64").toString("utf8");
    const camera = await w.call("app_get_camera_frame", { source: "wrist" });
    assert.match(svg(camera), /No camera picture\. The gate is running\. Check the camera cable\./);
    await gate.stop();
    gate.stop = async () => {};
    const gone = await w.call("app_get_camera_frame", { source: "wrist" });
    assert.match(svg(gone), /No answer from the gate\. Check that the gate is running\./);
    for (const r of [camera, gone]) assert.doesNotMatch(r.text + svg(r), /SSH|OFFLINE FALLBACK|robot-gate serve/);
  });
});

test("a refusal says what a real gate accepts: the phone, not a button here", () => {
  for (const r of Object.values(DENY_RECOVERY_CATALOG)) {
    const words = [r.title, r.plainEnglish, r.primaryAction.label, r.chatPrompt, r.safetyNote].join(" ");
    assert.doesNotMatch(words, /\bsafe(ly)?\b|Promote|arm LIVE|E-stop within reach/i, r.code);
  }
  for (const code of ["L0_OBSERVE_SHADOW_DENY", "HARD_RECEIPT_LATCH_DISARMED"]) assert.match(DENY_RECOVERY_CATALOG[code].plainEnglish, /from the phone/);
});
