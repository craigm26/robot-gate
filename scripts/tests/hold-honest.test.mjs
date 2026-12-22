// HOLD is on only when the gate says so (GLANCE.md 4 and 6). Every gate reply here is recorded,
// except the plain refusal and the gate that never answers.

import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { test } from "node:test";

import { Workbench, readyVector, recorded, serving, startGate } from "./gate-mock.mjs";

async function freePort() {
  const s = net.createServer();
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

/** A gate that serves the Workbench's folder, and the Workbench, both stopped after `body`. */
async function withCell(ready, extra, body) {
  const gate = await startGate();
  const w = await Workbench.start({ port: gate.port });
  gate.on = serving(w.ws, ready, typeof extra === "function" ? extra(gate) : extra);
  try {
    await body(w, gate);
  } finally {
    w.stop();
    await gate.stop();
  }
}
const confirms = (gate, reply = "hold", then = "ready_hold") => ({
  "POST /v1/hold": () => { gate.on["GET /v1/ready"] = recorded(then); return recorded(reply); },
});

test("HOLD confirmed: the gate is asked first, and its answer is what the reply says", async () => {
  await withCell(recorded("ready_l1_armed"), confirms, async (w, gate) => {
    const r = await w.call("software_hold", { reason: "person said stop" });
    assert.equal(gate.seen[0].key, "POST /v1/hold", "nothing is asked before the HOLD is sent");
    assert.equal(r.isError, false, r.text);
    assert.match(r.text, /^\[X\] ON HOLD {2}/);
    assert.equal(r.sc.holdAction.state, "on");
    assert.equal(r.sc.holdAction.ok, true);
    assert.equal(r.sc.holdAction.do_now, null);
    assert.equal(r.sc.glance.status, "hold");
    assert.equal(r.sc.glance.worked_out, false);
    assert.equal(r.sc.glanceCell.kind, "real");
    assert.ok(r.sc.glanceCell.read_at);
    assert.equal(r.sc.estop.softwareHold, true);
    assert.equal(r.sc.armed, false);
  });
});

test("HOLD on but one of its stop steps failed: on, not ok, and the stop means is named", async () => {
  const extra = (gate) => ({
    "POST /v1/hold": () => { gate.on["GET /v1/ready"] = readyVector("hold_watchdog_not_told"); return recorded("hold_incomplete"); },
  });
  await withCell(recorded("ready_l1_armed"), extra, async (w) => {
    const r = await w.call("software_hold");
    assert.equal(r.isError, false);
    assert.equal(r.sc.holdAction.state, "incomplete");
    assert.equal(r.sc.holdAction.ok, false);
    assert.equal(r.sc.holdAction.do_now, "Press the red E-stop now.");
    assert.match(r.text, /^Tell the person now: Press the red E-stop now\./);
  });
});

for (const [what, reply] of [
  ["refused (503)", { status: 503, body: { detail: "The gate is stopping." } }],
  ["not on (200 with hold_latched false)", (() => { const h = recorded("hold"); h.body.hold_latched = false; return h; })()],
]) {
  test(`HOLD ${what}: HOLD FAILED, never "latched"`, async () => {
    await withCell(recorded("ready_l1_armed"), { "POST /v1/hold": reply }, async (w) => {
      const r = await w.call("software_hold");
      assert.equal(r.isError, true);
      assert.match(r.text, /^HOLD FAILED\. Tell the person now: Press the red E-stop now\./);
      assert.match(r.text, /The robot may still move\./);
      assert.match(r.text, /Then press HOLD again\./);
      assert.doesNotMatch(r.text, /latched|HOLD is on/i);
      assert.deepEqual(
        [r.sc.holdAction.state, r.sc.holdAction.ok, r.sc.holdAction.words, r.sc.holdAction.do_now],
        ["failed", false, "HOLD was sent, but the gate did not confirm it. The robot may still move.", "Press the red E-stop now."],
      );
      assert.equal(r.sc.glance.status, "hold_failed");
      assert.equal(r.sc.estop.softwareHold, false);

      // It stays HOLD FAILED while the gate shows none, and nothing starts from here meanwhile.
      const st = await w.call("get_cell_status");
      assert.equal(st.sc.glance.code, "hold_failed");
      assert.match(st.text, /^\[!!\] HOLD FAILED/);
      const promote = await w.call("app_set_trust_tier", { level: "L2_SUPERVISED", workspaceClear: true, estopVerified: true });
      assert.equal(promote.isError, true);
    });
  });
}

test("HOLD failed on a cell with no red E-stop: the declared stop means is named", async () => {
  await withCell(readyVector("estop_statement_power_switch"), { "POST /v1/hold": { status: 503, body: { detail: "no" } } }, async (w) => {
    const r = await w.call("software_hold");
    assert.equal(r.sc.holdAction.do_now, "Switch off the robot's power now.");
    assert.doesNotMatch(r.text, /E-stop/);
  });
});

test("a HOLD that never answers is HOLD FAILED within 5 seconds, and one read can still show it", async () => {
  await withCell(recorded("ready_l1_armed"), { "POST /v1/hold": "hang" }, async (w, gate) => {
    let t = Date.now();
    const failed = await w.call("software_hold");
    assert.ok(Date.now() - t < 5000, `${Date.now() - t} ms`);
    assert.equal(failed.sc.holdAction.state, "failed");

    // The answer is lost, the HOLD is not: the read right after shows it.
    gate.on["GET /v1/ready"] = recorded("ready_hold");
    const on = await w.call("software_hold");
    assert.equal(on.sc.holdAction.state, "on");
    assert.equal(on.isError, false);
  });
});

test("a gate that is gone: HOLD FAILED on a real cell, a practice HOLD where no gate ever was", async () => {
  await withCell(recorded("ready_l1_armed"), {}, async (w, gate) => {
    await w.call("get_cell_status");
    await gate.stop();
    const r = await w.call("software_hold");
    assert.equal(r.isError, true);
    assert.equal(r.sc.holdAction.state, "failed");
    assert.equal(r.sc.mode, "no_answer");
    gate.stop = async () => {};
  });

  const w = await Workbench.start({ port: await freePort() });
  try {
    const r = await w.call("software_hold");
    assert.equal(r.isError, false);
    assert.equal(r.sc.holdAction.state, "practice");
    assert.equal(r.sc.holdAction.ok, true);
    assert.equal(r.sc.glanceCell.kind, "practice");
    assert.match(r.text, /no robot was stopped/);
    assert.equal(r.sc.glance.code, "practice_hold");

    // A folder with a gate's records is a real cell, also when this server never saw its gate.
    const real = path.join(w.root, "real");
    fs.mkdirSync(path.join(real, ".robot-gate"), { recursive: true });
    fs.writeFileSync(path.join(real, ".robot-gate", "serve.lock"), "");
    const f = await w.call("software_hold", { workspaceDir: real });
    assert.equal(f.isError, true);
    assert.equal(f.sc.holdAction.state, "failed");
  } finally {
    w.stop();
  }
});

test("a practice folder is open while the gate serves another cell: the robot gets the HOLD", async () => {
  await withCell(recorded("ready_l1_armed"), confirms, async (w, gate) => {
    const other = path.join(w.root, "bench-robot");
    fs.mkdirSync(other);
    gate.on["GET /v1/health"].body.workspace = other;
    const r = await w.call("software_hold");
    assert.equal(gate.sent("POST /v1/hold").length, 1);
    assert.equal(r.sc.holdAction.state, "on");
    assert.equal(r.sc.holdAction.heldCell.workspaceDir, other);
    assert.match(r.text, /bench-robot/);
    assert.equal(r.sc.glance.status, "hold");
    assert.equal(r.sc.glanceCell.kind, "real");
  });
});

test("HOLD does not wait behind a slow call", async () => {
  await withCell(recorded("ready_l1_armed"), confirms, async (w, gate) => {
    gate.on["GET /v1/servos/read"] = "hang";
    const slow = w.call("get_cell_status");
    await new Promise((r) => setTimeout(r, 400));
    const t = Date.now();
    const r = await w.call("software_hold");
    assert.equal(r.sc.holdAction.state, "on");
    assert.ok(Date.now() - t < 1500, `${Date.now() - t} ms`);
    await slow;
  });
});

test("group HOLD: a scope that matches no robot is HOLD FAILED, and this computer's cell is held too", async () => {
  await withCell(recorded("ready_l1_armed"), confirms, async (w, gate) => {
    const r = await w.call("software_hold", { scopeUri: "scope://plant/line-9" });
    assert.equal(r.isError, true);
    assert.match(r.text, /^HOLD FAILED\. This scope matched no robot, so nothing was held\./);
    assert.match(r.text, /The cell on this computer was held too: HOLD is on/);
    assert.equal(r.sc.holdAction.state, "failed");
    assert.equal(r.sc.holdAction.thisComputer.state, "on");
    assert.ok(gate.sent("POST /v1/hold").length >= 1);
  });
});

test("HOLD set at the robot shows here, and its release at the robot shows here too", async () => {
  await withCell(recorded("ready_hold"), confirms, async (w, gate) => {
    const elsewhere = await w.call("get_cell_status");
    assert.equal(elsewhere.sc.estop.softwareHold, true);
    assert.match(elsewhere.text, /^\[X\] ON HOLD/);
    assert.doesNotMatch(elsewhere.text, /HOLD clear/);

    await w.call("software_hold");
    gate.on["GET /v1/ready"] = recorded("ready_l0");
    // An old release says nothing about this HOLD.
    gate.on["GET /v1/audit/receipts"] = { status: 200, body: { receipts: [{ ts: "2026-01-01T00:00:00Z", event: "harness.estop_clear", decision: "ALLOW" }] } };
    const stale = await w.call("get_cell_status");
    assert.equal(stale.sc.glance.code, "hold_failed");
    assert.equal(gate.sent("POST /v1/hold").length, 1, "a status read never sends a HOLD");

    const ts = new Date(Date.now() + 5000).toISOString().replace(/\.\d{3}Z$/, "Z");
    gate.on["GET /v1/audit/receipts"] = { status: 200, body: { receipts: [{ ts, event: "harness.estop_clear", decision: "ALLOW" }] } };
    const released = await w.call("get_cell_status");
    assert.equal(released.sc.estop.softwareHold, false);
    assert.notEqual(released.sc.glance.status, "hold");
    assert.notEqual(released.sc.glance.status, "hold_failed");
  });
});
