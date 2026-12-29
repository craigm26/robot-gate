// A gate with its own Linux account (robot-gate/systemd/gate-own-account.sh) keeps the cell's
// private folder to itself. The Workbench then cannot read or write `.robot-gate`: HOLD must still
// reach the gate, and no tool may answer with a file error.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { Workbench, putGateMadeCell, recorded, serving, startGate } from "./gate-mock.mjs";

const canLock = process.getuid?.() !== 0;

async function withLockedCell(extra, body) {
  const gate = await startGate();
  const w = await Workbench.start({ port: gate.port });
  const priv = path.join(w.ws, ".robot-gate");
  const keys = path.join(priv, "keys");
  const files = () => fs.readdirSync(priv).filter((name) => name !== "keys");
  try {
    putGateMadeCell(w.ws);
    gate.on = serving(w.ws, recorded("ready_l1_armed"), extra(gate));
    // What setup leaves: the folder and its public key can be passed through, nothing else.
    for (const name of files()) fs.chmodSync(path.join(priv, name), 0o000);
    fs.chmodSync(keys, 0o111);
    fs.chmodSync(priv, 0o111);
    await body(w, gate);
  } finally {
    if (fs.existsSync(priv)) {
      fs.chmodSync(priv, 0o700);
      fs.chmodSync(keys, 0o700);
      for (const name of files()) fs.chmodSync(path.join(priv, name), 0o700);
    }
    w.stop();
    await gate.stop();
  }
}

test("HOLD reaches a gate whose private folder cannot be read", { skip: !canLock }, async () => {
  const extra = (gate) => ({
    "POST /v1/hold": () => { gate.on["GET /v1/ready"] = recorded("ready_hold"); return recorded("hold"); },
  });
  await withLockedCell(extra, async (w, gate) => {
    const r = await w.call("software_hold", { reason: "person said stop" });
    assert.ok(gate.seen.some((s) => s.key === "POST /v1/hold"), "the gate was asked to HOLD");
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.holdAction.state, "on");
    assert.doesNotMatch(r.text, /EACCES|permission denied/);
  });
});

test("status and a move preview work without the private folder", { skip: !canLock }, async () => {
  await withLockedCell(() => ({}), async (w) => {
    for (const [name, args] of [["get_cell_status", {}], ["propose_motion", { pose: "home" }]]) {
      const r = await w.call(name, args);
      assert.doesNotMatch(r.text, /EACCES|permission denied/, name);
      assert.doesNotMatch(r.text, /ERR_INVALID_SIGNATURE|TAMPER/, `${name}: the public key is still readable`);
    }
  });
});
