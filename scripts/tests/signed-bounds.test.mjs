// The Signed Bounds of a cell: read from its own files, shown before they are signed, and never
// replaced by accident.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { loadCellState, plannedBounds, scaffoldCell } from "../cell-scaffolder.mjs";
import { Workbench, putGateMadeCell, recorded, withArmedCell } from "./gate-mock.mjs";

const read = (ws, rel) => fs.readFileSync(path.join(ws, rel), "utf8");
const FILES = ["ROBOT.md", "gate.yaml"];
const TO_REPLACE = { preset: "so-arm101", cellName: "new-cell", writeNow: true };

async function withPractice(body) {
  const w = await Workbench.start({ port: 9 });
  try { await body(w); } finally { w.stop(); }
}

test("over a signed cell: refused, then replaced only when a person said so, with the old files kept", async () => {
  await withArmedCell(async (w, gate) => {
    const old = Object.fromEntries(FILES.map((f) => [f, read(w.ws, f)]));
    const same = () => FILES.forEach((f) => assert.equal(read(w.ws, f), old[f], `${f} was changed`));

    for (const tool of ["scaffold_robot_cell", "app_scaffold_cell"]) {
      const on = await w.call(tool, { ...TO_REPLACE, replaceExisting: true });
      assert.equal(on.isError, true, "never while the motors are on");
      assert.equal(on.sc.code, "MOTORS_ON");
      same();
    }

    gate.on["GET /v1/ready"] = recorded("ready_disarmed_l1");
    const asked = await w.call("scaffold_robot_cell", TO_REPLACE);
    assert.equal(asked.isError, true);
    assert.equal(asked.sc.code, "CELL_EXISTS");
    assert.match(asked.text, /Signed now: x -0\.2 to 0\.34, .* at most 0\.35 m\/s and 25 N\. The new one would sign: .* at most 0\.15 m\/s and 15 N\./);
    same();

    const done = await w.call("scaffold_robot_cell", { ...TO_REPLACE, replaceExisting: true });
    assert.equal(done.isError, false, done.text);
    const kept = path.join(w.ws, done.sc.scaffoldResult.replacedDir);
    FILES.forEach((f) => assert.equal(fs.readFileSync(path.join(kept, f), "utf8"), old[f]));
    assert.equal(JSON.parse(read(w.ws, ".robot-gate/trust_ladder.json")).authority, "robot-gate", "the gate's own ladder stays the gate's");
  });
});

test("over a real cell whose gate does not answer: refused, also with replaceExisting", async () => {
  await withArmedCell(async (w, gate) => {
    await w.call("get_cell_status");
    await gate.stop();
    gate.stop = async () => {};
    const r = await w.call("app_scaffold_cell", { ...TO_REPLACE, replaceExisting: true });
    assert.equal(r.sc.code, "GATE_NO_ANSWER");
    assert.equal(r.isError, true);
  });
});

test("the setup card shows exactly the limits that get signed, and which files are signed", async () => {
  await withPractice(async (w) => {
    const choice = { preset: "so-arm101", mountHeightMm: 180, addChassisKeepOut: true };
    const card = await w.call("scaffold_robot_cell", choice);
    const shown = card.sc.scaffoldPreview.limitsToSign;
    assert.deepEqual(shown.limits, { maxVelocityMps: 0.15, maxForceN: 15 });
    const listed = card.sc.presets.find((p) => p.id === "so-arm101");
    assert.deepEqual([listed.v_max, listed.f_max], [0.15, 15]);
    assert.equal(card.sc.presets.length, 28, "nothing is taken out of the list");
    assert.equal(card.sc.presets.findIndex((p) => p.more) > card.sc.presets.findLastIndex((p) => !p.more), true);

    const done = await w.call("scaffold_robot_cell", { ...choice, writeNow: true });
    assert.equal(done.isError, false, done.text);
    assert.deepEqual(done.sc.scaffoldResult.signedLimits, shown);
    assert.match(read(w.ws, "ROBOT.md"), /max_tcp_velocity_mps: 0\.15\nmax_contact_force_n: 15\n/);
    assert.deepEqual(done.sc.envelope, { workspace: shown.workspace, keepOuts: shown.keepOuts });
    const { signedFiles, files } = done.sc.scaffoldResult;
    for (const f of ["ROBOT.md", "envelope.json"]) assert.ok(signedFiles.includes(f), f);
    for (const f of ["gate.yaml", "hardware_safety_boundary.json", "gateway/bearers.yaml", "gateway/start-gateway.sh"]) {
      assert.ok(files.includes(f) && !signedFiles.includes(f), f);
    }
  });
});

test("limits are read in both list styles; what cannot be read is refused, not guessed", () => {
  const ws = fs.mkdtempSync(path.join(os.tmpdir(), "rg-bounds-"));
  try {
    putGateMadeCell(ws);
    const load = () => loadCellState(ws, path.join(ws, "none"));
    const signed = load();
    assert.equal(signed.preset, "so-arm101");
    assert.equal(signed.boundsProblem, null);
    assert.deepEqual(signed.envelope.keepOuts.map((k) => k.id), ["table_surface_keepout"]);
    assert.deepEqual(signed.limits, { maxVelocityMps: 0.35, maxForceN: 25 });

    const md = read(ws, "ROBOT.md");
    fs.writeFileSync(path.join(ws, "ROBOT.md"), md.replace("workspace_box_m:", "workspace_box:").replace(/max_contact_force_n: \S+/, "max_contact_force_n: lots"));
    const bad = load();
    assert.match(bad.boundsProblem, /cannot be read: the workspace box, the force limit\./);
    assert.deepEqual(bad.limits, { maxVelocityMps: 0.35, maxForceN: 0 });

    // The older ROBOT.md shape gives its box in millimetres.
    fs.writeFileSync(path.join(ws, "ROBOT.md"), [
      "---", "metadata:", "  robot_name: old-one", "  model: so-arm101", "physics:", "  workspace:", "    from_pose: ready", "    bounds_mm:",
      "      x:", "        - -200", "        - 340", "      y: [-340, 340]", "      z:", "        - -300", "        - 250", "    note: One line: with a colon.",
      "max_tcp_velocity_mps: 0.2 # slow", "max_contact_force_n: 12", "---", "", "# Notes", "x: [9, 9]", "",
    ].join("\n"));
    const old = load();
    assert.deepEqual(old.envelope.workspace, { min_m: [-0.2, -0.34, -0.3], max_m: [0.34, 0.34, 0.25] });
    assert.deepEqual(old.limits, { maxVelocityMps: 0.2, maxForceN: 12 });
  } finally {
    fs.rmSync(ws, { recursive: true, force: true });
  }
});

test("a move on a cell with unreadable limits is DENY, with the reason", async () => {
  await withArmedCell(async (w) => {
    const file = path.join(w.ws, "ROBOT.md");
    fs.writeFileSync(file, read(w.ws, "ROBOT.md").replace("workspace_box_m:", "workspace_box:"));
    const r = await w.call("propose_motion", { target_m: [0.3, 0, 0.2] });
    assert.equal(r.sc.verdict, "DENY", r.text);
    assert.match(r.text, /cannot be read: the workspace box/);
  });
});

test("a save of bounds: only on top of the signed ones, never losing an entry, in the server's words", async () => {
  await withPractice(async (w) => {
    scaffoldCell({ workspaceDir: w.ws, preset: "so-arm101", cellName: "bench" });
    const { workspace, keepOuts } = plannedBounds({ preset: "so-arm101" });
    const st = await w.call("get_cell_status");
    const before = read(w.ws, "ROBOT.md");
    const stale = await w.call("app_update_bounds", { workspace, keepOuts, baseSha256: "0".repeat(64) });
    assert.equal(stale.isError, true);
    assert.equal(stale.sc.code, "BOUNDS_BASE_NOT_SIGNED");
    assert.equal(read(w.ws, "ROBOT.md"), before);

    const wide = await w.call("app_update_bounds", { workspace, keepOuts: keepOuts.slice(0, 1), baseSha256: st.sc.charter.sha256 });
    assert.equal(wide.isError, false, wide.text);
    assert.match(wide.text, /^WIDER limits: Keep-out 'operator_front' removed\. Signed now\./);
    const next = await w.call("app_update_bounds", { workspace, keepOuts, baseSha256: wide.sc.charter.sha256 });
    assert.match(next.text, /^Tighter limits: Keep-out 'operator_front' added\./);
  });
  // The gate's own ROBOT.md names more than the Workbench can write back.
  await withArmedCell(async (w) => {
    const before = read(w.ws, "ROBOT.md");
    const r = await w.call("app_update_bounds", { workspace: { min_m: [-0.1, -0.1, 0], max_m: [0.3, 0.1, 0.2] }, keepOuts: [] });
    assert.equal(r.isError, true);
    assert.match(r.text, /^Nothing was saved\. This ROBOT\.md holds entries that a save from here would delete/);
    assert.equal(read(w.ws, "ROBOT.md"), before);
  });
});
