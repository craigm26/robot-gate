// What a new session is told about a cell: only what was checked, and a saved HOLD first.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { ROOT, putGateMadeCell } from "./gate-mock.mjs";

test("the signature is checked, and a saved HOLD comes first", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rg-session-"));
  const ws = path.join(root, "cell");
  fs.mkdirSync(ws);
  putGateMadeCell(ws);
  const hook = () => {
    const r = spawnSync(process.execPath, [path.join(ROOT, "scripts/session-preflight.mjs")], {
      input: JSON.stringify({ workspacePaths: [ws] }), encoding: "utf8", timeout: 10000,
      env: { PATH: process.env.PATH, HOME: root, TMPDIR: root, TZ: "America/Los_Angeles" },
    });
    return JSON.parse(r.stdout).injectSteps[0].systemMessage.systemMessage;
  };
  try {
    assert.match(hook(), /ROBOT\.md \(signed\)/);
    assert.doesNotMatch(hook(), /HOLD is saved/);

    const md = path.join(ws, "ROBOT.md");
    fs.writeFileSync(md, fs.readFileSync(md, "utf8").replace("max_tcp_velocity_mps: 0.35", "max_tcp_velocity_mps: 0.95"));
    assert.match(hook(), /ROBOT\.md \(SIGNATURE DOES NOT CHECK OUT/);

    fs.rmSync(path.join(ws, ".robot-gate", "keys"), { recursive: true });
    assert.match(hook(), /has a signature, not checked/);

    // The file a gate wrote when a person pressed HOLD.
    fs.writeFileSync(path.join(ws, ".robot-gate", "hold.json"), JSON.stringify({ at: "2026-12-22T05:41:12Z", latched: true, note: "Software HOLD (0 PL/SIL).", reason: "person said stop" }));
    assert.match(hook().split("\n")[1], /^A HOLD is saved \(Dec 21 at 9:41 pm\) in .*\. Only a person at the robot releases it\.$/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
