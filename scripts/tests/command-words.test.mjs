// The commands and skills tell an AI what to do. They must not send a person to a button that a real
// gate refuses, start a gate without its cell, or tick a person's box.

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";

import { ROOT } from "./gate-mock.mjs";

const files = [
  ...fs.readdirSync(path.join(ROOT, "commands")).map((f) => `commands/${f}`),
  ...fs.readdirSync(path.join(ROOT, "skills")).map((d) => `skills/${d}/SKILL.md`),
];
const read = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");

test("no command or skill asks for something a real gate refuses", () => {
  for (const f of files) {
    const text = read(f);
    assert.doesNotMatch(text, /humanConfirmed: true|estopVerified: true/, f);
    assert.doesNotMatch(text, /promote to `L1_ATOMIC`/, f);
    assert.doesNotMatch(text, /robot-gate serve -(?!-dir)/, f);
    assert.doesNotMatch(text, /safe stops|\u2014/, f);
  }
});

test("who runs a move also learns about the card on the phone", () => {
  for (const f of files.filter((x) => /execute_verified_motion\(planHash\)/.test(read(x)))) assert.match(read(f), /approval\.state/, f);
  assert.match(read("commands/hold.md"), /`failed`: no gate confirmed the HOLD/);
});

test("store texts carry no counts", () => {
  for (const f of [".claude-plugin/plugin.json", ".claude-plugin/marketplace.json", "gemini-extension.json"]) {
    assert.doesNotMatch(read(f), /\d+ (MCP )?(tools|presets)/, f);
  }
});
