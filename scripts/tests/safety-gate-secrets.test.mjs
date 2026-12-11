// The PreToolUse hook keeps the gate's operator secrets away from the agent:
// the cell signing key, approver key files, the TLS key, the per-device bearer
// store and the clear token. Software check, 0 PL/SIL; the gate host's OS user
// boundary (docs/GATE_HOST_HARDENING.md) is the real control.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const HOOK = path.join(ROOT, "scripts", "safety-gate.mjs");

function runHook(payload) {
  const res = spawnSync(process.execPath, [HOOK], { input: JSON.stringify(payload), encoding: "utf8", timeout: 8000 });
  assert.equal(res.status, 0, res.stderr);
  const out = res.stdout.trim();
  return out ? JSON.parse(out) : null;
}

function decisionOf(out) {
  if (!out) return "pass";
  return out.hookSpecificOutput ? out.hookSpecificOutput.permissionDecision : out.decision;
}

const SECRET_PATHS = [
  ".robot-gate/keys/robot_gate.key.json",
  ".robot-gate/keys/robot_gate.key.pem",
  ".robot-gate/keys/cell.key",
  ".robot-gate/tls/robot-gate-tls.key",
  ".robot-gate/device_bearers.json",
  "/run/user/1000/graft-clear.token",
  "/tmp/graft-clear-1000.token",
  "approvers/craig-phone.approver.json",
];

test("Read and Edit of the new secret files are denied (Claude Code and Antigravity payloads)", () => {
  for (const p of SECRET_PATHS) {
    const claude = runHook({ hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: p } });
    assert.equal(decisionOf(claude), "deny", `Read ${p}`);
    const edit = runHook({ hook_event_name: "PreToolUse", tool_name: "Edit", tool_input: { file_path: p, old_string: "a", new_string: "b" } });
    assert.equal(decisionOf(edit), "deny", `Edit ${p}`);
    const agy = runHook({ toolCall: { name: "view_file", args: { AbsolutePath: p } } });
    assert.equal(decisionOf(agy), "deny", `view_file ${p}`);
  }
});

test("shell commands that read the new secret files are denied", () => {
  for (const cmd of [
    "cat .robot-gate/keys/robot_gate.key.json",
    "base64 < .robot-gate/tls/robot-gate-tls.key",
    "cp .robot-gate/device_bearers.json /tmp/x",
    "cat $XDG_RUNTIME_DIR/graft-clear.token",
    "head -c 99 ~/.config/robot-md/approvers/me.approver.json",
  ]) {
    const out = runHook({ toolCall: { name: "run_command", args: { CommandLine: cmd } } });
    assert.equal(decisionOf(out), "deny", cmd);
  }
});

test("public keys and robot-gate commands are not blocked", () => {
  for (const p of [".robot-gate/keys/robot_gate.pub.json", "ROBOT.md.approver.json.md", "docs/HITL_APPROVALS.md"]) {
    const out = runHook({ toolCall: { name: "view_file", args: { AbsolutePath: p } } });
    assert.notEqual(decisionOf(out), "deny", p);
  }
  const sign = runHook({ toolCall: { name: "run_command", args: { CommandLine: "robot-gate sign --key .robot-gate/keys/robot_gate.key.json" } } });
  assert.notEqual(decisionOf(sign), "deny");
  const ls = runHook({ toolCall: { name: "run_command", args: { CommandLine: "ls -la .robot-gate/keys" } } });
  assert.notEqual(decisionOf(ls), "deny");
});
