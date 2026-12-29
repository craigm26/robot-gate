// Claude Code calls the safety gate only for tool names the matcher in hooks/claude-hooks.json fits. An installed
// plugin's MCP tools are named mcp__plugin_<plugin>_<server>__<tool>, so the matcher is tested with those names too.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (p) => JSON.parse(fs.readFileSync(path.join(ROOT, p), "utf8"));
const matcher = new RegExp(`^(?:${read("hooks/claude-hooks.json").hooks.PreToolUse[0].matcher})$`);
const plugin = read(".claude-plugin/plugin.json").name;
const servers = Object.keys(read(".mcp.json").mcpServers);
const TOOLS = ["execute_verified_motion", "app_set_trust_tier", "app_bob_move_pose", "app_command_gripper", "app_arm_hardware"];

for (const server of servers)
  for (const tool of TOOLS)
    for (const name of [`mcp__${server}__${tool}`, `mcp__plugin_${plugin}_${server}__${tool}`])
      test(`${name} reaches the safety gate, which asks a person`, () => {
        assert.match(name, matcher);
        const r = spawnSync(process.execPath, [path.join(ROOT, "scripts", "safety-gate.mjs")], {
          encoding: "utf8",
          input: JSON.stringify({ hook_event_name: "PreToolUse", session_id: "s", cwd: "/", tool_name: name, tool_input: { armed: true, liveHardware: true, level: "L1_ATOMIC" } }),
        });
        assert.equal(JSON.parse(r.stdout).hookSpecificOutput.permissionDecision, "ask");
      });

test("other servers' tools do not reach it", () => {
  for (const name of ["mcp__github__create_issue", "mcp__plugin_other_other__run", "Glob"]) assert.doesNotMatch(name, matcher);
});
