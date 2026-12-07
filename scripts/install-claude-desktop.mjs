#!/usr/bin/env node
/**
 * Graft Robotics - Claude Desktop & Claude Code MCP installer CLI.
 * Zero-dependency Node ESM. Defaults to --dry-run; pass --write to merge with timestamped .bak backup.
 * Safety notice: 0 PL/SIL software credit, L0_OBSERVE default, physical ISO 13850 E-stop required.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MCP_SERVER_PATH = path.join(PLUGIN_ROOT, "scripts", "workbench-mcp.mjs");
const SERVER_NAME = "graft-robotics";

function detectClaudeDesktopConfigPath(platform = process.platform, env = process.env, homeDir = os.homedir()) {
  if (platform === "darwin") {
    return { osLabel: "macOS", configPath: path.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json") };
  }
  if (platform === "win32") {
    return { osLabel: "Windows", configPath: path.join(env.APPDATA || path.join(homeDir, "AppData", "Roaming"), "Claude", "claude_desktop_config.json") };
  }
  return {
    osLabel: platform === "linux" ? "Linux" : platform,
    configPath: path.join(env.XDG_CONFIG_HOME || path.join(homeDir, ".config"), "Claude", "claude_desktop_config.json"),
  };
}

function parseArgs(argv) {
  const opts = {
    write: false, dryRun: true, jsonOnly: false, help: false, configPath: null,
    cellUrl: process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785",
    gatewayUrl: process.env.GRAFT_GATEWAY_URL || "http://127.0.0.1:8080",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--write") { opts.write = true; opts.dryRun = false; }
    else if (arg === "--dry-run") { opts.dryRun = true; opts.write = false; }
    else if (arg === "--json") opts.jsonOnly = true;
    else if (arg === "-h" || arg === "--help") opts.help = true;
    else if (arg === "--config" || arg === "--path") {
      if (!argv[i + 1] || argv[i + 1].startsWith("-")) throw new Error(`Missing path value after ${arg}`);
      opts.configPath = path.resolve(argv[++i]);
    } else if (arg === "--cell-url") {
      if (!argv[i + 1]) throw new Error("Missing URL value after --cell-url");
      opts.cellUrl = argv[++i];
    } else if (arg === "--gateway-url") {
      if (!argv[i + 1]) throw new Error("Missing URL value after --gateway-url");
      opts.gatewayUrl = argv[++i];
    } else {
      throw new Error(`Unknown argument: ${arg} (use --help for usage)`);
    }
  }
  return opts;
}

function formatUsage() {
  return [
    "Graft Robotics - Claude Desktop & Claude Code MCP Installer",
    "Usage: node scripts/install-claude-desktop.mjs [--dry-run] [--write] [--config <path>] [--cell-url <url>] [--gateway-url <url>] [--json] [-h|--help]",
    "Safety notice: 0 PL/SIL software credit, L0_OBSERVE default, physical ISO 13850 E-stop required.",
  ].join("\n");
}

function printGuidance(osLabel, configPath, mode, backupPath) {
  const lines = [
    `[Graft Robotics] Claude Desktop & Claude Code setup (${mode}) | OS: ${osLabel} | Config: ${configPath}`,
    !fs.existsSync(MCP_SERVER_PATH) ? `Warning: workbench-mcp.mjs not found at ${MCP_SERVER_PATH}` : null,
    mode === "dry-run"
      ? "Dry-run only (no files modified). Pass --write to merge with a timestamped .bak backup."
      : `Updated ${configPath} with mcpServers["${SERVER_NAME}"]${backupPath ? ` (backup: ${backupPath})` : ""}. Restart Claude Desktop to load.`,
    `Claude Code Plugin: /plugin marketplace add craigm26/robot-gate  &&  /plugin install graft-robotics@graft-robotics`,
    `Claude Code CLI MCP: claude mcp add ${SERVER_NAME} -- node "${MCP_SERVER_PATH}"`,
    "Safety notice: L0_OBSERVE default, 0 PL/SIL software credit, never replaces a hardwired ISO 13850 E-stop.",
  ].filter(Boolean);
  process.stderr.write(`${lines.join("\n")}\n`);
}

function writeMergedConfig(configPath, serverEntry) {
  let existing = {};
  let backupPath = null;
  if (fs.existsSync(configPath)) {
    const raw = fs.readFileSync(configPath, "utf8");
    if (raw.trim()) {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Top-level JSON must be an object");
        existing = parsed;
      } catch (err) {
        throw new Error(`Refusing to overwrite malformed JSON at ${configPath}: ${err.message}`);
      }
    }
    backupPath = `${configPath}.bak.${new Date().toISOString().replace(/[:.]/g, "-")}`;
    fs.copyFileSync(configPath, backupPath);
  } else {
    fs.mkdirSync(path.dirname(configPath), { recursive: true });
  }
  const existingServers = existing.mcpServers && typeof existing.mcpServers === "object" && !Array.isArray(existing.mcpServers) ? existing.mcpServers : {};
  const merged = { ...existing, mcpServers: { ...existingServers, [SERVER_NAME]: serverEntry } };
  fs.writeFileSync(configPath, `${JSON.stringify(merged, null, 2)}\n`, "utf8");
  return { merged, backupPath };
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }
  if (opts.help) return process.stdout.write(`${formatUsage()}\n`);

  const detected = detectClaudeDesktopConfigPath();
  const configPath = opts.configPath || detected.configPath;
  const serverEntry = { command: "node", args: [MCP_SERVER_PATH], env: { GRAFT_CELL_URL: opts.cellUrl, GRAFT_GATEWAY_URL: opts.gatewayUrl } };

  if (opts.write) {
    try {
      const { merged, backupPath } = writeMergedConfig(configPath, serverEntry);
      if (!opts.jsonOnly) printGuidance(detected.osLabel, configPath, "write", backupPath);
      process.stdout.write(`${JSON.stringify({ ok: true, mode: "write", configPath, backupPath, mcpServers: merged.mcpServers }, null, 2)}\n`);
    } catch (err) {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exit(1);
    }
    return;
  }

  if (!opts.jsonOnly) printGuidance(detected.osLabel, configPath, "dry-run", null);
  process.stdout.write(`${JSON.stringify({ mcpServers: { [SERVER_NAME]: serverEntry } }, null, 2)}\n`);
}

main();
