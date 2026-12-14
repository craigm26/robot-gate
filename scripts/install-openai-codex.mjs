#!/usr/bin/env node
/**
 * Graft Robotics - OpenAI Codex CLI, Responses API & ChatGPT Apps MCP Installer.
 * Zero-dependency Node ESM. Defaults to --dry-run; pass --write to merge into
 * ~/.codex/config.toml (or --config <path>) with a timestamped .bak backup.
 *
 * Safety notice: 0 PL/SIL software credit, L0_OBSERVE default, hardwired ISO 13850 E-stop required.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MCP_SERVER_PATH = path.join(PLUGIN_ROOT, "scripts", "workbench-mcp.mjs");
const SERVER_NAME = "graft-robotics";

function parseArgs(argv) {
  const opts = {
    write: false,
    dryRun: true,
    jsonOnly: false,
    help: false,
    configPath: path.join(os.homedir(), ".codex", "config.toml"),
    transport: "stdio", // "stdio" | "http"
    httpUrl: "http://127.0.0.1:8790/mcp",
    bearerTokenEnv: null,
    cellUrl: process.env.GRAFT_CELL_URL || "http://127.0.0.1:8785",
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--write") { opts.write = true; opts.dryRun = false; }
    else if (arg === "--dry-run") { opts.dryRun = true; opts.write = false; }
    else if (arg === "--json") opts.jsonOnly = true;
    else if (arg === "--http") opts.transport = "http";
    else if (arg === "--stdio") opts.transport = "stdio";
    else if (arg === "-h" || arg === "--help") opts.help = true;
    else if ((arg === "--config" || arg === "--path") && argv[i + 1]) opts.configPath = path.resolve(argv[++i]);
    else if (arg === "--url" && argv[i + 1]) { opts.httpUrl = argv[++i]; opts.transport = "http"; }
    else if (arg === "--bearer-token-env" && argv[i + 1]) opts.bearerTokenEnv = argv[++i];
    else if (arg === "--cell-url" && argv[i + 1]) opts.cellUrl = argv[++i];
    else throw new Error(`Unknown argument: ${arg} (use --help for usage)`);
  }
  return opts;
}

function escapeTomlString(s) {
  return JSON.stringify(String(s));
}

export function buildCodexTomlBlock(opts) {
  const lines = [`[mcp_servers.${SERVER_NAME}]`];
  if (opts.transport === "http") {
    lines.push(`url = ${escapeTomlString(opts.httpUrl)}`);
    if (opts.bearerTokenEnv) lines.push(`bearer_token_env_var = ${escapeTomlString(opts.bearerTokenEnv)}`);
  } else {
    lines.push(`command = "node"`);
    lines.push(`args = [${escapeTomlString(MCP_SERVER_PATH)}]`);
    lines.push(`[mcp_servers.${SERVER_NAME}.env]`);
    lines.push(`GRAFT_CELL_URL = ${escapeTomlString(opts.cellUrl)}`);
  }
  lines.push("enabled = true");
  return `${lines.join("\n")}\n`;
}

export function mergeCodexToml(existingText, newBlock) {
  const lines = String(existingText || "").split(/\r?\n/);
  const kept = [];
  let skipping = false;
  for (const line of lines) {
    const m = line.match(/^\s*\[([^\]]+)\]\s*$/);
    if (m) {
      const hdr = m[1].trim();
      skipping = hdr === `mcp_servers.${SERVER_NAME}` || hdr.startsWith(`mcp_servers.${SERVER_NAME}.`);
    }
    if (!skipping) kept.push(line);
  }
  const cleaned = kept.join("\n").trimEnd();
  return cleaned ? `${cleaned}\n\n${newBlock}` : newBlock;
}

function formatUsage() {
  return [
    "Graft Robotics - OpenAI Codex CLI, Responses API & ChatGPT Apps Installer",
    "Usage: node scripts/install-openai-codex.mjs [--dry-run] [--write] [--stdio | --http] [--url <http://127.0.0.1:8790/mcp>] [--bearer-token-env <ENV>] [--config <path>] [--json]",
    "Safety notice: 0 PL/SIL software credit, L0_OBSERVE default, hardwired ISO 13850 E-stop required.",
  ].join("\n");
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

  const tomlBlock = buildCodexTomlBlock(opts);
  const existing = fs.existsSync(opts.configPath) ? fs.readFileSync(opts.configPath, "utf8") : "";
  const merged = mergeCodexToml(existing, tomlBlock);
  let backupPath = null;

  if (opts.write) {
    fs.mkdirSync(path.dirname(opts.configPath), { recursive: true });
    if (fs.existsSync(opts.configPath)) {
      backupPath = `${opts.configPath}.bak.${new Date().toISOString().replace(/[:.]/g, "-")}`;
      fs.copyFileSync(opts.configPath, backupPath);
    }
    fs.writeFileSync(opts.configPath, merged, "utf8");
  }

  const summary = {
    mode: opts.write ? "write" : "dry-run",
    serverName: SERVER_NAME,
    transport: opts.transport,
    configPath: opts.configPath,
    backupPath,
    mcpServerPath: MCP_SERVER_PATH,
    tomlBlock,
    codexCliAddCmd:
      opts.transport === "http"
        ? `codex mcp add ${SERVER_NAME} --url ${opts.httpUrl}${opts.bearerTokenEnv ? ` --bearer-token-env-var ${opts.bearerTokenEnv}` : ""}`
        : `codex mcp add ${SERVER_NAME} -- node "${MCP_SERVER_PATH}"`,
    streamableHttpCmd: `node "${MCP_SERVER_PATH}" --http --port 8790`,
    claudeCodeCmd: `claude mcp add ${SERVER_NAME} -- node "${MCP_SERVER_PATH}"`,
    safetyNotice: "0 PL/SIL software credit, L0_OBSERVE default, hardwired ISO 13850 E-stop required.",
  };

  if (opts.jsonOnly) {
    process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
    return;
  }

  process.stderr.write(
    [
      `[Graft Robotics] OpenAI Codex & Sponsor Interop setup (${summary.mode}) | Config: ${opts.configPath}`,
      opts.write
        ? `Updated ${opts.configPath}${backupPath ? ` (backup: ${backupPath})` : ""}.`
        : "Dry-run only (no files modified). Pass --write to merge with a timestamped .bak backup.",
      `Codex CLI one-liner: ${summary.codexCliAddCmd}`,
      `Streamable HTTP MCP (OpenAI Responses API / ChatGPT Apps / Anthropic API): ${summary.streamableHttpCmd}`,
      `Anthropic Claude Code: ${summary.claudeCodeCmd}`,
      summary.safetyNotice,
    ].join("\n") + "\n",
  );
  process.stdout.write(tomlBlock);
}

if (import.meta.url === `file://${process.argv[1]}`) main();
