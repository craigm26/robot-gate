#!/usr/bin/env node
/**
 * Graft Robotics - Claude Desktop & Claude Code MCP installer CLI.
 *
 * Zero-dependency Node ESM script that detects the OS-specific path to
 * claude_desktop_config.json (macOS, Linux, Windows), prints the exact
 * graft-robotics MCP server JSON snippet on stdout (default --dry-run),
 * prints Claude Code CLI commands on stderr, and optionally merges the
 * server entry into claude_desktop_config.json with a timestamped backup
 * when invoked with --write.
 *
 * Notice: Graft Robotics software tools provide 0 PL/SIL safety credit,
 * default to L0_OBSERVE, and never replace a hardwired ISO 13850 E-stop.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = path.resolve(SCRIPT_DIR, '..');
const MCP_SERVER_PATH = path.join(PLUGIN_ROOT, 'scripts', 'workbench-mcp.mjs');

const SERVER_NAME = 'graft-robotics';
const DEFAULT_CELL_URL = 'http://127.0.0.1:8785';
const DEFAULT_GATEWAY_URL = 'http://127.0.0.1:8080';

function detectClaudeDesktopConfigPath(platform = process.platform, env = process.env, homeDir = os.homedir()) {
  if (platform === 'darwin') {
    return {
      osLabel: 'macOS',
      configPath: path.join(homeDir, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    };
  }
  if (platform === 'win32') {
    const appData = env.APPDATA || path.join(homeDir, 'AppData', 'Roaming');
    return {
      osLabel: 'Windows',
      configPath: path.join(appData, 'Claude', 'claude_desktop_config.json'),
    };
  }
  const xdgConfig = env.XDG_CONFIG_HOME || path.join(homeDir, '.config');
  return {
    osLabel: platform === 'linux' ? 'Linux' : platform,
    configPath: path.join(xdgConfig, 'Claude', 'claude_desktop_config.json'),
  };
}

function parseArgs(argv) {
  const opts = {
    write: false,
    dryRun: true,
    jsonOnly: false,
    help: false,
    configPath: null,
    cellUrl: process.env.GRAFT_CELL_URL || DEFAULT_CELL_URL,
    gatewayUrl: process.env.GRAFT_GATEWAY_URL || DEFAULT_GATEWAY_URL,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--write') {
      opts.write = true;
      opts.dryRun = false;
    } else if (arg === '--dry-run') {
      opts.dryRun = true;
      opts.write = false;
    } else if (arg === '--json') {
      opts.jsonOnly = true;
    } else if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--config' || arg === '--path') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new Error(`Missing path value after ${arg}`);
      }
      opts.configPath = path.resolve(next);
      i++;
    } else if (arg === '--cell-url') {
      const next = argv[i + 1];
      if (!next) throw new Error('Missing URL value after --cell-url');
      opts.cellUrl = next;
      i++;
    } else if (arg === '--gateway-url') {
      const next = argv[i + 1];
      if (!next) throw new Error('Missing URL value after --gateway-url');
      opts.gatewayUrl = next;
      i++;
    } else {
      throw new Error(`Unknown argument: ${arg} (use --help for usage)`);
    }
  }

  return opts;
}

function buildServerEntry(opts) {
  return {
    command: 'node',
    args: [MCP_SERVER_PATH],
    env: {
      GRAFT_CELL_URL: opts.cellUrl,
      GRAFT_GATEWAY_URL: opts.gatewayUrl,
    },
  };
}

function buildClaudeCodeCommands() {
  return {
    pluginMarketplaceAdd: '/plugin marketplace add craigm26/robot-gate',
    pluginInstall: '/plugin install graft-robotics@graft-robotics',
    mcpAdd: `claude mcp add ${SERVER_NAME} -- node "${MCP_SERVER_PATH}"`,
  };
}

function formatUsage() {
  return [
    'Graft Robotics - Claude Desktop & Claude Code MCP Installer',
    '',
    'Usage:',
    '  node scripts/install-claude-desktop.mjs [--dry-run] [--write] [--config <path>] [--json]',
    '',
    'Options:',
    '  --dry-run            Default. Print the exact claude_desktop_config.json snippet on stdout',
    '                       and Claude Code CLI instructions on stderr without modifying files.',
    '  --write              Safely merge graft-robotics into claude_desktop_config.json mcpServers',
    '                       (creates a timestamped .bak backup before writing if the file exists).',
    '  --config <path>      Override the detected claude_desktop_config.json path.',
    '  --cell-url <url>     Override GRAFT_CELL_URL (default: http://127.0.0.1:8785).',
    '  --gateway-url <url>  Override GRAFT_GATEWAY_URL (default: http://127.0.0.1:8080).',
    '  --json               Output only JSON on stdout (suppress stderr guidance).',
    '  -h, --help           Show this help text.',
    '',
    'Safety notice: Graft Robotics software checks provide 0 PL/SIL safety credit,',
    'start in L0_OBSERVE, and never replace a hardwired ISO 13850 E-stop.',
  ].join('\n');
}

function printGuidance(osLabel, configPath, cmds, mode, backupPath) {
  const lines = [
    `[Graft Robotics] Claude Desktop & Claude Code setup (${mode})`,
    `Detected OS: ${osLabel}`,
    `Target config: ${configPath}`,
  ];

  if (!fs.existsSync(MCP_SERVER_PATH)) {
    lines.push(`Warning: workbench-mcp.mjs was not found at ${MCP_SERVER_PATH}`);
  }

  if (mode === 'dry-run') {
    lines.push('No files were modified. Pass --write to merge graft-robotics into claude_desktop_config.json with a backup.');
  } else {
    lines.push(`Updated ${configPath} with mcpServers["${SERVER_NAME}"].`);
    if (backupPath) {
      lines.push(`Backup saved to: ${backupPath}`);
    }
    lines.push('Restart Claude Desktop to load the Graft Robotics MCP server and Workbench UI.');
  }

  lines.push('');
  lines.push('Claude Code Plugin install (recommended):');
  lines.push(`  ${cmds.pluginMarketplaceAdd}`);
  lines.push(`  ${cmds.pluginInstall}`);
  lines.push('');
  lines.push('Claude Code CLI MCP-only install:');
  lines.push(`  ${cmds.mcpAdd}`);
  lines.push('');
  lines.push(
    'Safety notice: Graft Robotics defaults to L0_OBSERVE, provides 0 PL/SIL safety credit, and never replaces a hardwired ISO 13850 E-stop.'
  );
  lines.push('');

  process.stderr.write(`${lines.join('\n')}\n`);
}

function writeMergedConfig(configPath, serverEntry) {
  const parentDir = path.dirname(configPath);
  let existing = {};
  let backupPath = null;

  if (fs.existsSync(configPath)) {
    const raw = fs.readFileSync(configPath, 'utf8');
    if (raw.trim().length > 0) {
      try {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('Top-level JSON value must be an object');
        }
        existing = parsed;
      } catch (err) {
        throw new Error(
          `Refusing to overwrite malformed JSON at ${configPath}: ${err.message}`
        );
      }
    }

    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backupPath = `${configPath}.bak.${stamp}`;
    fs.copyFileSync(configPath, backupPath);
  } else {
    fs.mkdirSync(parentDir, { recursive: true });
  }

  const existingServers =
    existing.mcpServers && typeof existing.mcpServers === 'object' && !Array.isArray(existing.mcpServers)
      ? existing.mcpServers
      : {};

  const merged = {
    ...existing,
    mcpServers: {
      ...existingServers,
      [SERVER_NAME]: serverEntry,
    },
  };

  fs.writeFileSync(configPath, `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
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

  if (opts.help) {
    process.stdout.write(`${formatUsage()}\n`);
    return;
  }

  const detected = detectClaudeDesktopConfigPath();
  const configPath = opts.configPath || detected.configPath;
  const serverEntry = buildServerEntry(opts);
  const snippet = {
    mcpServers: {
      [SERVER_NAME]: serverEntry,
    },
  };
  const cmds = buildClaudeCodeCommands();

  if (opts.write) {
    try {
      const { merged, backupPath } = writeMergedConfig(configPath, serverEntry);
      if (!opts.jsonOnly) {
        printGuidance(detected.osLabel, configPath, cmds, 'write', backupPath);
      }
      process.stdout.write(
        `${JSON.stringify(
          {
            ok: true,
            mode: 'write',
            configPath,
            backupPath,
            mcpServers: merged.mcpServers,
          },
          null,
          2
        )}\n`
      );
    } catch (err) {
      process.stderr.write(`Error: ${err.message}\n`);
      process.exit(1);
    }
    return;
  }

  if (!opts.jsonOnly) {
    printGuidance(detected.osLabel, configPath, cmds, 'dry-run', null);
  }
  process.stdout.write(`${JSON.stringify(snippet, null, 2)}\n`);
}

main();
