#!/usr/bin/env node
/**
 * Graft Robotics - Out-of-Band Operator CLI for Tier 3 (L3_AUTONOMOUS) 2FA & Leases.
 *
 * Run this in your local terminal (outside the LLM) to generate a single-use 6-digit
 * challenge code or enroll an offline RFC 6238 TOTP Authenticator app, then enter the
 * 6-digit code in the Workbench Trust Popover (L3 AUTO).
 *
 * 0 PL/SIL software boundary; never replaces a hardwired ISO 13850 E-stop.
 */

import path from "node:path";

import {
  createLocalChallenge,
  enrollTotp,
  heartbeatAutonomyLease,
  readAutonomyLeaseSummary,
  revokeAutonomyLease,
} from "./autonomy-lease.mjs";

function parseArgs(argv) {
  const pos = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (next && !next.startsWith("--")) {
        flags[k] = next;
        i += 1;
      } else {
        flags[k] = true;
      }
    } else {
      pos.push(a);
    }
  }
  return { cmd: (pos[0] || "status").toLowerCase(), flags };
}

function main() {
  const { cmd, flags } = parseArgs(process.argv.slice(2));
  const workspaceDir = path.resolve(String(flags.workspace || flags.dir || process.cwd()));
  const asJson = Boolean(flags.json);

  if (cmd === "challenge") {
    const ttl = flags.ttl ? Number(flags.ttl) : undefined;
    const res = createLocalChallenge(workspaceDir, { ttlSeconds: ttl });
    if (asJson) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `\nGraft Robotics Tier 3 (L3_AUTONOMOUS) Out-of-Band 2FA Challenge (0 PL/SIL)\n` +
        `Workspace:  ${workspaceDir}\n` +
        `6-Digit Code:  ${res.code}\n` +
        `Expires:       ${res.expiresAtUtc} (${res.ttlSeconds}s, single-use)\n` +
        `\nEnter ${res.code} in Workbench -> Trust Tier -> L3 AUTO.\n` +
        `Verify workspace clearance and reachable hardwired ISO 13850 E-stop first.\n\n`,
      );
    }
    return;
  }

  if (cmd === "enroll-totp") {
    const res = enrollTotp(workspaceDir, {
      issuer: flags.issuer ? String(flags.issuer) : "Graft-Robotics",
      accountName: flags.account ? String(flags.account) : path.basename(workspaceDir),
    });
    if (asJson) {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    } else {
      process.stdout.write(
        `\nGraft Robotics Offline RFC 6238 TOTP Enrolled (0 PL/SIL)\n` +
        `Workspace:    ${workspaceDir}\n` +
        `Secret (B32): ${res.secretBase32}\n` +
        `otpauth URI:  ${res.otpauthUri}\n` +
        `Current Code: ${res.currentCode}\n` +
        `Saved (0600): ${res.path}\n` +
        `\nAdd this secret to Apple Passwords, 1Password, or Google Authenticator.\n\n`,
      );
    }
    return;
  }

  if (cmd === "heartbeat") {
    const res = heartbeatAutonomyLease(workspaceDir);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (cmd === "revoke") {
    const reason = typeof flags.reason === "string" ? flags.reason : "operator_cli_revoked";
    const res = revokeAutonomyLease(workspaceDir, reason);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return;
  }

  if (cmd === "status") {
    const res = readAutonomyLeaseSummary(workspaceDir);
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
    return;
  }

  process.stderr.write("Usage: autonomy-lease-cli.mjs <challenge|enroll-totp|status|heartbeat|revoke> --workspace <dir> [--json]\n");
  process.exitCode = 2;
}

main();
