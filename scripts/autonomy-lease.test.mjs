import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUTONOMY_CHALLENGE_REL,
  AUTONOMY_LEASE_REL,
  AUTONOMY_TOTP_REL,
  DEFAULT_L3_LEASE_MIN,
  MAX_L3_LEASE_MIN,
  PENDING_PROPOSAL_REL,
  createLocalChallenge,
  enrollTotp,
  generateTotpCode,
  get2faStatus,
  heartbeatAutonomyLease,
  mintAutonomyLease,
  revokeAutonomyLease,
  verify2faCode,
  verifyAutonomyLease,
  verifyLocalChallenge,
  verifyTotp,
} from "./autonomy-lease.mjs";
import { scaffoldCell, setTrustTierOnDisk } from "./cell-scaffolder.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SAFETY_GATE_PATH = path.join(__dirname, "safety-gate.mjs");
const LEASE_CLI_PATH = path.join(__dirname, "autonomy-lease-cli.mjs");

function runSafetyGate(payload) {
  const res = spawnSync(process.execPath, [SAFETY_GATE_PATH], {
    input: JSON.stringify(payload),
    encoding: "utf8",
    timeout: 8000,
  });
  assert.equal(res.status, 0, `safety-gate exited ${res.status}: ${res.stderr}`);
  return JSON.parse(res.stdout.trim());
}

test("Stage 1 local 6-digit challenge: salted hash only (0600), single-use replay guard, expiry & 5-attempt lockout", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-2fa-ch-"));
  try {
    const t0 = 1_750_000_000_000;
    const ch = createLocalChallenge(wsDir, { ttlSeconds: 120, nowMs: t0 });
    assert.equal(ch.ok, true);
    assert.match(ch.code, /^\d{6}$/);

    // Plaintext 6-digit code MUST NEVER appear on disk, and file must be 0600
    const rawDisk = fs.readFileSync(path.join(wsDir, AUTONOMY_CHALLENGE_REL), "utf8");
    assert(!rawDisk.includes(`"${ch.code}"`), "Plaintext 2FA code must never be stored on disk");
    const mode = fs.statSync(path.join(wsDir, AUTONOMY_CHALLENGE_REL)).mode & 0o777;
    assert.equal(mode, 0o600, `Expected 0600 permissions, got 0${mode.toString(8)}`);

    // Expired check
    const exp = verifyLocalChallenge(wsDir, ch.code, { nowMs: t0 + 121_000 });
    assert.equal(exp.ok, false);
    assert.equal(exp.code, "CHALLENGE_EXPIRED");

    // Valid verify + replay block
    const ok = verifyLocalChallenge(wsDir, ch.code, { nowMs: t0 + 10_000 });
    assert.equal(ok.ok, true);
    assert.equal(ok.factor, "local_challenge");
    const replay = verifyLocalChallenge(wsDir, ch.code, { nowMs: t0 + 11_000 });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, "CHALLENGE_CONSUMED");

    // 5 failed attempts trigger lockout
    const ch2 = createLocalChallenge(wsDir, { ttlSeconds: 120, nowMs: t0 + 20_000 });
    const badCode = ch2.code === "000000" ? "999999" : "000000";
    for (let i = 1; i <= 4; i += 1) {
      const fail = verifyLocalChallenge(wsDir, badCode, { nowMs: t0 + 21_000 + i * 100 });
      assert.equal(fail.ok, false);
      assert.equal(fail.code, "INVALID_2FA_CODE");
    }
    const fifth = verifyLocalChallenge(wsDir, badCode, { nowMs: t0 + 22_000 });
    assert.equal(fifth.ok, false);
    assert.equal(fifth.code, "CHALLENGE_LOCKED");
    // Even the correct code is refused while locked out
    const blockedGood = verifyLocalChallenge(wsDir, ch2.code, { nowMs: t0 + 23_000 });
    assert.equal(blockedGood.ok, false);
    assert.equal(blockedGood.code, "CHALLENGE_LOCKED");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("Stage 2 offline RFC 6238 TOTP: official SHA-1 test vectors, 0600 enrollment, replay guard & combined verifier", () => {
  // Official RFC 6238 Appendix B SHA-1 test vectors (6-digit truncation of 8-digit vectors)
  const rfcSecret = Buffer.from("12345678901234567890", "ascii");
  assert.equal(generateTotpCode(rfcSecret, { timestampMs: 59 * 1000 }), "287082");
  assert.equal(generateTotpCode(rfcSecret, { timestampMs: 1111111109 * 1000 }), "081804");
  assert.equal(generateTotpCode(rfcSecret, { timestampMs: 1234567890 * 1000 }), "005924");

  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-2fa-totp-"));
  try {
    const t0 = 1_750_000_020_000;
    const enrolled = enrollTotp(wsDir, { accountName: "bob-cell", nowMs: t0 });
    assert.equal(enrolled.ok, true);
    assert(enrolled.otpauthUri.startsWith("otpauth://totp/Graft-Robotics:bob-cell?secret="));
    const mode = fs.statSync(path.join(wsDir, AUTONOMY_TOTP_REL)).mode & 0o777;
    assert.equal(mode, 0o600);

    // Valid TOTP via verify2faCode
    const ok = verify2faCode(wsDir, enrolled.currentCode, { nowMs: t0 });
    assert.equal(ok.ok, true);
    assert.equal(ok.factor, "totp_rfc6238");

    // Replaying same code inside same 30s step fails closed
    const replay = verifyTotp(wsDir, enrolled.currentCode, { nowMs: t0 + 5_000 });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, "TOTP_REPLAYED");

    // Next 30s step code succeeds
    const nextCode = generateTotpCode(enrolled.secretBase32, { timestampMs: t0 + 30_000 });
    const okNext = verifyTotp(wsDir, nextCode, { nowMs: t0 + 30_000 });
    assert.equal(okNext.ok, true);

    // Status exposes no secrets
    const st = get2faStatus(wsDir, { nowMs: t0 + 30_000 });
    assert.equal(st.totpEnrolled, true);
    assert(!JSON.stringify(st).includes(enrolled.secretBase32));
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("pqc-hybrid-v1 autonomy lease: 60m default / 4h max TTL, 30s dead-man heartbeat, tamper & ROBOT.md change detection", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-l3-lease-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "bob-l3-qa", preset: "so-arm101" });
    setTrustTierOnDisk({ workspaceDir: wsDir, level: "L3_FROZEN", reason: "qa_l3_test" });

    const t0 = 1_750_000_000_000;
    // Requesting 999 minutes clamps hard to 240m (4h)
    const leaseMax = mintAutonomyLease(wsDir, { leaseMinutes: 999, nowMs: t0 });
    assert.equal(leaseMax.leaseMinutes, MAX_L3_LEASE_MIN);
    assert.equal(leaseMax.signature.alg, "pqc-hybrid-v1");

    // Default TTL is 60m, heartbeatTimeoutS is 30s
    const lease = mintAutonomyLease(wsDir, { nowMs: t0 });
    assert.equal(lease.leaseMinutes, DEFAULT_L3_LEASE_MIN);
    assert.equal(lease.heartbeatTimeoutS, 30);

    // Valid at +10s
    const ok10 = verifyAutonomyLease(wsDir, { nowMs: t0 + 10_000 });
    assert.equal(ok10.valid, true);
    assert.equal(ok10.profile, "pqc-hybrid-v1");

    // Stale at +31s (> 30s dead-man heartbeat!)
    const stale = verifyAutonomyLease(wsDir, { nowMs: t0 + 31_000 });
    assert.equal(stale.valid, false);
    assert.equal(stale.code, "L3_HEARTBEAT_EXPIRED");

    // Heartbeat at +20s refreshes window so +45s is valid
    const hb = heartbeatAutonomyLease(wsDir, { nowMs: t0 + 20_000 });
    assert.equal(hb.ok, true);
    const ok45 = verifyAutonomyLease(wsDir, { nowMs: t0 + 45_000 });
    assert.equal(ok45.valid, true);

    // Tampering expiresAtUtc fails pqc-hybrid-v1 verification
    const leasePath = path.join(wsDir, AUTONOMY_LEASE_REL);
    const rawLease = JSON.parse(fs.readFileSync(leasePath, "utf8"));
    rawLease.expiresAtUtc = new Date(t0 + 999 * 60_000).toISOString();
    fs.writeFileSync(leasePath, JSON.stringify(rawLease, null, 2));
    const tampered = verifyAutonomyLease(wsDir, { nowMs: t0 + 46_000 });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.code, "L3_LEASE_INVALID_SIGNATURE");

    // Re-mint, then modify ROBOT.md -> fails closed with L3_CHARTER_CHANGED
    mintAutonomyLease(wsDir, { nowMs: t0 + 50_000 });
    fs.appendFileSync(path.join(wsDir, "ROBOT.md"), "\n# tampered\n");
    const changed = verifyAutonomyLease(wsDir, { nowMs: t0 + 55_000 });
    assert.equal(changed.valid, false);
    assert.equal(changed.code, "L3_CHARTER_CHANGED");

    // Revoke marks lease revoked
    revokeAutonomyLease(wsDir, "qa_revoke", { nowMs: t0 + 56_000 });
    const rev = verifyAutonomyLease(wsDir, { nowMs: t0 + 56_000 });
    assert.equal(rev.valid, false);
    assert.equal(rev.code, "L3_LEASE_REVOKED");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("safety-gate.mjs enforces hard DENY on 2FA secrets, stale L3 leases & shell bypasses while allowing valid L3 motion", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-l3-hook-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "bob-hook-qa", preset: "so-arm101" });

    // 1. Reading 2FA secrets via Read / read_file / Bash -> HARD DENY (both Antigravity & Claude Code formats)
    const agReadDeny = runSafetyGate({
      toolCall: { name: "read_file", args: { Path: path.join(wsDir, AUTONOMY_TOTP_REL) } },
    });
    assert.equal(agReadDeny.decision, "deny");

    const claudeReadDeny = runSafetyGate({
      hook_event_name: "PreToolUse",
      session_id: "sess-1",
      tool_name: "Read",
      tool_input: { file_path: path.join(wsDir, AUTONOMY_CHALLENGE_REL) },
    });
    assert.equal(claudeReadDeny.hookSpecificOutput.permissionDecision, "deny");

    const cliShellDeny = runSafetyGate({
      toolCall: { name: "run_command", args: { CommandLine: `node ${LEASE_CLI_PATH} challenge --workspace ${wsDir}` } },
    });
    assert.equal(cliShellDeny.decision, "deny");

    // 2. In L1_ATOMIC (not Tier 3): execute_verified_motion stays force_ask
    setTrustTierOnDisk({ workspaceDir: wsDir, level: "L1_ATOMIC", reason: "l1_check" });
    const l1Ask = runSafetyGate({
      toolCall: {
        name: "mcp_graft-robotics_execute_verified_motion",
        args: { workspaceDir: wsDir, planHash: "deadbeef", humanConfirmed: true, estopVerified: true },
      },
    });
    assert.equal(l1Ask.decision, "force_ask");

    // 3. In L3_FROZEN with valid 2FA-minted lease + matching approved pending proposal -> ALLOW
    setTrustTierOnDisk({ workspaceDir: wsDir, level: "L3_FROZEN", reason: "l3_unlock" });
    mintAutonomyLease(wsDir, { authFactor: "local_challenge", leaseMinutes: 60, heartbeatTimeoutS: 30 });
    const planHash = "a".repeat(64);
    fs.writeFileSync(
      path.join(wsDir, PENDING_PROPOSAL_REL),
      JSON.stringify({ planHash, approved: true, goal: "verified pick", minMarginMm: 42 }),
    );

    const l3Allow = runSafetyGate({
      toolCall: {
        name: "mcp_graft-robotics_execute_verified_motion",
        args: { workspaceDir: wsDir, planHash, humanConfirmed: true, estopVerified: true },
      },
    });
    assert.equal(l3Allow.decision, "allow", `Expected allow under active L3 lease, got: ${JSON.stringify(l3Allow)}`);

    // 4. Mismatched planHash in L3 -> HARD DENY (blocks even under --dangerously-skip-permissions!)
    const l3BadHash = runSafetyGate({
      toolCall: {
        name: "mcp_graft-robotics_execute_verified_motion",
        args: { workspaceDir: wsDir, planHash: "b".repeat(64), humanConfirmed: true, estopVerified: true },
      },
    });
    assert.equal(l3BadHash.decision, "deny");

    // 5. Shell bypass DURING active L3 lease -> STILL HARD DENY!
    const l3ShellDeny = runSafetyGate({
      toolCall: {
        name: "run_command",
        args: { CommandLine: "ros2 topic pub /joint_trajectory trajectory_msgs/msg/JointTrajectory '{}'" },
      },
    });
    assert.equal(l3ShellDeny.decision, "deny");

    // 6. Stale dead-man heartbeat (> 30s) in L3 -> HARD DENY!
    const oldTime = Date.now() - 35_000;
    mintAutonomyLease(wsDir, { authFactor: "local_challenge", leaseMinutes: 60, heartbeatTimeoutS: 30, nowMs: oldTime });
    const l3StaleDeny = runSafetyGate({
      hook_event_name: "PreToolUse",
      session_id: "sess-1",
      tool_name: "mcp__graft-robotics__execute_verified_motion",
      tool_input: { workspaceDir: wsDir, planHash, humanConfirmed: true, estopVerified: true },
    });
    assert.equal(l3StaleDeny.hookSpecificOutput.permissionDecision, "deny");
    assert(l3StaleDeny.hookSpecificOutput.permissionDecisionReason.includes("L3_HEARTBEAT_EXPIRED"));

    // 7. Heartbeat keepalive call (app_set_trust_tier heartbeatOnly=true) is allowed without nagging popup
    const hbAllow = runSafetyGate({
      toolCall: {
        name: "mcp_graft-robotics_app_set_trust_tier",
        args: { workspaceDir: wsDir, heartbeatOnly: true },
      },
    });
    assert.equal(hbAllow.decision, "allow");

    // 8. CLI smoke test (challenge + status with 0 leaked code)
    const cliCh = spawnSync(process.execPath, [LEASE_CLI_PATH, "challenge", "--workspace", wsDir, "--json"], { encoding: "utf8" });
    assert.equal(cliCh.status, 0, cliCh.stderr);
    const parsedCh = JSON.parse(cliCh.stdout);
    assert.match(parsedCh.code, /^\d{6}$/);
    const cliSt = spawnSync(process.execPath, [LEASE_CLI_PATH, "status", "--workspace", wsDir, "--json"], { encoding: "utf8" });
    assert.equal(cliSt.status, 0, cliSt.stderr);
    assert(!cliSt.stdout.includes(parsedCh.code), "status output must never leak plaintext challenge code");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});
