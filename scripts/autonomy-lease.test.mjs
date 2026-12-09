import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  AUTONOMY_AUTH_SESSION_REL,
  AUTONOMY_CHALLENGE_REL,
  AUTONOMY_LEASE_REL,
  AUTONOMY_TOTP_REL,
  DEFAULT_L3_LEASE_MIN,
  MAX_L3_LEASE_MIN,
  PENDING_PROPOSAL_REL,
  approveAuthQrSession,
  consumeAuthQrSession,
  createAuthQrSession,
  createLocalChallenge,
  enrollTotp,
  enrollTotpWithQrSvg,
  generateTotpCode,
  get2faStatus,
  heartbeatAutonomyLease,
  mintAutonomyLease,
  readAutonomyLeaseSummary,
  revokeAutonomyLease,
  verify2faCode,
  verifyAutonomyLease,
  verifyLocalChallenge,
  verifyTotp,
} from "./autonomy-lease.mjs";
import { scaffoldCell, setTrustTierOnDisk } from "./cell-scaffolder.mjs";
import { generateQrMatrix, renderQrSvg } from "./qr-svg.mjs";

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

    // 9. Enrolling offline TOTP via app_set_trust_tier requires operator confirmation (force_ask)
    const enrollAsk = runSafetyGate({
      toolCall: {
        name: "mcp_graft-robotics_app_set_trust_tier",
        args: { workspaceDir: wsDir, enrollTotp: true },
      },
    });
    assert.equal(enrollAsk.decision, "force_ask");

    // 10. Reading autonomy_auth_session.json -> HARD DENY; requesting Auth QR display (unapproved) -> ALLOW
    const authSessDeny = runSafetyGate({
      toolCall: { name: "read_file", args: { Path: path.join(wsDir, AUTONOMY_AUTH_SESSION_REL) } },
    });
    assert.equal(authSessDeny.decision, "deny");
    const authQrAllow = runSafetyGate({
      toolCall: { name: "mcp_graft-robotics_app_set_trust_tier", args: { workspaceDir: wsDir, authQr: true } },
    });
    assert.equal(authQrAllow.decision, "allow");
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("qr-svg.mjs: generateQrMatrix & renderQrSvg produce valid ISO/IEC 18004 square matrices and CSP-safe inline SVG for otpauth URIs", () => {
  const uris = [
    "otpauth://totp/Graft-Robotics:bob?secret=JBSWY3DPEHPK3PXP&issuer=Graft-Robotics",
    "otpauth://totp/Graft-Robotics:bob-bench-01?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Graft-Robotics&algorithm=SHA1&digits=6&period=30",
    `otpauth://totp/Graft-Robotics:${"line-a-cell-04-".repeat(4)}?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Graft-Robotics&algorithm=SHA1&digits=6&period=30`,
  ];

  for (const uri of uris) {
    const qr = generateQrMatrix(uri);
    assert(qr.version >= 1 && qr.version <= 10, `Expected version 1-10, got ${qr.version}`);
    assert.equal(qr.ecLevel, "M");
    assert(qr.mask >= 0 && qr.mask <= 7, `Expected mask 0-7, got ${qr.mask}`);
    assert.equal(qr.size, 17 + 4 * qr.version);
    assert.equal(qr.modules.length, qr.size);
    for (const row of qr.modules) {
      assert.equal(row.length, qr.size);
      for (const cell of row) assert(cell === 0 || cell === 1);
    }

    // Verify all 3 standard 7x7 finder patterns (top-left, top-right, bottom-left)
    const finderOrigins = [
      [0, 0],
      [0, qr.size - 7],
      [qr.size - 7, 0],
    ];
    for (const [r0, c0] of finderOrigins) {
      for (let dr = 0; dr < 7; dr += 1) {
        for (let dc = 0; dc < 7; dc += 1) {
          const expected =
            dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) ? 1 : 0;
          assert.equal(
            qr.modules[r0 + dr][c0 + dc],
            expected,
            `Finder pattern mismatch at (${r0 + dr},${c0 + dc}) for v${qr.version}`,
          );
        }
      }
    }

    // Verify fixed dark module & timing alternation
    assert.equal(qr.modules[qr.size - 8][8], 1, "Fixed dark module must be dark");
    for (let i = 8; i < qr.size - 8; i += 1) {
      const expected = i % 2 === 0 ? 1 : 0;
      assert.equal(qr.modules[6][i], expected, `Horizontal timing mismatch at col ${i}`);
      assert.equal(qr.modules[i][6], expected, `Vertical timing mismatch at row ${i}`);
    }

    const svg = renderQrSvg(uri);
    assert(svg.startsWith("<svg ") && svg.endsWith("</svg>"), "Expected clean inline <svg>...</svg>");
    assert(svg.includes("<rect ") && svg.includes("<path d=\"M"), "Expected background <rect> and module <path>");
    assert(!/https?:\/\//i.test(svg), "Inline QR <svg> must contain zero http(s) URLs");
    const expectedDim = (qr.size + 8) * 4;
    assert(svg.includes(`viewBox="0 0 ${expectedDim} ${expectedDim}"`), "Unexpected default SVG viewBox dimensions");
  }

  // Verify custom options including quietZone=0
  const compactSvg = renderQrSvg(uris[0], { moduleSize: 3, quietZone: 0, dark: "#000000", light: "#fefefe" });
  const m0 = generateQrMatrix(uris[0]);
  assert(compactSvg.includes(`viewBox="0 0 ${m0.size * 3} ${m0.size * 3}"`), "quietZone=0 must not fall back to 4");
  assert(compactSvg.includes('fill="#000000"') && compactSvg.includes('fill="#fefefe"'));
  assert(!/https?:\/\//i.test(compactSvg));
});

test("enrollTotpWithQrSvg: persists 0600 key, returns valid CSP-safe qrSvg, verifies TOTP, and leaks zero secrets", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-totp-qr-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "bob-totp-qr", preset: "so-arm101" });
    const t0 = 1_750_000_050_000;
    const enrolled = enrollTotpWithQrSvg(wsDir, { accountName: "bob-totp-qr", nowMs: t0 });

    assert.equal(enrolled.ok, true);
    assert.equal(enrolled.issuer, "Graft-Robotics");
    assert.equal(enrolled.accountName, "bob-totp-qr");
    assert(enrolled.otpauthUri.startsWith("otpauth://totp/Graft-Robotics:bob-totp-qr?secret="));
    assert(typeof enrolled.qrSvg === "string" && enrolled.qrSvg.startsWith("<svg ") && enrolled.qrSvg.endsWith("</svg>"));
    assert(!/https?:\/\//i.test(enrolled.qrSvg), "Enrolled QR SVG must contain zero external http(s) links");

    // Key file permissions MUST be 0600
    const mode = fs.statSync(path.join(wsDir, AUTONOMY_TOTP_REL)).mode & 0o777;
    assert.equal(mode, 0o600, `Expected 0600 permissions on autonomy_totp.key, got 0${mode.toString(8)}`);

    // TOTP code generated from enrolled secret verifies cleanly
    const code = generateTotpCode(enrolled.secretBase32, { timestampMs: t0 });
    const ver = verify2faCode(wsDir, code, { nowMs: t0 });
    assert.equal(ver.ok, true);
    assert.equal(ver.factor, "totp_rfc6238");

    // get2faStatus, readAutonomyLeaseSummary, and audit_log.jsonl MUST NEVER leak secretBase32 or otpauthUri
    const st = get2faStatus(wsDir, { nowMs: t0 });
    const summary = readAutonomyLeaseSummary(wsDir, { nowMs: t0 });
    const auditRaw = fs.readFileSync(path.join(wsDir, ".robot-gate", "audit_log.jsonl"), "utf8");
    for (const [label, text] of [
      ["get2faStatus", JSON.stringify(st)],
      ["readAutonomyLeaseSummary", JSON.stringify(summary)],
      ["audit_log.jsonl", auditRaw],
    ]) {
      assert(!text.includes(enrolled.secretBase32), `${label} must never leak secretBase32`);
      assert(!text.includes(enrolled.otpauthUri), `${label} must never leak otpauthUri`);
      assert(!text.includes("otpauth://"), `${label} must never leak otpauth:// URI`);
    }
    assert.equal(st.totpEnrolled, true);
    assert.equal(summary.twoFa.totpEnrolled, true);
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("Remembered TOTP device protection (forceRotate guard) and single-use LAN Auth QR session flow", () => {
  const wsDir = fs.mkdtempSync(path.join(os.tmpdir(), "graft-auth-qr-"));
  try {
    scaffoldCell({ workspaceDir: wsDir, cellName: "bob-auth-qr", preset: "so-arm101" });
    const t0 = 1_750_001_000_000;

    // Auth QR refuses before device registration
    const preEnroll = createAuthQrSession(wsDir, { approveBaseUrl: "https://192.168.68.94:8789", nowMs: t0 });
    assert.equal(preEnroll.ok, false);
    assert.equal(preEnroll.code, "TOTP_NOT_ENROLLED");

    // First setup succeeds with crisp #000000-on-white QR SVG
    const first = enrollTotpWithQrSvg(wsDir, { accountName: "bob-auth-qr", nowMs: t0 });
    assert.equal(first.ok, true);
    assert(first.qrSvg.includes('fill="#000000"') && first.qrSvg.includes('fill="#ffffff"'));

    // Accidental second setup call MUST NOT overwrite existing key
    const dup = enrollTotpWithQrSvg(wsDir, { accountName: "bob-auth-qr", nowMs: t0 + 1_000 });
    assert.equal(dup.ok, false);
    assert.equal(dup.alreadyEnrolled, true);
    assert.equal(dup.code, "TOTP_ALREADY_ENROLLED");

    // Original key still works and is intact
    const st = get2faStatus(wsDir, { nowMs: t0 + 1_000 });
    assert.equal(st.totpEnrolled, true);
    assert.equal(st.totpAccountName, "bob-auth-qr");
    assert(st.totpEnrolledAtUtc);

    // Create single-use 120s Auth QR session
    const sess = createAuthQrSession(wsDir, {
      approveBaseUrl: "https://192.168.68.94:8789",
      ttlMinutes: 120,
      nowMs: t0 + 2_000,
    });
    assert.equal(sess.ok, true);
    assert(sess.sessionId.startsWith("auth-"));
    assert(sess.authUrl.startsWith("https://192.168.68.94:8789/auth?session="));
    assert(sess.qrSvg.startsWith("<svg ") && sess.qrSvg.includes('fill="#000000"'));
    const sessMode = fs.statSync(path.join(wsDir, AUTONOMY_AUTH_SESSION_REL)).mode & 0o777;
    assert.equal(sessMode, 0o600);

    // Polling before phone approval stays pending
    const pend = consumeAuthQrSession(wsDir, sess.sessionId, { nowMs: t0 + 5_000 });
    assert.equal(pend.ok, true);
    assert.equal(pend.status, "pending");

    // Wrong 6-digit code fails closed
    const badCode = first.currentCode === "000000" ? "999999" : "000000";
    const badApprove = approveAuthQrSession(wsDir, { sessionId: sess.sessionId, totpCode: badCode, nowMs: t0 + 6_000 });
    assert.equal(badApprove.ok, false);

    // Valid TOTP approves the Auth QR session
    const goodCode = generateTotpCode(first.secretBase32, { timestampMs: t0 + 7_000 });
    const approved = approveAuthQrSession(wsDir, { sessionId: sess.sessionId, totpCode: goodCode, nowMs: t0 + 7_000 });
    assert.equal(approved.ok, true);
    assert.equal(approved.status, "approved");
    assert.equal(approved.factor, "totp_rfc6238");

    // Consuming approved session succeeds once, then rejects replay
    const consumed = consumeAuthQrSession(wsDir, sess.sessionId, { nowMs: t0 + 8_000 });
    assert.equal(consumed.ok, true);
    assert.equal(consumed.status, "approved");
    assert.equal(consumed.ttlMinutes, 120);
    const replay = consumeAuthQrSession(wsDir, sess.sessionId, { nowMs: t0 + 9_000 });
    assert.equal(replay.ok, false);
    assert.equal(replay.code, "AUTH_SESSION_USED");

    // Explicit forceRotate=true replaces the key cleanly
    const rotated = enrollTotpWithQrSvg(wsDir, { accountName: "bob-auth-qr", forceRotate: true, nowMs: t0 + 40_000 });
    assert.equal(rotated.ok, true);
    assert.notEqual(rotated.secretBase32, first.secretBase32);
  } finally {
    fs.rmSync(wsDir, { recursive: true, force: true });
  }
});

test("workbench-mcp.mjs: reports 0.6.4, enrolls offline TOTP QR via app_set_trust_tier, and unlocks L3 with enrolled TOTP code", async () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "graft-mcp-totp-"));
  const wsDir = path.join(tmpRoot, "bob-cell");
  const dataDir = path.join(tmpRoot, "data");
  fs.mkdirSync(wsDir, { recursive: true });
  fs.mkdirSync(dataDir, { recursive: true });
  scaffoldCell({ workspaceDir: wsDir, cellName: "bob-cell", preset: "so-arm101" });

  const mcpPath = path.join(__dirname, "workbench-mcp.mjs");
  const proc = spawn(process.execPath, [mcpPath], {
    cwd: wsDir,
    env: {
      ...process.env,
      GRAFT_DATA_DIR: dataDir,
      GRAFT_WORKSPACE_DIR: wsDir,
      GRAFT_CELL_URL: "http://127.0.0.1:18785",
      GRAFT_GATEWAY_URL: "http://127.0.0.1:18080",
      GRAFT_DEPTH_URL: "http://127.0.0.1:18787",
    },
    stdio: ["pipe", "pipe", "pipe"],
  });

  let nextId = 1;
  const pending = new Map();
  const rl = readline.createInterface({ input: proc.stdout, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const t = line.trim();
    if (!t) return;
    let msg;
    try {
      msg = JSON.parse(t);
    } catch {
      return;
    }
    if (msg.id !== undefined && pending.has(msg.id)) {
      const entry = pending.get(msg.id);
      clearTimeout(entry.timer);
      pending.delete(msg.id);
      if (msg.error) entry.reject(new Error(msg.error.message));
      else entry.resolve(msg.result);
    }
  });

  const rpc = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`Timeout waiting for ${method}`));
      }, 10000);
      pending.set(id, { resolve, reject, timer });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });

  try {
    const init = await rpc("initialize", {
      protocolVersion: "2025-03-26",
      capabilities: {},
      clientInfo: { name: "totp-test", version: "1.0.0" },
    });
    assert.equal(init.serverInfo.name, "graft-robotics-workbench");
    assert.equal(init.serverInfo.version, "0.6.4");
    proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized", params: {} })}\n`);

    const enrollRes = await rpc("tools/call", {
      name: "app_set_trust_tier",
      arguments: { workspaceDir: wsDir, enrollTotp: true },
    });
    assert(!enrollRes.isError, "app_set_trust_tier({ enrollTotp: true }) must succeed");
    const sc = enrollRes.structuredContent;
    assert.equal(sc.ok, true);
    assert(sc.totpEnrollment && sc.totpEnrollment.qrSvg.startsWith("<svg "));
    assert(!/https?:\/\//i.test(sc.totpEnrollment.qrSvg));
    assert.equal(sc.totpEnrollment.accountName, "bob-cell");
    assert.equal(sc.autonomyLease.twoFa.totpEnrolled, true);
    assert(!JSON.stringify(sc.autonomyLease).includes(sc.totpEnrollment.secretBase32));
    assert(!String(enrollRes.content?.[0]?.text || "").includes(sc.totpEnrollment.secretBase32));

    // Plaintext secret must never be written to audit_log.jsonl
    const auditText = fs.readFileSync(path.join(wsDir, ".robot-gate", "audit_log.jsonl"), "utf8");
    assert(!auditText.includes(sc.totpEnrollment.secretBase32));
    assert(!auditText.includes("otpauth://"));

    // Unlock L3_FROZEN using a 6-digit TOTP code generated from the enrolled secret
    const code = generateTotpCode(sc.totpEnrollment.secretBase32);
    const l3Res = await rpc("tools/call", {
      name: "app_set_trust_tier",
      arguments: {
        workspaceDir: wsDir,
        level: "L3_FROZEN",
        humanConfirmed: true,
        workspaceClear: true,
        estopVerified: true,
        authCode: code,
        leaseMinutes: 60,
        heartbeatTimeoutS: 30,
      },
    });
    assert(!l3Res.isError, `L3 unlock with enrolled TOTP failed: ${l3Res.content?.[0]?.text}`);
    assert.equal(l3Res.structuredContent.trustTier, "L3_FROZEN");
    assert.equal(l3Res.structuredContent.trustChange.authFactor, "totp_rfc6238");

    // Second enrollTotp without forceRotate refuses to overwrite remembered device
    const dupEnroll = await rpc("tools/call", {
      name: "app_set_trust_tier",
      arguments: { workspaceDir: wsDir, enrollTotp: true },
    });
    assert.equal(dupEnroll.isError, true);
    assert.equal(dupEnroll.structuredContent.code, "TOTP_ALREADY_ENROLLED");

    // Request Auth via QR, approve on phone side, then pollAuthSession unlocks L3 cleanly
    const authQrRes = await rpc("tools/call", {
      name: "app_set_trust_tier",
      arguments: { workspaceDir: wsDir, authQr: true, leaseMinutes: 90 },
    });
    assert(!authQrRes.isError, `authQr failed: ${authQrRes.content?.[0]?.text}`);
    const authSessionId = authQrRes.structuredContent.authQrSession.sessionId;
    assert(authSessionId && authQrRes.structuredContent.authQrSession.qrSvg.startsWith("<svg "));

    const nextStepMs = Date.now() + 31_000;
    const nextCode = generateTotpCode(sc.totpEnrollment.secretBase32, { timestampMs: nextStepMs });
    const phoneOk = approveAuthQrSession(wsDir, { sessionId: authSessionId, totpCode: nextCode, nowMs: nextStepMs });
    assert.equal(phoneOk.ok, true, `phone approval failed: ${JSON.stringify(phoneOk)}`);

    const pollUnlock = await rpc("tools/call", {
      name: "app_set_trust_tier",
      arguments: {
        workspaceDir: wsDir,
        level: "L3_FROZEN",
        humanConfirmed: true,
        workspaceClear: true,
        estopVerified: true,
        pollAuthSession: authSessionId,
      },
    });
    assert(!pollUnlock.isError, `pollAuthSession unlock failed: ${pollUnlock.content?.[0]?.text}`);
    assert.equal(pollUnlock.structuredContent.trustTier, "L3_FROZEN");
    assert.equal(pollUnlock.structuredContent.authQrUnlocked, true);

    // open_workbench includes crisp native helperSensorPair QRs & watch_space learning_sweep_plan succeeds
    const wbRes = await rpc("tools/call", {
      name: "open_workbench",
      arguments: { tab: "cell", workspaceDir: wsDir },
    });
    assert(!wbRes.isError);
    assert(wbRes.structuredContent.helperSensorPair?.browserQrSvg?.startsWith("<svg "));
    assert(wbRes.structuredContent.helperSensorPair?.appQrSvg?.startsWith("<svg "));

    const sweepRes = await rpc("tools/call", {
      name: "watch_space",
      arguments: { action: "learning_sweep_plan", workspaceDir: wsDir },
    });
    assert(!sweepRes.isError, `learning_sweep_plan failed: ${sweepRes.content?.[0]?.text}`);
    assert.equal(sweepRes.structuredContent.learningSweep.ok, true);
    assert(sweepRes.structuredContent.worldModel.accessories.length >= 3);
    assert(sweepRes.structuredContent.helperSensorPair?.browserQrSvg?.startsWith("<svg "));

    // Multi-camera annotate_scene + get_scene_marks correlates the same physical object across OAK-D & Wrist
    const mOakd = await rpc("tools/call", {
      name: "annotate_scene",
      arguments: {
        workspaceDir: wsDir,
        label: "red_block",
        entityId: "red_block",
        cameraSource: "oakd-lite",
        role: "object",
        kind: "box",
        x: 0.61,
        y: 0.71,
        w: 0.04,
        h: 0.09,
        note: "32x16x10mm LEGO brick",
      },
    });
    assert(!mOakd.isError, `annotate_scene oakd failed: ${mOakd.content?.[0]?.text}`);
    const mWrist = await rpc("tools/call", {
      name: "annotate_scene",
      arguments: {
        workspaceDir: wsDir,
        label: "red block - same red_block detected by the OAK-D",
        cameraSource: "usb-webcam",
        role: "object",
        kind: "box",
        x: 0.1,
        y: 0.06,
        w: 0.34,
        h: 0.6,
      },
    });
    assert(!mWrist.isError, `annotate_scene wrist failed: ${mWrist.content?.[0]?.text}`);
    assert.equal(mWrist.structuredContent.mark.entityId, "red_block");
    assert.equal(mWrist.structuredContent.correlations.correlatedCount, 1);
    const getMarks = await rpc("tools/call", {
      name: "get_scene_marks",
      arguments: { workspaceDir: wsDir },
    });
    assert(!getMarks.isError);
    assert.equal(getMarks.structuredContent.correlations.correlatedCount, 1);
    assert.equal(getMarks.structuredContent.correlations.commonReferences[0].cameraCount, 2);
  } finally {
    try {
      proc.stdin.end();
      proc.kill("SIGKILL");
    } catch {
      // ignore
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});
