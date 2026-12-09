import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  buildCellProfileSummary,
  clearDefaultProfileCell,
  discoverLocalRealCells,
  isEphemeralTestPath,
  readCellProfile,
  recordCellActivity,
  resolveInitialCellWorkspace,
  resolveProfileFilePath,
  setDefaultProfileCell,
} from "../cell-profile.mjs";

function makeFakeCell(rootDir, name, { cellId = name, preset = "so-arm101" } = {}) {
  const dir = path.join(rootDir, name);
  fs.mkdirSync(path.join(dir, ".robot-gate"), { recursive: true });
  fs.writeFileSync(path.join(dir, "ROBOT.md"), `---\ncell_id: ${cellId}\npreset: ${preset}\n---\n# ${cellId}\n`);
  fs.writeFileSync(
    path.join(dir, ".robot-gate", "envelope.json"),
    JSON.stringify({ cell_id: cellId, preset, workspace: { min_m: [0, -0.2, 0], max_m: [0.3, 0.2, 0.3] } }, null, 2),
  );
  return dir;
}

test("new user with zero real cells gracefully falls back to demo-arm sandbox", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cell-prof-new-"));
  const homeDir = path.join(tmp, "home");
  const cwd = path.join(tmp, "empty-cwd");
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(cwd, { recursive: true });
  const env = { GRAFT_DATA_DIR: path.join(tmp, "data") };

  const res = resolveInitialCellWorkspace({ cwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(res.resolvedFrom, "new_user_demo");
  assert.equal(res.isRealCell, false);
  assert.equal(res.workspaceDir, path.resolve(cwd));
});

test("resolution priority: explicit > cwd_cell > profile_default > last_connected > last_opened > discovered_local", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cell-prof-prio-"));
  const homeDir = path.join(tmp, "home");
  const emptyCwd = path.join(tmp, "empty-project");
  fs.mkdirSync(homeDir, { recursive: true });
  fs.mkdirSync(emptyCwd, { recursive: true });

  const env = { GRAFT_DATA_DIR: path.join(tmp, "data") };
  const bobCell = makeFakeCell(homeDir, "bob", { cellId: "bob-so-arm101", preset: "so-arm101" });
  const cncCell = makeFakeCell(path.join(homeDir, "cells"), "haas-vf2", { cellId: "haas-vf2-bay1", preset: "ur10e" });
  const rfeCell = makeFakeCell(path.join(homeDir, "cells"), "rfe-ur5e", { cellId: "rfe-ur5e-01", preset: "ur5e" });

  // 1. Auto-discovers real local signed cell instead of demo-arm even with empty profile.
  const disc = resolveInitialCellWorkspace({ cwd: emptyCwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(disc.resolvedFrom, "discovered_local");
  assert.equal(disc.isRealCell, true);
  assert.ok([bobCell, cncCell, rfeCell].includes(disc.workspaceDir));

  // 2. Last opened cell beats discovered local.
  recordCellActivity(rfeCell, { connected: false, env, homeDir });
  const opened = resolveInitialCellWorkspace({ cwd: emptyCwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(opened.resolvedFrom, "last_opened");
  assert.equal(opened.workspaceDir, rfeCell);

  // 3. Last connected cell beats last opened.
  recordCellActivity(bobCell, { connected: true, env, homeDir });
  const lastConn = resolveInitialCellWorkspace({ cwd: emptyCwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(lastConn.resolvedFrom, "last_connected");
  assert.equal(lastConn.workspaceDir, bobCell);

  // 4. Pinned Profile Default beats last connected.
  setDefaultProfileCell(cncCell, { env, homeDir });
  const def = resolveInitialCellWorkspace({ cwd: emptyCwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(def.resolvedFrom, "profile_default");
  assert.equal(def.workspaceDir, cncCell);

  // 5. Real cell in cwd beats profile default.
  const cwdHit = resolveInitialCellWorkspace({ cwd: rfeCell, env, homeDir, allowHomeDiscovery: true });
  assert.equal(cwdHit.resolvedFrom, "cwd_cell");
  assert.equal(cwdHit.workspaceDir, rfeCell);

  // 6. Explicit workspaceDir beats everything.
  const expHit = resolveInitialCellWorkspace({ explicitDir: bobCell, cwd: rfeCell, env, homeDir, allowHomeDiscovery: true });
  assert.equal(expHit.resolvedFrom, "explicit");
  assert.equal(expHit.workspaceDir, bobCell);

  // 7. Clearing default falls back cleanly to last_connected (bobCell).
  clearDefaultProfileCell({ env, homeDir });
  const afterClear = resolveInitialCellWorkspace({ cwd: emptyCwd, env, homeDir, allowHomeDiscovery: true });
  assert.equal(afterClear.resolvedFrom, "last_connected");
  assert.equal(afterClear.workspaceDir, bobCell);
});

test("anti-poisoning ignores ephemeral /tmp and pytest dirs in non-isolated user profile", () => {
  const fakeTmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "cell-prof-home-"));
  const xdgConfig = path.join(fakeTmpHome, "xdg");
  const env = { XDG_CONFIG_HOME: xdgConfig };

  // Confirm cross-client profile path lands inside XDG_CONFIG_HOME/graft-robotics/cell-profile.json,
  // even when Claude Code passes a persistent GRAFT_DATA_DIR (${CLAUDE_PLUGIN_DATA}).
  assert.equal(
    resolveProfileFilePath({ env, homeDir: fakeTmpHome }),
    path.join(xdgConfig, "graft-robotics", "cell-profile.json"),
  );
  assert.equal(
    resolveProfileFilePath({
      env: { ...env, GRAFT_DATA_DIR: "/home/example/.claude/plugins/data/graft-robotics" },
      homeDir: fakeTmpHome,
    }),
    path.join(xdgConfig, "graft-robotics", "cell-profile.json"),
  );
  assert.equal(isEphemeralTestPath("/tmp/pytest-of-craigm26/pytest-16/plugin-cell"), true);

  // Attempt to record an ephemeral /tmp pytest cell into user profile -> must be ignored.
  const pytestCell = makeFakeCell(fakeTmpHome, "pytest-of-user-cell", { cellId: "ephemeral-cell" });
  recordCellActivity(pytestCell, { connected: true, setAsDefault: true, env, homeDir: fakeTmpHome });
  const prof = readCellProfile({ env, homeDir: fakeTmpHome });
  assert.equal(prof.defaultCellDir, null);
  assert.equal(prof.lastConnectedCellDir, null);
  assert.equal(prof.recentCells.length, 0);

  // Active workspace file poisoned with /tmp/pytest-... is ignored for non-isolated users.
  const activeWsFile = path.join(fakeTmpHome, "active-workspace.json");
  fs.writeFileSync(activeWsFile, JSON.stringify({ workspaceDir: pytestCell }));
  const res = resolveInitialCellWorkspace({
    activeWorkspaceFile: activeWsFile,
    cwd: fakeTmpHome,
    env,
    homeDir: fakeTmpHome,
    allowHomeDiscovery: false,
  });
  assert.equal(res.resolvedFrom, "new_user_demo");
});

test("buildCellProfileSummary merges default, last connected, live, and discovered cells cleanly", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cell-prof-sum-"));
  const homeDir = path.join(tmp, "home");
  const env = { GRAFT_DATA_DIR: path.join(tmp, "data") };
  const bobCell = makeFakeCell(homeDir, "bob", { cellId: "bob-so-arm101", preset: "so-arm101" });
  const urCell = makeFakeCell(path.join(homeDir, "cells"), "ur5e-lab", { cellId: "rfe-ur5e-01", preset: "ur5e" });

  recordCellActivity(bobCell, { connected: true, env, homeDir });
  setDefaultProfileCell(urCell, { env, homeDir });

  const discovered = discoverLocalRealCells({ env, homeDir, allowHomeDiscovery: true });
  assert.equal(discovered.length, 2);

  const summary = buildCellProfileSummary(urCell, {
    resolvedFrom: "profile_default",
    liveCellDir: bobCell,
    env,
    homeDir,
    allowHomeDiscovery: true,
  });
  assert.equal(summary.isDefaultProfileCell, true);
  assert.equal(summary.defaultCellDir, urCell);
  assert.equal(summary.lastConnectedCellDir, bobCell);
  assert.equal(summary.knownCells.length, 2);
  // Live cell sorts first in knownCells.
  assert.equal(summary.knownCells[0].workspaceDir, bobCell);
  assert.equal(summary.knownCells[0].isLiveConnected, true);
  assert.equal(summary.knownCells[1].workspaceDir, urCell);
  assert.equal(summary.knownCells[1].isDefault, true);
});
