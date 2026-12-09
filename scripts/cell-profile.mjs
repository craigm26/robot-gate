/**
 * Cross-Client Graft Robotics Cell Profile & Smart Startup Resolver
 * Zero-dependency Node ESM (>=20).
 *
 * Shared persistently across Antigravity, Claude Code, and Claude Desktop at:
 *   ~/.config/graft-robotics/cell-profile.json (mode 0600, atomic write)
 *   (or $GRAFT_DATA_DIR/cell-profile.json when isolated for tests/containers).
 *
 * Resolution priority when no explicit workspaceDir is passed:
 *   1. Real signed cell in $GRAFT_WORKSPACE_DIR or current working directory ("cwd_cell")
 *   2. Live connected robot-gate (:8785) cell on disk ("live_bridge", bound async)
 *   3. User's pinned Profile Default cell ("profile_default")
 *   4. Last Connected real cell ("last_connected")
 *   5. Last Opened real cell from active-workspace.json or recentCells ("last_opened")
 *   6. Auto-discovered local signed cell on disk (~/bob, ~/robot, ~/cell, ~/cells/*) ("discovered_local")
 *   7. Uninitialized demo-arm sandbox ONLY for completely new users ("new_user_demo")
 *
 * Anti-poisoning: ephemeral /tmp & pytest directories never overwrite persistent
 * user profile entries when GRAFT_DATA_DIR is unset.
 *
 * Safety boundary: 0 PL/SIL workspace selection metadata only; every cell still
 * loads in L0_OBSERVE (motors locked) and requires a hardwired ISO 13850 E-stop.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const CELL_PROFILE_SCHEMA = "graft.cell_profile/0.1";
const MAX_RECENT_CELLS = 12;

export function hasCellCharterOnDisk(dirPath) {
  if (!dirPath || typeof dirPath !== "string") return false;
  try {
    const abs = path.resolve(dirPath);
    return (
      fs.existsSync(path.join(abs, "ROBOT.md")) ||
      fs.existsSync(path.join(abs, ".robot-gate", "envelope.json")) ||
      fs.existsSync(path.join(abs, "envelope.json"))
    );
  } catch {
    return false;
  }
}

export function isEphemeralTestPath(dirPath) {
  if (!dirPath || typeof dirPath !== "string") return false;
  try {
    const abs = path.resolve(dirPath);
    const tmp = path.resolve(os.tmpdir());
    if (abs === tmp || abs.startsWith(tmp + path.sep)) return true;
    if (abs.startsWith("/tmp/") || abs.startsWith("/private/tmp/")) return true;
    if (/(?:^|[\\/])(?:pytest-of-|graft-val-|rg-test-)/i.test(abs)) return true;
    return false;
  } catch {
    return false;
  }
}

export function isIsolatedDataDir(env = process.env) {
  if (env?.GRAFT_TEST_ISOLATED === "1") return true;
  if (typeof env?.GRAFT_PROFILE_FILE === "string" && env.GRAFT_PROFILE_FILE.trim()) return true;
  if (typeof env?.GRAFT_DATA_DIR === "string" && env.GRAFT_DATA_DIR.trim()) {
    // Only treat ephemeral /tmp test dirs as isolated test harnesses; real persistent
    // plugin data dirs (such as Claude Code's ${CLAUDE_PLUGIN_DATA}) share the user's
    // cross-client ~/.config/graft-robotics/cell-profile.json with Antigravity.
    return isEphemeralTestPath(env.GRAFT_DATA_DIR.trim());
  }
  return false;
}

export function resolveProfileFilePath({ env = process.env, homeDir = os.homedir() } = {}) {
  if (typeof env?.GRAFT_PROFILE_FILE === "string" && env.GRAFT_PROFILE_FILE.trim()) {
    return path.resolve(env.GRAFT_PROFILE_FILE.trim());
  }
  if (typeof env?.GRAFT_DATA_DIR === "string" && env.GRAFT_DATA_DIR.trim() && isIsolatedDataDir(env)) {
    return path.join(path.resolve(env.GRAFT_DATA_DIR.trim()), "cell-profile.json");
  }
  const xdg = typeof env?.XDG_CONFIG_HOME === "string" && env.XDG_CONFIG_HOME.trim()
    ? path.resolve(env.XDG_CONFIG_HOME.trim())
    : path.join(homeDir, ".config");
  return path.join(xdg, "graft-robotics", "cell-profile.json");
}

function safeReadJson(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function safeReadText(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return "";
  }
}

function writeJsonAtomic(filePath, obj, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", { mode });
  fs.renameSync(tmp, filePath);
}

export function readCellBriefFromDisk(dirPath) {
  if (!dirPath || typeof dirPath !== "string") return null;
  const abs = path.resolve(dirPath);
  if (!hasCellCharterOnDisk(abs)) return null;

  let cellName = path.basename(abs);
  let preset = null;
  let mtimeMs = 0;

  const envJson =
    safeReadJson(path.join(abs, ".robot-gate", "envelope.json")) ||
    safeReadJson(path.join(abs, "envelope.json"));
  if (envJson && typeof envJson === "object") {
    if (typeof envJson.cell_id === "string" && envJson.cell_id.trim()) cellName = envJson.cell_id.trim();
    else if (typeof envJson.cellName === "string" && envJson.cellName.trim()) cellName = envJson.cellName.trim();
    if (typeof envJson.preset === "string" && envJson.preset.trim()) preset = envJson.preset.trim();
    else if (typeof envJson.embodiment === "string" && envJson.embodiment.trim()) preset = envJson.embodiment.trim();
  }

  const robotMdPath = path.join(abs, "ROBOT.md");
  const robotMd = safeReadText(robotMdPath);
  if (robotMd) {
    const idMatch = robotMd.match(/^\s*(?:cell_id|cell_name|name)\s*:\s*["']?([^"'\n#]+)["']?/m);
    if (idMatch && idMatch[1].trim() && (!envJson || cellName === path.basename(abs))) {
      cellName = idMatch[1].trim();
    }
    if (!preset) {
      const preMatch = robotMd.match(/^\s*(?:preset|embodiment|robot_type)\s*:\s*["']?([^"'\n#]+)["']?/m);
      if (preMatch && preMatch[1].trim()) preset = preMatch[1].trim();
    }
  }

  const gateYaml = safeReadText(path.join(abs, "gate.yaml"));
  if (!preset && gateYaml) {
    const embMatch = gateYaml.match(/^\s*(?:embodiment|preset)\s*:\s*["']?([^"'\n#]+)["']?/m);
    if (embMatch && embMatch[1].trim()) preset = embMatch[1].trim();
  }

  for (const probe of [
    path.join(abs, ".robot-gate", "gate_receipt.json"),
    path.join(abs, ".robot-gate", "envelope.json"),
    robotMdPath,
  ]) {
    try {
      const st = fs.statSync(probe);
      if (st.mtimeMs > mtimeMs) mtimeMs = st.mtimeMs;
    } catch {
      // ignore
    }
  }

  return {
    workspaceDir: abs,
    cellName,
    preset: preset || "so-arm101",
    mtimeMs,
  };
}

function normalizeProfile(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const recentRaw = Array.isArray(src.recentCells) ? src.recentCells : [];
  const seen = new Set();
  const recentCells = [];
  for (const item of recentRaw) {
    if (!item || typeof item.workspaceDir !== "string" || !item.workspaceDir.trim()) continue;
    const abs = path.resolve(item.workspaceDir.trim());
    if (seen.has(abs)) continue;
    seen.add(abs);
    recentCells.push({
      workspaceDir: abs,
      cellName: typeof item.cellName === "string" && item.cellName.trim() ? item.cellName.trim() : path.basename(abs),
      preset: typeof item.preset === "string" && item.preset.trim() ? item.preset.trim() : null,
      lastOpenedAt: typeof item.lastOpenedAt === "string" ? item.lastOpenedAt : null,
      lastConnectedAt: typeof item.lastConnectedAt === "string" ? item.lastConnectedAt : null,
    });
    if (recentCells.length >= MAX_RECENT_CELLS) break;
  }
  const cleanDir = (v) => (typeof v === "string" && v.trim() ? path.resolve(v.trim()) : null);
  return {
    schema: CELL_PROFILE_SCHEMA,
    updatedAt: typeof src.updatedAt === "string" ? src.updatedAt : null,
    defaultCellDir: cleanDir(src.defaultCellDir),
    lastConnectedCellDir: cleanDir(src.lastConnectedCellDir),
    lastOpenedCellDir: cleanDir(src.lastOpenedCellDir),
    recentCells,
  };
}

export function readCellProfile(opts = {}) {
  const filePath = resolveProfileFilePath(opts);
  return normalizeProfile(safeReadJson(filePath));
}

export function writeCellProfile(profile, opts = {}) {
  const filePath = resolveProfileFilePath(opts);
  const next = {
    ...normalizeProfile(profile),
    schema: CELL_PROFILE_SCHEMA,
    updatedAt: new Date().toISOString(),
  };
  try {
    writeJsonAtomic(filePath, next, 0o600);
  } catch {
    // non-fatal
  }
  return next;
}

export function shouldPersistDirToProfile(dirPath, { env = process.env } = {}) {
  if (!dirPath || typeof dirPath !== "string" || !dirPath.trim()) return false;
  const abs = path.resolve(dirPath.trim());
  if (!hasCellCharterOnDisk(abs)) return false;
  if (!isIsolatedDataDir(env) && isEphemeralTestPath(abs)) return false;
  return true;
}

export function recordCellActivity(
  dirPath,
  { cellName = null, preset = null, connected = false, setAsDefault = false, clearDefault = false, env = process.env, homeDir = os.homedir() } = {},
) {
  const opts = { env, homeDir };
  const profile = readCellProfile(opts);

  if (clearDefault) {
    profile.defaultCellDir = null;
    if (!dirPath) return writeCellProfile(profile, opts);
  }

  if (!shouldPersistDirToProfile(dirPath, opts)) {
    return clearDefault ? writeCellProfile(profile, opts) : profile;
  }

  const abs = path.resolve(dirPath);
  const diskBrief = readCellBriefFromDisk(abs);
  const now = new Date().toISOString();
  const prevIdx = profile.recentCells.findIndex((c) => path.resolve(c.workspaceDir) === abs);
  const prev = prevIdx >= 0 ? profile.recentCells[prevIdx] : null;

  const entry = {
    workspaceDir: abs,
    cellName: (typeof cellName === "string" && cellName.trim()) || diskBrief?.cellName || prev?.cellName || path.basename(abs),
    preset: (typeof preset === "string" && preset.trim()) || diskBrief?.preset || prev?.preset || null,
    lastOpenedAt: now,
    lastConnectedAt: connected ? now : (prev?.lastConnectedAt || null),
  };

  const remaining = profile.recentCells.filter((c) => path.resolve(c.workspaceDir) !== abs);
  profile.recentCells = [entry, ...remaining].slice(0, MAX_RECENT_CELLS);
  profile.lastOpenedCellDir = abs;
  if (connected) profile.lastConnectedCellDir = abs;
  if (setAsDefault) profile.defaultCellDir = abs;

  return writeCellProfile(profile, opts);
}

export function setDefaultProfileCell(dirPath, opts = {}) {
  if (!dirPath) return recordCellActivity(null, { ...opts, clearDefault: true });
  return recordCellActivity(dirPath, { ...opts, setAsDefault: true });
}

export function clearDefaultProfileCell(opts = {}) {
  return recordCellActivity(null, { ...opts, clearDefault: true });
}

export function discoverLocalRealCells({ env = process.env, homeDir = os.homedir(), allowHomeDiscovery = undefined } = {}) {
  const allowHome = allowHomeDiscovery !== undefined
    ? Boolean(allowHomeDiscovery)
    : (!isIsolatedDataDir(env) || env?.GRAFT_ALLOW_HOME_DISCOVERY === "1");

  const candidates = [];
  if (typeof env?.GRAFT_LIVE_CELL_DIR === "string" && env.GRAFT_LIVE_CELL_DIR.trim()) {
    candidates.push(path.resolve(env.GRAFT_LIVE_CELL_DIR.trim()));
  }

  if (allowHome) {
    for (const rel of ["bob", "robot", "cell"]) {
      candidates.push(path.join(homeDir, rel));
    }
    for (const parent of [
      path.join(homeDir, "cells"),
      path.join(homeDir, "robots"),
      path.join(homeDir, ".robot-gate", "cells"),
    ]) {
      try {
        if (!fs.existsSync(parent)) continue;
        for (const ent of fs.readdirSync(parent, { withFileTypes: true })) {
          if (ent.isDirectory() && !ent.name.startsWith(".")) {
            candidates.push(path.join(parent, ent.name));
          }
        }
      } catch {
        // ignore unreadable parent
      }
    }
  }

  const seen = new Set();
  const found = [];
  for (const cand of candidates) {
    const abs = path.resolve(cand);
    if (seen.has(abs)) continue;
    seen.add(abs);
    if (!isIsolatedDataDir(env) && isEphemeralTestPath(abs)) continue;
    const brief = readCellBriefFromDisk(abs);
    if (brief) found.push(brief);
  }
  found.sort((a, b) => (b.mtimeMs || 0) - (a.mtimeMs || 0));
  return found;
}

export function resolveInitialCellWorkspace({
  explicitDir = null,
  activeWorkspaceFile = null,
  cwd = process.cwd(),
  env = process.env,
  homeDir = os.homedir(),
  allowHomeDiscovery = undefined,
} = {}) {
  const opts = { env, homeDir, allowHomeDiscovery };
  const profile = readCellProfile(opts);
  const isolated = isIsolatedDataDir(env);

  const isUsableRealCell = (dirPath) => {
    if (!dirPath || typeof dirPath !== "string" || !dirPath.trim()) return false;
    const abs = path.resolve(dirPath.trim());
    if (!isolated && isEphemeralTestPath(abs)) return false;
    return hasCellCharterOnDisk(abs);
  };

  // 1. Explicit workspaceDir argument always wins.
  if (typeof explicitDir === "string" && explicitDir.trim()) {
    const abs = path.resolve(explicitDir.trim());
    return {
      workspaceDir: abs,
      resolvedFrom: "explicit",
      isRealCell: hasCellCharterOnDisk(abs),
      profile,
    };
  }

  // 2. Active real cell directly in GRAFT_WORKSPACE_DIR or current working directory.
  const envWs = typeof env?.GRAFT_WORKSPACE_DIR === "string" && env.GRAFT_WORKSPACE_DIR.trim()
    ? path.resolve(env.GRAFT_WORKSPACE_DIR.trim())
    : null;
  if (envWs && isUsableRealCell(envWs)) {
    return { workspaceDir: envWs, resolvedFrom: "cwd_cell", isRealCell: true, profile };
  }
  const absCwd = path.resolve(cwd || process.cwd());
  if (isUsableRealCell(absCwd)) {
    return { workspaceDir: absCwd, resolvedFrom: "cwd_cell", isRealCell: true, profile };
  }

  // 3. Pinned Profile Default cell.
  if (isUsableRealCell(profile.defaultCellDir)) {
    return { workspaceDir: profile.defaultCellDir, resolvedFrom: "profile_default", isRealCell: true, profile };
  }

  // 4. Last Connected real cell.
  if (isUsableRealCell(profile.lastConnectedCellDir)) {
    return { workspaceDir: profile.lastConnectedCellDir, resolvedFrom: "last_connected", isRealCell: true, profile };
  }

  // 5. Active workspace file (if pointing to a real non-ephemeral cell) or last opened / recentCells.
  if (activeWorkspaceFile) {
    const activeJson = safeReadJson(activeWorkspaceFile);
    if (isUsableRealCell(activeJson?.workspaceDir)) {
      return {
        workspaceDir: path.resolve(activeJson.workspaceDir),
        resolvedFrom: "last_opened",
        isRealCell: true,
        profile,
      };
    }
  }
  if (isUsableRealCell(profile.lastOpenedCellDir)) {
    return { workspaceDir: profile.lastOpenedCellDir, resolvedFrom: "last_opened", isRealCell: true, profile };
  }
  for (const recent of profile.recentCells) {
    if (isUsableRealCell(recent.workspaceDir)) {
      return { workspaceDir: recent.workspaceDir, resolvedFrom: "last_opened", isRealCell: true, profile };
    }
  }

  // 6. Auto-discovered local signed cell on disk (e.g., ~/bob, ~/robot, ~/cell, ~/cells/*).
  const discovered = discoverLocalRealCells(opts);
  if (discovered.length > 0) {
    return {
      workspaceDir: discovered[0].workspaceDir,
      resolvedFrom: "discovered_local",
      isRealCell: true,
      profile,
    };
  }

  // 7. Completely new user (zero real cells found) -> fallback to demo-arm onboarding sandbox.
  //    In isolated test mode, preserve active-workspace.json even if uninitialized.
  if (isolated && activeWorkspaceFile) {
    const activeJson = safeReadJson(activeWorkspaceFile);
    if (typeof activeJson?.workspaceDir === "string" && activeJson.workspaceDir.trim()) {
      return {
        workspaceDir: path.resolve(activeJson.workspaceDir.trim()),
        resolvedFrom: "new_user_demo",
        isRealCell: false,
        profile,
      };
    }
  }

  return {
    workspaceDir: envWs || absCwd,
    resolvedFrom: "new_user_demo",
    isRealCell: false,
    profile,
  };
}

export function buildCellProfileSummary(
  activeWorkspaceDir,
  { resolvedFrom = null, liveCellDir = null, env = process.env, homeDir = os.homedir(), allowHomeDiscovery = undefined } = {},
) {
  const opts = { env, homeDir, allowHomeDiscovery };
  const profile = readCellProfile(opts);
  const absActive = path.resolve(activeWorkspaceDir || process.cwd());
  const absLive = liveCellDir ? path.resolve(liveCellDir) : null;
  const discovered = discoverLocalRealCells(opts);

  const merged = new Map();
  const pushItem = (workspaceDir, extra = {}) => {
    if (!workspaceDir) return;
    const abs = path.resolve(workspaceDir);
    if (!isIsolatedDataDir(env) && isEphemeralTestPath(abs)) return;
    const disk = readCellBriefFromDisk(abs);
    if (!disk) return;
    const prev = merged.get(abs) || {};
    merged.set(abs, {
      workspaceDir: abs,
      cellName: extra.cellName || prev.cellName || disk.cellName,
      preset: extra.preset || prev.preset || disk.preset,
      lastOpenedAt: extra.lastOpenedAt || prev.lastOpenedAt || null,
      lastConnectedAt: extra.lastConnectedAt || prev.lastConnectedAt || null,
      isDefault: Boolean(profile.defaultCellDir && path.resolve(profile.defaultCellDir) === abs),
      isLastConnected: Boolean(profile.lastConnectedCellDir && path.resolve(profile.lastConnectedCellDir) === abs),
      isLiveConnected: Boolean(absLive && absLive === abs),
      isActive: abs === absActive,
    });
  };

  if (absLive) pushItem(absLive);
  if (profile.defaultCellDir) pushItem(profile.defaultCellDir);
  if (profile.lastConnectedCellDir) pushItem(profile.lastConnectedCellDir);
  for (const r of profile.recentCells) pushItem(r.workspaceDir, r);
  for (const d of discovered) pushItem(d.workspaceDir, d);
  if (hasCellCharterOnDisk(absActive)) pushItem(absActive);

  const knownCells = Array.from(merged.values()).sort((a, b) => {
    const score = (c) =>
      (c.isLiveConnected ? 100 : 0) +
      (c.isDefault ? 50 : 0) +
      (c.isActive ? 25 : 0) +
      (c.isLastConnected ? 15 : 0);
    return score(b) - score(a);
  });

  const isDefaultProfileCell = Boolean(profile.defaultCellDir && path.resolve(profile.defaultCellDir) === absActive);
  const resolvedLabels = {
    explicit: "Explicit workspace",
    cwd_cell: "Workspace cell",
    live_bridge: "Live connected (:8785)",
    profile_default: "Profile default",
    last_connected: "Last connected cell",
    last_opened: "Last opened cell",
    discovered_local: "Local signed cell",
    new_user_demo: "New user demo sandbox",
  };

  return {
    schema: CELL_PROFILE_SCHEMA,
    profilePath: resolveProfileFilePath(opts),
    resolvedFrom: resolvedFrom || (hasCellCharterOnDisk(absActive) ? "explicit" : "new_user_demo"),
    resolvedLabel: resolvedLabels[resolvedFrom] || (hasCellCharterOnDisk(absActive) ? "Signed cell" : "New user demo sandbox"),
    activeWorkspaceDir: absActive,
    isDefaultProfileCell,
    defaultCellDir: profile.defaultCellDir && hasCellCharterOnDisk(profile.defaultCellDir) ? profile.defaultCellDir : null,
    lastConnectedCellDir: profile.lastConnectedCellDir && hasCellCharterOnDisk(profile.lastConnectedCellDir) ? profile.lastConnectedCellDir : null,
    lastOpenedCellDir: profile.lastOpenedCellDir && hasCellCharterOnDisk(profile.lastOpenedCellDir) ? profile.lastOpenedCellDir : null,
    knownCells,
    hasAnySavedCell: knownCells.length > 0,
  };
}
