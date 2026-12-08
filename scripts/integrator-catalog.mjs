/**
 * Graft Robotics Integrator Fleet, Factory, Line & Tray Recipe Catalog
 * Zero-dependency Node ESM. Stores structured integrator operations data at
 * <workspaceDir>/.robot-gate/integrator_catalog.json (mode 0600, atomic write).
 *
 * Hierarchy:
 *   Client -> Factory (Site) -> Production Line -> Robot Cell (each physical robot
 *   keeps its own signed ROBOT.md workspace + SPOC lease) + Reusable Tray Recipes.
 *
 * Boundary (0 PL/SIL): Integrator catalog and tray recipes are operational metadata
 * and scene-mark shortcuts only. They never widen signed ROBOT.md / Envelope 0.2
 * bounds or replace hardwired ISO 13850 emergency stops and physical guarding.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const INTEGRATOR_CATALOG_SCHEMA = "graft.integrator_catalog/0.1";
export const INTEGRATOR_BOUNDARY_NOTICE =
  "Integrator fleet catalog and tray recipes are operational metadata only (0 PL/SIL credit); each physical robot requires its own signed ROBOT.md workspace, hardwired ISO 13850 E-stop, and guarding.";

export const BUILTIN_TRAY_RECIPES = Object.freeze([
  {
    id: "billet-3x3-6061",
    builtin: true,
    name: "3x3 6061 Aluminum Billets (L-Bracket Plate)",
    rows: 3,
    cols: 3,
    pitchMm: [85, 85],
    partSizeMm: [60, 60, 50],
    material: "6061-T6 Aluminum",
    approachMm: 60,
    prefix: "billet",
    role: "object",
    slotW: 0.065,
    slotH: 0.065,
    defaultCorners: {
      origin: [0.54, 0.56],
      colEnd: [0.84, 0.58],
      rowEnd: [0.50, 0.80],
      diagEnd: [0.86, 0.84],
    },
    notes: "Modular threaded aluminum fixture plate with bolted L-bracket stops for VMC tending.",
  },
  {
    id: "barstock-4x4-compact",
    builtin: true,
    name: "4x4 Compact Bar Stock Grid",
    rows: 4,
    cols: 4,
    pitchMm: [55, 55],
    partSizeMm: [38, 38, 45],
    material: "1018 Steel / 6061 Bar",
    approachMm: 50,
    prefix: "stock",
    role: "object",
    slotW: 0.05,
    slotH: 0.05,
    defaultCorners: {
      origin: [0.52, 0.54],
      colEnd: [0.86, 0.56],
      rowEnd: [0.48, 0.82],
      diagEnd: [0.88, 0.85],
    },
    notes: "Dense 16-slot raw stock grid for high-mix small-part CNC runs.",
  },
  {
    id: "casting-2x5-vise",
    builtin: true,
    name: "2x5 Castings / Secondary-Op Tray",
    rows: 2,
    cols: 5,
    pitchMm: [75, 110],
    partSizeMm: [55, 85, 40],
    material: "Cast Aluminum",
    approachMm: 65,
    prefix: "part",
    role: "object",
    slotW: 0.055,
    slotH: 0.075,
    defaultCorners: {
      origin: [0.48, 0.58],
      colEnd: [0.88, 0.60],
      rowEnd: [0.46, 0.78],
      diagEnd: [0.88, 0.80],
    },
    notes: "Two-row staging tray for op-1 raw parts and op-2 finished parts.",
  },
]);

function slugId(prefix, raw) {
  const base = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  if (base) return `${prefix}-${base}`;
  return `${prefix}-${crypto.randomBytes(4).toString("hex")}`;
}

function cleanStr(v, max = 120) {
  return String(v ?? "").trim().replace(/\s+/g, " ").slice(0, max);
}

export function catalogPathFor(workspaceDir) {
  const abs = path.resolve(workspaceDir || process.cwd());
  return path.join(abs, ".robot-gate", "integrator_catalog.json");
}

function defaultCatalog() {
  const now = new Date().toISOString();
  return {
    schema: INTEGRATOR_CATALOG_SCHEMA,
    updatedAt: now,
    notice: INTEGRATOR_BOUNDARY_NOTICE,
    clients: [],
    factories: [],
    lines: [],
    cells: [],
    trayRecipes: BUILTIN_TRAY_RECIPES.map((r) => ({ ...r, createdAt: now, updatedAt: now })),
  };
}

export function readIntegratorCatalog(workspaceDir) {
  const fp = catalogPathFor(workspaceDir);
  let doc = null;
  try {
    if (fs.existsSync(fp)) {
      const parsed = JSON.parse(fs.readFileSync(fp, "utf8"));
      if (parsed && typeof parsed === "object") doc = parsed;
    }
  } catch {
    doc = null;
  }
  const base = defaultCatalog();
  if (!doc) return base;

  const existingRecipes = Array.isArray(doc.trayRecipes) ? doc.trayRecipes : [];
  const recipeIds = new Set(existingRecipes.map((r) => r.id));
  const mergedRecipes = [
    ...existingRecipes,
    ...BUILTIN_TRAY_RECIPES.filter((r) => !recipeIds.has(r.id)).map((r) => ({
      ...r,
      createdAt: doc.updatedAt || base.updatedAt,
      updatedAt: doc.updatedAt || base.updatedAt,
    })),
  ];

  return {
    schema: INTEGRATOR_CATALOG_SCHEMA,
    updatedAt: doc.updatedAt || base.updatedAt,
    notice: INTEGRATOR_BOUNDARY_NOTICE,
    clients: Array.isArray(doc.clients) ? doc.clients : [],
    factories: Array.isArray(doc.factories) ? doc.factories : [],
    lines: Array.isArray(doc.lines) ? doc.lines : [],
    cells: Array.isArray(doc.cells) ? doc.cells : [],
    trayRecipes: mergedRecipes,
  };
}

export function writeIntegratorCatalog(workspaceDir, doc) {
  const fp = catalogPathFor(workspaceDir);
  fs.mkdirSync(path.dirname(fp), { recursive: true });
  const next = {
    schema: INTEGRATOR_CATALOG_SCHEMA,
    updatedAt: new Date().toISOString(),
    notice: INTEGRATOR_BOUNDARY_NOTICE,
    clients: Array.isArray(doc.clients) ? doc.clients : [],
    factories: Array.isArray(doc.factories) ? doc.factories : [],
    lines: Array.isArray(doc.lines) ? doc.lines : [],
    cells: Array.isArray(doc.cells) ? doc.cells : [],
    trayRecipes: Array.isArray(doc.trayRecipes) ? doc.trayRecipes : [],
  };
  const tmp = `${fp}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, fp);
  return next;
}

function upsertById(list, item) {
  const idx = list.findIndex((x) => x.id === item.id);
  if (idx >= 0) {
    const merged = { ...list[idx], ...item, createdAt: list[idx].createdAt || item.createdAt };
    list[idx] = merged;
    return merged;
  }
  list.push(item);
  return item;
}

export function upsertClient(workspaceDir, input = {}) {
  const name = cleanStr(input.name, 96);
  if (!name) return { ok: false, error: "client name is required" };
  const doc = readIntegratorCatalog(workspaceDir);
  const now = new Date().toISOString();
  const id = cleanStr(input.id, 64) || slugId("cli", name);
  const client = upsertById(doc.clients, {
    id,
    name,
    contactEmail: cleanStr(input.contactEmail, 120),
    region: cleanStr(input.region, 64),
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });
  return { ok: true, client, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function upsertFactory(workspaceDir, input = {}) {
  const name = cleanStr(input.name, 96);
  if (!name) return { ok: false, error: "factory name is required" };
  const doc = readIntegratorCatalog(workspaceDir);
  const clientId = cleanStr(input.clientId, 64);
  if (!clientId || !doc.clients.some((c) => c.id === clientId)) {
    return { ok: false, error: `valid clientId is required (got '${clientId || ""}')` };
  }
  const now = new Date().toISOString();
  const id = cleanStr(input.id, 64) || slugId("fac", `${clientId.replace(/^cli-/, "")}-${name}`);
  const factory = upsertById(doc.factories, {
    id,
    clientId,
    name,
    siteCode: cleanStr(input.siteCode, 32),
    city: cleanStr(input.city, 80),
    safetyContact: cleanStr(input.safetyContact, 120),
    estopChecklistVerified: Boolean(input.estopChecklistVerified),
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });
  return { ok: true, factory, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function upsertLine(workspaceDir, input = {}) {
  const name = cleanStr(input.name, 96);
  if (!name) return { ok: false, error: "line name is required" };
  const doc = readIntegratorCatalog(workspaceDir);
  const factoryId = cleanStr(input.factoryId, 64);
  const factory = doc.factories.find((f) => f.id === factoryId);
  if (!factory) {
    return { ok: false, error: `valid factoryId is required (got '${factoryId || ""}')` };
  }
  const now = new Date().toISOString();
  const id = cleanStr(input.id, 64) || slugId("line", `${factory.siteCode || factory.name}-${name}`);
  const allowedTypes = new Set(["cnc_tending", "palletizing", "assembly", "inspection", "custom"]);
  const pType = allowedTypes.has(String(input.processType || "").trim())
    ? String(input.processType).trim()
    : "cnc_tending";
  const targetCycleSec = Number.isFinite(Number(input.targetCycleSec)) && Number(input.targetCycleSec) > 0
    ? Math.round(Number(input.targetCycleSec))
    : 45;
  const line = upsertById(doc.lines, {
    id,
    factoryId: factory.id,
    clientId: factory.clientId,
    name,
    lineCode: cleanStr(input.lineCode, 32),
    processType: pType,
    targetCycleSec,
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });
  return { ok: true, line, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function upsertCatalogCell(workspaceDir, input = {}) {
  const cellName = cleanStr(input.cellName, 96);
  if (!cellName) return { ok: false, error: "cellName is required" };
  const doc = readIntegratorCatalog(workspaceDir);
  const now = new Date().toISOString();

  // Auto-ensure Client -> Factory -> Line when provided by name (fast 1-step onboarding!)
  let clientId = cleanStr(input.clientId, 64);
  if (!clientId && cleanStr(input.clientName, 96)) {
    const cname = cleanStr(input.clientName, 96);
    const existing = doc.clients.find((c) => c.name.toLowerCase() === cname.toLowerCase());
    if (existing) clientId = existing.id;
    else {
      const created = upsertById(doc.clients, {
        id: slugId("cli", cname), name: cname, contactEmail: "", region: "", notes: "", createdAt: now, updatedAt: now,
      });
      clientId = created.id;
    }
  }

  let factoryId = cleanStr(input.factoryId, 64);
  if (!factoryId && clientId && cleanStr(input.factoryName, 96)) {
    const fname = cleanStr(input.factoryName, 96);
    const existing = doc.factories.find((f) => f.clientId === clientId && f.name.toLowerCase() === fname.toLowerCase());
    if (existing) factoryId = existing.id;
    else {
      const created = upsertById(doc.factories, {
        id: slugId("fac", `${clientId.replace(/^cli-/, "")}-${fname}`),
        clientId, name: fname, siteCode: "", city: "", safetyContact: "", estopChecklistVerified: false, notes: "", createdAt: now, updatedAt: now,
      });
      factoryId = created.id;
    }
  }

  let lineId = cleanStr(input.lineId, 64);
  if (!lineId && factoryId && cleanStr(input.lineName, 96)) {
    const lname = cleanStr(input.lineName, 96);
    const existing = doc.lines.find((l) => l.factoryId === factoryId && l.name.toLowerCase() === lname.toLowerCase());
    if (existing) lineId = existing.id;
    else {
      const created = upsertById(doc.lines, {
        id: slugId("line", `${factoryId.replace(/^fac-/, "")}-${lname}`),
        factoryId, clientId, name: lname, lineCode: "", processType: "cnc_tending", targetCycleSec: 45, notes: "", createdAt: now, updatedAt: now,
      });
      lineId = created.id;
    }
  }

  if (lineId) {
    const lineObj = doc.lines.find((l) => l.id === lineId);
    if (lineObj) {
      factoryId = factoryId || lineObj.factoryId;
      clientId = clientId || lineObj.clientId;
    }
  }

  const id = cleanStr(input.id, 64) || slugId("cell", `${lineId ? lineId.replace(/^line-/, "") + "-" : ""}${cellName}`);
  const cell = upsertById(doc.cells, {
    id,
    cellName,
    workspaceDir: path.resolve(input.cellWorkspaceDir || input.workspaceDir || workspaceDir || process.cwd()),
    preset: cleanStr(input.preset || "demo-arm", 48),
    cncTendingTemplate: cleanStr(input.cncTendingTemplate || "none", 48),
    clientId: clientId || null,
    factoryId: factoryId || null,
    lineId: lineId || null,
    activeTrayRecipeId: cleanStr(input.activeTrayRecipeId || input.trayRecipeId || "", 64) || null,
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });

  return { ok: true, cell, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function upsertTrayRecipe(workspaceDir, input = {}) {
  const name = cleanStr(input.name, 96);
  if (!name) return { ok: false, error: "tray recipe name is required" };
  const rows = Number(input.rows);
  const cols = Number(input.cols);
  if (!Number.isInteger(rows) || rows < 1 || rows > 12 || !Number.isInteger(cols) || cols < 1 || cols > 12) {
    return { ok: false, error: "tray recipe rows and cols must be integers in 1..12" };
  }
  const doc = readIntegratorCatalog(workspaceDir);
  const now = new Date().toISOString();
  const id = cleanStr(input.id, 64) || slugId("tray", name);
  const prefix = cleanStr(input.prefix || "billet", 32).replace(/[^A-Za-z0-9_-]+/g, "_") || "billet";
  const corners = input.defaultCorners && typeof input.defaultCorners === "object"
    ? input.defaultCorners
    : BUILTIN_TRAY_RECIPES[0].defaultCorners;

  const recipe = upsertById(doc.trayRecipes, {
    id,
    builtin: false,
    name,
    clientId: cleanStr(input.clientId || "", 64) || null,
    lineId: cleanStr(input.lineId || "", 64) || null,
    rows,
    cols,
    pitchMm: Array.isArray(input.pitchMm) && input.pitchMm.length === 2
      ? input.pitchMm.map((n) => Math.max(1, Number(n) || 60))
      : [80, 80],
    partSizeMm: Array.isArray(input.partSizeMm) && input.partSizeMm.length === 3
      ? input.partSizeMm.map((n) => Math.max(1, Number(n) || 50))
      : [50, 50, 40],
    material: cleanStr(input.material || "6061-T6 Aluminum", 64),
    approachMm: Number.isFinite(Number(input.approachMm)) ? Math.max(10, Number(input.approachMm)) : 60,
    prefix,
    role: cleanStr(input.role || "object", 24),
    slotW: Number.isFinite(Number(input.slotW)) && Number(input.slotW) > 0 && Number(input.slotW) <= 1 ? Number(input.slotW) : 0.06,
    slotH: Number.isFinite(Number(input.slotH)) && Number(input.slotH) > 0 && Number(input.slotH) <= 1 ? Number(input.slotH) : 0.06,
    defaultCorners: corners,
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });

  return { ok: true, recipe, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function deleteCatalogEntity(workspaceDir, { entityType, id } = {}) {
  const kind = String(entityType || "").trim().toLowerCase();
  const targetId = cleanStr(id, 64);
  if (!targetId) return { ok: false, error: "id is required" };
  const doc = readIntegratorCatalog(workspaceDir);

  if (kind === "client") {
    doc.clients = doc.clients.filter((c) => c.id !== targetId);
    const removedFactoryIds = new Set(doc.factories.filter((f) => f.clientId === targetId).map((f) => f.id));
    doc.factories = doc.factories.filter((f) => f.clientId !== targetId);
    const removedLineIds = new Set(doc.lines.filter((l) => l.clientId === targetId || removedFactoryIds.has(l.factoryId)).map((l) => l.id));
    doc.lines = doc.lines.filter((l) => !removedLineIds.has(l.id));
    doc.cells = doc.cells.filter((c) => c.clientId !== targetId && !removedLineIds.has(c.lineId));
  } else if (kind === "factory") {
    doc.factories = doc.factories.filter((f) => f.id !== targetId);
    const removedLineIds = new Set(doc.lines.filter((l) => l.factoryId === targetId).map((l) => l.id));
    doc.lines = doc.lines.filter((l) => l.factoryId !== targetId);
    doc.cells = doc.cells.filter((c) => c.factoryId !== targetId && !removedLineIds.has(c.lineId));
  } else if (kind === "line") {
    doc.lines = doc.lines.filter((l) => l.id !== targetId);
    doc.cells = doc.cells.filter((c) => c.lineId !== targetId);
  } else if (kind === "cell") {
    doc.cells = doc.cells.filter((c) => c.id !== targetId);
  } else if (kind === "tray_recipe" || kind === "recipe") {
    const found = doc.trayRecipes.find((r) => r.id === targetId);
    if (found?.builtin) return { ok: false, error: `cannot delete built-in tray recipe '${targetId}'` };
    doc.trayRecipes = doc.trayRecipes.filter((r) => r.id !== targetId);
  } else {
    return { ok: false, error: `unknown entityType '${entityType}'` };
  }

  return { ok: true, deletedId: targetId, entityType: kind, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

export function getTrayRecipe(workspaceDir, recipeId) {
  const id = cleanStr(recipeId, 64);
  if (!id) return null;
  const doc = readIntegratorCatalog(workspaceDir);
  return doc.trayRecipes.find((r) => r.id === id || r.name.toLowerCase() === id.toLowerCase()) || null;
}

export function buildIntegratorSummary(workspaceDir) {
  const doc = readIntegratorCatalog(workspaceDir);
  return {
    schema: doc.schema,
    updatedAt: doc.updatedAt,
    counts: {
      clients: doc.clients.length,
      factories: doc.factories.length,
      lines: doc.lines.length,
      cells: doc.cells.length,
      trayRecipes: doc.trayRecipes.length,
    },
    clients: doc.clients,
    factories: doc.factories,
    lines: doc.lines,
    cells: doc.cells,
    trayRecipes: doc.trayRecipes,
    notice: doc.notice,
  };
}
