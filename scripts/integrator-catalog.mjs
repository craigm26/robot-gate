/**
 * Graft Robotics Dual-Domain Integrator Fleet, Datacenter Topology & Batch Queue Catalog
 * Zero-dependency Node ESM. Stores structured factory & datacenter operations data at
 * <workspaceDir>/.robot-gate/integrator_catalog.json (mode 0600, atomic write).
 *
 * Dual-Domain Hierarchies (unified via structured Scope URIs `scope://...`):
 *   - Factory:    Client -> Factory (Site) -> Production Line -> Robot Cell
 *   - Datacenter: Tenant -> Campus -> Hall -> Pod -> Row -> Aisle -> Rack/Bay/Subfloor -> Cell
 *   (each physical robot keeps its own signed ROBOT.md workspace + single-bus-owner robot-gate)
 *
 * Supports:
 *   - Hierarchical Scope URI parsing & segment-prefix matching (whole-hall OR isolated row/aisle)
 *   - Physical clearance metadata (crossbarCm, aisleWidthCm, grateType, cameraPolicy, elevationRangeU)
 *   - RFC-4180 CSV & structured JSON bulk import/export (rejects leaked private keys)
 *   - Sub-minute 3-corner iPhone Pro LiDAR (:8788) auto-snap & geometry skew verification
 *   - High-mix small-batch CNC tending & no-CAD foundry gate/riser/flash grinding recipes
 *   - Sequential slot job queue routed through propose_motion (never bypasses robot-gate)
 *
 * Boundary (0 PL/SIL): Integrator catalog, datacenter Scope URI topology, CSV/JSON imports,
 * LiDAR snap calibration, tray/part recipes, and batch queues are operational metadata and
 * software sensing only. They never widen signed ROBOT.md / Envelope 0.2 bounds, override DENY,
 * or replace hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, and physical guarding.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const INTEGRATOR_CATALOG_SCHEMA = "graft.integrator_catalog/0.1";
export const INTEGRATOR_BOUNDARY_NOTICE =
  "Integrator fleet catalog, tray/part recipes, LiDAR snap calibration, and batch queues are operational metadata only (0 PL/SIL credit); each physical robot requires its own signed ROBOT.md workspace, hardwired ISO 13850 E-stop, and guarding.";

export const BUILTIN_TRAY_RECIPES = Object.freeze([
  {
    id: "billet-3x3-6061",
    builtin: true,
    mode: "cnc_tray",
    cadRequired: false,
    foreseenChangeProfile: "cnc_tray_swap",
    name: "3x3 6061 Aluminum Billets (L-Bracket Plate)",
    rows: 3,
    cols: 3,
    pitchMm: [85, 85],
    partSizeMm: [60, 60, 50],
    material: "6061-T6 Aluminum",
    approachMm: 60,
    maxContactForceN: 65,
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
    mode: "cnc_tray",
    cadRequired: false,
    foreseenChangeProfile: "cnc_tray_swap",
    name: "4x4 Compact Bar Stock Grid",
    rows: 4,
    cols: 4,
    pitchMm: [55, 55],
    partSizeMm: [38, 38, 45],
    material: "1018 Steel / 6061 Bar",
    approachMm: 50,
    maxContactForceN: 60,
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
    mode: "cnc_tray",
    cadRequired: false,
    foreseenChangeProfile: "cnc_tray_swap",
    name: "2x5 Castings / Secondary-Op Tray",
    rows: 2,
    cols: 5,
    pitchMm: [75, 110],
    partSizeMm: [55, 85, 40],
    material: "Cast Aluminum",
    approachMm: 65,
    maxContactForceN: 60,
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
  {
    id: "foundry-gate-riser-grind",
    builtin: true,
    mode: "adaptive_scan_part",
    cadRequired: false,
    foreseenChangeProfile: "high_mix_batch_adaptation",
    name: "High-Mix Foundry Gate / Riser / Flash Removal (No CAD)",
    rows: 2,
    cols: 3,
    pitchMm: [70, 90],
    partSizeMm: [140, 110, 65],
    material: "Ductile Iron / Sand Casting",
    approachMm: 45,
    maxContactForceN: 45,
    prefix: "grind_zone",
    role: "object",
    slotW: 0.06,
    slotH: 0.06,
    defaultCorners: {
      origin: [0.44, 0.50],
      colEnd: [0.78, 0.52],
      rowEnd: [0.42, 0.74],
      diagEnd: [0.78, 0.76],
    },
    notes: "Zero-CAD scan-driven adaptive grinding zones for small-batch castings (gates, risers, parting flash). Every pass is checked deterministically against signed Envelope 0.2 and abrasive spindle keep-outs (0 PL/SIL).",
  },
]);

export const INTEGRATOR_CSV_COLUMNS = Object.freeze([
  "record_type",
  "client_name",
  "factory_name",
  "line_name",
  "process_type",
  "cell_name",
  "preset",
  "cnc_template",
  "workspace_dir",
  "recipe_id",
  "recipe_name",
  "recipe_mode",
  "rows",
  "cols",
  "prefix",
  "pitch_x_mm",
  "pitch_y_mm",
  "approach_mm",
  "material",
  "domain",
  "scope_uri",
  "gate_url",
  "robot_role",
  "crossbar_cm",
  "aisle_width_cm",
  "grate_type",
  "camera_policy",
  "elevation_range_u",
  "cmdb_asset_id",
]);

export const ALLOWED_DOMAINS = Object.freeze(["factory", "datacenter"]);
export const ALLOWED_GRATE_TYPES = Object.freeze([
  "solid_slab",
  "solid_hot_aisle",
  "perforated_cold_aisle",
  "raised_tile_lip",
  "subfloor_plenum",
  "factory_concrete",
  "unknown",
]);
export const ALLOWED_CAMERA_POLICIES = Object.freeze([
  "allowed",
  "roi_masked",
  "local_only",
  "camera_banned",
  "ir_tof_only",
]);
export const ALLOWED_ROBOT_ROLES = Object.freeze([
  "cnc-tender",
  "material-handler",
  "qc-inspector",
  "safety-gate",
  "profit-optimizer",
  "micro_inspector",
  "heavy_manipulator",
  "quadruped_patrol",
  "human_remote_hands",
  "noc_supervisor",
]);
export const DATACENTER_TOPOLOGY_LEVELS = Object.freeze([
  "tenant",
  "campus",
  "hall",
  "pod",
  "row",
  "aisle",
  "rack",
  "bay",
  "subfloor",
  "cell",
]);

const ALLOWED_PROCESS_TYPES = new Set([
  "cnc_tending",
  "foundry_grinding",
  "deburring",
  "palletizing",
  "assembly",
  "inspection",
  "datacenter_ops",
  "rack_inspection",
  "hot_aisle_inspection",
  "subfloor_inspection",
  "cable_verification",
  "custom",
]);

const PRIVATE_KEY_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const SCOPE_SEGMENT_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const MAX_SCOPE_SEGMENTS = 12;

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

function slugScopeSegment(raw) {
  return String(raw ?? "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[-._]+|[-._]+$/g, "")
    .slice(0, 64);
}

function cleanStr(v, max = 120) {
  return String(v ?? "").trim().replace(/\s+/g, " ").slice(0, max);
}

function normalizeDomain(raw, fallback = "factory") {
  const val = String(raw ?? "").trim().toLowerCase();
  if (val === "datacenter" || val === "dc") return "datacenter";
  if (val === "factory" || val === "industrial") return "factory";
  return fallback;
}

export function normalizeGateUrl(rawUrl) {
  const s = cleanStr(rawUrl, 256);
  if (!s) return { ok: true, url: null };
  if (PRIVATE_KEY_RE.test(s)) return { ok: false, url: null, error: "gateUrl contains private key material" };
  let parsed;
  try {
    parsed = new URL(s);
  } catch {
    return { ok: false, url: null, error: `Invalid gateUrl '${s}'` };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, url: null, error: `gateUrl must use http:// or https:// (got '${parsed.protocol}')` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, url: null, error: "gateUrl must not embed credentials" };
  }
  return { ok: true, url: parsed.toString().replace(/\/+$/, "") };
}

export function parseElevationRangeU(raw) {
  if (raw === null || raw === undefined || raw === "") return null;
  let minU = null;
  let maxU = null;
  if (typeof raw === "string") {
    const m = raw.trim().match(/^u?(\d{1,2})\s*(?:-|to|\.\.)\s*u?(\d{1,2})$/i);
    if (m) {
      minU = Number(m[1]);
      maxU = Number(m[2]);
    } else {
      const single = raw.trim().match(/^u?(\d{1,2})$/i);
      if (single) {
        minU = Number(single[1]);
        maxU = minU;
      }
    }
  } else if (Array.isArray(raw) && raw.length >= 2) {
    minU = Number(raw[0]);
    maxU = Number(raw[1]);
  } else if (typeof raw === "object") {
    minU = Number(raw.minU ?? raw.min_u ?? raw.min ?? raw.start);
    maxU = Number(raw.maxU ?? raw.max_u ?? raw.max ?? raw.end ?? minU);
  }
  if (!Number.isInteger(minU) || !Number.isInteger(maxU)) return null;
  if (minU < 1 || maxU < minU || maxU > 60) return null;
  return { minU, maxU, label: `U${minU}-U${maxU}` };
}

export function normalizeClearanceMetadata(input = {}) {
  const src = input && typeof input === "object" ? input : {};
  const rawCrossbar = src.crossbarCm ?? src.crossbar_cm;
  const rawAisle = src.aisleWidthCm ?? src.aisle_width_cm;
  const crossbarNum = rawCrossbar !== undefined && rawCrossbar !== null && rawCrossbar !== "" ? Number(rawCrossbar) : null;
  const aisleNum = rawAisle !== undefined && rawAisle !== null && rawAisle !== "" ? Number(rawAisle) : null;
  const crossbarCm = Number.isFinite(crossbarNum) && crossbarNum > 0 && crossbarNum <= 1000 ? Number(crossbarNum.toFixed(1)) : null;
  const aisleWidthCm = Number.isFinite(aisleNum) && aisleNum > 0 && aisleNum <= 2000 ? Number(aisleNum.toFixed(1)) : null;

  const rawGrate = cleanStr(src.grateType ?? src.grate_type ?? "", 40).toLowerCase();
  const grateType = rawGrate
    ? (ALLOWED_GRATE_TYPES.includes(rawGrate) ? rawGrate : "unknown")
    : null;

  const rawCam = cleanStr(src.cameraPolicy ?? src.camera_policy ?? "", 40).toLowerCase();
  const cameraPolicy = rawCam
    ? (ALLOWED_CAMERA_POLICIES.includes(rawCam) ? rawCam : "camera_banned")
    : null;

  const elevationRangeU = parseElevationRangeU(src.elevationRangeU ?? src.elevation_range_u);

  return {
    crossbarCm,
    aisleWidthCm,
    grateType,
    cameraPolicy,
    elevationRangeU,
  };
}

function hasAnyClearanceValue(c) {
  return Boolean(
    c &&
    (c.crossbarCm !== null || c.aisleWidthCm !== null || c.grateType !== null || c.cameraPolicy !== null || c.elevationRangeU !== null),
  );
}

/**
 * Parse and validate a hierarchical Scope URI (`scope://tenant/campus/hall/pod/row/aisle/...`).
 * Fails closed (`ok: false`) on empty, non-`scope://`, traversal (`..`), or malformed segments.
 */
export function parseScopeUri(uri) {
  const raw = typeof uri === "string" ? uri.trim() : "";
  if (!raw) {
    return { ok: false, raw: String(uri ?? ""), uri: null, segments: [], depth: 0, error: "scopeUri is required" };
  }
  if (PRIVATE_KEY_RE.test(raw)) {
    return { ok: false, raw, uri: null, segments: [], depth: 0, error: "Refused scopeUri: private key material detected" };
  }
  if (!/^scope:\/\//i.test(raw)) {
    return { ok: false, raw, uri: null, segments: [], depth: 0, error: `scopeUri must start with 'scope://' (got '${raw.slice(0, 48)}')` };
  }
  if (/[?#\s\\]/.test(raw)) {
    return { ok: false, raw, uri: null, segments: [], depth: 0, error: "scopeUri must not contain whitespace, query, fragment, or backslash characters" };
  }
  const rest = raw.slice("scope://".length).replace(/\/$/, "");
  if (!rest) {
    return { ok: false, raw, uri: null, segments: [], depth: 0, error: "scopeUri must contain at least one hierarchy segment after 'scope://'" };
  }
  const rawParts = rest.split("/");
  if (rawParts.length > MAX_SCOPE_SEGMENTS) {
    return { ok: false, raw, uri: null, segments: [], depth: 0, error: `scopeUri exceeds maximum depth of ${MAX_SCOPE_SEGMENTS} segments` };
  }
  const segments = [];
  for (const part of rawParts) {
    const seg = part.toLowerCase();
    if (!seg || seg === "." || seg === ".." || seg.includes("..") || !SCOPE_SEGMENT_RE.test(seg)) {
      return { ok: false, raw, uri: null, segments: [], depth: 0, error: `Invalid scopeUri segment '${part}'` };
    }
    segments.push(seg);
  }
  const canonical = `scope://${segments.join("/")}`;
  return {
    ok: true,
    raw,
    uri: canonical,
    segments,
    depth: segments.length,
    root: segments[0],
    leaf: segments[segments.length - 1],
    parentUri: segments.length > 1 ? `scope://${segments.slice(0, -1).join("/")}` : null,
    datacenterLevels: {
      tenant: segments[0] || null,
      campus: segments[1] || null,
      hall: segments[2] || null,
      pod: segments[3] || null,
      row: segments[4] || null,
      aisle: segments[5] || null,
      rack: segments[6] || null,
      bay: segments[7] || null,
      cell: segments[8] || null,
    },
    factoryLevels: {
      client: segments[0] || null,
      factory: segments[1] || null,
      line: segments[2] || null,
      cell: segments[3] || null,
    },
  };
}

/**
 * Construct a canonical Scope URI from either an array of segments or a topology object.
 */
export function buildScopeUri(input = {}) {
  let rawSegs = [];
  if (Array.isArray(input)) {
    rawSegs = input;
  } else if (input && typeof input === "object") {
    const domain = normalizeDomain(input.domain, input.hall || input.pod || input.row || input.aisle || input.rack || input.campus || input.tenant ? "datacenter" : "factory");
    if (domain === "datacenter") {
      rawSegs = [
        input.tenant ?? input.tenantName,
        input.campus ?? input.campusName,
        input.hall ?? input.hallName,
        input.pod ?? input.podName,
        input.row ?? input.rowName,
        input.aisle ?? input.aisleName,
        input.rack ?? input.rackName,
        input.bay ?? input.bayName ?? input.subfloor ?? input.subfloorName,
        input.cell ?? input.cellName,
      ];
    } else {
      rawSegs = [
        input.client ?? input.clientName,
        input.factory ?? input.factoryName,
        input.line ?? input.lineName,
        input.cell ?? input.cellName,
      ];
    }
  }
  const segments = rawSegs.map(slugScopeSegment).filter(Boolean);
  if (!segments.length) return { ok: false, uri: null, error: "at least one topology segment is required to build a scopeUri" };
  return parseScopeUri(`scope://${segments.join("/")}`);
}

/**
 * Segment-prefix hierarchical scope matcher (strictly fail-closed on invalid URIs).
 * Whole-hall `scope://dc-ia/hall-2` matches `scope://dc-ia/hall-2/pod-a/row-3`,
 * while `scope://dc-ia/hall-2/pod-a/row-3` isolates Row 3 (does NOT match `row-4` or `row-30`).
 */
export function matchesScope(cellScopeUri, targetScopeUri) {
  const cell = parseScopeUri(cellScopeUri);
  const target = parseScopeUri(targetScopeUri);
  if (!cell.ok || !target.ok) return false;
  if (cell.segments.length < target.segments.length) return false;
  for (let i = 0; i < target.segments.length; i++) {
    if (cell.segments[i] !== target.segments[i]) return false;
  }
  return true;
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
    activeQueue: null,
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
    ...existingRecipes.map((r) => ({
      mode: r.mode || "cnc_tray",
      cadRequired: Boolean(r.cadRequired),
      foreseenChangeProfile: r.foreseenChangeProfile || "cnc_tray_swap",
      ...r,
    })),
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
    activeQueue: doc.activeQueue && typeof doc.activeQueue === "object" ? doc.activeQueue : null,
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
    activeQueue: doc.activeQueue && typeof doc.activeQueue === "object" ? doc.activeQueue : null,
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
  const pType = ALLOWED_PROCESS_TYPES.has(String(input.processType || "").trim())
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
  const domain = normalizeDomain(input.domain, "factory");

  const gateCheck = normalizeGateUrl(input.gateUrl ?? input.gate_url ?? input.endpointUrl ?? "");
  if (!gateCheck.ok) return { ok: false, error: gateCheck.error };

  let explicitScopeUri = null;
  if (input.scopeUri !== undefined && input.scopeUri !== null && String(input.scopeUri).trim() !== "") {
    const parsedScope = parseScopeUri(String(input.scopeUri));
    if (!parsedScope.ok) return { ok: false, error: parsedScope.error };
    explicitScopeUri = parsedScope.uri;
  }

  // Auto-ensure Client/Tenant -> Factory/Campus -> Line/Row when provided by name (fast 1-step onboarding)
  let clientId = cleanStr(input.clientId, 64);
  if (!clientId && cleanStr(input.clientName, 96)) {
    const cname = cleanStr(input.clientName, 96);
    const existing = doc.clients.find((c) => c.name.toLowerCase() === cname.toLowerCase());
    if (existing) clientId = existing.id;
    else {
      const created = upsertById(doc.clients, {
        id: slugId("cli", cname), name: cname, domain, contactEmail: "", region: "", notes: "", createdAt: now, updatedAt: now,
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
        clientId, name: fname, domain, siteCode: "", city: "", safetyContact: "", estopChecklistVerified: false, notes: "", createdAt: now, updatedAt: now,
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
      const pType = ALLOWED_PROCESS_TYPES.has(String(input.processType || "").trim())
        ? String(input.processType).trim()
        : (domain === "datacenter" ? "datacenter_ops" : "cnc_tending");
      const created = upsertById(doc.lines, {
        id: slugId("line", `${factoryId.replace(/^fac-/, "")}-${lname}`),
        factoryId, clientId, name: lname, domain, lineCode: "", processType: pType, targetCycleSec: 45, notes: "", createdAt: now, updatedAt: now,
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

  const clientObj = clientId ? doc.clients.find((c) => c.id === clientId) : null;
  const factoryObj = factoryId ? doc.factories.find((f) => f.id === factoryId) : null;
  const lineObj = lineId ? doc.lines.find((l) => l.id === lineId) : null;

  let derivedScopeUri = explicitScopeUri;
  if (!derivedScopeUri) {
    const built = buildScopeUri({
      domain,
      client: clientObj?.name || input.clientName || "",
      factory: factoryObj?.name || input.factoryName || "",
      line: lineObj?.name || input.lineName || "",
      cell: cellName,
    });
    derivedScopeUri = built.ok ? built.uri : null;
  }

  const clearanceSrc = {
    ...(input.clearance && typeof input.clearance === "object" ? input.clearance : {}),
    ...(input.crossbarCm !== undefined || input.crossbar_cm !== undefined ? { crossbarCm: input.crossbarCm ?? input.crossbar_cm } : {}),
    ...(input.aisleWidthCm !== undefined || input.aisle_width_cm !== undefined ? { aisleWidthCm: input.aisleWidthCm ?? input.aisle_width_cm } : {}),
    ...(input.grateType !== undefined || input.grate_type !== undefined ? { grateType: input.grateType ?? input.grate_type } : {}),
    ...(input.cameraPolicy !== undefined || input.camera_policy !== undefined ? { cameraPolicy: input.cameraPolicy ?? input.camera_policy } : {}),
    ...(input.elevationRangeU !== undefined || input.elevation_range_u !== undefined ? { elevationRangeU: input.elevationRangeU ?? input.elevation_range_u } : {}),
  };
  const clearance = normalizeClearanceMetadata(clearanceSrc);
  const rawRole = cleanStr(input.robotRole ?? input.robot_role ?? "", 48).toLowerCase();
  const robotRole = rawRole && ALLOWED_ROBOT_ROLES.includes(rawRole) ? rawRole : (rawRole || null);
  const topology = input.topology && typeof input.topology === "object" ? { ...input.topology } : null;

  const id = cleanStr(input.id, 64) || slugId("cell", `${lineId ? lineId.replace(/^line-/, "") + "-" : ""}${cellName}`);
  const cell = upsertById(doc.cells, {
    id,
    cellName,
    domain,
    scopeUri: derivedScopeUri,
    workspaceDir: path.resolve(input.cellWorkspaceDir || input.workspaceDir || workspaceDir || process.cwd()),
    preset: cleanStr(input.preset || (domain === "datacenter" ? "microduck" : "demo-arm"), 48),
    cncTendingTemplate: cleanStr(input.cncTendingTemplate || "none", 48),
    clientId: clientId || null,
    factoryId: factoryId || null,
    lineId: lineId || null,
    activeTrayRecipeId: cleanStr(input.activeTrayRecipeId || input.trayRecipeId || "", 64) || null,
    ...(topology ? { topology } : {}),
    ...(domain === "datacenter" || hasAnyClearanceValue(clearance) ? { clearance } : {}),
    ...(gateCheck.url ? { gateUrl: gateCheck.url } : {}),
    ...(robotRole ? { robotRole } : {}),
    ...(cleanStr(input.cmdbAssetId ?? input.cmdb_asset_id ?? "", 96) ? { cmdbAssetId: cleanStr(input.cmdbAssetId ?? input.cmdb_asset_id ?? "", 96) } : {}),
    notes: cleanStr(input.notes, 320),
    createdAt: now,
    updatedAt: now,
  });

  return { ok: true, cell, catalog: writeIntegratorCatalog(workspaceDir, doc) };
}

/**
 * Register a datacenter robot cell under the dual-domain Scope URI topology:
 *   Tenant -> Campus -> Hall -> Pod -> Row -> Aisle -> Rack/Bay/Subfloor -> Cell
 * Carries physical clearance metadata (crossbarCm, aisleWidthCm, grateType, cameraPolicy, elevationRangeU)
 * and optional single-bus-owner `robot-gate` endpoint `gateUrl` for scoped segment HOLD propagation.
 * Boundary: 0 PL/SIL operational metadata only; never widens signed ROBOT.md bounds.
 */
export function registerDatacenterCell(workspaceDir, input = {}) {
  const cellName = cleanStr(input.cellName || input.cell_name || input.name, 96);
  if (!cellName) return { ok: false, error: "cellName is required" };

  const topology = {
    tenant: cleanStr(input.tenant ?? input.tenantName ?? input.clientName ?? "", 64) || null,
    campus: cleanStr(input.campus ?? input.campusName ?? "", 64) || null,
    hall: cleanStr(input.hall ?? input.hallName ?? "", 64) || null,
    pod: cleanStr(input.pod ?? input.podName ?? "", 64) || null,
    row: cleanStr(input.row ?? input.rowName ?? "", 64) || null,
    aisle: cleanStr(input.aisle ?? input.aisleName ?? "", 64) || null,
    rack: cleanStr(input.rack ?? input.rackName ?? "", 64) || null,
    bay: cleanStr(input.bay ?? input.bayName ?? "", 64) || null,
    subfloor: cleanStr(input.subfloor ?? input.subfloorName ?? "", 64) || null,
  };

  let parsedScope;
  if (input.scopeUri !== undefined && input.scopeUri !== null && String(input.scopeUri).trim() !== "") {
    parsedScope = parseScopeUri(String(input.scopeUri));
    if (!parsedScope.ok) return { ok: false, error: parsedScope.error };
  } else {
    const hasTopologyField = Object.values(topology).some(Boolean);
    if (!hasTopologyField) {
      return { ok: false, error: "scopeUri or at least one datacenter topology field (tenant, campus, hall, pod, row, aisle, rack, bay, subfloor) is required" };
    }
    parsedScope = buildScopeUri({ domain: "datacenter", ...topology });
    if (!parsedScope.ok) return { ok: false, error: parsedScope.error };
  }

  const clearance = normalizeClearanceMetadata({
    ...(input.clearance && typeof input.clearance === "object" ? input.clearance : {}),
    ...(input.crossbarCm !== undefined || input.crossbar_cm !== undefined ? { crossbarCm: input.crossbarCm ?? input.crossbar_cm } : {}),
    ...(input.aisleWidthCm !== undefined || input.aisle_width_cm !== undefined ? { aisleWidthCm: input.aisleWidthCm ?? input.aisle_width_cm } : {}),
    ...(input.grateType !== undefined || input.grate_type !== undefined ? { grateType: input.grateType ?? input.grate_type } : {}),
    ...(input.cameraPolicy !== undefined || input.camera_policy !== undefined ? { cameraPolicy: input.cameraPolicy ?? input.camera_policy } : {}),
    ...(input.elevationRangeU !== undefined || input.elevation_range_u !== undefined ? { elevationRangeU: input.elevationRangeU ?? input.elevation_range_u } : {}),
  });

  const clientName = topology.tenant || parsedScope.segments[0] || "Datacenter Tenant";
  const factoryName = [topology.campus, topology.hall].filter(Boolean).join(" / ") || parsedScope.segments[1] || "Data Hall";
  const lineName = [topology.pod, topology.row, topology.aisle].filter(Boolean).join(" / ") || parsedScope.segments[2] || "Aisle Segment";

  const res = upsertCatalogCell(workspaceDir, {
    id: input.id,
    cellName,
    domain: "datacenter",
    scopeUri: parsedScope.uri,
    clientId: input.clientId,
    factoryId: input.factoryId,
    lineId: input.lineId,
    clientName,
    factoryName,
    lineName,
    processType: input.processType || "datacenter_ops",
    preset: input.preset || "microduck",
    cncTendingTemplate: "none",
    cellWorkspaceDir: input.cellWorkspaceDir || input.workspaceDir || workspaceDir,
    topology,
    clearance,
    gateUrl: input.gateUrl ?? input.gate_url ?? input.endpointUrl ?? "",
    robotRole: input.robotRole ?? input.robot_role ?? "micro_inspector",
    cmdbAssetId: input.cmdbAssetId ?? input.cmdb_asset_id ?? "",
    notes: input.notes || "",
  });

  if (!res.ok) return res;
  return {
    ok: true,
    cell: res.cell,
    scopeUri: parsedScope.uri,
    parsedScope,
    clearance: res.cell.clearance || clearance,
    catalog: res.catalog,
    safetyCredit: "0 PL/SIL",
    notice: INTEGRATOR_BOUNDARY_NOTICE,
  };
}

/**
 * List catalog cells matching a hierarchical `scopeUri` (or all cells if `scopeUri` is omitted).
 * Fails closed (`ok: false`) if a non-empty `scopeUri` is malformed.
 */
export function listCellsByScope(workspaceDir, scopeUri = "", { domain = null } = {}) {
  const doc = readIntegratorCatalog(workspaceDir);
  const rawScope = typeof scopeUri === "string" ? scopeUri.trim() : "";
  const domainFilter = domain ? normalizeDomain(domain, "") : null;

  let parsedScope = null;
  if (rawScope) {
    parsedScope = parseScopeUri(rawScope);
    if (!parsedScope.ok) {
      return {
        ok: false,
        error: parsedScope.error,
        scopeUri: rawScope,
        domain: domainFilter || "all",
        count: 0,
        cells: [],
        scopes: [],
        safetyCredit: "0 PL/SIL",
        notice: INTEGRATOR_BOUNDARY_NOTICE,
      };
    }
  }

  const matched = doc.cells.filter((cell) => {
    const cellDomain = normalizeDomain(cell.domain, "factory");
    if (domainFilter && cellDomain !== domainFilter) return false;
    if (!parsedScope) return true;
    return matchesScope(cell.scopeUri || "", parsedScope.uri);
  });

  const scopes = [...new Set(matched.map((c) => c.scopeUri).filter(Boolean))].sort();
  return {
    ok: true,
    scopeUri: parsedScope ? parsedScope.uri : null,
    parsedScope,
    domain: domainFilter || "all",
    count: matched.length,
    cells: matched,
    scopes,
    safetyCredit: "0 PL/SIL",
    notice: INTEGRATOR_BOUNDARY_NOTICE,
  };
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
  const mode = String(input.mode || "").trim() === "adaptive_scan_part" ? "adaptive_scan_part" : "cnc_tray";

  const recipe = upsertById(doc.trayRecipes, {
    id,
    builtin: false,
    mode,
    cadRequired: Boolean(input.cadRequired),
    foreseenChangeProfile: cleanStr(
      input.foreseenChangeProfile || (mode === "adaptive_scan_part" ? "high_mix_batch_adaptation" : "cnc_tray_swap"),
      64,
    ),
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
    maxContactForceN: Number.isFinite(Number(input.maxContactForceN)) ? Math.max(5, Number(input.maxContactForceN)) : 60,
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

// ---------------------------------------------------------------------------
// RFC-4180 CSV & JSON Bulk Import / Export
// ---------------------------------------------------------------------------

function csvCell(val) {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export function parseCsvRecords(csvText) {
  const text = String(csvText || "").replace(/^\uFEFF/, "");
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      if (row.some((c) => c.trim() !== "")) rows.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  row.push(field);
  if (row.some((c) => c.trim() !== "")) rows.push(row);
  if (!rows.length) return { headers: [], records: [] };
  const headers = rows[0].map((h) => h.trim().toLowerCase());
  const records = rows.slice(1).map((cols) => {
    const obj = {};
    for (let j = 0; j < headers.length; j++) obj[headers[j]] = (cols[j] ?? "").trim();
    return obj;
  });
  return { headers, records };
}

export function exportCatalogCsv(workspaceDir) {
  const doc = readIntegratorCatalog(workspaceDir);
  const byClient = new Map(doc.clients.map((c) => [c.id, c]));
  const byFactory = new Map(doc.factories.map((f) => [f.id, f]));
  const byLine = new Map(doc.lines.map((l) => [l.id, l]));
  const byRecipe = new Map(doc.trayRecipes.map((r) => [r.id, r]));

  const lines = [INTEGRATOR_CSV_COLUMNS.join(",")];

  for (const cell of doc.cells) {
    const client = byClient.get(cell.clientId);
    const factory = byFactory.get(cell.factoryId);
    const line = byLine.get(cell.lineId);
    const recipe = byRecipe.get(cell.activeTrayRecipeId);
    const cl = cell.clearance || {};
    lines.push([
      "cell",
      client?.name || "",
      factory?.name || "",
      line?.name || "",
      line?.processType || (cell.domain === "datacenter" ? "datacenter_ops" : "cnc_tending"),
      cell.cellName,
      cell.preset || "demo-arm",
      cell.cncTendingTemplate || "none",
      cell.workspaceDir || "",
      recipe?.id || cell.activeTrayRecipeId || "",
      recipe?.name || "",
      recipe?.mode || "cnc_tray",
      recipe?.rows ?? "",
      recipe?.cols ?? "",
      recipe?.prefix || "",
      recipe?.pitchMm?.[0] ?? "",
      recipe?.pitchMm?.[1] ?? "",
      recipe?.approachMm ?? "",
      recipe?.material || "",
      cell.domain || "factory",
      cell.scopeUri || "",
      cell.gateUrl || "",
      cell.robotRole || "",
      cl.crossbarCm ?? "",
      cl.aisleWidthCm ?? "",
      cl.grateType || "",
      cl.cameraPolicy || "",
      cl.elevationRangeU?.label || "",
      cell.cmdbAssetId || "",
    ].map(csvCell).join(","));
  }

  for (const recipe of doc.trayRecipes.filter((r) => !r.builtin)) {
    lines.push([
      "recipe",
      byClient.get(recipe.clientId)?.name || "",
      "",
      byLine.get(recipe.lineId)?.name || "",
      recipe.mode === "adaptive_scan_part" ? "foundry_grinding" : "cnc_tending",
      "",
      "",
      "",
      "",
      recipe.id,
      recipe.name,
      recipe.mode || "cnc_tray",
      recipe.rows,
      recipe.cols,
      recipe.prefix,
      recipe.pitchMm?.[0] ?? 80,
      recipe.pitchMm?.[1] ?? 80,
      recipe.approachMm ?? 60,
      recipe.material || "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
      "",
    ].map(csvCell).join(","));
  }

  return {
    ok: true,
    filename: "graft-integrator-catalog.csv",
    csv: lines.join("\n") + "\n",
    rowCount: lines.length - 1,
    counts: buildIntegratorSummary(workspaceDir).counts,
    notice: INTEGRATOR_BOUNDARY_NOTICE,
  };
}

export function importCatalogCsv(workspaceDir, csvText, { mode = "merge" } = {}) {
  const raw = String(csvText || "");
  if (!raw.trim()) return { ok: false, error: "csvText is required" };
  if (PRIVATE_KEY_RE.test(raw)) {
    return { ok: false, error: "Refused CSV import: private key material detected (never store keys in operational catalog)" };
  }
  const { headers, records } = parseCsvRecords(raw);
  if (!headers.length || !records.length) {
    return { ok: false, error: "CSV must include a header row and at least one data row" };
  }
  if (mode === "replace") {
    writeIntegratorCatalog(workspaceDir, defaultCatalog());
  }

  let importedCells = 0;
  let importedRecipes = 0;
  const warnings = [];

  for (let idx = 0; idx < records.length; idx++) {
    const r = records[idx];
    const kind = (r.record_type || (r.cell_name ? "cell" : "recipe")).toLowerCase();
    if (r.recipe_name && Number.isInteger(Number(r.rows)) && Number.isInteger(Number(r.cols))) {
      const rRes = upsertTrayRecipe(workspaceDir, {
        id: r.recipe_id || undefined,
        name: r.recipe_name,
        mode: r.recipe_mode || (r.process_type === "foundry_grinding" ? "adaptive_scan_part" : "cnc_tray"),
        rows: Number(r.rows),
        cols: Number(r.cols),
        prefix: r.prefix || "billet",
        pitchMm: [Number(r.pitch_x_mm) || 80, Number(r.pitch_y_mm) || 80],
        approachMm: Number(r.approach_mm) || 60,
        material: r.material || "6061-T6 Aluminum",
      });
      if (rRes.ok) importedRecipes++;
      else warnings.push(`row ${idx + 2}: ${rRes.error}`);
    }
    if (kind === "cell" || r.cell_name) {
      if (!r.cell_name) {
        warnings.push(`row ${idx + 2}: skipped cell row without cell_name`);
        continue;
      }
      const cRes = upsertCatalogCell(workspaceDir, {
        cellName: r.cell_name,
        clientName: r.client_name || "",
        factoryName: r.factory_name || "",
        lineName: r.line_name || "",
        processType: r.process_type || (r.domain === "datacenter" ? "datacenter_ops" : "cnc_tending"),
        preset: r.preset || (r.domain === "datacenter" ? "microduck" : "doosan-m1013"),
        cncTendingTemplate: r.cnc_template || "none",
        cellWorkspaceDir: r.workspace_dir || workspaceDir,
        trayRecipeId: r.recipe_id || "",
        domain: r.domain || "factory",
        scopeUri: r.scope_uri || undefined,
        gateUrl: r.gate_url || "",
        robotRole: r.robot_role || "",
        crossbarCm: r.crossbar_cm || undefined,
        aisleWidthCm: r.aisle_width_cm || undefined,
        grateType: r.grate_type || undefined,
        cameraPolicy: r.camera_policy || undefined,
        elevationRangeU: r.elevation_range_u || undefined,
        cmdbAssetId: r.cmdb_asset_id || "",
      });
      if (cRes.ok) importedCells++;
      else warnings.push(`row ${idx + 2}: ${cRes.error}`);
    }
  }

  return {
    ok: true,
    mode,
    importedCells,
    importedRecipes,
    warnings,
    catalog: buildIntegratorSummary(workspaceDir),
  };
}

export function exportCatalogJson(workspaceDir) {
  const doc = readIntegratorCatalog(workspaceDir);
  return {
    ok: true,
    filename: "integrator_catalog.json",
    json: JSON.stringify(doc, null, 2) + "\n",
    counts: buildIntegratorSummary(workspaceDir).counts,
    notice: INTEGRATOR_BOUNDARY_NOTICE,
  };
}

export function importCatalogJson(workspaceDir, jsonOrObj, { mode = "merge" } = {}) {
  let parsed = null;
  if (typeof jsonOrObj === "string") {
    if (PRIVATE_KEY_RE.test(jsonOrObj)) {
      return { ok: false, error: "Refused JSON import: private key material detected" };
    }
    try {
      parsed = JSON.parse(jsonOrObj);
    } catch (err) {
      return { ok: false, error: `Invalid JSON: ${err.message}` };
    }
  } else if (jsonOrObj && typeof jsonOrObj === "object") {
    const serialized = JSON.stringify(jsonOrObj);
    if (PRIVATE_KEY_RE.test(serialized)) {
      return { ok: false, error: "Refused JSON import: private key material detected" };
    }
    parsed = jsonOrObj;
  } else {
    return { ok: false, error: "json object or string is required" };
  }

  if (mode === "replace") {
    writeIntegratorCatalog(workspaceDir, defaultCatalog());
  }

  let importedCells = 0;
  let importedRecipes = 0;

  // Support both internal flat catalog format AND web-exported nested format (from /integrators/)
  if (Array.isArray(parsed.trayRecipes) || Array.isArray(parsed.tray_recipes)) {
    const rList = Array.isArray(parsed.trayRecipes) ? parsed.trayRecipes : parsed.tray_recipes;
    for (const r of rList) {
      if (!r || r.builtin) continue;
      const res = upsertTrayRecipe(workspaceDir, {
        id: r.id,
        name: r.name || r.id,
        mode: r.mode || "cnc_tray",
        rows: Number(r.rows) || 3,
        cols: Number(r.cols) || 3,
        prefix: r.prefix || "billet",
        pitchMm: Array.isArray(r.pitchMm) ? r.pitchMm : [Number(r.pitch_mm) || 80, Number(r.pitch_mm) || 80],
        approachMm: Number(r.approachMm ?? r.approach_clearance_mm) || 60,
        material: r.material || "6061-T6 Aluminum",
        defaultCorners: r.defaultCorners,
        notes: r.notes || "",
      });
      if (res.ok) importedRecipes++;
    }
  }

  if (Array.isArray(parsed.clients) && parsed.clients.some((c) => Array.isArray(c.factories))) {
    // Nested format from graftrobotics.ai/integrators/ download
    for (const cli of parsed.clients) {
      for (const fac of cli.factories || []) {
        for (const line of fac.lines || []) {
          for (const cell of line.cells || []) {
            const res = upsertCatalogCell(workspaceDir, {
              cellName: cell.cell_id || cell.cellName || "cell-01",
              clientName: cli.name || "",
              factoryName: fac.name || "",
              lineName: line.name || "",
              processType: line.process_type || (cell.domain === "datacenter" ? "datacenter_ops" : "cnc_tending"),
              preset: cell.preset || (cell.domain === "datacenter" ? "microduck" : "doosan-m1013"),
              cncTendingTemplate: line.cnc_template || cell.cncTendingTemplate || "none",
              cellWorkspaceDir: cell.workspace_dir || cell.workspaceDir || workspaceDir,
              trayRecipeId: cell.default_tray_recipe || cell.activeTrayRecipeId || "",
              domain: cell.domain || cli.domain || "factory",
              scopeUri: cell.scopeUri || cell.scope_uri || undefined,
              gateUrl: cell.gateUrl || cell.gate_url || "",
              robotRole: cell.robotRole || cell.robot_role || "",
              clearance: cell.clearance || undefined,
              topology: cell.topology || undefined,
              cmdbAssetId: cell.cmdbAssetId || cell.cmdb_asset_id || "",
            });
            if (res.ok) importedCells++;
          }
        }
      }
    }
  } else {
    // Flat catalog format
    for (const c of Array.isArray(parsed.clients) ? parsed.clients : []) {
      if (c?.name) upsertClient(workspaceDir, c);
    }
    for (const f of Array.isArray(parsed.factories) ? parsed.factories : []) {
      if (f?.name && f?.clientId) upsertFactory(workspaceDir, f);
    }
    for (const l of Array.isArray(parsed.lines) ? parsed.lines : []) {
      if (l?.name && l?.factoryId) upsertLine(workspaceDir, l);
    }
    for (const cell of Array.isArray(parsed.cells) ? parsed.cells : []) {
      if (cell?.cellName) {
        const res = upsertCatalogCell(workspaceDir, cell);
        if (res.ok) importedCells++;
      }
    }
  }

  return {
    ok: true,
    mode,
    importedCells,
    importedRecipes,
    catalog: buildIntegratorSummary(workspaceDir),
  };
}

// ---------------------------------------------------------------------------
// Zero-CAD 3-Corner iPhone Pro LiDAR Auto-Snap & Orthogonality Verifier (0 PL/SIL)
// ---------------------------------------------------------------------------

export function evaluateTrayCalibration(recipe, cornersInput = null, { lidarState = null, metricSpanM = null } = {}) {
  const rec = recipe || BUILTIN_TRAY_RECIPES[0];
  const corners = cornersInput && typeof cornersInput === "object" ? cornersInput : rec.defaultCorners;
  const o = Array.isArray(corners?.origin) ? corners.origin.map(Number) : [0.54, 0.56];
  const cEnd = Array.isArray(corners?.colEnd) ? corners.colEnd.map(Number) : [0.84, 0.58];
  const rEnd = Array.isArray(corners?.rowEnd) ? corners.rowEnd.map(Number) : [0.50, 0.80];

  const vx = cEnd[0] - o[0];
  const vy = cEnd[1] - o[1];
  const ux = rEnd[0] - o[0];
  const uy = rEnd[1] - o[1];
  const colLen = Math.hypot(vx, vy);
  const rowLen = Math.hypot(ux, uy);
  const dot = vx * ux + vy * uy;
  const cosTheta = colLen > 1e-9 && rowLen > 1e-9 ? Math.max(-1, Math.min(1, dot / (colLen * rowLen))) : 0;
  const angleDeg = (Math.acos(cosTheta) * 180) / Math.PI;
  const skewDeg = Number(Math.abs(90 - angleDeg).toFixed(2));

  const lidarConnected = Boolean(lidarState && (lidarState.active || lidarState.connected || lidarState.frameCount > 0));
  const depthZmm = Number.isFinite(Number(lidarState?.centerDepthMm))
    ? Number(lidarState.centerDepthMm)
    : Number.isFinite(Number(lidarState?.depthMm))
      ? Number(lidarState.depthMm)
      : null;

  const expectedColMm = Math.max(1, (rec.cols - 1)) * (rec.pitchMm?.[0] || 85);
  const expectedRowMm = Math.max(1, (rec.rows - 1)) * (rec.pitchMm?.[1] || 85);
  let measuredColMm = expectedColMm;
  let measuredRowMm = expectedRowMm;
  if (metricSpanM && Number.isFinite(metricSpanM.colM) && Number.isFinite(metricSpanM.rowM)) {
    measuredColMm = Number((metricSpanM.colM * 1000).toFixed(1));
    measuredRowMm = Number((metricSpanM.rowM * 1000).toFixed(1));
  }
  const pitchErrMm = Number(
    Math.max(
      Math.abs(measuredColMm - expectedColMm) / Math.max(1, rec.cols - 1),
      Math.abs(measuredRowMm - expectedRowMm) / Math.max(1, rec.rows - 1),
    ).toFixed(2),
  );

  let status = "PASS";
  const warnings = [];
  if (skewDeg > 5.0) {
    status = "WARN_SKEW";
    warnings.push(`Fixture corner skew is ${skewDeg} deg (> 5.0 deg); verify L-bracket seating before motion.`);
  }
  if (pitchErrMm > 2.5) {
    status = status === "PASS" ? "WARN_PITCH" : status;
    warnings.push(`Measured billet pitch deviates by ${pitchErrMm} mm (> 2.5 mm); re-snap C1/C2/C3 corners.`);
  }

  const slots = [];
  for (let r = 0; r < rec.rows; r++) {
    const tv = rec.rows > 1 ? r / (rec.rows - 1) : 0;
    for (let c = 0; c < rec.cols; c++) {
      const tu = rec.cols > 1 ? c / (rec.cols - 1) : 0;
      const sx = Number((o[0] + tu * vx + tv * ux).toFixed(4));
      const sy = Number((o[1] + tu * vy + tv * uy).toFixed(4));
      slots.push({
        slotId: `${rec.prefix}_r${r + 1}_c${c + 1}`,
        row: r + 1,
        col: c + 1,
        x: sx,
        y: sy,
        approachMm: rec.approachMm || 60,
        status: "pending",
      });
    }
  }

  return {
    ok: true,
    status,
    source: lidarConnected ? "iphone_lidar_3corner_snap" : "offline_3corner_sim_snap",
    lidarConnected,
    depthZmm,
    recipeId: rec.id,
    recipeName: rec.name,
    mode: rec.mode || "cnc_tray",
    cadRequired: Boolean(rec.cadRequired),
    slotCount: slots.length,
    angleDeg: Number(angleDeg.toFixed(2)),
    skewDeg,
    pitchErrMm,
    expectedPitchMm: rec.pitchMm || [85, 85],
    corners: { origin: o, colEnd: cEnd, rowEnd: rEnd, ...(corners?.diagEnd ? { diagEnd: corners.diagEnd } : {}) },
    slots,
    warnings,
    safetyCredit: "0 PL/SIL",
    requiresGateCheck: true,
    notice: "0 PL/SIL software calibration only. Every slot move still passes deterministic Envelope 0.2 pre-flight via propose_motion alongside a hardwired ISO 13850 E-stop.",
  };
}

// ---------------------------------------------------------------------------
// Guided Operator Slot / Batch Queue (Always Routes Through propose_motion)
// ---------------------------------------------------------------------------

export function startRecipeQueue(workspaceDir, recipe, { calibration = null, cellName = "" } = {}) {
  const rec = typeof recipe === "string" ? getTrayRecipe(workspaceDir, recipe) : recipe;
  if (!rec) return { ok: false, error: "valid recipe is required to start operator queue" };
  const doc = readIntegratorCatalog(workspaceDir);
  const cal = calibration || evaluateTrayCalibration(rec);
  const now = new Date().toISOString();
  const queue = {
    recipeId: rec.id,
    recipeName: rec.name,
    mode: rec.mode || "cnc_tray",
    cadRequired: Boolean(rec.cadRequired),
    foreseenChangeProfile: rec.foreseenChangeProfile || "cnc_tray_swap",
    cellName: cleanStr(cellName, 96),
    source: cal.source,
    skewDeg: cal.skewDeg,
    startedAt: now,
    updatedAt: now,
    slots: cal.slots.map((s) => ({
      slotId: s.slotId,
      row: s.row,
      col: s.col,
      approachMm: s.approachMm,
      status: "pending",
      planHash: null,
      updatedAt: null,
    })),
  };
  doc.activeQueue = queue;
  const saved = writeIntegratorCatalog(workspaceDir, doc);
  return { ok: true, queue: saved.activeQueue, catalog: buildIntegratorSummary(workspaceDir) };
}

export function updateRecipeQueue(workspaceDir, { op = "mark_done", slotId = "", planHash = "" } = {}) {
  const doc = readIntegratorCatalog(workspaceDir);
  const q = doc.activeQueue;
  if (!q || !Array.isArray(q.slots) || !q.slots.length) {
    return { ok: false, error: "no active recipe queue; apply a tray or foundry recipe first" };
  }
  const now = new Date().toISOString();

  if (op === "reset") {
    for (const s of q.slots) {
      s.status = "pending";
      s.planHash = null;
      s.updatedAt = null;
    }
    q.updatedAt = now;
    writeIntegratorCatalog(workspaceDir, doc);
    return { ok: true, queue: q, catalog: buildIntegratorSummary(workspaceDir) };
  }

  const target = slotId
    ? q.slots.find((s) => s.slotId === slotId)
    : q.slots.find((s) => s.status === "previewed" || s.status === "pending");

  if (!target) {
    return { ok: true, queue: q, completedAll: true, catalog: buildIntegratorSummary(workspaceDir) };
  }

  if (op === "mark_previewed") {
    target.status = "previewed";
    if (planHash) target.planHash = cleanStr(planHash, 80);
    target.updatedAt = now;
  } else if (op === "mark_done" || op === "complete") {
    target.status = "completed";
    if (planHash) target.planHash = cleanStr(planHash, 80);
    target.updatedAt = now;
  } else if (op === "skip") {
    target.status = "skipped";
    target.updatedAt = now;
  } else {
    return { ok: false, error: `unknown queue op '${op}'` };
  }

  q.updatedAt = now;
  writeIntegratorCatalog(workspaceDir, doc);
  const nextPending = q.slots.find((s) => s.status === "pending" || s.status === "previewed") || null;
  return {
    ok: true,
    updatedSlot: target,
    nextSlot: nextPending,
    completedAll: !nextPending,
    queue: q,
    catalog: buildIntegratorSummary(workspaceDir),
  };
}

export function buildIntegratorSummary(workspaceDir) {
  const doc = readIntegratorCatalog(workspaceDir);
  const q = doc.activeQueue;
  const queueSummary = q && Array.isArray(q.slots)
    ? {
        ...q,
        totalSlots: q.slots.length,
        completedSlots: q.slots.filter((s) => s.status === "completed").length,
        skippedSlots: q.slots.filter((s) => s.status === "skipped").length,
        nextSlot: q.slots.find((s) => s.status === "previewed" || s.status === "pending") || null,
      }
    : null;

  const scopeCounts = new Map();
  let datacenterCells = 0;
  let factoryCells = 0;
  for (const cell of doc.cells) {
    const dom = normalizeDomain(cell.domain, "factory");
    if (dom === "datacenter") datacenterCells++;
    else factoryCells++;
    if (cell.scopeUri) {
      const prev = scopeCounts.get(cell.scopeUri) || { scopeUri: cell.scopeUri, count: 0, domains: new Set() };
      prev.count++;
      prev.domains.add(dom);
      scopeCounts.set(cell.scopeUri, prev);
    }
  }
  const scopes = [...scopeCounts.values()]
    .map((s) => ({ scopeUri: s.scopeUri, count: s.count, domains: [...s.domains].sort() }))
    .sort((a, b) => a.scopeUri.localeCompare(b.scopeUri));

  return {
    schema: doc.schema,
    updatedAt: doc.updatedAt,
    counts: {
      clients: doc.clients.length,
      factories: doc.factories.length,
      lines: doc.lines.length,
      cells: doc.cells.length,
      factoryCells,
      datacenterCells,
      scopes: scopes.length,
      trayRecipes: doc.trayRecipes.length,
    },
    scopes,
    clients: doc.clients,
    factories: doc.factories,
    lines: doc.lines,
    cells: doc.cells,
    trayRecipes: doc.trayRecipes,
    activeQueue: queueSummary,
    notice: doc.notice,
  };
}
