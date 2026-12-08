/**
 * Graft Robotics Studio Robot Visuals Loader (zero-dependency Node ESM)
 *
 * Reads local WebP robot cutouts (generated via Nano Banana 3 transparent RGBA)
 * from assets/robots/{thumb,stage}/ and encodes them as cached data: URIs so
 * MCP Apps (ui://graft-robotics/*.html) render high-fidelity robot visuals under
 * strict zero-external-domain CSP (connectDomains=[], resourceDomains=[]).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROBOTS_ASSET_DIR = path.resolve(__dirname, "..", "assets", "robots");
export const STAGE_DIR = path.join(ROBOTS_ASSET_DIR, "stage");
export const THUMB_DIR = path.join(ROBOTS_ASSET_DIR, "thumb");

const MOTION_PROFILE_BY_PRESET = Object.freeze({
  microduck: "biped-bob",
  "bittle-x": "quad-bounce",
  "unitree-go2": "quad-bounce",
  "boston-spot": "quad-bounce",
  "unitree-g1": "humanoid-poise",
  "asimov-1": "humanoid-poise",
  "so-arm101": "arm-sweep",
  "demo-arm": "arm-sweep",
  "aloha-bimanual": "arm-sweep",
  "doosan-m1013": "cobot-poise",
  ur5e: "cobot-poise",
  ur10e: "cobot-poise",
  "fairino-fr5": "cobot-poise",
  xarm6: "cobot-poise",
  "franka-fr3": "cobot-poise",
  "kinova-gen3": "cobot-poise",
  "fanuc-crx10": "cobot-poise",
  "kuka-iiwa14": "cobot-poise",
  "abb-gofa": "cobot-poise",
  turtlebot4: "rover-scan",
  "clearpath-husky": "rover-scan",
  "ag-isobus-tractor": "rover-scan",
  "ag-orchard-rover": "rover-scan",
  "ag-greenhouse-gantry": "cnc-enclosure",
  "cnc-haas-vf2": "cnc-enclosure",
  "cnc-tormach-1100mx": "cnc-enclosure",
  "cnc-grbl-mill": "cnc-enclosure",
  "cnc-fanuc-robodrill": "cnc-enclosure",
});

const uriCache = new Map();

function readWebpDataUri(filePath) {
  if (uriCache.has(filePath)) return uriCache.get(filePath);
  try {
    if (!fs.existsSync(filePath)) {
      uriCache.set(filePath, null);
      return null;
    }
    const b64 = fs.readFileSync(filePath).toString("base64");
    const uri = `data:image/webp;base64,${b64}`;
    uriCache.set(filePath, uri);
    return uri;
  } catch {
    return null;
  }
}

export function clearVisualCache() {
  uriCache.clear();
}

export function getMotionProfile(presetId) {
  const key = String(presetId || "demo-arm").trim().toLowerCase();
  return MOTION_PROFILE_BY_PRESET[key] || "cobot-poise";
}

export function getRobotVisual(presetId, { includeProps = true } = {}) {
  const key = String(presetId || "demo-arm").trim().toLowerCase();
  const stageDataUri =
    readWebpDataUri(path.join(STAGE_DIR, `${key}.webp`)) ||
    readWebpDataUri(path.join(STAGE_DIR, "demo-arm.webp"));
  const thumbDataUri =
    readWebpDataUri(path.join(THUMB_DIR, `${key}.webp`)) ||
    readWebpDataUri(path.join(THUMB_DIR, "demo-arm.webp"));
  const out = {
    presetId: key,
    motionProfile: getMotionProfile(key),
    stageDataUri,
    thumbDataUri,
  };
  if (includeProps) {
    out.props = {
      graftEyeDataUri: readWebpDataUri(path.join(THUMB_DIR, "graft-eye-iphone.webp")),
      estopDataUri: readWebpDataUri(path.join(THUMB_DIR, "iso13850-estop.webp")),
    };
  }
  return out;
}

export function getAllRobotThumbnails(presetIds = []) {
  const thumbs = {};
  const list = Array.isArray(presetIds) && presetIds.length
    ? presetIds
    : Object.keys(MOTION_PROFILE_BY_PRESET);
  for (const id of list) {
    const uri = readWebpDataUri(path.join(THUMB_DIR, `${id}.webp`));
    if (uri) thumbs[id] = uri;
  }
  for (const propId of ["graft-eye-iphone", "iso13850-estop"]) {
    const uri = readWebpDataUri(path.join(THUMB_DIR, `${propId}.webp`));
    if (uri) thumbs[propId] = uri;
  }
  return thumbs;
}

export function getAllRobotStageVisuals(presetIds = []) {
  const stages = {};
  const list = Array.isArray(presetIds) && presetIds.length
    ? presetIds
    : Object.keys(MOTION_PROFILE_BY_PRESET);
  for (const id of list) {
    const uri = readWebpDataUri(path.join(STAGE_DIR, `${id}.webp`));
    if (uri) stages[id] = uri;
  }
  for (const propId of ["graft-eye-iphone", "iso13850-estop"]) {
    const uri = readWebpDataUri(path.join(STAGE_DIR, `${propId}.webp`));
    if (uri) stages[propId] = uri;
  }
  return stages;
}

export function getCncStageVisual(templateId) {
  const key = String(templateId || "none").trim().toLowerCase();
  if (!key || key === "none") return null;
  const lookup = key === "generic-vmc" ? "cnc-haas-vf2" : key;
  return readWebpDataUri(path.join(STAGE_DIR, `${lookup}.webp`));
}
