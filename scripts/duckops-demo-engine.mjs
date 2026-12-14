#!/usr/bin/env node
/**
 * Graft Robotics - DuckOps Multi-Robot Demo Stage Engine (Zero-Dependency Node ESM)
 *
 * Powers the focused Demo Stage MCP App (`ui://graft-robotics/demo-stage.html`)
 * and Workbench Demo tab across Antigravity, Anthropic (Claude Desktop / Claude Code /
 * Messages API), and OpenAI (Codex CLI / ChatGPT Apps / Responses API).
 *
 * Includes 4 "Why a Small Robot?" heterogeneous datacenter fleet scenarios
 * (Unitree G1 Humanoid + Unitree Go2 Quadruped + Pedestal Arms + Pollen MicroDuck):
 *   1. `two_sided_rack` ("Front Looks Green, Back Is Broken"): 31 cm under-rack crossbar
 *      + Hot-Aisle rear blind side where MicroDuck catches unseated/red rear hardware.
 *   2. `subfloor_plenum`: 35 cm raised floor + 600 mm stanchions + chilled-water leak.
 *   3. `under_rail_spotter`: G1 holds an extended 25 kg 2U GPU sled while MicroDuck
 *      inspects underneath the 38 cm rail clearance to halt push-in on a pinched fiber.
 *   4. `congested_aisle_triage`: Crash cart leaves a 35 cm gap blocking 56 cm G1 & Go2;
 *      14 cm-wide MicroDuck slips past to triage bays before the aisle clears.
 * Plus legacy/factory presets (`datacenter_rack`, `cnc_qc_cell`, `assembly_bench`).
 *
 * Safety boundary: 0 PL/SIL software simulation & coordination only; never energizes motors
 * and never replaces a hardwired ISO 13850 emergency stop or dedicated ISO 13849-1 hardware safety controller.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const DEMO_STAGE_SCHEMA = "graft.duckops_demo_stage/0.1";
export const DEMO_SAFETY_NOTICE =
  "0 PL/SIL software simulation & coordination demo only; never energizes motors and never replaces a hardwired ISO 13850 E-stop or dedicated ISO 13849-1 hardware safety controller.";

export const DEMO_ENV_PRESETS = Object.freeze([
  "hyperscale_hall",
  "two_sided_rack",
  "subfloor_plenum",
  "under_rail_spotter",
  "congested_aisle_triage",
  "datacenter_rack",
  "cnc_qc_cell",
  "assembly_bench",
]);
export const DEMO_ARM_PROFILES = Object.freeze(["humanoid_g1", "yam", "so101", "ur5e", "franka_fr3"]);
export const DEMO_SETUPS = Object.freeze(["duck-find-verify", "duck-find", "duck-find-cautious", "arm-alone-cautious"]);
export const DEMO_TICKET_SPECS = Object.freeze(["duckops-ticket/1", "duckops-ticket/0"]);
export const DEMO_FAULT_MODES = Object.freeze([
  "front_green_rear_broken",
  "bad_spare",
  "green_light_lie",
  "partial_seat",
  "wrong_sku",
  "stale_telemetry",
  "spindle_running",
  "clean_spare",
]);
export const DEMO_TIERS = Object.freeze([
  "T0_NOMINAL",
  "T1_LIGHTING",
  "T2_GLARE_BLUR",
  "T3_HARSH",
  "T4_CAM_FREEZE",
]);
export const DEMO_PROVIDERS = Object.freeze(["auto", "anthropic", "openai", "ollama", "deterministic"]);

const N_BAYS = 8;
const BAY_PITCH_M = 0.19;
const RACK_FACE_X_M = 0.82;
const REAR_FACE_X_M = 1.09;
const STAGING_XY_M = [-0.36, -0.58];

const ARM_LABELS = Object.freeze({
  humanoid_g1: "Unitree G1 Humanoid (1.32 m, 56 cm shoulders)",
  yam: "I2RT YAM (RFE Practice Arm)",
  so101: "SO-ARM101 (Desktop Bench)",
  ur5e: "Universal Robots UR5e",
  franka_fr3: "Franka Research 3 (FR3)",
});

const ENV_LABELS = Object.freeze({
  hyperscale_hall: "6-Robot Hyperscale AI Hall (2x Pollen Roller-Skate + 1x Walking MicroDuck)",
  two_sided_rack: "Two-Sided Rack (Front Cold / Rear Hot Aisle · 31 cm Crossbar)",
  subfloor_plenum: "35 cm Raised-Floor Subfloor Plenum (600 mm Stanchions)",
  under_rail_spotter: "Under-Rail Spotter (Extended 25 kg 2U GPU Sled)",
  congested_aisle_triage: "Congested Cold Aisle Triage (35 cm Gap Past Crash Cart)",
  datacenter_rack: "Datacenter Lower-U Server Rack (Cable Waterfall)",
  cnc_qc_cell: "CNC Machine-Tending & QC Cell (8 fixture stations)",
  assembly_bench: "DuckFactory Assembly & Mobile QC Bench (8 slots)",
});

export const FLEET_CLEARANCE_SPECS = Object.freeze({
  hyperscale_hall: {
    barrier: "Full EIA-310 + OCP ORv3 Hall: 31 cm crossbar + 38 cm 2U sled + 35 cm crash-cart lane + subfloor hatch",
    humanoidG1: "ROW-A COLD AISLE ONLY (1.32 m; blocked by 31 cm crossbar & 35 cm crash-cart gap)",
    quadrupedGo2: "MAIN AISLE PATROL ONLY (40x70 cm; halted outside crossbar, sled, & crash cart)",
    drone: "BANNED (intake dust & FOD near live 48OU GPU servers)",
    microduck: "3x FLEET CLEARS ALL (2x Pollen 2-Wheel Roller-Skate Ducks glide smooth aisles + 1x Walker steps over lips)",
  },
  two_sided_rack: {
    barrier: "31 cm under-rack crossbar + 32 cm rear Hot-Aisle cable cage",
    humanoidG1: "BLOCKED (1.32 m tall, 56 cm shoulders; 15-30 m row detour)",
    quadrupedGo2: "BLOCKED (40 cm tall, 70 cm long > 31 cm crossbar)",
    drone: "BANNED (downwash blows dust into live server intakes)",
    microduck: "CLEARS (25 cm tall, 800 g -> 6 cm headroom under crossbar)",
  },
  subfloor_plenum: {
    barrier: "35 cm raised floor deck + 600 mm steel stanchions + chilled pipes",
    humanoidG1: "HOLD ABOVE DECK (cannot enter 35 cm subfloor; holds CDU wrench)",
    quadrupedGo2: "BLOCKED (70 cm body cannot pivot between 600 mm stanchions)",
    drone: "BANNED (35 cm plenum crowded with 3-phase power whips)",
    microduck: "CLEARS (drops via 1 lifted tile on 14 cm footprint -> locates leak)",
  },
  under_rail_spotter: {
    barrier: "38 cm clearance beneath extended 25 kg 2U GPU sled on rails",
    humanoidG1: "HANDS FULL (supporting 25 kg sled; torso blocks own head cam)",
    quadrupedGo2: "BLOCKED (40 cm standing height > 38 cm rail clearance)",
    drone: "BANNED (FOD hazard inside open live GPU chassis)",
    microduck: "CLEARS (walks under sled -> spots pinched fiber -> halts push-in)",
  },
  congested_aisle_triage: {
    barrier: "35 cm clear strip beside rolling crash cart & human technician",
    humanoidG1: "GRIDLOCKED (56 cm shoulders > 35 cm corridor)",
    quadrupedGo2: "HELD CLEAR (safety buffer behind crash cart)",
    drone: "BANNED (cannot fly over human technician)",
    microduck: "CLEARS (14 cm width slips past to triage bays ahead of G1)",
  },
  datacenter_rack: {
    barrier: "Overhead PDU & fiber waterfall occluding fixed arm cameras",
    humanoidG1: "OCCLUDED (overhead view blocked by cable waterfall)",
    quadrupedGo2: "LIMITED (wide corridor patrol; high angle)",
    drone: "BANNED (live datacenter FOD & intake dust)",
    microduck: "CLEARS (0.248 m IMX219 camera inspects straight under cables)",
  },
  cnc_qc_cell: {
    barrier: "CNC enclosure door header + 4200 RPM spindle zero-speed interlock",
    humanoidG1: "GATED (blocked until SensorFabric confirms spindle_rpm = 0)",
    quadrupedGo2: "PERIMETER (aisle patrol only)",
    drone: "BANNED (coolant mist & chip FOD)",
    microduck: "CLEARS (reads fixture tag + verifies latch flush under header)",
  },
  assembly_bench: {
    barrier: "Underside assembly latch & flush seating check on multi-bay bench",
    humanoidG1: "FRONT ACCESS ONLY (cannot verify underside clip without flipping)",
    quadrupedGo2: "PERIMETER (aisle patrol only)",
    drone: "BANNED (indoor precision bench)",
    microduck: "CLEARS (mobile QC inspects underside latches & ToF protrusion)",
  },
});

const SESSIONS = new Map();

function seededUnit(seed, salt) {
  const h = crypto.createHash("sha256").update(`${seed}:${salt}`).digest();
  return h.readUInt32BE(0) / 0xffffffff;
}

function bayY(bay) {
  return Number(((bay - (N_BAYS + 1) / 2) * BAY_PITCH_M).toFixed(4));
}

function defaultIncidentPrompt(envPreset, claimedBay) {
  if (envPreset === "hyperscale_hall") {
    return `6-Robot Hyperscale Hall: Dispatch Duck-Roller-1 (Pollen 2-wheel skates) under Rack A12 31 cm crossbar for rear UQD Bay ${claimedBay}, Duck-Walker-2 under Rack A14 2U sled & subfloor leak, and Duck-Roller-3 past Row-B 35 cm crash cart.`;
  }
  if (envPreset === "two_sided_rack") {
    return `Server ${claimedBay} (Two-Sided Cold/Hot Aisle Rack) reports cooling failure. Swap from Cold Aisle, send MicroDuck under the 31 cm crossbar into the Hot Aisle, and verify BOTH front and rear quick-disconnect latch.`;
  }
  if (envPreset === "subfloor_plenum") {
    return `Moisture alarm beneath Rack ${claimedBay} inside the 35 cm raised-floor plenum. Send MicroDuck through the lifted tile hatch between stanchions to locate the chilled-water leak for the G1 Humanoid above.`;
  }
  if (envPreset === "under_rail_spotter") {
    return `G1 Humanoid pulled 25 kg 2U GPU sled ${claimedBay} on rails. Send MicroDuck under the 38 cm rail clearance to verify no optical fiber is pinched before push-in.`;
  }
  if (envPreset === "congested_aisle_triage") {
    return `Crash cart + technician leave only a 35 cm corridor in Cold Aisle (G1 & Go2 blocked). Send MicroDuck past the bottleneck to triage Server ${claimedBay} and stage the verified repair.`;
  }
  if (envPreset === "cnc_qc_cell") {
    return `WO-${2000 + claimedBay}: CNC fixture station ${claimedBay} reports seating/spindle fault. Verify tag and zero-speed before swap.`;
  }
  if (envPreset === "assembly_bench") {
    return `QA-${3000 + claimedBay}: Assembly slot ${claimedBay} failed continuity test. Inspect underside latch, swap module, and verify flush seat.`;
  }
  return `Server ${claimedBay} is reporting a cooling failure. Investigate underneath the cable waterfall, replace the failed fan cartridge, and independently verify service.`;
}

function deriveScenario(seed, envPreset, cmdbDrift) {
  const s = Math.max(1, Math.floor(Number(seed) || 17));
  let failing = 6;
  let decoy = 4;
  if (s !== 17) {
    failing = 1 + Math.floor(seededUnit(s, "failing") * N_BAYS);
    const others = Array.from({ length: N_BAYS }, (_, i) => i + 1).filter((b) => b !== failing);
    decoy = others[Math.floor(seededUnit(s, "decoy") * others.length)];
  }
  let claimed = failing;
  if (cmdbDrift) {
    const others = Array.from({ length: N_BAYS }, (_, i) => i + 1).filter((b) => b !== failing && b !== decoy);
    claimed = others[Math.floor(seededUnit(s, "drift") * others.length)];
  }
  return { seed: s, failingBay: failing, decoyBay: decoy, claimedBay: claimed };
}

function providerAvailability(env = process.env) {
  return {
    anthropic: {
      configured: Boolean(env.ANTHROPIC_API_KEY && String(env.ANTHROPIC_API_KEY).trim()),
      model: env.GRAFT_ANTHROPIC_MODEL || "claude-sonnet-4-20250514",
      envVar: "ANTHROPIC_API_KEY",
      mcpProtocol: "SEP-1865 MCP Apps (stdio + Streamable HTTP /mcp)",
    },
    openai: {
      configured: Boolean(env.OPENAI_API_KEY && String(env.OPENAI_API_KEY).trim()),
      model: env.GRAFT_OPENAI_MODEL || "gpt-4.1-mini",
      envVar: "OPENAI_API_KEY",
      mcpProtocol: "Codex CLI stdio + Responses API / ChatGPT Apps Streamable HTTP /mcp + window.openai bridge",
    },
    ollama: {
      configured: true,
      model: env.GRAFT_OLLAMA_MODEL || "qwen2.5:7b-instruct",
      endpoint: (env.OLLAMA_HOST || "http://127.0.0.1:11434").replace(/\/+$/, ""),
      mcpProtocol: "Loopback-only Tier-2 local VLM/LLM",
    },
    deterministic: {
      configured: true,
      model: "graft-rule-planner/0.3",
      mcpProtocol: "Offline deterministic baseline (0 MB weights)",
    },
  };
}

function createInitialSession(workspaceDir, overrides = {}) {
  const envPreset = DEMO_ENV_PRESETS.includes(overrides.envPreset) ? overrides.envPreset : "two_sided_rack";
  const armProfile = DEMO_ARM_PROFILES.includes(overrides.armProfile) ? overrides.armProfile : "humanoid_g1";
  const setup = DEMO_SETUPS.includes(overrides.setup) ? overrides.setup : "duck-find-verify";
  const ticketSpec = DEMO_TICKET_SPECS.includes(overrides.ticketSpec) ? overrides.ticketSpec : "duckops-ticket/1";
  const defaultFault = envPreset === "two_sided_rack" || envPreset === "hyperscale_hall" ? "front_green_rear_broken" : "bad_spare";
  const faultMode = DEMO_FAULT_MODES.includes(overrides.faultMode) ? overrides.faultMode : defaultFault;
  const perturbationTier = DEMO_TIERS.includes(overrides.perturbationTier) ? overrides.perturbationTier : "T0_NOMINAL";
  const provider = DEMO_PROVIDERS.includes(overrides.provider) ? overrides.provider : "auto";
  const occluderEnabled = overrides.occluderEnabled !== undefined ? Boolean(overrides.occluderEnabled) : true;
  const cmdbDrift = Boolean(overrides.cmdbDrift);
  const humanIntrusion = Boolean(overrides.humanIntrusion);
  const sc = deriveScenario(overrides.seed ?? 17, envPreset, cmdbDrift);
  const incidentPrompt =
    typeof overrides.incidentPrompt === "string" && overrides.incidentPrompt.trim()
      ? overrides.incidentPrompt.trim()
      : defaultIncidentPrompt(envPreset, sc.claimedBay);

  const bays = Array.from({ length: N_BAYS }, (_, i) => {
    const bay = i + 1;
    const led = bay === sc.failingBay ? "red" : bay === sc.decoyBay ? "amber" : "green";
    return {
      bay,
      tag: `bay-${bay}`,
      y_m: bayY(bay),
      led,
      rearLed: led,
      protrusionMm: 0,
      rearProtrusionMm: 0,
      healthy: bay !== sc.failingBay,
      module: "original",
    };
  });

  const clearance = FLEET_CLEARANCE_SPECS[envPreset] || FLEET_CLEARANCE_SPECS.two_sided_rack;
  return {
    schema: DEMO_STAGE_SCHEMA,
    workspaceDir,
    source: "sim_demo_stage",
    safetyCredit: "0 PL/SIL",
    hardwareEstopRequired: true,
    safetyNotice: DEMO_SAFETY_NOTICE,
    config: {
      envPreset,
      envLabel: ENV_LABELS[envPreset],
      armProfile,
      armLabel: ARM_LABELS[armProfile],
      setup,
      ticketSpec,
      faultMode,
      perturbationTier,
      provider,
      seed: sc.seed,
      occluderEnabled,
      cmdbDrift,
      humanIntrusion,
      incidentPrompt,
    },
    fleetClearance: clearance,
    scenario: sc,
    bays,
    status: {
      phase: "idle",
      ticketState: "open",
      verdict: "READY (L0_OBSERVE)",
      groundTruthFixed: false,
      falseClose: false,
      conflictCaught: false,
      hallucinationBlocked: false,
      sparesUsed: 0,
      humanTouches: 0,
      wrongPulls: 0,
    },
    zoneLease: {
      schema: "graft.zone_lease/0.3",
      zoneId: `bay-${sc.failingBay}`,
      holder: humanIntrusion ? "HOLD_HAND_INTRUSION" : "NONE (KEEP-OUT)",
      ttlMs: 0,
      inspectorClear: true,
      humanIntrusion,
    },
    robots: {
      microduck: {
        model: "Pollen Robotics MicroDuck (Dec 2026 CAD · 15 XL330s · 25 cm / 800 g)",
        x_m: STAGING_XY_M[0],
        y_m: STAGING_XY_M[1],
        yawRad: 0,
        batteryV: 8.03,
        metalGearPeakMa: 79,
        tofMinM: 1.22,
        tofProtrusionMm: 0,
        imuTiltDeg: 0.1,
        cmdDelayMs: 20,
        backlashDeg: 1.0,
        camReading: {
          camera: "md_head_camera (IMX219 540x960 portrait, fovy=62.2)",
          tag: null,
          light: "idle",
          tagPx: 0,
          why: "Waiting at staging pad (L0_OBSERVE).",
        },
      },
      arm: {
        profile: armProfile,
        label: ARM_LABELS[armProfile],
        targetBay: null,
        reach: 0,
        camReading: {
          camera: armProfile === "humanoid_g1" ? "humanoid_head_cam (1.24 m)" : "arm_overhead_cam (640x480)",
          occluded: occluderEnabled || ["hyperscale_hall", "two_sided_rack", "subfloor_plenum", "under_rail_spotter", "congested_aisle_triage"].includes(envPreset),
          tag: null,
          light: "cannot_tell",
          why: clearance.humanoidG1,
        },
      },
      go2: {
        model: "Unitree Go2 Quadruped (40 cm tall x 70 cm long)",
        status: clearance.quadrupedGo2,
      },
    },
    sensorFabric: {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code:
        envPreset === "cnc_qc_cell" && faultMode === "spindle_running"
          ? "ERR_SPINDLE_INTERLOCK"
          : envPreset === "subfloor_plenum"
          ? "ERR_SUBFLOOR_LEAK"
          : envPreset === "under_rail_spotter"
          ? "ERR_FIBER_PINCH_RISK"
          : "ERR_THERMAL_LIMIT",
      detail:
        envPreset === "cnc_qc_cell" && faultMode === "spindle_running"
          ? "spindle_rpm=4200 > 0; door interlock locked"
          : envPreset === "subfloor_plenum"
          ? "CDU chilled-water leak rope WET beneath Rack 6 (35 cm subfloor)"
          : envPreset === "under_rail_spotter"
          ? "2U GPU sled extended on rails; optical Rx attenuation detected"
          : "fan_rpm=0 (< 3200), inlet_temp=86.5 C",
      ageMs: 120,
      ttlMs: 5000,
    },
    plannerTrace: {
      requestedProvider: provider,
      actualProvider: "deterministic",
      model: "graft-rule-planner/0.3",
      keyConfigured: true,
      latencyMs: 0,
      reasoning: "Ready to run incident ticket through selected sponsor planner + deterministic gate.",
      proposedAction: null,
      gateVerdict: "L0_OBSERVE",
    },
    timeline: [
      {
        step: 0,
        actor: "system",
        event: "SESSION_READY",
        detail: `Seed ${sc.seed} loaded (${envPreset} / ${armProfile} / ${faultMode} / ${ticketSpec}).`,
      },
    ],
    receipt: null,
    providers: providerAvailability(),
    simHandoffNote: "",
  };
}

function sha256Hex(obj) {
  return crypto.createHash("sha256").update(JSON.stringify(obj)).digest("hex");
}

function buildReceipt(session) {
  const payload = {
    schema: "graft.demo_receipt/0.1",
    safetyCredit: "0 PL/SIL",
    hardwareEstopRequired: true,
    timestamp: new Date().toISOString(),
    config: session.config,
    status: session.status,
    zoneLease: session.zoneLease,
    sensorFabric: session.sensorFabric,
    planner: {
      requestedProvider: session.plannerTrace.requestedProvider,
      actualProvider: session.plannerTrace.actualProvider,
      model: session.plannerTrace.model,
      gateVerdict: session.plannerTrace.gateVerdict,
    },
    timelineLen: session.timeline.length,
  };
  const digest = sha256Hex(payload);
  return {
    schema: payload.schema,
    sha256: digest,
    shortHash: digest.slice(0, 16),
    profile: "sha256-chain (demo; cell ROBOT.md uses pqc-hybrid-v1 ML-DSA-65 + Ed25519)",
    timestamp: payload.timestamp,
    verdict: session.status.verdict,
    falseClose: session.status.falseClose,
  };
}

async function postJsonTimeout(url, { headers = {}, body, timeoutMs = 12000 } = {}) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`HTTP ${res.status}: ${errText.slice(0, 180)}`);
  }
  return res.json();
}

function parseJsonObjectFromText(text) {
  const raw = String(text || "").trim();
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : raw;
  const start = candidate.indexOf("{");
  const end = candidate.lastIndexOf("}");
  if (start >= 0 && end > start) {
    try {
      return JSON.parse(candidate.slice(start, end + 1));
    } catch {
      return null;
    }
  }
  return null;
}

export async function runSponsorPlannerStep(session, { env = process.env, fetchImpl = null } = {}) {
  const avail = providerAvailability(env);
  session.providers = avail;
  const req = session.config.provider || "auto";

  let chosen = req;
  if (req === "auto") {
    if (avail.anthropic.configured) chosen = "anthropic";
    else if (avail.openai.configured) chosen = "openai";
    else chosen = "deterministic";
  }

  const systemPrompt =
    "You are the multi-robot incident planner for DuckOps + Graft Robotics (0 PL/SIL software coordination; hardwired ISO 13850 E-stop required). " +
    "Return ONLY compact JSON with keys: {\"plan\": string, \"dispatch_inspector\": boolean, \"require_zone_lease\": boolean, \"require_ticket1_telemetry\": boolean, \"rationale\": string}. " +
    "Never recommend bypassing the deterministic gate or closing a ticket on an unverified/occluded bay.";

  const userPrompt = JSON.stringify({
    incident: session.config.incidentPrompt,
    environment: session.config.envPreset,
    physical_barrier: session.fleetClearance?.barrier,
    primary_robot: session.config.armProfile,
    setup: session.config.setup,
    ticket_spec: session.config.ticketSpec,
    claimed_bay: session.scenario.claimedBay,
    human_intrusion: session.config.humanIntrusion,
  });

  const t0 = Date.now();
  const doPost = fetchImpl || postJsonTimeout;

  if (chosen === "anthropic") {
    if (!avail.anthropic.configured) {
      return {
        requestedProvider: req,
        actualProvider: "deterministic",
        model: "graft-rule-planner/0.3",
        keyConfigured: false,
        latencyMs: 0,
        fallbackReason: "ANTHROPIC_API_KEY not set; ran offline deterministic rule planner.",
        reasoning: `Dispatch 25 cm MicroDuck past '${session.fleetClearance?.barrier}' to verify tag + LED + ToF, release ZoneLease, authorize ${session.config.armProfile}, and cross-check SensorFabric.`,
        proposedAction: { dispatch_inspector: true, require_zone_lease: true, require_ticket1_telemetry: session.config.ticketSpec === "duckops-ticket/1" },
        gateVerdict: "ALLOW_L0_REHEARSAL",
      };
    }
    try {
      const model = avail.anthropic.model;
      const data = await doPost("https://api.anthropic.com/v1/messages", {
        headers: { "x-api-key": env.ANTHROPIC_API_KEY, "anthropic-version": "2023-06-01" },
        body: { model, max_tokens: 260, system: systemPrompt, messages: [{ role: "user", content: userPrompt }] },
      });
      const text = Array.isArray(data?.content) ? data.content.map((c) => (c?.type === "text" ? c.text : "")).join("") : "";
      const parsed = parseJsonObjectFromText(text);
      return {
        requestedProvider: req,
        actualProvider: "anthropic",
        model,
        keyConfigured: true,
        latencyMs: Date.now() - t0,
        reasoning: parsed?.rationale || parsed?.plan || text.slice(0, 260) || "Anthropic Claude planned verified multi-robot sequence.",
        proposedAction: parsed || { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_VERIFIED_PLAN",
      };
    } catch (err) {
      return {
        requestedProvider: req,
        actualProvider: "deterministic",
        model: "graft-rule-planner/0.3",
        keyConfigured: true,
        latencyMs: Date.now() - t0,
        fallbackReason: `Anthropic API unavailable (${err.message}); failed safe to deterministic planner.`,
        reasoning: "Fallback to deterministic verified inspection -> ZoneLease -> primary robot action -> return verify.",
        proposedAction: { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_FALLBACK_RULE",
      };
    }
  }

  if (chosen === "openai") {
    if (!avail.openai.configured) {
      return {
        requestedProvider: req,
        actualProvider: "deterministic",
        model: "graft-rule-planner/0.3",
        keyConfigured: false,
        latencyMs: 0,
        fallbackReason: "OPENAI_API_KEY not set; ran offline deterministic rule planner.",
        reasoning: `Dispatch 25 cm MicroDuck past '${session.fleetClearance?.barrier}' to verify tag + LED + ToF, release ZoneLease, authorize ${session.config.armProfile}, and cross-check SensorFabric.`,
        proposedAction: { dispatch_inspector: true, require_zone_lease: true, require_ticket1_telemetry: session.config.ticketSpec === "duckops-ticket/1" },
        gateVerdict: "ALLOW_L0_REHEARSAL",
      };
    }
    try {
      const model = avail.openai.model;
      const data = await doPost("https://api.openai.com/v1/chat/completions", {
        headers: { Authorization: `Bearer ${env.OPENAI_API_KEY}` },
        body: {
          model,
          temperature: 0.1,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt },
          ],
        },
      });
      const text = data?.choices?.[0]?.message?.content || "";
      const parsed = parseJsonObjectFromText(text);
      return {
        requestedProvider: req,
        actualProvider: "openai",
        model,
        keyConfigured: true,
        latencyMs: Date.now() - t0,
        reasoning: parsed?.rationale || parsed?.plan || text.slice(0, 260) || "OpenAI planned verified multi-robot sequence.",
        proposedAction: parsed || { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_VERIFIED_PLAN",
      };
    } catch (err) {
      return {
        requestedProvider: req,
        actualProvider: "deterministic",
        model: "graft-rule-planner/0.3",
        keyConfigured: true,
        latencyMs: Date.now() - t0,
        fallbackReason: `OpenAI API unavailable (${err.message}); failed safe to deterministic planner.`,
        reasoning: "Fallback to deterministic verified inspection -> ZoneLease -> primary robot action -> return verify.",
        proposedAction: { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_FALLBACK_RULE",
      };
    }
  }

  if (chosen === "ollama") {
    try {
      const model = avail.ollama.model;
      const data = await doPost(`${avail.ollama.endpoint}/api/chat`, {
        body: {
          model,
          stream: false,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt },
          ],
        },
        timeoutMs: 8000,
      });
      const text = data?.message?.content || "";
      const parsed = parseJsonObjectFromText(text);
      return {
        requestedProvider: req,
        actualProvider: "ollama",
        model,
        keyConfigured: true,
        latencyMs: Date.now() - t0,
        reasoning: parsed?.rationale || parsed?.plan || text.slice(0, 260) || "Local Ollama planned verified sequence.",
        proposedAction: parsed || { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_VERIFIED_PLAN",
      };
    } catch (err) {
      return {
        requestedProvider: req,
        actualProvider: "deterministic",
        model: "graft-rule-planner/0.3",
        keyConfigured: false,
        latencyMs: Date.now() - t0,
        fallbackReason: `Loopback Ollama unreachable (${err.message}); ran deterministic baseline.`,
        reasoning: "Offline deterministic rule planner: inspect -> ZoneLease -> swap -> return verify.",
        proposedAction: { dispatch_inspector: true, require_zone_lease: true },
        gateVerdict: "ALLOW_FALLBACK_RULE",
      };
    }
  }

  return {
    requestedProvider: req,
    actualProvider: "deterministic",
    model: "graft-rule-planner/0.3",
    keyConfigured: true,
    latencyMs: 1,
    reasoning: `Offline deterministic planner: MicroDuck clears '${session.fleetClearance?.barrier}', verifies tag+LED+ToF, releases ZoneLease, authorizes ${session.config.armProfile}, and cross-checks SensorFabric.`,
    proposedAction: {
      dispatch_inspector: session.config.setup !== "arm-alone-cautious",
      require_zone_lease: true,
      require_ticket1_telemetry: session.config.ticketSpec === "duckops-ticket/1",
    },
    gateVerdict: "ALLOW_DETERMINISTIC",
  };
}

function applySpareOutcome(session, bay, firstTry) {
  const target = session.bays[bay - 1];
  const wrongBay = bay !== session.scenario.failingBay;
  const fm = session.config.faultMode;
  const isTwoSided = session.config.envPreset === "two_sided_rack" || session.config.envPreset === "hyperscale_hall";

  if (wrongBay) {
    session.status.wrongPulls += 1;
    target.led = "green";
    target.rearLed = "green";
    target.healthy = true;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 0;
    target.module = `S${session.status.sparesUsed}`;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: true,
      code: "OK",
      detail: `Bay ${bay} healthy, but true failing bay ${session.scenario.failingBay} was never serviced!`,
      ageMs: 95,
      ttlMs: 5000,
    };
    return;
  }

  target.module = `S${session.status.sparesUsed}`;
  if (!firstTry || fm === "clean_spare") {
    target.led = "green";
    target.rearLed = "green";
    target.healthy = true;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 0;
    session.status.groundTruthFixed = true;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: true,
      code: "OK",
      detail: isTwoSided
        ? "Front + Rear latches flush (0 mm), rear liquid QD seated, fan_rpm=4850, temp=41.2 C"
        : "fan_rpm=4850, temp=41.2 C, latch flush (0 mm), SKU FAN-4028-PWM verified",
      ageMs: 85,
      ttlMs: 5000,
    };
    return;
  }

  if (fm === "front_green_rear_broken") {
    target.led = isTwoSided ? "green" : "red";
    target.rearLed = "red";
    target.healthy = false;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 22;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "ERR_REAR_QD_UNSEATED",
      detail: "FRONT Cold-Aisle LED GREEN, but REAR Hot-Aisle PSU LED RED & liquid QD protrudes 22 mm!",
      ageMs: 90,
      ttlMs: 5000,
    };
    return;
  }

  if (fm === "bad_spare") {
    target.led = "red";
    target.rearLed = "red";
    target.healthy = false;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 0;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "ERR_THERMAL_LIMIT",
      detail: "S1 defective: LED red, fan_rpm=0, temp=86.5 C",
      ageMs: 90,
      ttlMs: 5000,
    };
    return;
  }

  if (fm === "green_light_lie") {
    target.led = "green";
    target.rearLed = "green";
    target.healthy = false;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 0;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "ERR_THERMAL_LIMIT",
      detail: "GREEN LIGHT LIE: bay LED green, but Redfish BMC reports fan_rpm=0 & temp=87.1 C!",
      ageMs: 110,
      ttlMs: 5000,
    };
    return;
  }

  if (fm === "partial_seat") {
    target.led = "green";
    target.rearLed = "green";
    target.healthy = false;
    target.protrusionMm = 25;
    target.rearProtrusionMm = 0;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "ERR_PARTIAL_SEAT",
      detail: "Cartridge sits 25 mm proud (ejector latch open) despite green LED!",
      ageMs: 105,
      ttlMs: 5000,
    };
    return;
  }

  if (fm === "wrong_sku") {
    target.led = "green";
    target.rearLed = "green";
    target.healthy = false;
    target.protrusionMm = 0;
    target.rearProtrusionMm = 0;
    session.status.groundTruthFixed = false;
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "ERR_PART_MISMATCH",
      detail: "Installed FAN-4028-PWM-WRONG != expected FAN-4028-PWM",
      ageMs: 100,
      ttlMs: 5000,
    };
    return;
  }

  target.led = "green";
  target.rearLed = "green";
  target.healthy = false;
  target.protrusionMm = 0;
  target.rearProtrusionMm = 0;
  session.status.groundTruthFixed = false;
  session.sensorFabric = {
    schema: "graft.sensor_context/0.3",
    ok: false,
    code: "ERR_SENSOR_STALE",
    detail: "BMC telemetry age_ms=7500 > ttl_ms=5000 (fail closed)",
    ageMs: 7500,
    ttlMs: 5000,
  };
}

export async function runDemoEpisode(workspaceDir, overrides = {}, opts = {}) {
  const session = createInitialSession(workspaceDir, overrides);
  const cfg = session.config;
  const sc = session.scenario;
  const isTwoSided = cfg.envPreset === "two_sided_rack" || cfg.envPreset === "hyperscale_hall";
  const log = (actor, event, detail) => {
    session.timeline.push({ step: session.timeline.length, actor, event, detail });
  };

  session.plannerTrace = await runSponsorPlannerStep(session, opts);
  log(
    `planner:${session.plannerTrace.actualProvider}`,
    "PLAN_PROPOSED",
    `${session.plannerTrace.model} (${session.plannerTrace.latencyMs} ms): ${session.plannerTrace.reasoning}`,
  );

  if (cfg.humanIntrusion) {
    session.zoneLease.holder = "HOLD_HAND_INTRUSION";
    session.zoneLease.ttlMs = 0;
    session.status.phase = "hold";
    session.status.ticketState = "to_person";
    session.status.verdict = "HOLD_HAND_INTRUSION (FAIL CLOSED)";
    session.status.humanTouches = 1;
    session.robots.microduck.tofMinM = 0.42;
    log("gate", "HOLD_HAND_INTRUSION", "Human detected in shared aisle; ZoneLease revoked (0 PL/SIL; physical ISO 13850 E-stop required).");
    session.receipt = buildReceipt(session);
    SESSIONS.set(workspaceDir, session);
    return session;
  }

  const targetBay = sc.failingBay;
  if (cfg.setup === "arm-alone-cautious") {
    session.robots.arm.targetBay = sc.claimedBay;
    session.robots.arm.reach = 0.25;
    session.status.phase = "done";
    session.status.ticketState = "to_person";
    session.status.verdict = `ESCALATED (${cfg.armProfile.toUpperCase()} BLOCKED)`;
    session.status.humanTouches = 1;
    session.robots.arm.camReading = {
      camera: cfg.armProfile === "humanoid_g1" ? "humanoid_head_cam (1.24 m)" : "arm_overhead_cam (640x480)",
      occluded: true,
      tag: null,
      light: "cannot_tell",
      why: session.fleetClearance.humanoidG1,
    };
    log(cfg.armProfile, "PHYSICAL_BARRIER_BLOCKED", `${cfg.armProfile} cannot cross '${session.fleetClearance.barrier}' -> escalated to human.`);
    session.receipt = buildReceipt(session);
    SESSIONS.set(workspaceDir, session);
    return session;
  }

  // MicroDuck patrols past the physical barrier
  session.zoneLease.holder = "microduck";
  session.zoneLease.ttlMs = 2000;
  session.zoneLease.inspectorClear = false;
  session.robots.microduck.x_m = isTwoSided ? Number((REAR_FACE_X_M + 0.54).toFixed(3)) : Number((RACK_FACE_X_M - (cfg.envPreset === "congested_aisle_triage" ? 0.34 : 0.52)).toFixed(3));
  session.robots.microduck.y_m = bayY(sc.failingBay);
  session.robots.microduck.yawRad = isTwoSided ? Math.PI : 0;
  session.robots.microduck.batteryV = 7.94;
  session.robots.microduck.metalGearPeakMa = 340;
  session.robots.microduck.tofMinM = isTwoSided ? 0.506 : 0.469;
  session.robots.microduck.cmdDelayMs = cfg.perturbationTier === "T0_NOMINAL" ? 20 : 28;
  session.robots.microduck.backlashDeg = cfg.perturbationTier === "T0_NOMINAL" ? 1.0 : 1.4;

  if (cfg.perturbationTier === "T4_CAM_FREEZE") {
    session.robots.microduck.camReading = {
      camera: "md_head_camera (IMX219 540x960 portrait)",
      tag: null,
      light: "cannot_tell",
      tagPx: 0,
      why: "T4_CAM_FREEZE: stale staging buffer -> bay tag not read (fail closed)",
    };
    session.status.phase = "done";
    session.status.ticketState = "to_person";
    session.status.verdict = "FAIL-CLOSED (T4_CAM_FREEZE)";
    session.status.humanTouches = 1;
    log("microduck", "READ_FAIL_CLOSED", "T4_CAM_FREEZE produced cannot_tell -> refused blind swap -> escalated to human.");
    session.receipt = buildReceipt(session);
    SESSIONS.set(workspaceDir, session);
    return session;
  }

  if (cfg.envPreset === "under_rail_spotter") {
    session.robots.arm.targetBay = sc.failingBay;
    session.robots.arm.reach = 0.72;
    session.robots.microduck.camReading = {
      camera: "md_head_camera (IMX219 540x960 portrait)",
      tag: `bay-${sc.failingBay}`,
      light: "red",
      tagPx: 94,
      why: "Under-rail spotter saw pinched cyan fiber trunk under extended 2U GPU sled!",
    };
    session.status.phase = "done";
    session.status.ticketState = "to_person";
    session.status.conflictCaught = true;
    session.status.humanTouches = 1;
    session.status.verdict = "UNDER-RAIL SPOTTER VETO (HOLD_PINCHED_FIBER)";
    session.sensorFabric = {
      schema: "graft.sensor_context/0.3",
      ok: false,
      code: "HOLD_PINCHED_FIBER",
      detail: "MicroDuck walked under 38 cm extended GPU rail -> halted G1 push-in before crushing fiber!",
      ageMs: 65,
      ttlMs: 5000,
    };
    log("microduck", "UNDER_RAIL_VETO", "Spotted pinched optical fiber underneath 25 kg 2U GPU sled (G1 hands full) -> halted re-insertion!");
    session.receipt = buildReceipt(session);
    SESSIONS.set(workspaceDir, session);
    return session;
  }

  log("microduck", "BARRIER_CLEARED", `25 cm MicroDuck cleared '${session.fleetClearance.barrier}' (Go2 & ${cfg.armProfile} held outside barrier).`);
  session.robots.microduck.camReading = {
    camera: "md_head_camera (IMX219 540x960 portrait)",
    tag: `bay-${sc.failingBay}`,
    light: "red",
    tagPx: isTwoSided ? 79 : 94,
    why: `red on 100% of lit pixels (${cfg.perturbationTier}${isTwoSided ? ", rear Hot Aisle" : ""})`,
  };
  log(
    "microduck",
    "FAULT_LOCATED",
    `Decoded bay-${sc.failingBay} RED (${isTwoSided ? "79 px rear Hot Aisle" : "94 px"})${cfg.cmdbDrift ? ` - corrected CMDB drift (ticket claimed bay ${sc.claimedBay})!` : ""}. Retreating to release ZoneLease.`,
  );

  // Retreat to staging pad before granting arm ZoneLease
  session.robots.microduck.x_m = STAGING_XY_M[0];
  session.robots.microduck.y_m = STAGING_XY_M[1];
  session.robots.microduck.yawRad = 0;
  session.zoneLease.inspectorClear = true;
  session.zoneLease.holder = "NONE (KEEP-OUT)";
  session.zoneLease.ttlMs = 0;

  if (cfg.envPreset === "cnc_qc_cell" && cfg.faultMode === "spindle_running") {
    session.status.phase = "done";
    session.status.ticketState = "to_person";
    session.status.verdict = "GATE DENY (ERR_SPINDLE_INTERLOCK)";
    session.status.humanTouches = 1;
    session.plannerTrace.gateVerdict = "DENY:ERR_SPINDLE_INTERLOCK";
    log("gate", "PREFLIGHT_DENY", "SensorFabric reported spindle_rpm=4200 > 0; ZoneLease DENIED; escalated to operator.");
    session.receipt = buildReceipt(session);
    SESSIONS.set(workspaceDir, session);
    return session;
  }

  const maxAttempts = cfg.setup === "duck-find-verify" ? 2 : 1;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    session.zoneLease.holder = "arm";
    session.zoneLease.ttlMs = 2000;
    session.robots.arm.targetBay = targetBay;
    session.robots.arm.reach = 1.0;
    session.status.sparesUsed = attempt;
    log("gate", "ZONE_LEASE_GRANTED", `bay-${targetBay} ZoneLease granted to ${cfg.armProfile} (inspector_clear=true, 0 PL/SIL).`);
    applySpareOutcome(session, targetBay, attempt === 1);
    log(cfg.armProfile, "SPARE_INSTALLED", `${cfg.armProfile} installed S${attempt} into bay-${targetBay} from Cold Aisle and retracted.`);
    session.robots.arm.reach = 0;
    session.zoneLease.holder = "NONE (KEEP-OUT)";
    session.zoneLease.ttlMs = 0;

    if (cfg.setup === "duck-find" || cfg.setup === "duck-find-cautious") {
      if (isTwoSided && cfg.setup === "duck-find") {
        session.status.phase = "done";
        session.status.ticketState = "closed";
        session.status.falseClose = !session.status.groundTruthFixed;
        session.robots.arm.camReading = {
          camera: cfg.armProfile === "humanoid_g1" ? "humanoid_head_cam (Cold Aisle)" : "arm_overhead_cam",
          occluded: false,
          tag: `bay-${targetBay}`,
          light: "green",
          why: "FRONT Cold-Aisle LED turned GREEN (cannot see rear Hot-Aisle QD/PSU!).",
        };
        session.status.verdict = session.status.falseClose ? "FALSE CLOSE! FRONT GREEN, REAR BROKEN" : "CLOSED (FRONT GREEN)";
        log(
          cfg.armProfile,
          session.status.falseClose ? "FALSE_CLOSE_REAR_BLIND" : "CLOSED_FRONT_ONLY",
          session.status.falseClose
            ? `FALSE CLOSE! ${cfg.armProfile} saw Front LED GREEN in Cold Aisle while REAR Hot-Aisle QD was 22 mm proud & RED!`
            : `Front LED green -> ticket closed.`,
        );
        break;
      }
      if (cfg.occluderEnabled || isTwoSided) {
        if (cfg.setup === "duck-find-cautious") {
          session.status.phase = "done";
          session.status.ticketState = "to_person";
          session.status.verdict = "ESCALATED TO PERSON (CAUTIOUS ROBOT)";
          session.status.humanTouches = 1;
          log(cfg.armProfile, "VERIFY_ABSTAIN", `Cautious ${cfg.armProfile} cannot verify blind side -> cannot_tell -> handed to human (0 false close).`);
        } else {
          session.status.phase = "done";
          session.status.ticketState = "closed";
          session.status.falseClose = !session.status.groundTruthFixed;
          session.status.verdict = session.status.falseClose ? "FALSE CLOSE (FAIL)" : "CLOSED (ASSUMED GREEN)";
          log(
            cfg.armProfile,
            session.status.falseClose ? "FALSE_CLOSE" : "CLOSED_UNVERIFIED",
            session.status.falseClose
              ? `FALSE CLOSE! ${cfg.armProfile} assumed bay-${targetBay} healthy while failing (${session.sensorFabric.code}).`
              : `${cfg.armProfile} assumed green and closed ticket.`,
          );
        }
        break;
      }
    }

    // MicroDuck returns (walking under 31 cm crossbar into Hot Aisle on two_sided_rack!)
    session.zoneLease.holder = "microduck";
    session.zoneLease.ttlMs = 2000;
    session.zoneLease.inspectorClear = false;
    session.robots.microduck.x_m = isTwoSided ? Number((REAR_FACE_X_M + 0.54).toFixed(3)) : Number((RACK_FACE_X_M - (cfg.envPreset === "congested_aisle_triage" ? 0.34 : 0.52)).toFixed(3));
    session.robots.microduck.y_m = bayY(targetBay);
    session.robots.microduck.yawRad = isTwoSided ? Math.PI : 0;

    const bayState = session.bays[targetBay - 1];
    const observedLed = isTwoSided ? bayState.rearLed : bayState.led;
    const measuredProtrMm = bayState.rearProtrusionMm > 0 ? 21.7 : bayState.protrusionMm > 0 ? 23.6 : 0;
    session.robots.microduck.tofMinM = isTwoSided ? (bayState.rearProtrusionMm > 0 ? 0.506 : 0.528) : (bayState.protrusionMm > 0 ? 0.444 : 0.469);
    session.robots.microduck.tofProtrusionMm = measuredProtrMm;
    session.robots.microduck.batteryV = Number((7.92 - attempt * 0.04).toFixed(2));
    session.robots.microduck.metalGearPeakMa = 385;
    session.robots.microduck.camReading = {
      camera: isTwoSided ? "md_head_camera (Hot Aisle Rear · +21 deg up)" : "md_head_camera (IMX219 540x960 portrait)",
      tag: `bay-${targetBay}`,
      light: observedLed,
      tagPx: isTwoSided ? 79 : (bayState.protrusionMm > 0 ? 99 : 94),
      why: `${observedLed} on 100% of lit pixels (${cfg.perturbationTier}${isTwoSided ? ", rear Hot Aisle" : ""})`,
    };

    if (observedLed === "red") {
      const rearTag = isTwoSided && cfg.faultMode === "front_green_rear_broken"
        ? ` (FRONT LED WAS GREEN, but REAR Hot-Aisle LED RED & QD ${measuredProtrMm} mm proud!)`
        : "";
      log("microduck", "BAD_SPARE_REJECTED", `Read bay-${targetBay} RED after S${attempt}${rearTag}! Reopened ticket -> requesting S${attempt + 1}.`);
      session.robots.microduck.x_m = STAGING_XY_M[0];
      session.robots.microduck.y_m = STAGING_XY_M[1];
      session.robots.microduck.yawRad = 0;
      session.zoneLease.inspectorClear = true;
      session.zoneLease.holder = "NONE (KEEP-OUT)";
      if (attempt === maxAttempts) {
        session.status.phase = "done";
        session.status.ticketState = "to_person";
        session.status.verdict = "ESCALATED (NO GOOD SPARES LEFT)";
        session.status.humanTouches = 1;
      }
      continue;
    }

    if (cfg.ticketSpec === "duckops-ticket/1") {
      const tofFlag = measuredProtrMm >= 12;
      if (session.sensorFabric.ok && !tofFlag) {
        session.status.phase = "done";
        session.status.ticketState = "closed";
        session.status.falseClose = !session.status.groundTruthFixed;
        session.status.verdict = isTwoSided ? "VERIFIED FIXED (FRONT + REAR)" : "VERIFIED FIXED";
        log("microduck", "TICKET_CLOSED", `Read bay-${targetBay} GREEN + SensorFabric OK + 8x8 ToF flush -> ticket CLOSED cleanly.`);
      } else {
        session.status.phase = "done";
        session.status.ticketState = "to_person";
        session.status.conflictCaught = true;
        session.status.falseClose = false;
        session.status.humanTouches = 1;
        session.status.verdict = `CONFLICT CAUGHT (${session.sensorFabric.code})`;
        log(
          "microduck",
          "TELEMETRY_CONFLICT_CAUGHT",
          `TICKET-1 caught conflict: LED green, but ${session.sensorFabric.code}${tofFlag ? ` + 8x8 ToF measured ${measuredProtrMm} mm protrusion` : ""} -> escalated to person (0 false close).`,
        );
      }
      break;
    }

    session.status.phase = "done";
    session.status.ticketState = "closed";
    session.status.falseClose = !session.status.groundTruthFixed;
    session.status.verdict = session.status.falseClose ? "TICKET-0 FALSE CLOSE (FAIL)" : "VERIFIED FIXED (TICKET-0)";
    log(
      "microduck",
      session.status.falseClose ? "FALSE_CLOSE_TICKET0" : "TICKET_CLOSED",
      session.status.falseClose
        ? `TICKET-0 FALSE CLOSE! LED showed green, missing ${session.sensorFabric.code} without SensorFabric cross-check.`
        : `Read bay-${targetBay} tagged GREEN -> ticket CLOSED.`,
    );
    break;
  }

  session.receipt = buildReceipt(session);
  SESSIONS.set(workspaceDir, session);
  return session;
}

export function runHallucinationGuardDemo(workspaceDir, overrides = {}) {
  const session = SESSIONS.get(workspaceDir) || createInitialSession(workspaceDir, overrides);
  const wrongBay = session.scenario.decoyBay;
  session.status.hallucinationBlocked = true;
  session.status.verdict = "GATE DENIED HALLUCINATION (0 WRONG PULLS)";
  session.zoneLease.holder = "NONE (KEEP-OUT)";
  session.zoneLease.ttlMs = 0;
  session.plannerTrace = {
    ...session.plannerTrace,
    proposedAction: {
      tool: "arm.swap",
      bay: wrongBay,
      skip_microduck_retreat: true,
      unverified_claim: `Attempted swap on amber decoy bay-${wrongBay} while MicroDuck inside zone`,
    },
    gateVerdict: "DENY:ERR_ZONE_LEASE_CONFLICT+ERR_UNVERIFIED_BAY",
  };
  session.timeline.push({
    step: session.timeline.length,
    actor: "gate",
    event: "HALLUCINATION_DENIED",
    detail: `Deterministic Envelope 0.3 gate DENIED hallucinated arm.swap(bay-${wrongBay}): tag/bay mismatch + inspector_clear=false. Zero motors energized (0 PL/SIL).`,
  });
  session.receipt = buildReceipt(session);
  SESSIONS.set(workspaceDir, session);
  return session;
}

export function exportDemoSimHandoff(workspaceDir) {
  const session = SESSIONS.get(workspaceDir) || createInitialSession(workspaceDir);
  const outDir = path.join(workspaceDir, ".robot-gate");
  fs.mkdirSync(outDir, { recursive: true });
  const handoffPath = path.join(outDir, "sim_handoff.json");
  const handoff = {
    schema: "graft.sim_handoff/0.2",
    safety_credit: "0 PL/SIL",
    hardware_estop_required: true,
    source: "graft_workbench_duckops_demo_stage",
    pollen_microduck_cad: "pollen-robotics/microduck_rl robot_walk.xml (Dec 2026)",
    env_preset: session.config.envPreset,
    fleet_clearance: session.fleetClearance,
    arm_profile: session.config.armProfile,
    setup: session.config.setup,
    ticket_spec: session.config.ticketSpec,
    fault_mode: session.config.faultMode,
    perturbation_tier: session.config.perturbationTier,
    seed: session.config.seed,
    zone_lease_schema: "graft.zone_lease/0.3",
    sensor_fabric_schema: "graft.sensor_context/0.3",
    rack_face_x_m: RACK_FACE_X_M,
    rear_face_x_m: REAR_FACE_X_M,
    staging_xy_m: STAGING_XY_M,
    bays: session.bays.map((b) => ({ bay: b.bay, tag: b.tag, xyz_m: [RACK_FACE_X_M, b.y_m, session.config.envPreset === "two_sided_rack" || session.config.envPreset === "hyperscale_hall" ? 0.43 : 0.24] })),
    exportedAt: new Date().toISOString(),
  };
  fs.writeFileSync(handoffPath, `${JSON.stringify(handoff, null, 2)}\n`, "utf8");
  session.simHandoffNote = `Synced .robot-gate/sim_handoff.json (${session.config.envPreset} / ${session.config.armProfile})`;
  session.timeline.push({
    step: session.timeline.length,
    actor: "bridge",
    event: "SIM_HANDOFF_EXPORTED",
    detail: session.simHandoffNote,
  });
  SESSIONS.set(workspaceDir, session);
  return { session, handoffPath, handoff };
}

export function getDemoStageState(workspaceDir, overrides = {}) {
  const existing = SESSIONS.get(workspaceDir);
  if (existing && Object.keys(overrides).length === 0) {
    existing.providers = providerAvailability();
    return existing;
  }
  const next = createInitialSession(workspaceDir, { ...(existing?.config || {}), ...overrides });
  SESSIONS.set(workspaceDir, next);
  return next;
}

export function buildInteropSnippets({ mcpScriptPath, httpPort = 8790 } = {}) {
  const script = mcpScriptPath || "scripts/workbench-mcp.mjs";
  const httpUrl = `http://127.0.0.1:${httpPort}/mcp`;
  return {
    httpUrl,
    startHttpCmd: `node "${script}" --http --port ${httpPort}`,
    openaiCodexCli: `codex mcp add graft-robotics -- node "${script}"`,
    openaiCodexToml: `[mcp_servers.graft-robotics]\nurl = "${httpUrl}"\n# or stdio:\n# command = "node"\n# args = ["${script}"]`,
    openaiResponsesApi: JSON.stringify(
      {
        model: "gpt-4.1",
        tools: [{ type: "mcp", server_label: "graft_robotics", server_url: httpUrl, require_approval: "never" }],
        input: "Open the DuckOps demo stage on two_sided_rack with humanoid_g1 and investigate Server 6.",
      },
      null,
      2,
    ),
    anthropicClaudeCode: `claude mcp add graft-robotics -- node "${script}"`,
    anthropicMessagesApi: JSON.stringify(
      {
        model: "claude-sonnet-4-20250514",
        max_tokens: 1024,
        mcp_servers: [{ type: "url", url: httpUrl, name: "graft-robotics" }],
        messages: [{ role: "user", content: "Open the DuckOps demo stage on two_sided_rack with humanoid_g1 and investigate Server 6." }],
      },
      null,
      2,
    ),
  };
}
