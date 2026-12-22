/**
 * Lab page: reads a typed or spoken phrase, shows how loud the microphone is, and finds a head nod.
 *
 *  - A stop word ("stop", "hold", "freeze", "halt", "abort", "cancel") always wins over every other
 *    word in the phrase (0 PL/SIL).
 *  - A phrase never moves a robot. It sends HOLD, reads a status, or asks the gate for a check.
 */

export type VoiceIntentKind =
  | "hold_all"
  | "fleet_hold_scope"
  | "autonomy_start"
  | "autonomy_stop"
  | "autonomy_step"
  | "fleet_dispatch"
  | "fleet_status"
  | "duck_preset"
  | "duck_thermal"
  | "arm_pose"
  | "hearaura_card"
  | "confirm_pending"
  | "chat_command"
  | "unknown";

export interface ParsedVoiceIntent {
  kind: VoiceIntentKind;
  rawText: string;
  normalized: string;
  priorityStop: boolean;
  presetId?: string;
  pose?: string;
  scopeUri?: string;
  missionTitle?: string;
  cardIndex?: number;
  summary: string;
}

const STOP_WORD_RE =
  /\b(stop|hold|freeze|halt|abort|cancel|emergency|e-stop|estop)\b/i;

export const QUICK_VOICE_PHRASES: Array<{ label: string; phrase: string }> = [
  { label: "STOP / HOLD", phrase: "stop all robots" },
  { label: "Duck forward", phrase: "duck walk forward" },
  { label: "Duck crawl", phrase: "duck inspect under rack" },
  { label: "Duck thermal", phrase: "check microduck thermal" },
  { label: "Dispatch Rack 12", phrase: "dispatch rack 12 cooling failure" },
  { label: "Start autonomy", phrase: "start autonomous patrol" },
  { label: "Step autonomy", phrase: "step autonomy" },
  { label: "Stop autonomy", phrase: "stop autonomy" },
  { label: "Arm home", phrase: "arm pose home" },
  { label: "HearAura card", phrase: "show please face me card" },
];

export function parseVoiceCommand(rawText: string): ParsedVoiceIntent {
  const normalized = rawText.trim().replace(/\s+/g, " ");
  const lower = normalized.toLowerCase();

  if (!lower) {
    return {
      kind: "unknown",
      rawText,
      normalized,
      priorityStop: false,
      summary: "No words were heard.",
    };
  }

  // Priority 0: stop/hold words always win, even if mixed with action words.
  if (STOP_WORD_RE.test(lower)) {
    // Allow explicit "stop autonomy" only if it does NOT say "all" / "emergency" / "hold" / "freeze"
    if (
      /\bstop\s+(autonomy|autonomous|runner|patrol)\b/i.test(lower) &&
      !/\b(hold|freeze|halt|abort|emergency|all)\b/i.test(lower)
    ) {
      return {
        kind: "autonomy_stop",
        rawText,
        normalized,
        priorityStop: true,
        summary: "Stop the runner.",
      };
    }
    const aisleMatch = lower.match(/\b(?:hold|stop)\s+aisle\s+([a-z0-9-]+)\b/i);
    if (aisleMatch) {
      const aisle = aisleMatch[1].toLowerCase();
      return {
        kind: "fleet_hold_scope",
        rawText,
        normalized,
        priorityStop: true,
        scopeUri: `site://hall-a/aisle-${aisle}`,
        summary: "HOLD for the whole cell.",
      };
    }
    return {
      kind: "hold_all",
      rawText,
      normalized,
      priorityStop: true,
      summary: "HOLD.",
    };
  }

  // Autonomy runner commands
  if (/\b(start|run|enable|go)\b.*\b(autonomy|autonomous|patrol|watch space|full auto)\b/i.test(lower)) {
    return {
      kind: "autonomy_start",
      rawText,
      normalized,
      priorityStop: false,
      summary: "Start the runner.",
    };
  }
  if (/\b(step|next)\b.*\b(autonomy|autonomous|runner|watch space)\b/i.test(lower)) {
    return {
      kind: "autonomy_step",
      rawText,
      normalized,
      priorityStop: false,
      summary: "Run one step.",
    };
  }

  // Fleet / ShopSwarm dispatch
  if (/\b(dispatch|ticket|inspect|investigate|mission|send fleet)\b/i.test(lower)) {
    if (/\b(under rack|crawl)\b/i.test(lower) && /\bduck\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "under-rack-crawl",
        summary: "Check the Microduck crawl.",
      };
    }
    return {
      kind: "fleet_dispatch",
      rawText,
      normalized,
      priorityStop: false,
      missionTitle: normalized.slice(0, 80),
      scopeUri: "site://hall-a/aisle-a",
      summary: `New mission: "${normalized.slice(0, 40)}"`,
    };
  }

  if (/\b(fleet|swarm|board|peers|zone lease)\b/i.test(lower)) {
    return {
      kind: "fleet_status",
      rawText,
      normalized,
      priorityStop: false,
      summary: "Open the fleet page.",
    };
  }

  // Microduck voice commands
  if (/\b(thermal|temperature|heat|hotspot|mlx|radar|leak)\b/i.test(lower)) {
    return {
      kind: "duck_thermal",
      rawText,
      normalized,
      priorityStop: false,
      summary: "Open the Microduck heat view.",
    };
  }
  if (/\b(duck|microduck)\b/i.test(lower)) {
    if (/\b(crawl|under|slow)\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "under-rack-crawl",
        summary: "Check the Microduck crawl.",
      };
    }
    if (/\bleft\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "pivot-left",
        summary: "Check the Microduck turn to the left.",
      };
    }
    if (/\bright\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "pivot-right",
        summary: "Check the Microduck turn to the right.",
      };
    }
    if (/\b(skate|roller|glide|fast)\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "roller-transit",
        summary: "Check the Microduck roller skate move.",
      };
    }
    if (/\b(forward|walk|ahead|advance|go)\b/i.test(lower)) {
      return {
        kind: "duck_preset",
        rawText,
        normalized,
        priorityStop: false,
        presetId: "walk-forward",
        summary: "Check the Microduck walk forward.",
      };
    }
  }

  // Arm pose commands
  if (/\b(arm|bob|gripper)\b/i.test(lower)) {
    if (/\bhome\b/i.test(lower)) {
      return {
        kind: "arm_pose",
        rawText,
        normalized,
        priorityStop: false,
        pose: "home",
        summary: "Check the arm pose home.",
      };
    }
    if (/\bready\b/i.test(lower)) {
      return {
        kind: "arm_pose",
        rawText,
        normalized,
        priorityStop: false,
        pose: "ready",
        summary: "Check the arm pose ready.",
      };
    }
    if (/\bretract\b/i.test(lower)) {
      return {
        kind: "arm_pose",
        rawText,
        normalized,
        priorityStop: false,
        pose: "retract",
        summary: "Check the arm pose retract.",
      };
    }
    return {
      kind: "chat_command",
      rawText,
      normalized,
      priorityStop: false,
      summary: `Ask the gate for a plan: "${normalized.slice(0, 30)}"`,
    };
  }

  // HearAura cards
  if (/\b(face me|hard of hearing|deaf)\b/i.test(lower)) {
    return {
      kind: "hearaura_card",
      rawText,
      normalized,
      priorityStop: false,
      cardIndex: 0,
      summary: "Show the card: please face me.",
    };
  }
  if (/\b(one speaker|slow down)\b/i.test(lower)) {
    return {
      kind: "hearaura_card",
      rawText,
      normalized,
      priorityStop: false,
      cardIndex: 1,
      summary: "Show the card: one speaker at a time.",
    };
  }
  if (/\b(write|type|caption|captions)\b/i.test(lower)) {
    return {
      kind: "hearaura_card",
      rawText,
      normalized,
      priorityStop: false,
      cardIndex: /\bcaption/i.test(lower) ? 3 : 2,
      summary: "Open the HearAura cards.",
    };
  }

  // Explicit confirm hint (still requires physical hold or armed nod on live)
  if (/^(confirm|approve|go|execute)$/i.test(lower)) {
    return {
      kind: "confirm_pending",
      rawText,
      normalized,
      priorityStop: false,
      summary: "A phrase cannot confirm a move. Use the button on the phone page.",
    };
  }

  return {
    kind: "chat_command",
    rawText,
    normalized,
    priorityStop: false,
    summary: "Ask the gate for a plan.",
  };
}

/**
 * Compute normalized 0..1 RMS audio level from Even Hub SDK 16-bit LE PCM
 * bytes for the loudness bar. The sound itself is thrown away.
 */
export function computePcmRmsLevel(pcm: Uint8Array): number {
  if (!pcm || pcm.length < 2) {
    return 0;
  }
  const view = new DataView(pcm.buffer, pcm.byteOffset, pcm.byteLength);
  const sampleCount = Math.floor(pcm.byteLength / 2);
  let sumSq = 0;
  for (let i = 0; i < sampleCount; i += 1) {
    const s = view.getInt16(i * 2, true) / 32768;
    sumSq += s * s;
  }
  const rms = Math.sqrt(sumSq / sampleCount);
  return Math.max(0, Math.min(1, rms * 3.2));
}

export function renderAudioMeterBar(level01: number): string {
  const slots = 10;
  const filled = Math.round(Math.max(0, Math.min(1, level01)) * slots);
  return `[${"|".repeat(filled)}${".".repeat(slots - filled)}]`;
}

/**
 * G2 Accelerometer Head-Nod Detector (pitch impulse + return).
 *
 * Even G2 exposes 3-axis accelerometer samples via IMU_DATA_REPORT (not gyro
 * yaw), which is sufficient to detect an intentional downward nod + return
 * while rejecting single-sample bumps.
 */
export class ImuNodDetector {
  private baselineZ: number | null = null;
  private dipAtMs: number | null = null;
  private lastNodMs = -10000;

  reset(): void {
    this.baselineZ = null;
    this.dipAtMs = null;
  }

  /**
   * Feed one IMU sample (x, y, z in m/s^2 or g-normalized). Returns true only
   * when a deliberate pitch dip + recovery completes outside the cooldown.
   */
  ingest(z: number, nowMs: number): boolean {
    if (!Number.isFinite(z)) {
      return false;
    }
    if (this.baselineZ === null) {
      this.baselineZ = z;
      return false;
    }
    const delta = z - this.baselineZ;
    // Slow baseline tracking when steady
    if (Math.abs(delta) < 0.8) {
      this.baselineZ = this.baselineZ * 0.9 + z * 0.1;
    }

    if (nowMs - this.lastNodMs < 1500) {
      return false;
    }

    // Detect downward pitch dip (> 1.4 delta)
    if (this.dipAtMs === null) {
      if (Math.abs(delta) >= 1.4) {
        this.dipAtMs = nowMs;
      }
      return false;
    }

    // Expire stale dip (> 900 ms)
    if (nowMs - this.dipAtMs > 900) {
      this.dipAtMs = null;
      return false;
    }

    // Confirm recovery back near baseline within 150..900 ms
    if (nowMs - this.dipAtMs >= 150 && Math.abs(delta) < 0.7) {
      this.dipAtMs = null;
      this.lastNodMs = nowMs;
      return true;
    }
    return false;
  }
}
