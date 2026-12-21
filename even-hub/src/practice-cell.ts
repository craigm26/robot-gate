/**
 * Offline L0_OBSERVE Practice Cell and HearAura Deaf/HoH Quick Cards.
 *
 * Works immediately on first launch with zero hardware and zero network calls.
 * All simulated verdicts and sensor readings carry 0 PL/SIL credit.
 */

export type PracticeVerdict = "ALLOW" | "DENY" | "HOLD";

export interface PracticeScenario {
  id: string;
  title: string;
  cellName: string;
  action: string;
  verdict: PracticeVerdict;
  reasonCode: string;
  clearanceMm: number;
  summary: string;
  jepaObservation: {
    schema: "graft.jepa_observation/0.1";
    pixels_included: false;
    clearance_score: number;
    anomaly: string;
    thermal_peak_c: number;
    thermal_trustworthy: boolean;
  };
}

export const PRACTICE_SCENARIOS: PracticeScenario[] = [
  {
    id: "home-check",
    title: "Home pose check",
    cellName: "SO-ARM101 (Practice)",
    action: "pose: home [180, 0, 180] mm",
    verdict: "ALLOW",
    reasonCode: "ENVELOPE_0_2_OK",
    clearanceMm: 74,
    summary: "All 5 Envelope 0.2 stages pass. Simulation only (L0_OBSERVE).",
    jepaObservation: {
      schema: "graft.jepa_observation/0.1",
      pixels_included: false,
      clearance_score: 0.96,
      anomaly: "none",
      thermal_peak_c: 29.4,
      thermal_trustworthy: true,
    },
  },
  {
    id: "tray-hover",
    title: "Tray approach preview",
    cellName: "SO-ARM101 (Practice)",
    action: "hover above bin_a (+42 mm)",
    verdict: "ALLOW",
    reasonCode: "SWEPT_PATH_CLEAR",
    clearanceMm: 42,
    summary: "Swept-path clear. Live moves still require phone Face ID card.",
    jepaObservation: {
      schema: "graft.jepa_observation/0.1",
      pixels_included: false,
      clearance_score: 0.91,
      anomaly: "none",
      thermal_peak_c: 31.2,
      thermal_trustworthy: true,
    },
  },
  {
    id: "keepout-deny",
    title: "Keep-out zone breach",
    cellName: "SO-ARM101 (Practice)",
    action: "move into tray_wall keep-out",
    verdict: "DENY",
    reasonCode: "KEEPOUT_VIOLATION",
    clearanceMm: -18,
    summary: "Blocked at Stage 3. Safe lift +60 mm required. Gate DENY is final.",
    jepaObservation: {
      schema: "graft.jepa_observation/0.1",
      pixels_included: false,
      clearance_score: 0.14,
      anomaly: "keepout_overlap",
      thermal_peak_c: 30.8,
      thermal_trustworthy: true,
    },
  },
  {
    id: "microduck-thermal",
    title: "MicroDuck thermal alert",
    cellName: "DuckOps Rack-12 (Practice)",
    action: "inspect rear fan bay R12-B4",
    verdict: "HOLD",
    reasonCode: "HOLD_THERMAL_HOTSPOT",
    clearanceMm: 195,
    summary: "MLX90640 peak 68.4 C despite green LED. Zero pixels crossed.",
    jepaObservation: {
      schema: "graft.jepa_observation/0.1",
      pixels_included: false,
      clearance_score: 0.88,
      anomaly: "thermal_hotspot_r12_b4",
      thermal_peak_c: 68.4,
      thermal_trustworthy: true,
    },
  },
];

export interface HearAuraCard {
  id: string;
  label: string;
  glassesText: string;
  phoneLargeText: string;
}

export const HEARAURA_QUICK_CARDS: HearAuraCard[] = [
  {
    id: "face-me",
    label: "Please face me",
    glassesText: "Card shown on phone: Please face me, I am hard of hearing.",
    phoneLargeText:
      "I am hard of hearing. Please face me and speak clearly at a normal pace.",
  },
  {
    id: "one-speaker",
    label: "One speaker at a time",
    glassesText: "Card shown on phone: One speaker at a time, please.",
    phoneLargeText:
      "I am hard of hearing. One speaker at a time helps me follow the conversation.",
  },
  {
    id: "type-or-write",
    label: "Please write or type",
    glassesText: "Card shown on phone: Please write or type key details.",
    phoneLargeText:
      "It is noisy here. Could you please write or type key names, gates, or numbers?",
  },
  {
    id: "mirror-setup",
    label: "Native captions setup",
    glassesText:
      "On-device captions stay on your phone: HearAura > Settings > Glasses > Notifications, then allow HearAura in Even app.",
    phoneLargeText:
      "HearAura keeps speech captions 100% on your phone. Turn on Send captions as notifications in HearAura, then allow HearAura notifications in the Even app.",
  },
];
