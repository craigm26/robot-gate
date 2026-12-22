/** Types for the two shared files this app loads as they are (scripts/glance.mjs, ui/glance-card.js). */

declare module "*/scripts/glance.mjs" {
  export interface Glance {
    schema: string;
    status: "green" | "amber" | "hold";
    code: string;
    variant: string | null;
    short: string;
    reason: string;
    action: { text: string; place: string; place_words: string; screen: string | null; command: string | null };
    also: string | null;
    hold: { by: string; name: string | null; given: string | null; at: string | null; failed: string | null; words: string } | null;
    moving: { words: string } | null;
    trust: { tier: string | null; label: string; gloss: string | null; motors: "on" | "locked" | null; line: string };
    stop_kind: string;
    stop_line: string;
    stop_now: string;
    worked_out?: boolean;
  }
  /** The gate's own glance, or the same one worked out for a gate that sends none. */
  export function glanceOf(ready: unknown): Glance;
}

declare module "*/ui/glance-card.js" {
  import type { Glance } from "*/scripts/glance.mjs";
  export type Status = "green" | "amber" | "hold" | "hold_failed";
  export interface GlanceView {
    status: Status;
    kind: "real" | "practice";
    name: string;
    code: string;
    urgent: string | null;
    reason: string;
    also: string | null;
    moving: string | null;
    action: { place: string; text: string; screen: string | null; command: string | null } | null;
    lockMotors: boolean;
    trust: string;
    stop: string;
    checked: string;
    hold: "sending" | "idle";
  }
  export interface GlanceModel {
    asking(): number;
    answered(askedAt: number, glance: Glance, cell?: { kind: string; name: string } | null): void;
    awake(): void;
    holdSent(): number;
    holdAnswered(id: number, state: "on" | "incomplete" | "failed", stopNow?: string | null): void;
    view(): GlanceView;
  }
  export const GraftGlance: {
    model(opts?: { clock?: () => number; wall?: () => Date }): GlanceModel;
    mount(opts: { bar: HTMLElement; body: HTMLElement; onHold: () => void; holdHint?: string;
      extra?: (view: GlanceView) => { label: string; run: () => void } | null }): {
      draw(view: GlanceView): void;
      theme(dark: boolean): void;
    };
    STATUS: Record<Status, { word: string; mark: string }>;
    OLD_AFTER_MS: number;
    READ_LIMIT_MS: number;
    HOLD_LIMIT_MS: number;
  };
}
