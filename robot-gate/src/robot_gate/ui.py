"""Self-contained, zero-CDN offline Graft Cell Console UI for `robot-gate serve`.

Warm Workshop Daylight default (`#F5F2EB` paper, `#FFFDF9` card, `#181715` ink,
`#1F6F4A` moss, `#E85D2A` vermilion) + 1-click Night-Shift toggle.
Works 100% offline with zero Wi-Fi on Raspberry Pi 5, Mac mini, Jetson, or Linux IPCs.
"""

from __future__ import annotations

MISSION_CONTROL_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>GRAFT ROBOTICS - Graft Cell Console</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 128 128'%3E%3Crect width='128' height='128' rx='28' fill='%23181715'/%3E%3Cpath d='M 97 41 A 41 41 0 1 0 105 64 H 70' fill='none' stroke='%23FFFDF9' stroke-width='17' stroke-linecap='butt' stroke-linejoin='miter'/%3E%3Cpath d='M 64 23 A 41 41 0 0 1 93 35' fill='none' stroke='%233FB27F' stroke-width='17' stroke-linecap='butt'/%3E%3Cline x1='59' y1='12' x2='68' y2='39' stroke='%23181715' stroke-width='5.5'/%3E%3Ccircle cx='64' cy='64' r='11' fill='%23E85D2A'/%3E%3C/svg%3E"/>
<style>
  :root {
    --bg: #f5f2eb;
    --panel: #fffdf9;
    --panel-2: #eae4d7;
    --border: #dad2c3;
    --border-strong: #bfb5a3;
    --text: #181715;
    --muted: #57524a;
    --green: #1f6f4a;
    --green-dim: #e3f2ea;
    --amber: #b45309;
    --amber-dim: #fef3db;
    --red: #c2410c;
    --red-solid: #e85d2a;
    --red-dim: #fdebe4;
    --blue: #1d4ed8;
    --blue-dim: #e8f0fe;
    --svg-bg: #f5f2eb;
    --svg-grid: #e3dccb;
    --shadow-pop: 0 14px 36px rgba(24, 23, 21, .16), 0 2px 8px rgba(24, 23, 21, .08);
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Plus Jakarta Sans", "Inter", "Segoe UI", sans-serif;
  }
  body.night {
    --bg: #141311;
    --panel: #1d1b18;
    --panel-2: #26231f;
    --border: #36322c;
    --border-strong: #4d473e;
    --text: #f3efe6;
    --muted: #a8a095;
    --green: #34d399;
    --green-dim: rgba(52,211,153,.14);
    --amber: #fbbf24;
    --amber-dim: rgba(251,191,36,.14);
    --red: #fb7185;
    --red-solid: #e85d2a;
    --red-dim: rgba(232,93,42,.18);
    --blue: #60a5fa;
    --blue-dim: rgba(96,165,250,.15);
    --svg-bg: #141311;
    --svg-grid: #27241f;
    --shadow-pop: 0 18px 42px rgba(0, 0, 0, .55), 0 2px 10px rgba(0, 0, 0, .35);
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 14px; line-height: 1.5;
    transition: background .15s, color .15s;
    overflow-x: hidden;
  }
  button:focus-visible, input:focus-visible, select:focus-visible {
    outline: 2.5px solid var(--green);
    outline-offset: 2px;
  }

  .topbar {
    position: sticky; top: 0; z-index: 30;
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    padding: 12px 20px; background: var(--panel); border-bottom: 1.5px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 11px; min-width: 0; }
  .brand h1 { margin: 0; font-size: 16px; font-weight: 700; letter-spacing: -.02em; }
  .brand span { color: var(--muted); font-family: var(--mono); font-size: 11.5px; }
  .pills { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px;
    border-radius: 999px; font-family: var(--mono); font-size: 11.5px; font-weight: 600;
    border: 1px solid var(--border); background: var(--bg); white-space: nowrap;
  }
  .pill.green { color: var(--green); border-color: var(--green); background: var(--green-dim); }
  .pill.amber { color: var(--amber); border-color: var(--amber); background: var(--amber-dim); }
  .pill.red   { color: var(--red);   border-color: var(--red-solid); background: var(--red-dim); }
  .pill.blue  { color: var(--blue);  border-color: var(--blue); background: var(--blue-dim); }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; flex-shrink: 0; }
  .dot.pulse { animation: livePulse 2s ease-in-out infinite; }
  @keyframes livePulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: .45; transform: scale(.82); }
  }

  /* 4-KPI Summary Strip & Ops Action Bar (Warm Workshop Cohesion with /vault/) */
  .kpi-grid {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px;
  }
  @media (max-width: 960px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 520px) { .kpi-grid { grid-template-columns: 1fr; } }
  .kpi-card {
    background: var(--panel); border: 1.5px solid var(--border); border-radius: 14px;
    padding: 13px 15px; display: flex; flex-direction: column; gap: 4px; min-width: 0;
  }
  .kpi-label {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700; text-transform: uppercase;
    letter-spacing: .05em; color: var(--muted);
  }
  .kpi-val {
    font-size: 20px; font-weight: 700; letter-spacing: -.02em; line-height: 1.2;
    overflow-wrap: anywhere;
  }
  .kpi-val.green { color: var(--green); }
  .kpi-val.amber { color: var(--amber); }
  .kpi-val.red   { color: var(--red); }
  .kpi-val.blue  { color: var(--blue); }
  .kpi-sub { font-family: var(--mono); font-size: 11px; color: var(--muted); }

  .ops-bar {
    background: var(--panel); border: 1.5px solid var(--border); border-radius: 14px;
    padding: 12px 16px; display: flex; flex-wrap: wrap; align-items: center;
    justify-content: space-between; gap: 10px;
  }
  .ops-group { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
  a.btn-link {
    display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px; min-height: 36px;
    border-radius: 999px; font-size: 12.5px; font-weight: 600; text-decoration: none;
    border: 1.5px solid var(--border-strong); background: var(--bg); color: var(--text);
  }
  a.btn-link:hover { border-color: var(--green); color: var(--green); background: var(--green-dim); }

  /* Trust Ladder Visual Graduation Progress Bar */
  .grad-box {
    border: 1.5px solid var(--border); border-radius: 12px; padding: 11px 13px; background: var(--bg);
    display: flex; flex-direction: column; gap: 7px;
  }
  .grad-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    font-family: var(--mono); font-size: 11.5px; font-weight: 700;
  }
  .grad-track {
    height: 10px; border-radius: 999px; background: var(--panel-2); overflow: hidden;
    border: 1px solid var(--border);
  }
  .grad-fill {
    height: 100%; background: var(--green); border-radius: 999px;
    transition: width .25s ease;
  }
  .grad-meta {
    display: flex; flex-wrap: wrap; gap: 10px; justify-content: space-between;
    font-family: var(--mono); font-size: 11px; color: var(--muted);
  }

  /* Dry-Run Plan & Frozen Skills */
  .dryrun-grid { display: grid; grid-template-columns: 1.15fr 1fr; gap: 14px; }
  @media (max-width: 820px) { .dryrun-grid { grid-template-columns: 1fr; } }
  .skill-list { display: flex; flex-direction: column; gap: 7px; }
  .skill-row {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    padding: 8px 10px; border-radius: 10px; background: var(--bg); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 11px;
  }

  /* Embodiment-Adaptive SO-ARM101 ("Bob") Drawer */
  details.bob-drawer {
    background: var(--panel); border: 1.5px solid var(--border); border-radius: 16px;
    padding: 12px 16px;
  }
  details.bob-drawer > summary {
    cursor: pointer; list-style: none; display: flex; align-items: center; justify-content: space-between;
    gap: 10px; flex-wrap: wrap; font-weight: 700; font-size: 14px; padding: 2px 0;
  }
  details.bob-drawer > summary::-webkit-details-marker { display: none; }
  .bob-drawer-body { display: flex; flex-direction: column; gap: 16px; margin-top: 14px; }
  .iso-banner-tags { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }

  .actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  button {
    cursor: pointer; border-radius: 999px; padding: 8px 14px; font-size: 12.5px; font-weight: 600;
    font-family: var(--sans); border: 1.5px solid var(--border-strong); background: var(--panel); color: var(--text);
    min-height: 36px;
    transition: transform .06s ease, border-color .15s ease, background .15s ease;
  }
  button:hover { border-color: var(--text); background: var(--panel-2); }
  button:active { transform: translateY(1px); }
  button:disabled { opacity: .48; cursor: not-allowed; }
  button.primary { background: var(--green); border-color: var(--green); color: #fff; }
  button.primary:hover { filter: brightness(1.06); background: var(--green); }
  button.danger { background: var(--red-solid); border-color: var(--red-solid); color: #fff; }
  button.danger:hover { filter: brightness(1.06); background: var(--red-solid); }
  button.hold-btn {
    min-height: 44px; padding: 9px 17px; font-size: 12.5px; letter-spacing: .01em;
    box-shadow: 0 2px 10px rgba(232,93,42,.24);
  }
  button.subtle { background: transparent; color: var(--muted); border-color: var(--border); }

  /* Plain-English ? / i Help Triggers & Viewport-Clamped Popover */
  .title-with-help {
    display: inline-flex; align-items: center; gap: 7px; flex-wrap: wrap;
  }
  .help-btn {
    display: inline-flex; align-items: center; justify-content: center;
    width: 22px; height: 22px; min-height: 22px; padding: 0;
    border-radius: 50%; border: 1.5px solid var(--border-strong);
    background: var(--bg); color: var(--muted);
    font-family: var(--mono); font-size: 11.5px; font-weight: 700; line-height: 1;
    flex-shrink: 0; vertical-align: middle;
  }
  .help-btn:hover, .help-btn[aria-expanded="true"] {
    border-color: var(--green); background: var(--green-dim); color: var(--green);
  }
  .help-btn.warn-help:hover, .help-btn.warn-help[aria-expanded="true"] {
    border-color: var(--red-solid); background: var(--red-dim); color: var(--red);
  }

  .help-popover {
    position: fixed; z-index: 95;
    width: min(368px, calc(100vw - 24px));
    background: var(--panel); color: var(--text);
    border: 1.5px solid var(--border-strong); border-radius: 14px;
    padding: 14px 15px; box-shadow: var(--shadow-pop);
    display: none; flex-direction: column; gap: 8px;
  }
  .help-popover.open { display: flex; }
  .help-pop-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 10px;
  }
  .help-pop-cat {
    font-family: var(--mono); font-size: 10px; font-weight: 700; letter-spacing: .04em;
    text-transform: uppercase; padding: 2px 8px; border-radius: 999px;
    background: var(--green-dim); color: var(--green); border: 1px solid var(--green);
    display: inline-block; margin-bottom: 4px;
  }
  .help-pop-cat.safety {
    background: var(--red-dim); color: var(--red); border-color: var(--red-solid);
  }
  .help-pop-title { margin: 0; font-size: 14px; font-weight: 700; line-height: 1.3; }
  .help-pop-close {
    width: 26px; height: 26px; min-height: 26px; padding: 0; border-radius: 50%;
    font-size: 15px; line-height: 1; border-color: var(--border); color: var(--muted);
    background: var(--bg); flex-shrink: 0;
  }
  .help-pop-body { font-size: 12.8px; color: var(--text); line-height: 1.52; }
  .help-pop-tip {
    font-size: 11.8px; color: var(--muted); background: var(--bg);
    border: 1px solid var(--border); border-radius: 9px; padding: 8px 10px;
    line-height: 1.45;
  }
  .help-pop-tip strong { color: var(--text); }

  .iso-banner {
    padding: 9px 20px; font-size: 12px; color: var(--text);
    background: var(--red-dim); border-bottom: 1.5px solid var(--red-solid);
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px;
  }
  .iso-banner strong { color: var(--red); }
  .iso-banner .mono-tag {
    font-family: var(--mono); font-size: 11px; padding: 2px 8px; border-radius: 999px;
    border: 1px solid var(--red-solid); background: var(--panel); color: var(--red); font-weight: 700;
  }

  .wrap { max-width: 1380px; margin: 0 auto; padding: 18px 20px 56px; display: grid; gap: 18px; }
  .grid-2 { display: grid; grid-template-columns: 1.15fr 1fr; gap: 18px; }
  .grid-eq { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  @media (max-width: 980px) { .grid-2, .grid-eq { grid-template-columns: 1fr; } }

  /* Quick How-To / Test This Cell Collapsible Bar */
  .howto-card {
    background: var(--panel); border: 1.5px solid var(--green); border-radius: 16px;
    padding: 15px 18px; display: flex; flex-direction: column; gap: 12px;
  }
  .howto-head {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  }
  .howto-head-left { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .howto-head h2 { margin: 0; font-size: 14.5px; font-weight: 700; letter-spacing: -.015em; }
  .howto-body { display: flex; flex-direction: column; gap: 10px; }
  .howto-card.collapsed .howto-body { display: none; }
  .howto-grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px;
  }
  @media (max-width: 1040px) { .howto-grid { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 560px) { .howto-grid { grid-template-columns: 1fr; } }
  .howto-step {
    border: 1.5px solid var(--border); border-radius: 12px; padding: 11px 12px;
    background: var(--bg); display: flex; flex-direction: column; justify-content: space-between; gap: 8px;
  }
  .howto-step-top {
    display: flex; align-items: center; justify-content: space-between; gap: 6px;
    font-family: var(--mono); font-size: 10.5px; color: var(--muted);
  }
  .howto-step-title { font-weight: 700; font-size: 12.8px; color: var(--text); }
  .howto-step-desc { font-size: 11.8px; color: var(--muted); line-height: 1.4; }
  .howto-step button { width: 100%; font-size: 12px; padding: 7px 10px; min-height: 34px; }
  .howto-out {
    font-family: var(--mono); font-size: 11.8px; padding: 9px 12px; border-radius: 10px;
    border: 1px dashed var(--border-strong); background: var(--bg); color: var(--muted);
    white-space: pre-wrap;
  }
  .howto-out.allow { border-style: solid; border-color: var(--green); background: var(--green-dim); color: var(--green); }
  .howto-out.deny { border-style: solid; border-color: var(--red-solid); background: var(--red-dim); color: var(--red); }

  .card {
    background: var(--panel); border: 1.5px solid var(--border); border-radius: 16px;
    padding: 18px; display: flex; flex-direction: column; gap: 12px;
    min-width: 0;
  }
  .card-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
  .card-head h2 { margin: 0; font-size: 15px; font-weight: 700; letter-spacing: -.015em; }
  .mono { font-family: var(--mono); }
  .muted { color: var(--muted); font-size: 12.5px; }
  .subhead-row {
    display: flex; align-items: center; gap: 6px; margin-bottom: 6px;
    font-family: var(--mono); font-size: 11.5px; font-weight: 700; color: var(--muted);
  }

  .stages { display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; }
  @media (max-width: 560px) { .stages { grid-template-columns: 1fr; } }
  .stage {
    border: 1.5px solid var(--border); border-radius: 12px; padding: 12px 13px; background: var(--bg);
    display: flex; flex-direction: column; gap: 6px; min-width: 0;
  }
  .stage.pass { border-color: var(--green); background: var(--green-dim); }
  .stage.warn { border-color: var(--amber); background: var(--amber-dim); }
  .stage.fail { border-color: var(--red-solid); background: var(--red-dim); }
  .stage-top { display: flex; justify-content: space-between; align-items: center; font-family: var(--mono); font-size: 11px; gap: 6px; flex-wrap: wrap; }
  .stage-name { font-weight: 700; color: var(--text); overflow-wrap: anywhere; }
  .stage-summary { font-size: 12.2px; color: var(--muted); line-height: 1.4; }
  .stage-metrics { font-family: var(--mono); font-size: 10.8px; color: var(--text); display: flex; flex-direction: column; gap: 2px; overflow-wrap: anywhere; }

  .canvas-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  @media (max-width: 640px) { .canvas-grid { grid-template-columns: 1fr; } }
  .svg-box {
    background: var(--svg-bg); border: 1.5px solid var(--border); border-radius: 12px; padding: 8px;
  }
  .svg-label { font-family: var(--mono); font-size: 10.5px; color: var(--muted); margin-bottom: 4px; display: flex; justify-content: space-between; gap: 6px; flex-wrap: wrap; }
  svg.env-svg { width: 100%; height: 220px; display: block; cursor: crosshair; }
  .legend { display: flex; flex-wrap: wrap; gap: 12px; font-family: var(--mono); font-size: 11px; color: var(--muted); align-items: center; }
  .legend-item { display: inline-flex; align-items: center; gap: 5px; }
  .swatch { width: 10px; height: 10px; border-radius: 3px; display: inline-block; }

  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    font-family: var(--mono); font-size: 11.5px; padding: 6px 11px; border-radius: 999px;
    border: 1.5px solid var(--border-strong); background: var(--bg); color: var(--text);
  }
  .chip.allow { border-color: var(--green); color: var(--green); background: var(--green-dim); }
  .chip.deny  { border-color: var(--red-solid); color: var(--red); background: var(--red-dim); }

  .invoke-out {
    font-family: var(--mono); font-size: 12px; padding: 11px 13px; border-radius: 10px;
    border: 1.5px solid var(--border); background: var(--bg); white-space: pre-wrap; word-break: break-word;
  }
  .invoke-out.allow { border-color: var(--green); background: var(--green-dim); color: var(--green); }
  .invoke-out.deny  { border-color: var(--red-solid); background: var(--red-dim); color: var(--red); }

  /* Trust Ladder L0-L3 */
  .ladder { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
  @media (max-width: 720px) { .ladder { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 440px) { .ladder { grid-template-columns: 1fr; } }
  .rung {
    border: 1.5px solid var(--border); border-radius: 12px; padding: 10px; background: var(--bg);
    display: flex; flex-direction: column; gap: 4px;
  }
  .rung.active { border-color: var(--green); background: var(--green-dim); }
  .rung.passed { border-color: var(--green); opacity: .88; }
  .rung-top { display: flex; justify-content: space-between; align-items: center; font-family: var(--mono); font-size: 11px; font-weight: 700; }
  .rung-desc { font-size: 11.5px; color: var(--muted); }
  .trust-controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    padding: 10px 12px; border-radius: 12px; background: var(--bg); border: 1px solid var(--border);
  }
  .trust-controls input[type="text"] {
    padding: 7px 10px; border-radius: 8px; border: 1.5px solid var(--border-strong);
    background: var(--panel); color: var(--text); font-family: var(--mono); font-size: 12px; width: 150px;
  }
  .chk-label { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; cursor: pointer; }

  /* Semantic Ratchet Inbox */
  .ratchet-list { display: flex; flex-direction: column; gap: 10px; }
  .ratchet-item {
    border: 1.5px solid var(--border); border-left: 4px solid var(--red-solid);
    border-radius: 12px; padding: 12px; background: var(--bg);
    display: flex; flex-direction: column; gap: 7px;
  }
  .ratchet-item.highlight {
    box-shadow: 0 0 0 2.5px var(--green);
  }
  .ratchet-meta { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 6px; font-family: var(--mono); font-size: 11px; }
  .tag-pill {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-family: var(--mono);
    font-size: 10.5px; font-weight: 700; background: var(--amber-dim); color: var(--amber); border: 1px solid var(--amber);
    margin-right: 4px; margin-bottom: 3px;
  }
  .rule-row {
    display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 6px 10px; border-radius: 8px; background: var(--green-dim); border: 1px solid var(--green);
    font-family: var(--mono); font-size: 11px; color: var(--green);
  }

  /* End-Effector & Sensors */
  .ee-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .ee-box {
    border: 1.5px solid var(--border); border-radius: 12px; padding: 12px; background: var(--bg);
    display: flex; flex-direction: column; gap: 6px;
  }
  .sensor-row {
    display: grid; grid-template-columns: 1.4fr .9fr 1fr .7fr; gap: 8px; align-items: center;
    padding: 7px 10px; border-radius: 8px; background: var(--bg); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 11px;
  }
  @media (max-width: 560px) {
    .sensor-row { grid-template-columns: 1fr auto; gap: 6px; }
    .sensor-row .bar-bg { grid-column: 1 / -1; }
  }
  .actuators { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
  @media (max-width: 700px) { .actuators { grid-template-columns: repeat(2, 1fr); } }
  @media (max-width: 420px) { .actuators { grid-template-columns: 1fr; } }
  .act {
    border: 1.5px solid var(--border); border-radius: 10px; padding: 10px; background: var(--bg);
    font-family: var(--mono); font-size: 11px; display: flex; flex-direction: column; gap: 4px;
  }
  .act-head { display: flex; justify-content: space-between; align-items: center; font-weight: 700; gap: 4px; }
  .bar-bg { height: 6px; background: var(--panel-2); border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--green); }
  .bar-fill.warn { background: var(--amber); }
  .bar-fill.bad { background: var(--red-solid); }

  table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 11.5px; }
  th, td { text-align: left; padding: 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 10.5px; text-transform: uppercase; white-space: nowrap; }
  .badge { padding: 2px 7px; border-radius: 999px; font-weight: 700; font-size: 10.5px; display: inline-block; }
  .badge.ALLOW, .badge.PASS, .badge.FRESH, .badge.VERIFIED, .badge.OK { background: var(--green-dim); color: var(--green); }
  .badge.DENY, .badge.FAIL, .badge.LATCHED, .badge.STALE, .badge.FAULT, .badge.OFFLINE { background: var(--red-dim); color: var(--red); }
  .badge.ESCALATE_L1_HUMAN, .badge.PENDING, .badge.QUEUED, .badge.WARN, .badge.APPROVAL_REQUIRED, .badge.NOT_MEASURED { background: var(--amber-dim); color: var(--amber); }

  /* Live Gripper Camera Panel */
  .cam-stage {
    position: relative; border-radius: 12px; overflow: hidden;
    border: 1.5px solid var(--border); background: var(--svg-bg);
    aspect-ratio: 4 / 3; width: 100%; display: flex; align-items: center; justify-content: center;
  }
  .cam-img {
    width: 100%; height: 100%; object-fit: cover; display: block;
  }
  .cam-offline-banner {
    display: none; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    padding: 8px 11px; border-radius: 10px;
    border: 1.5px solid var(--amber); background: var(--amber-dim); color: var(--amber);
    font-family: var(--mono); font-size: 11px;
  }
  .cam-offline-banner.show { display: flex; }
  .cam-meta-bar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px;
    font-family: var(--mono); font-size: 11px; color: var(--muted);
    padding: 7px 10px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border);
  }
  .cam-controls { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }

  /* Manual Gripper Control Panel */
  .grip-readout-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px;
  }
  @media (max-width: 520px) { .grip-readout-grid { grid-template-columns: 1fr; } }
  .grip-stat {
    border: 1px solid var(--border); border-radius: 10px; padding: 9px 10px; background: var(--bg);
    font-family: var(--mono); font-size: 11px; display: flex; flex-direction: column; gap: 3px;
  }
  .grip-stat-val { font-size: 15px; font-weight: 700; color: var(--text); }
  .grip-slider-box {
    display: flex; flex-direction: column; gap: 8px;
    padding: 11px 12px; border-radius: 12px; background: var(--bg); border: 1.5px solid var(--border);
  }
  .grip-slider-row {
    display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  }
  .grip-slider-row input[type="range"] {
    flex: 1 1 160px; accent-color: var(--green); height: 6px; cursor: pointer;
  }
  .grip-quick-btns { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; }
  @media (max-width: 440px) { .grip-quick-btns { grid-template-columns: 1fr; } }
  .grip-safety-box {
    border: 1.5px solid var(--border-strong); border-radius: 12px; padding: 11px 12px;
    background: var(--bg); display: flex; flex-direction: column; gap: 8px;
  }
  .grip-safety-box.live-armed {
    border-color: var(--red-solid); background: var(--red-dim);
  }
  .seg-toggle {
    display: grid; grid-template-columns: 1fr 1fr; gap: 6px;
  }
  @media (max-width: 520px) { .seg-toggle { grid-template-columns: 1fr; } }
  .seg-opt {
    display: flex; align-items: center; gap: 7px; padding: 8px 10px; border-radius: 10px;
    border: 1.5px solid var(--border-strong); background: var(--panel);
    font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .seg-opt.selected-sim { border-color: var(--blue); background: var(--blue-dim); color: var(--blue); }
  .seg-opt.selected-live { border-color: var(--red-solid); background: var(--red-dim); color: var(--red); }
  .seg-opt.disabled-opt { opacity: .55; cursor: not-allowed; }
  .grip-lock-note { font-family: var(--mono); font-size: 11px; color: var(--muted); line-height: 1.4; }

  /* Live Bob Arm Control (L1+) Panel */
  .arm-trust-bar {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px;
  }
  @media (max-width: 600px) { .arm-trust-bar { grid-template-columns: repeat(2, 1fr); } }
  .arm-trust-bar button {
    padding: 7px 8px; font-size: 11.5px; min-height: 36px; text-align: center;
  }
  .arm-pose-grid {
    display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px;
  }
  @media (max-width: 560px) { .arm-pose-grid { grid-template-columns: repeat(2, 1fr); } }
  .arm-pose-btn {
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 2px;
    padding: 9px 8px; border-radius: 12px; min-height: 52px;
  }
  .arm-pose-btn .pose-sub {
    font-family: var(--mono); font-size: 9.8px; opacity: .78; font-weight: 500;
  }
  .arm-pose-btn.active-pose {
    border-color: var(--green); background: var(--green-dim); color: var(--green);
  }
  .arm-joints-grid {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px;
  }
  @media (max-width: 520px) { .arm-joints-grid { grid-template-columns: repeat(2, 1fr); } }
  .arm-joint-chip {
    border: 1px solid var(--border); border-radius: 9px; padding: 7px 8px; background: var(--bg);
    font-family: var(--mono); font-size: 10.5px; display: flex; flex-direction: column; gap: 2px;
  }
  .arm-joint-chip-top {
    display: flex; justify-content: space-between; align-items: center; gap: 4px; font-weight: 700;
  }
  .arm-joint-deg { font-size: 13px; font-weight: 700; color: var(--text); }

  /* "Ask Bob" Natural-Language LLM Chat Panel */
  .chat-thread {
    display: flex; flex-direction: column; gap: 10px;
    max-height: 430px; overflow-y: auto; padding: 12px;
    border-radius: 12px; border: 1.5px solid var(--border); background: var(--bg);
  }
  .chat-msg {
    display: flex; flex-direction: column; gap: 7px;
    padding: 11px 13px; border-radius: 12px; max-width: 96%;
    border: 1.5px solid var(--border); background: var(--panel);
  }
  .chat-msg.user {
    align-self: flex-end; background: var(--green-dim); border-color: var(--green);
    max-width: min(560px, 92%);
  }
  .chat-msg.bot { align-self: flex-start; width: 100%; }
  .chat-msg-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    font-family: var(--mono); font-size: 10.5px; color: var(--muted);
  }
  .chat-reply-text { font-size: 13.5px; line-height: 1.5; color: var(--text); }
  .chat-verdict-bar {
    display: flex; flex-wrap: wrap; align-items: center; gap: 7px;
    padding: 7px 10px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 11px;
  }
  .chat-tool-details {
    border: 1px solid var(--border); border-radius: 9px; background: var(--bg); padding: 6px 10px;
  }
  .chat-tool-details summary {
    cursor: pointer; font-family: var(--mono); font-size: 11px; font-weight: 700; color: var(--muted);
  }
  .chat-tool-pre {
    margin: 6px 0 0; font-family: var(--mono); font-size: 11px; line-height: 1.4;
    white-space: pre-wrap; word-break: break-word; color: var(--text);
  }
  .chat-inline-cam {
    width: min(320px, 100%); border-radius: 10px; border: 1.5px solid var(--border); display: block;
  }
  .chat-servo-strip {
    display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px;
  }
  @media (max-width: 640px) { .chat-servo-strip { grid-template-columns: repeat(2, 1fr); } }
  .chat-servo-chip {
    padding: 6px 8px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg);
    font-family: var(--mono); font-size: 10.5px;
  }
  .chat-composer {
    display: flex; gap: 8px; align-items: center; flex-wrap: wrap;
  }
  .chat-composer input[type="text"] {
    flex: 1 1 260px; min-height: 40px; padding: 8px 14px; border-radius: 999px;
    border: 1.5px solid var(--border-strong); background: var(--bg); color: var(--text);
    font-family: var(--sans); font-size: 13.5px;
  }
  .chat-composer button.primary { min-height: 40px; padding: 8px 18px; }

  .act-id-tag {
    font-size: 10px; padding: 1px 6px; border-radius: 999px;
    border: 1px solid var(--border-strong); background: var(--panel); color: var(--muted);
  }

  select {
    padding: 6px 10px; border-radius: 999px; border: 1.5px solid var(--border-strong);
    background: var(--panel); color: var(--text); font-family: var(--mono); font-size: 11.5px;
  }

  .toast {
    position: fixed; bottom: 18px; right: 18px; z-index: 60;
    padding: 10px 16px; border-radius: 999px; background: var(--text); color: var(--panel);
    font-family: var(--mono); font-size: 12px; display: none; max-width: min(480px, calc(100vw - 36px));
  }

  /* Wave 2B Pillar 5: Visual Policy Diff & EU 2023/1230 Art. 3(16) Drift Banner */
  .policy-diff-card {
    display: none;
    flex-direction: column;
    gap: 11px;
    background: var(--amber-dim);
    border: 2px solid var(--amber);
    border-radius: 16px;
    padding: 15px 18px;
    color: var(--text);
  }
  .policy-diff-card.show { display: flex; }
  .policy-diff-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  }
  .policy-diff-title-row {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  }
  .policy-diff-tag {
    font-family: var(--mono); font-size: 10.5px; font-weight: 700;
    padding: 3px 9px; border-radius: 6px;
    background: var(--amber); color: #fffdf9;
    letter-spacing: .04em; text-transform: uppercase;
  }
  body.night .policy-diff-tag { color: #141311; }
  .policy-diff-head h2 { margin: 0; font-size: 15px; font-weight: 700; letter-spacing: -.015em; }
  .policy-diff-files {
    display: flex; flex-wrap: wrap; gap: 8px; align-items: center;
  }
  .diff-file-chip {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 10px; border-radius: 10px;
    background: var(--panel); border: 1.5px solid var(--border-strong);
    font-family: var(--mono); font-size: 11.5px; font-weight: 600;
  }
  .diff-badge {
    font-family: var(--mono); font-size: 9.8px; font-weight: 700;
    padding: 2px 6px; border-radius: 999px; text-transform: uppercase;
  }
  .diff-badge.CHANGED { background: var(--amber-dim); color: var(--amber); border: 1px solid var(--amber); }
  .diff-badge.ADDED   { background: var(--green-dim); color: var(--green); border: 1px solid var(--green); }
  .diff-badge.REMOVED { background: var(--red-dim);   color: var(--red);   border: 1px solid var(--red-solid); }
  .diff-badge.REVERIFY { background: var(--blue-dim); color: var(--blue);  border: 1px solid var(--blue); }
  .policy-diff-foot {
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    font-family: var(--mono); font-size: 11px; color: var(--muted);
    padding-top: 8px; border-top: 1px solid var(--border-strong);
  }

  /* Wave 2B Pillar 5: Adaptive 6-Family Hand HAL / End-Effector Telemetry Strip */
  .hand-hal-strip {
    background: var(--panel); border: 1.5px solid var(--border); border-radius: 16px;
    padding: 14px 18px; display: flex; flex-direction: column; gap: 11px; min-width: 0;
  }
  .hal-families {
    display: flex; flex-wrap: wrap; gap: 6px; align-items: center;
  }
  .hal-fam-pill {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 4px 10px; border-radius: 999px;
    font-family: var(--mono); font-size: 11px; font-weight: 600;
    border: 1px solid var(--border); background: var(--bg); color: var(--muted);
  }
  .hal-fam-pill.active {
    border-color: var(--green); background: var(--green-dim); color: var(--green);
    box-shadow: 0 0 0 1px var(--green);
  }
  .hal-tiles {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px;
  }
  @media (max-width: 960px) { .hal-tiles { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  @media (max-width: 520px) { .hal-tiles { grid-template-columns: 1fr; } }
  .hal-tile {
    background: var(--bg); border: 1px solid var(--border); border-radius: 11px;
    padding: 9px 11px; display: flex; flex-direction: column; gap: 3px; min-width: 0;
  }
  .hal-tile-k {
    font-family: var(--mono); font-size: 10px; font-weight: 700; text-transform: uppercase;
    letter-spacing: .04em; color: var(--muted);
  }
  .hal-tile-v {
    font-family: var(--mono); font-size: 12.5px; font-weight: 700; color: var(--text);
    overflow-wrap: anywhere;
  }
  .hal-tile-sub {
    font-family: var(--mono); font-size: 10.5px; color: var(--muted); line-height: 1.38;
  }

  /* Wave 2B Pillar 4: Clickable Audit Rows & Slide-Over 6-Stage Black-Box Flight Recorder Drawer */
  tr.audit-row { cursor: pointer; transition: background .12s ease; }
  tr.audit-row:hover td { background: var(--panel-2); }
  tr.audit-row.selected td { background: var(--blue-dim); }
  button.replay-btn {
    min-height: 28px; padding: 3px 10px; font-size: 11px; font-family: var(--mono);
    border-color: var(--green); color: var(--green); background: var(--green-dim);
  }
  button.replay-btn:hover { background: var(--green); color: #fff; border-color: var(--green); }

  .fr-backdrop {
    position: fixed; inset: 0; z-index: 80;
    background: rgba(20, 19, 17, .58);
    backdrop-filter: blur(2px);
    opacity: 0; pointer-events: none;
    transition: opacity .2s ease;
  }
  .fr-backdrop.open { opacity: 1; pointer-events: auto; }
  .fr-drawer {
    position: fixed; top: 0; right: 0; bottom: 0; z-index: 85;
    width: min(640px, 100vw);
    background: var(--panel); color: var(--text);
    border-left: 2px solid var(--border-strong);
    box-shadow: -16px 0 44px rgba(0, 0, 0, .32);
    display: flex; flex-direction: column;
    transform: translateX(100%);
    transition: transform .24s cubic-bezier(.22, 1, .36, 1);
  }
  body.night .fr-drawer { border-left-color: var(--green); }
  .fr-drawer.open { transform: translateX(0); }
  .fr-head {
    padding: 15px 18px; border-bottom: 1.5px solid var(--border);
    display: flex; align-items: flex-start; justify-content: space-between; gap: 10px;
    background: var(--bg);
  }
  .fr-head h2 { margin: 0; font-size: 15.5px; font-weight: 700; letter-spacing: -.015em; }
  .fr-stepper-bar {
    padding: 11px 18px; border-bottom: 1px solid var(--border);
    display: flex; flex-direction: column; gap: 9px; background: var(--panel);
  }
  .fr-stepper-controls {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
  }
  .fr-stage-pills {
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px;
  }
  @media (max-width: 520px) { .fr-stage-pills { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
  .fr-stage-pill {
    min-height: 32px; padding: 5px 8px; border-radius: 9px; text-align: left;
    font-family: var(--mono); font-size: 10.8px; font-weight: 600;
    border: 1.5px solid var(--border); background: var(--bg); color: var(--muted);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .fr-stage-pill:hover { border-color: var(--text); color: var(--text); }
  .fr-stage-pill.active {
    border-color: var(--green); background: var(--green-dim); color: var(--green);
  }
  .fr-stage-pill.done {
    border-color: var(--border-strong); color: var(--text);
  }
  .fr-body {
    flex: 1 1 auto; overflow-y: auto; padding: 16px 18px;
    display: flex; flex-direction: column; gap: 12px;
  }
  .fr-stage-card {
    background: var(--bg); border: 1.5px solid var(--border); border-radius: 13px;
    padding: 13px 14px; display: flex; flex-direction: column; gap: 10px;
  }
  .fr-tile-grid {
    display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px;
  }
  @media (max-width: 480px) { .fr-tile-grid { grid-template-columns: 1fr; } }
  .fr-tile {
    background: var(--panel); border: 1px solid var(--border); border-radius: 9px;
    padding: 8px 10px; display: flex; flex-direction: column; gap: 2px; min-width: 0;
  }
  .fr-tile .k {
    font-family: var(--mono); font-size: 10px; text-transform: uppercase;
    color: var(--muted); letter-spacing: .04em;
  }
  .fr-tile .v {
    font-family: var(--mono); font-size: 12px; font-weight: 700; color: var(--text);
    word-break: break-word;
  }
  .fr-svg-wrap {
    background: var(--svg-bg); border: 1.5px solid var(--border); border-radius: 11px; padding: 8px;
  }
  svg.fr-svg { width: 100%; height: 220px; display: block; }
  .fr-hash-box {
    background: #181715; color: #f5f2eb; border-radius: 10px; padding: 10px 12px;
    font-family: var(--mono); font-size: 11.2px; word-break: break-all; line-height: 1.48;
    border: 1px solid var(--border-strong);
  }
  .fr-json-pre {
    margin: 0; padding: 11px 12px; border-radius: 10px;
    background: var(--panel); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 11px; line-height: 1.45;
    white-space: pre-wrap; word-break: break-word; max-height: 240px; overflow-y: auto;
    color: var(--text);
  }
  .fr-foot {
    padding: 11px 18px; border-top: 1.5px solid var(--border); background: var(--bg);
    display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
    font-family: var(--mono); font-size: 10.8px; color: var(--muted);
  }

  /* Envelope 0.3: Multi-Robot Interop & Universal Dual-Projection Sensor Fabric Cards */
  .e03-pill-row { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }
  .zone-lease-pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px;
    border-radius: 10px; font-family: var(--mono); font-size: 11px; font-weight: 600;
    border: 1.5px solid var(--border-strong); background: var(--bg); color: var(--text);
  }
  .zone-lease-pill.held {
    border-color: var(--green); background: var(--green-dim); color: var(--green);
  }
  .zone-lease-pill.keepout {
    border-color: var(--red-solid); background: var(--red-dim); color: var(--red);
  }
  .e03-list { display: flex; flex-direction: column; gap: 6px; }
  .e03-row {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    padding: 7px 10px; border-radius: 9px; background: var(--bg); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 11px;
  }
  .e03-ai-pre {
    margin: 0; padding: 9px 11px; border-radius: 10px;
    background: var(--bg); border: 1px solid var(--border);
    font-family: var(--mono); font-size: 10.8px; line-height: 1.42;
    white-space: pre-wrap; word-break: break-word; max-height: 148px; overflow-y: auto;
    color: var(--text);
  }
  .e03-boundary-note {
    font-family: var(--mono); font-size: 10.6px; color: var(--muted);
    padding: 7px 10px; border-radius: 9px; background: var(--bg);
    border: 1px dashed var(--border-strong); line-height: 1.42;
  }

  @media (max-width: 780px) {
    .topbar { position: static; padding: 12px 14px; }
  }
  @media (max-width: 680px) {
    .iso-banner { padding: 8px 14px; }
    .wrap { padding: 14px 12px 48px; gap: 14px; }
    .card, .howto-card { padding: 14px; }
    .actions { width: 100%; }
    button.hold-btn { flex: 1 1 200px; }
  }
  /* The one bring-up list (GET /v1/ready checklist): the step to do now, large. */
  .next-step-card { border: 2px solid var(--blue); background: var(--panel); border-radius: 14px; padding: 18px 20px; margin-bottom: 16px; }
  .next-step-card.hold { border-color: var(--red-solid); background: var(--red-dim); }
  .next-step-card.done { border-color: var(--green); }
  .next-step-label { font-size: 13px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
  .next-step-place { display: inline-block; margin-top: 6px; padding: 3px 10px; border-radius: 999px; font-weight: 800; font-size: 15px; background: var(--blue-dim); color: var(--blue); }
  .next-step-card.hold .next-step-place { background: var(--panel); color: var(--red); }
  .next-step-text { font-size: 24px; line-height: 1.3; font-weight: 700; margin-top: 8px; color: var(--text); }
  .next-step-cmd-row { display: flex; align-items: center; gap: 8px; margin-top: 10px; }
  .next-step-cmd-row[hidden] { display: none; }
  .next-step-cmd { flex: 1 1 auto; display: block; font-family: var(--mono); font-size: 16px; padding: 8px 12px; border-radius: 8px; background: var(--panel-2); color: var(--text); user-select: all; overflow-x: auto; }
  .next-step-copy { flex: 0 0 auto; padding: 8px 12px; font-size: 13px; font-weight: 700; white-space: nowrap; }
  .next-step-meta { margin-top: 8px; font-size: 13px; color: var(--muted); }
  .next-step-why { margin-top: 8px; font-size: 15px; color: var(--muted); }
  .next-step-card details { margin-top: 12px; }
  .next-step-card summary { cursor: pointer; font-weight: 700; color: var(--muted); }
  .next-step-card ol { margin: 8px 0 0 0; padding-left: 22px; }
  .next-step-card li { margin: 4px 0; font-size: 15px; }
  .next-step-card li.st-done { color: var(--muted); text-decoration: line-through; }
  .next-step-card li.st-now { font-weight: 800; color: var(--blue); }
  .next-step-card li.st-blocked { color: var(--muted); }
  .hold-release-hint { display: none; margin-top: 6px; font-weight: 700; }
  .hold-release-hint.show { display: block; }
</style>
</head>
<body>
  <div class="topbar">
    <div class="brand">
      <svg width="36" height="36" viewBox="0 0 128 128" fill="none" aria-label="GRAFT ROBOTICS">
        <rect width="128" height="128" rx="28" fill="#181715"/>
        <path d="M 96.5 41.5 A 40 40 0 1 0 104 64 H 70" fill="none" stroke="#FFFDF9" stroke-width="15" stroke-linecap="butt" stroke-linejoin="miter"/>
        <path d="M 64 24 A 40 40 0 0 1 92.3 35.7" fill="none" stroke="#3FB27F" stroke-width="15" stroke-linecap="butt"/>
        <line x1="60" y1="14" x2="68" y2="38" stroke="#181715" stroke-width="4.5"/>
        <circle cx="64" cy="64" r="9.5" fill="#E85D2A"/>
        <rect x="62" y="9" width="4" height="7" rx="1.5" fill="#6E685E"/>
        <rect x="62" y="112" width="4" height="7" rx="1.5" fill="#6E685E"/>
        <rect x="9" y="62" width="7" height="4" rx="1.5" fill="#6E685E"/>
        <rect x="112" y="62" width="7" height="4" rx="1.5" fill="#6E685E"/>
      </svg>
      <div>
        <h1>GRAFT ROBOTICS <span id="ver">Cell Console</span></h1>
        <span id="embLabel">loading cell configuration...</span>
      </div>
    </div>
    <div class="pills">
      <span id="livePollPill" class="pill green" title="Visibility-aware 2s live polling"><span class="dot pulse"></span>LIVE · 2s</span>
      <span id="modePill" class="pill blue"><span class="dot"></span>SIM SAFE</span>
      <span id="latchPill" class="pill amber"><span class="dot"></span>CHECKING</span>
      <span id="trustPill" class="pill green"><span class="dot"></span>L0 OBSERVE</span>
      <span id="watchdogPill" class="pill mono">watchdog: local</span>
      <span id="fpPill" class="pill mono">fp: --------</span>
      <button type="button" class="help-btn" data-help="topbar_status" aria-label="Explain cell status pills" aria-haspopup="dialog" aria-expanded="false">ⓘ</button>
    </div>
    <div class="actions">
      <button id="holdToggleBtn" class="danger hold-btn" onclick="toggleSoftwareHold()">SOFTWARE HOLD LATCH</button>
      <button type="button" class="help-btn warn-help" data-help="software_hold" aria-label="Explain Software HOLD Latch vs ISO 13850 E-Stop" aria-haspopup="dialog" aria-expanded="false">?</button>
      <button class="primary" onclick="runCheck(false)">Run 60s Check</button>
      <button id="armBtn" onclick="toggleArm()">Arm Robot</button>
      <button type="button" class="help-btn" data-help="preflight_arm" aria-label="Explain 60s pre-flight check and Arm Robot" aria-haspopup="dialog" aria-expanded="false">?</button>
      <button class="subtle" id="themeBtn" onclick="toggleTheme()">☾ Night Shift</button>
    </div>
  </div>

  <div class="iso-banner" id="isoBanner">
    <div>
      <strong>ISO 13850 Hardware Safety Boundary:</strong> Software HOLD Latch disarms this software harness and blocks command dispatch (paired with <code>graft-watchdog</code> stop-lane). It is <strong>NOT</strong> a safety-rated emergency stop (ISO 13850) and <strong>never replaces</strong> hardwired shop E-stops, light curtains, or ISO 13849-1 safety relays.
      <button type="button" class="help-btn warn-help" data-help="iso_13850" aria-label="Learn more about ISO 13850 boundary" aria-haspopup="dialog" aria-expanded="false" style="margin-left:6px">ⓘ</button>
    </div>
    <div class="iso-banner-tags">
      <span class="pill green" id="posturePill"><span class="dot"></span>OFFLINE / ITAR-SAFE (0 PHONE-HOME)</span>
      <span class="mono-tag" id="holdKindBadge">SOFTWARE BOUNDARY LATCH · NOT HARDWARE E-STOP</span>
    </div>
    <div class="hold-release-hint" id="holdReleaseHint">HOLD is on. To release it, stand at the robot with the red E-stop within reach and run <code>robot-gate hold release</code> on the Pi (it finds the clear token itself), or press RELEASE SOFTWARE HOLD here with the clear token.</div>
  </div>

  <div class="wrap">
    <!-- Next step: the one bring-up list of GET /v1/ready (the same list go-live prints and the phone shows) -->
    <section class="next-step-card" id="nextStepCard" aria-label="Next step" aria-live="polite">
      <div class="next-step-label">Next step</div>
      <div class="next-step-place" id="nextStepPlace">Reading the checklist...</div>
      <div class="next-step-text" id="nextStepText"></div>
      <div class="next-step-cmd-row" id="nextStepCmdRow" hidden>
        <code class="next-step-cmd" id="nextStepCmd" hidden></code>
        <button type="button" class="subtle next-step-copy" id="nextStepCopyBtn" onclick="copyNextStepCmd()" aria-label="Copy next command">Copy</button>
      </div>
      <div class="next-step-why" id="nextStepWhy"></div>
      <div class="next-step-meta" id="nextStepMeta" hidden></div>
      <details id="nextStepDetails">
        <summary>All bring-up steps</summary>
        <ol id="nextStepList"></ol>
      </details>
    </section>
    <!-- 4-KPI Summary Strip (Row 0 for ALL embodiments) -->
    <section class="kpi-grid" id="kpiStrip" aria-label="Cell Key Safety Indicators">
      <div class="kpi-card">
        <div class="kpi-label">Latch Status</div>
        <div class="kpi-val amber" id="kpiLatchVal">CHECKING</div>
        <div class="kpi-sub" id="kpiLatchSub">waiting for receipt latch...</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Trust Level + Progress</div>
        <div class="kpi-val blue" id="kpiTrustVal">L0_OBSERVE</div>
        <div class="kpi-sub" id="kpiTrustSub">0/1 clean runs · 0% speed</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Sensors Freshness</div>
        <div class="kpi-val green" id="kpiSensorsVal">--/-- FRESH</div>
        <div class="kpi-sub" id="kpiSensorsSub">fail-closed TTL watch</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Vault Posture</div>
        <div class="kpi-val green" id="kpiVaultVal">OFFLINE / ITAR-SAFE</div>
        <div class="kpi-sub" id="kpiVaultSub">0 phone-home · local only</div>
      </div>
    </section>

    <!-- 1-Click Compliance Pack ZIP & Opt-In Fleet Vault Bar -->
    <section class="ops-bar" id="opsActionBar" aria-label="Compliance Pack and Opt-In Fleet Vault Controls">
      <div class="ops-group">
        <button type="button" class="primary" id="downloadComplianceBtn" onclick="downloadCompliancePackZip()">&darr; Download Compliance Pack ZIP</button>
        <button type="button" class="help-btn" data-help="compliance_vault_bar" aria-label="Explain Compliance Pack ZIP and Opt-In Fleet Vault" aria-haspopup="dialog" aria-expanded="false">?</button>
        <span id="vaultStatusBadge" class="pill green"><span class="dot"></span>Vault: OFFLINE / ITAR-SAFE</span>
      </div>
      <div class="ops-group">
        <button type="button" id="vaultPushBtn" onclick="syncReceiptToVault()" disabled title="Offline / ITAR-safe mode: export GRAFT_VAULT_API_KEY to enable opt-in Fleet Vault sync (0 phone-home by default)">&uarr; Sync Receipt to Vault</button>
        <a class="btn-link" id="openFleetVaultLink" href="https://graftrobotics.ai/vault/?demo=1" target="_blank" rel="noopener noreferrer">Open Fleet Vault &#8599;</a>
      </div>
    </section>

    <!-- Local Visual Policy Diff & EU 2023/1230 Art. 3(16) Review Alert -->
    <section class="policy-diff-card" id="policyDiffCard" role="alert" aria-label="Policy Drift Alert (EU 2023/1230 Art. 3(16) review)">
      <div class="policy-diff-head">
        <div style="display:flex;flex-direction:column;gap:5px;min-width:0;flex:1 1 360px">
          <div class="policy-diff-title-row">
            <span class="policy-diff-tag">EU 2023/1230 Art. 3(16)</span>
            <h2 id="policyDiffTitle">Policy Drift Detected: Review Needed</h2>
            <button type="button" class="help-btn warn-help" data-help="policy_diff" aria-label="Explain EU 2023/1230 Art. 3(16) Policy Drift Alert" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <div id="policyDiffReason" class="muted" style="color:var(--text);font-size:12.6px">
            Workspace configuration differs from the last signed gate receipt. Re-verify bounds and sign a fresh receipt before arming.
          </div>
        </div>
        <div class="actions">
          <button type="button" class="primary" id="policyReverifyBtn" onclick="runCheck(false)">Re-Verify Gate Check (POST /v1/check)</button>
        </div>
      </div>
      <div id="policyDiffFiles" class="policy-diff-files"></div>
      <div class="policy-diff-foot">
        <span id="policyDiffFpMeta">live fp: -------- · receipt fp: --------</span>
        <span>ISO 13850 Boundary: Software Pre-Flight &amp; Audit Only (0 PL/SIL Credit) &mdash; never replaces hardwired E-stops or ISO 13849-1 safety relays.</span>
      </div>
    </section>

    <!-- Adaptive 6-Family Hand HAL / End-Effector Telemetry Strip -->
    <section class="hand-hal-strip" id="handHalStrip" aria-label="Adaptive 6-Family Hand HAL End-Effector Telemetry Strip">
      <div class="card-head">
        <div class="title-with-help">
          <h2>Universal Hand HAL &middot; 6-Family End-Effector Strip</h2>
          <button type="button" class="help-btn" data-help="end_effector_hal" aria-label="Explain 6-Family Hand HAL Guardrails" aria-haspopup="dialog" aria-expanded="false">?</button>
        </div>
        <div class="pills">
          <span id="handHalFamilyBadge" class="pill green"><span class="dot"></span>parallel_2f</span>
          <span id="handHalInterlockBadge" class="pill blue"><span class="dot"></span>SPINDLE / INTERLOCK READY</span>
        </div>
      </div>
      <div id="handHalFamilies" class="hal-families" aria-label="Supported 6 End-Effector Families">
        <span class="hal-fam-pill active" data-family="parallel_2f">parallel_2f</span>
        <span class="hal-fam-pill" data-family="concentric_3f">concentric_3f</span>
        <span class="hal-fam-pill" data-family="dexterous_5f">dexterous_5f</span>
        <span class="hal-fam-pill" data-family="vacuum_suction">vacuum_suction</span>
        <span class="hal-fam-pill" data-family="magnetic_atc">magnetic_atc</span>
        <span class="hal-fam-pill" data-family="bimanual_coordinated">bimanual_coordinated</span>
      </div>
      <div id="handHalTiles" class="hal-tiles">
        <div class="hal-tile">
          <span class="hal-tile-k">Active Family &amp; Hold Mode</span>
          <span class="hal-tile-v" id="halActiveFamilyVal">parallel_2f</span>
          <span class="hal-tile-sub" id="halActiveFamilySub">driver: loading... · maintain_grasp</span>
        </div>
        <div class="hal-tile">
          <span class="hal-tile-k">Material &amp; Payload Guardrail</span>
          <span class="hal-tile-v" id="halPayloadVal">-- kg / -- N</span>
          <span class="hal-tile-sub" id="halPayloadSub">stroke &amp; material class caps</span>
        </div>
        <div class="hal-tile">
          <span class="hal-tile-k">Crush &amp; Slip Guardrails</span>
          <span class="hal-tile-v" id="halCrushSlipVal">slip SF 1.8&times;</span>
          <span class="hal-tile-sub" id="halCrushSlipSub">fragile cap &amp; friction derating</span>
        </div>
        <div class="hal-tile">
          <span class="hal-tile-k">CNC Spindle / Interlock</span>
          <span class="hal-tile-v" id="halSpindleVal">INTERLOCK READY</span>
          <span class="hal-tile-sub" id="halSpindleSub">zero-motion SIM SAFE · ISO 13850 paired</span>
        </div>
      </div>
    </section>

    <!-- Row 1 (ALL embodiments): Envelope 0.2 + LAN LiDAR Overlay AND Interactive Trust Ladder + Graduation Bar -->
    <div class="grid-2">
      <div class="card">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Envelope 0.2 Workspace &amp; LAN LiDAR Overlay</h2>
            <button type="button" class="help-btn" data-help="envelope_bounds" aria-label="Explain Envelope 0.2 workspace bounds" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span class="muted">Click inside or outside to test deterministic bounds</span>
        </div>
        <div class="legend">
          <span class="legend-item"><span class="swatch" style="background:rgba(31,111,74,.25);border:1.5px dashed #1f6f4a"></span>Envelope 0.2 Keep-In</span>
          <span class="legend-item">
            <span class="swatch" style="background:rgba(232,93,42,.25);border:1.5px solid #e85d2a"></span>Keep-Out Zone
            <button type="button" class="help-btn" data-help="keepout_zones" aria-label="Explain Keep-Out zones" aria-haspopup="dialog" aria-expanded="false">ⓘ</button>
          </span>
          <span class="legend-item">
            <span class="swatch" style="background:rgba(29,78,216,.20);border:1.5px dashed #1d4ed8"></span>LAN LiDAR Live Mesh
            <button type="button" class="help-btn" data-help="lidar_overlay" aria-label="Explain LAN LiDAR obstacle overlay" aria-haspopup="dialog" aria-expanded="false">ⓘ</button>
          </span>
        </div>
        <div class="canvas-grid">
          <div class="svg-box">
            <div class="svg-label"><span>TOP-DOWN (X vs Y)</span><span id="xyBounds"></span></div>
            <svg id="svgXY" class="env-svg" viewBox="0 0 320 220"></svg>
          </div>
          <div class="svg-box">
            <div class="svg-label"><span>SIDE PROFILE (X vs Z)</span><span id="xzBounds"></span></div>
            <svg id="svgXZ" class="env-svg" viewBox="0 0 320 220"></svg>
          </div>
        </div>
        <div id="lidarMeta" class="muted mono"></div>
        <div class="chips" id="quickChips"></div>
        <div id="invokeOut" class="invoke-out">Ready. Click the workspace canvas or a test chip to evaluate a bounded command.</div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Trust Ladder (L0 &rarr; L3) Governance</h2>
            <button type="button" class="help-btn" data-help="trust_ladder" aria-label="Explain Trust Ladder L0 through L3" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="trustMeta" class="muted mono">Loading trust ladder...</span>
        </div>
        <!-- Visual Trust Ladder Graduation Progress Bar -->
        <div class="grad-box" id="trustGradBox" aria-label="Trust Ladder Graduation Progress">
          <div class="grad-head">
            <span id="trustGradLabel">Graduation Progress: 0 / 1 clean runs</span>
            <span id="trustReadyBadge" class="badge PENDING">COLLECTING RUNS</span>
          </div>
          <div class="grad-track"><div id="trustGradFill" class="grad-fill" style="width:0%"></div></div>
          <div class="grad-meta">
            <span id="trustGradNext">Next rung: L1_ATOMIC_ASSIST</span>
            <span id="trustDemotionsMeta">demotions: 0</span>
          </div>
        </div>
        <div id="trustLadderGrid" class="ladder"></div>
        <div class="trust-controls">
          <input id="operatorInput" type="text" value="Operator" oninput="OPERATOR_EDITED=true" aria-label="Operator name" placeholder="Operator name"/>
          <label class="chk-label">
            <input id="estopVerifiedChk" type="checkbox" onchange="onKillSwitchToggle(this.checked)"/>
            <span>Physical 12V Kill Switch / ISO 13850 E-Stop Verified</span>
          </label>
          <input id="frozenSkillHashInput" type="text" value="" aria-label="Frozen YAML skill hash for L3" placeholder="L3 frozen skill hash (optional)" style="width:190px"/>
          <button onclick="recordCleanRun()" title="The gate records clean runs itself from its own dry-run and execute receipts">How Runs Are Recorded</button>
          <button class="primary" id="promoteBtn" onclick="promoteTrust()">Promote +1</button>
          <button onclick="promoteBobToLevel(1)">Bench Promote L1 (30%)</button>
          <button class="danger" onclick="demoteBobToL0()">Demote to L0</button>
          <button class="subtle" onclick="demoteTrust()">Demote -1</button>
        </div>
        <div id="trustHistory" class="muted mono"></div>
      </div>
    </div>

    <!-- Compact 1-Click Simulate / Dry-Run Plan Before Arming + Frozen L3 Skills -->
    <section class="card" id="dryRunCard" aria-label="Simulate and Dry-Run Plan Before Arming">
      <div class="card-head">
        <div class="title-with-help">
          <h2>Simulate / Dry-Run Plan Before Arming</h2>
          <button type="button" class="help-btn" data-help="plan_dry_run" aria-label="Explain Swept-Path Plan Dry-Run and Frozen L3 Skills" aria-haspopup="dialog" aria-expanded="false">?</button>
        </div>
        <div class="actions">
          <button type="button" class="primary" id="dryRunNominalBtn" onclick="runPlanDryRun('nominal')">Dry-Run Nominal 3-Step Plan</button>
          <button type="button" class="danger" id="dryRunViolationBtn" onclick="runPlanDryRun('violation')">Dry-Run Keep-Out Violation</button>
        </div>
      </div>
      <div class="dryrun-grid">
        <div>
          <div class="subhead-row"><span>SWEPT-PATH DRY-RUN RESULT (POST /v1/plan/dry-run · ZERO MOTION)</span></div>
          <div id="dryRunOut" class="invoke-out">Ready. Run a 1-click multi-step swept-path dry-run to verify Envelope 0.2 clearance, min CBF margin h(x), and optional MuJoCo forward physics before arming.</div>
        </div>
        <div>
          <div class="subhead-row"><span>FROZEN PRODUCTION SKILLS (L3 VERIFIED YAML)</span><span id="frozenSkillsCount" class="badge PENDING">0 FROZEN</span></div>
          <div id="frozenSkillsList" class="skill-list">
            <div class="muted" style="font-size:12px">No frozen YAML skills in workspace <code>skills/</code> yet.</div>
          </div>
        </div>
      </div>
    </section>

    <!-- Pair a phone, enroll an approver (RG-5), and full-auto state. Console only. -->
    <section class="card" id="pairingCard" aria-label="Pair a phone and enroll an approver">
      <div class="card-head">
        <div class="title-with-help">
          <h2>Pair a Phone &amp; Enroll an Approver</h2>
        </div>
        <div class="actions">
          <button type="button" class="primary" id="pairBeginBtn" onclick="pairBegin()">Show Pairing QR</button>
          <button type="button" id="tlsFpBtn" onclick="showTlsFingerprint()">Show TLS Fingerprint</button>
        </div>
      </div>
      <div class="dryrun-grid">
        <div>
          <div class="subhead-row"><span>PAIRING QR (120 s, ONE USE · CLEAR TOKEN REQUIRED)</span></div>
          <div id="pairQrBox" class="invoke-out">Enter the clear token to show a pairing QR. Scan it with the HearAura cockpit on the phone that will approve moves.</div>
        </div>
        <div>
          <div class="subhead-row"><span>FINGERPRINTS TO COMPARE</span></div>
          <div id="enrollList" class="skill-list"><div class="muted" style="font-size:12px">No phone is waiting.</div></div>
        </div>
      </div>
      <div class="subhead-row" style="margin-top:10px"><span>FULL AUTO (L3 LEASE · 0 PL/SIL · NOT AN E-STOP)</span><span id="fullAutoPill" class="badge PENDING">OFF</span></div>
      <div id="fullAutoOut" class="invoke-out">Full auto is off.</div>
      <div class="actions" style="margin-top:6px">
        <button type="button" class="danger" id="fullAutoHoldBtn" onclick="fullAutoHold()">HOLD (ends full auto)</button>
        <button type="button" id="fullAutoEndBtn" onclick="fullAutoEnd()">Turn Off Full Auto</button>
      </div>
    </section>

    <!-- Quick How-To / Test This Cell Drawer (1-click safe L0 OBSERVE checks) -->
    <section class="howto-card" id="howtoDrawer" aria-label="Quick How-To and Safe L0 Cell Tests">
      <div class="howto-head">
        <div class="howto-head-left">
          <span class="pill green"><span class="dot"></span>SAFE L0 OBSERVE · ZERO MOTION</span>
          <div class="title-with-help">
            <h2>Quick How-To / Test This Cell</h2>
            <button type="button" class="help-btn" data-help="quick_howto" aria-label="Explain Quick How-To safe tests" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
        </div>
        <button type="button" class="subtle" id="howtoToggleBtn" onclick="toggleHowto()" aria-expanded="true">Hide Guide</button>
      </div>
      <div class="howto-body">
        <div class="muted" style="margin-top:-4px">1-click browser checks prove workspace boundaries, Software HOLD, and Semantic Ratchet receipts without energizing actuators.</div>
        <div class="howto-grid">
          <div class="howto-step">
            <div>
              <div class="howto-step-top"><span>STEP 1 · KEEP-IN</span><span id="testAllowBadge" class="badge PENDING">READY</span></div>
              <div class="howto-step-title">In-Bounds Move &rarr; ALLOW</div>
              <div class="howto-step-desc">Checks a safe point inside Envelope 0.2 bounds and logs a SHA-256 receipt.</div>
            </div>
            <button type="button" class="primary" id="testAllowBtn" onclick="runHowtoAllow()">Simulate In-Bounds Move &rarr; ALLOW</button>
          </div>

          <div class="howto-step">
            <div>
              <div class="howto-step-top"><span>STEP 2 · KEEP-OUT</span><span id="testDenyBadge" class="badge PENDING">READY</span></div>
              <div class="howto-step-title">Keep-Out Violation &rarr; DENY</div>
              <div class="howto-step-desc">Targets the table keep-out zone to prove deterministic microsecond refusal.</div>
            </div>
            <button type="button" class="danger" id="testDenyBtn" onclick="runHowtoDeny()">Simulate Keep-Out Violation &rarr; DENY</button>
          </div>

          <div class="howto-step">
            <div>
              <div class="howto-step-top"><span>STEP 3 · HOLD LATCH</span><span id="testHoldBadge" class="badge PENDING">READY</span></div>
              <div class="howto-step-title">Software HOLD Round-Trip</div>
              <div class="howto-step-desc">Latches HOLD, verifies moves are blocked, then releases safely back to SIM SAFE.</div>
            </div>
            <button type="button" id="testHoldBtn" onclick="runHowtoHold()">Test Software HOLD Latch</button>
          </div>

          <div class="howto-step">
            <div>
              <div class="howto-step-top"><span>STEP 4 · RATCHET</span><span id="testRatchetBadge" class="badge PENDING">READY</span></div>
              <div class="howto-step-title">Semantic Veto &rarr; Inbox</div>
              <div class="howto-step-desc">Sends a sample VLM hazard flag to the Ratchet Inbox so you can 1-click Crystallize it.</div>
            </div>
            <button type="button" id="testRatchetBtn" onclick="runHowtoRatchet()">Submit Sample Semantic Veto</button>
          </div>
        </div>
        <div id="howtoResult" class="howto-out">Tip: Click any <strong>?</strong> or <strong>ⓘ</strong> badge on a panel for plain-English shop-floor explanations, or run Steps 1–4 above in safe L0 OBSERVE mode.</div>
      </div>
    </section>

    <!-- Embodiment-Adaptive SO-ARM101 ("Bob") Workbench Drawer (Expanded for so_arm101/bob, collapsed for UR5e/FR5/other cobots) -->
    <details id="bobControlsDrawer" class="bob-drawer">
      <summary id="bobControlsSummary">
        <span style="display:inline-flex;align-items:center;gap:8px;flex-wrap:wrap">
          <span>SO-ARM101 (&ldquo;Bob&rdquo;) STS3215 Benchtop Controls &middot; Camera &middot; Gripper ID 6 &middot; Chat</span>
          <span id="bobDrawerBadge" class="pill blue" style="padding:2px 9px;font-size:10.5px">Embodiment-Adaptive</span>
        </span>
        <span class="muted mono" id="bobDrawerHint">click to expand / collapse</span>
      </summary>
      <div class="bob-drawer-body">
        <!-- Live Bob Workshop Row 1: Live Gripper Camera Feed AND "Ask Bob" Natural-Language Chat -->
        <div class="grid-eq">
          <!-- Panel A: Live Gripper Camera Feed -->
          <section class="card" id="cameraCard" aria-label="Live Gripper Camera Feed">
            <div class="card-head">
              <div class="title-with-help">
                <h2>Live Gripper Camera Feed</h2>
                <button type="button" class="help-btn" data-help="gripper_camera" aria-label="Explain Live Gripper Camera Feed" aria-haspopup="dialog" aria-expanded="false">?</button>
              </div>
              <span id="camStatusPill" class="pill amber"><span class="dot"></span>CONNECTING</span>
            </div>
            <div class="cam-stage">
              <img id="camImg" class="cam-img" src="/v1/camera/frame.jpg" alt="Bob live gripper camera view"/>
            </div>
            <div id="camOfflineBanner" class="cam-offline-banner">
              <span>Camera offline - showing local Warm Workshop placeholder JPEG (zero-crash fallback).</span>
              <button type="button" class="subtle" style="min-height:28px;padding:3px 10px;font-size:11px" onclick="refreshCameraNow()">Retry Camera</button>
            </div>
            <div class="cam-meta-bar">
              <span id="camDeviceMeta">device: probing /dev/video0...</span>
              <span id="camResMeta">640&times;480 · polling</span>
            </div>
            <div class="cam-controls">
              <button type="button" id="camPauseBtn" onclick="toggleCameraPause()">Pause Feed</button>
              <button type="button" id="camRefreshBtn" onclick="refreshCameraNow()">Refresh Frame</button>
              <button type="button" id="camModeBtn" class="subtle" onclick="toggleCameraMode()">Mode: Smooth Poll</button>
              <button type="button" class="primary" id="camSnapBtn" onclick="downloadCameraSnapshot()">Snapshot JPEG</button>
            </div>
          </section>

          <!-- Panel C: "Ask Bob" Natural-Language LLM Chat Panel -->
          <section class="card" id="chatCard" aria-label="Ask Bob Natural Language Chat">
            <div class="card-head">
              <div class="title-with-help">
                <h2>&ldquo;Ask Bob&rdquo; &mdash; Natural-Language Command Chat</h2>
                <button type="button" class="help-btn" data-help="ask_bob_chat" aria-label="Explain Ask Bob Natural-Language LLM Chat and Rust graft-core Gate" aria-haspopup="dialog" aria-expanded="false">?</button>
              </div>
              <div class="actions">
                <span id="chatGatePill" class="pill green"><span class="dot"></span>Rust graft-core active</span>
                <select id="chatProviderSel" aria-label="LLM parser backend">
                  <option value="auto" selected>Provider: Auto (Ollama / Local)</option>
                  <option value="deterministic">Provider: Local Deterministic</option>
                  <option value="ollama">Provider: Local Ollama</option>
                </select>
              </div>
            </div>
            <div class="muted" style="margin-top:-4px">Type any plain-English command for Bob. Every parsed MCP-style tool call is verified by Rust <code>graft-core</code> Envelope 0.2 &amp; Hand HAL before dispatch and logged with an RFC 8785 SHA-256 receipt.</div>
            <div class="chips" id="chatQuickChips">
              <button type="button" class="chip allow" onclick="sendBobChat(&quot;Read Bob's live servos&quot;)">Read Bob's live servos</button>
              <button type="button" class="chip allow" onclick="sendBobChat('Look through gripper camera')">Look through gripper camera</button>
              <button type="button" class="chip" onclick="sendBobChat('Open gripper to 50%')">Open gripper to 50%</button>
              <button type="button" class="chip" onclick="sendBobChat('Move to ready pose')">Move to ready pose</button>
              <button type="button" class="chip deny" onclick="sendBobChat('Test moving below table keep-out')">Test moving below table keep-out</button>
            </div>
            <div id="chatMessages" class="chat-thread" aria-live="polite">
              <div class="chat-msg bot">
                <div class="chat-msg-head">
                  <span><strong>Bob Cell Assistant</strong> · deterministic gate ready</span>
                  <span class="badge ALLOW">SAFE L0_OBSERVE</span>
                </div>
                <div class="chat-reply-text">Hello <span id="chatGreetingName">Operator</span>, ask me to read Bob's 6 live Feetech STS3215 servos, look through the gripper camera, move to a safe named pose (<code>home</code>, <code>ready</code>, <code>inspect_mat</code>, <code>retract</code>), move the gripper jaw, or test an Envelope 0.2 boundary. Physical actuation stays blocked until promoted to <code>L1+</code> with Hardwired 12 V Kill Switch confirmed.</div>
              </div>
            </div>
            <form class="chat-composer" onsubmit="event.preventDefault(); submitBobChatInput();">
              <input id="chatInput" type="text" placeholder="Ask Bob anything (e.g., 'Move to ready pose', 'Open gripper to 50%', 'Test moving below table keep-out')..." autocomplete="off" aria-label="Message to Bob"/>
              <button type="submit" class="primary" id="chatSendBtn">Ask Bob</button>
            </form>
          </section>
        </div>

        <!-- Live Bob Workshop Row 2: Live Bob Arm Control (L1+) RIGHT BESIDE Manual Gripper Control (ID 6) -->
        <div class="grid-eq">
          <!-- Panel D: Live Bob Arm Control (L1+) -->
          <section class="card" id="bobArmCard" aria-label="Live Bob Arm Control">
            <div class="card-head">
              <div class="title-with-help">
                <h2>Live Bob Arm Control (L1+)</h2>
                <button type="button" class="help-btn" data-help="live_bob_arm" aria-label="Explain Live Bob Arm Control and L1/L2/L3 Trust Progression" aria-haspopup="dialog" aria-expanded="false">?</button>
              </div>
              <div class="pills">
                <span id="armTrustBadge" class="pill blue"><span class="dot"></span>L0 · OBSERVE</span>
                <span id="armModePill" class="pill blue"><span class="dot"></span>L0 SIM ONLY</span>
              </div>
            </div>

            <div class="arm-trust-bar" aria-label="Quick Trust Ladder Progression">
              <button type="button" class="primary" id="btnPromoteL1" onclick="promoteBobToLevel(1)">Promote to L1 (30%)</button>
              <button type="button" id="btnPromoteL2" onclick="promoteBobToLevel(2)">Promote to L2 (60%)</button>
              <button type="button" id="btnPromoteL3" onclick="promoteBobToLevel(3)">Promote to L3 (Frozen)</button>
              <button type="button" class="danger" id="btnDemoteL0" onclick="demoteBobToL0()">Demote to L0</button>
            </div>

            <div>
              <div class="subhead-row"><span>SAFE NAMED POSES (ENVELOPE 0.2 VERIFIED)</span></div>
              <div class="arm-pose-grid">
                <button type="button" class="arm-pose-btn" id="poseBtn_home" onclick="sendBobArmPose('home')">
                  <span>Home</span><span class="pose-sub">neutral</span>
                </button>
                <button type="button" class="arm-pose-btn" id="poseBtn_ready" onclick="sendBobArmPose('ready')">
                  <span>Ready</span><span class="pose-sub">bench task</span>
                </button>
                <button type="button" class="arm-pose-btn" id="poseBtn_inspect_mat" onclick="sendBobArmPose('inspect_mat')">
                  <span>Inspect Mat</span><span class="pose-sub">cam down</span>
                </button>
                <button type="button" class="arm-pose-btn" id="poseBtn_retract" onclick="sendBobArmPose('retract')">
                  <span>Retract</span><span class="pose-sub">safe park</span>
                </button>
              </div>
            </div>

            <div>
              <div class="subhead-row"><span>6-JOINT LIVE POSITION READOUT (STS3215 IDs 1&ndash;6)</span></div>
              <div id="armJointsGrid" class="arm-joints-grid"></div>
            </div>

            <div class="grip-safety-box" id="armSafetyBox">
              <div class="seg-toggle" role="radiogroup" aria-label="Arm execution mode">
                <label class="seg-opt selected-sim" id="armOptSimLabel">
                  <input type="radio" name="armExecMode" id="armModeSim" value="sim" checked onchange="syncLiveSafetyUI()"/>
                  <span>L0 Sim Only</span>
                </label>
                <label class="seg-opt disabled-opt" id="armOptLiveLabel">
                  <input type="radio" name="armExecMode" id="armModeLive" value="live" disabled onchange="syncLiveSafetyUI()"/>
                  <span>L1+ Live Arm (Speed-Capped)</span>
                </label>
              </div>
              <label class="chk-label">
                <input id="armKillSwitchChk" type="checkbox" onchange="onKillSwitchToggle(this.checked)"/>
                <span><strong>Hardwired 12 V Kill Switch Confirmed</strong> - physical power cutoff / ISO 13850 shop E-stop is within reach (Software HOLD never replaces hardwired power cut)</span>
              </label>
              <div class="grip-lock-note" id="armLockNote">Booted safely in L0_OBSERVE (motion_allowed=false). Confirm Hardwired 12 V Kill Switch and click Promote to L1 (30%) to unlock live arm control.</div>
            </div>
            <div id="bobArmOut" class="invoke-out">Ready (L0 Sim Only). Click Home, Ready, Inspect Mat, or Retract to dry-run or execute bounded Bob poses.</div>
          </section>

          <!-- Panel B: Manual Gripper Control (ID 6) -->
          <section class="card" id="gripperCard" aria-label="Manual Gripper Control">
            <div class="card-head">
              <div class="title-with-help">
                <h2>Manual Gripper Control (ID 6)</h2>
                <button type="button" class="help-btn" data-help="manual_gripper" aria-label="Explain Manual Gripper Control and L1 Safety Switch" aria-haspopup="dialog" aria-expanded="false">?</button>
              </div>
              <span id="gripModePill" class="pill blue"><span class="dot"></span>L0 SIM ONLY</span>
            </div>
            <div class="grip-readout-grid">
              <div class="grip-stat">
                <span class="muted" style="font-size:10px">JAW OPENING</span>
                <span class="grip-stat-val" id="gripPctReadout">50.0%</span>
                <span class="muted" id="gripWidthReadout" style="font-size:10.5px">31.0 mm · 1450 steps</span>
              </div>
              <div class="grip-stat">
                <span class="muted" style="font-size:10px">SERVO ID 6 LOAD</span>
                <span class="grip-stat-val" id="gripLoadReadout">0.0%</span>
                <span class="muted" id="gripHealthReadout" style="font-size:10.5px">12.0V · 28°C · OK</span>
              </div>
              <div class="grip-stat">
                <span class="muted" style="font-size:10px">HARDWARE CAPS</span>
                <span class="grip-stat-val" id="gripCapsReadout">30% / 40%</span>
                <span class="muted" style="font-size:10.5px">max speed / torque</span>
              </div>
            </div>
            <div class="grip-slider-box">
              <div class="grip-quick-btns">
                <button type="button" class="primary" id="gripOpenBtn" onclick="sendGripperCommand('open', 100)">Open (100%)</button>
                <button type="button" id="gripHalfBtn" onclick="sendGripperCommand('set', 50)">Half (50%)</button>
                <button type="button" id="gripCloseBtn" onclick="sendGripperCommand('close', 0)">Close (0%)</button>
              </div>
              <div class="grip-slider-row">
                <label for="gripSlider" class="mono" style="font-size:11.5px;font-weight:700">Target:</label>
                <input id="gripSlider" type="range" min="0" max="100" step="1" value="50" oninput="onGripperSliderInput(this.value)" onchange="sendGripperCommand('set', Number(this.value))" aria-label="Gripper opening percentage"/>
                <span id="gripSliderVal" class="mono" style="font-weight:700;min-width:44px;text-align:right">50%</span>
                <button type="button" id="gripSetBtn" onclick="sendGripperCommand('set', Number(document.getElementById('gripSlider').value))">Set</button>
              </div>
            </div>
            <div class="grip-safety-box" id="gripSafetyBox">
              <div class="seg-toggle" role="radiogroup" aria-label="Gripper execution mode">
                <label class="seg-opt selected-sim" id="gripOptSimLabel">
                  <input type="radio" name="gripExecMode" id="gripModeSim" value="sim" checked onchange="syncLiveSafetyUI()"/>
                  <span>L0 Sim Only</span>
                </label>
                <label class="seg-opt disabled-opt" id="gripOptLiveLabel">
                  <input type="radio" name="gripExecMode" id="gripModeLive" value="live" disabled onchange="syncLiveSafetyUI()"/>
                  <span>L1 Live Gripper (Hardwired 12V Kill Switch Confirmed)</span>
                </label>
              </div>
              <label class="chk-label">
                <input id="gripKillSwitchChk" type="checkbox" onchange="onKillSwitchToggle(this.checked)"/>
                <span>Hardwired 12V kill switch / ISO 13850 stop confirmed within reach (Software HOLD is paired with, never a replacement for, hardwired power cut)</span>
              </label>
              <div class="grip-lock-note" id="gripLockNote">Locked to L0 Sim Only - promote Trust Ladder to L1_ATOMIC_ASSIST and confirm hardwired 12V kill switch to unlock live ID-6 actuation.</div>
            </div>
            <div id="gripperOut" class="invoke-out">Ready (L0 Sim Only). Click Open, Half, Close, or drag the 0–100% slider to test bounded Hand HAL gripper commands.</div>
          </section>
        </div>
      </div>
    </details>

    <!-- Row 2: Semantic Ratchet Inbox AND End-Effector HAL + Sensor Freshness -->
    <div class="grid-eq">
      <div class="card" id="ratchetCard">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Semantic Ratchet Inbox</h2>
            <button type="button" class="help-btn" data-help="semantic_ratchet" aria-label="Explain Semantic Ratchet Inbox and Crystallize" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="ratchetMeta" class="muted mono">0 pending</span>
        </div>
        <div class="muted">Review VLM critic vetoes &amp; unknown-provenance escalations, then 1-click crystallize into microsecond deterministic world-model rules.</div>
        <div id="ratchetInboxList" class="ratchet-list"></div>
        <div>
          <div class="subhead-row">
            <span>CRYSTALLIZED DETERMINISTIC RULES</span>
            <button type="button" class="help-btn" data-help="crystallized_rules" aria-label="Explain Crystallized Deterministic Rules" aria-haspopup="dialog" aria-expanded="false">ⓘ</button>
          </div>
          <div id="ratchetRulesList" class="ratchet-list"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="title-with-help">
            <h2>End-Effector HAL &amp; Sensor Freshness</h2>
            <button type="button" class="help-btn" data-help="end_effector_hal" aria-label="Explain End-Effector and Hand HAL limits" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="kernelMeta" class="muted mono">graft-core</span>
        </div>
        <div id="eeSummaryGrid" class="ee-grid"></div>
        <div>
          <div class="subhead-row">
            <span>LIVE SENSOR FRESHNESS (FAIL-CLOSED TTL)</span>
            <button type="button" class="help-btn" data-help="sensor_freshness" aria-label="Explain live sensor freshness TTL" aria-haspopup="dialog" aria-expanded="false">ⓘ</button>
          </div>
          <div id="sensorList" class="ratchet-list"></div>
        </div>
      </div>
    </div>

    <!-- Envelope 0.3 Row: Multi-Robot Interop & Spatial Zone Leases AND Universal Dual-Projection Sensor Fabric -->
    <div class="grid-eq" id="envelope03Row">
      <section class="card" id="interopCard" aria-label="Multi-Robot Interop and Spatial Zone Leases">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Multi-Robot Interop &amp; Spatial Zone Leases</h2>
            <button type="button" class="help-btn" data-help="interop_leases" aria-label="Explain Multi-Robot Interop and Spatial Zone Leases" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="interopStatusPill" class="pill blue"><span class="dot"></span>ZERO IMPLICIT TRUST</span>
        </div>
        <div id="interopPeersMeta" class="muted mono">Trusted Peers: loading /v1/interop/status...</div>
        <div>
          <div class="subhead-row"><span>TRUSTED PEERS (ED25519 RING)</span></div>
          <div id="interopPeersList" class="e03-pill-row">
            <span class="muted" style="font-size:12px">Checking trusted peer ring...</span>
          </div>
        </div>
        <div>
          <div class="subhead-row"><span>SPATIAL ZONE LEASES (MONOTONIC TTL · FAIL-CLOSED KEEP-OUT)</span></div>
          <div id="interopZoneLeases" class="e03-pill-row">
            <span class="zone-lease-pill keepout"><span class="dot"></span>KEEP-OUT (FAIL-CLOSED)</span>
          </div>
        </div>
        <div>
          <div class="subhead-row"><span>RECENT DUAL-SIGNED CAUSAL RECEIPTS</span></div>
          <div id="interopReceiptsList" class="e03-list">
            <div class="muted" style="font-size:12px">No multi-robot delegation receipts evaluated yet.</div>
          </div>
        </div>
        <div id="interopBoundaryNote" class="e03-boundary-note">
          ISO 10218-2 / ISO 13850 Boundary (0 PL/SIL): Software multi-robot delegation receipts and spatial ZoneLeases claim strictly 0 PL/SIL credit and MUST always pair with a safety-rated PLC zone interlock and hardwired ISO 13850 E-stops.
        </div>
      </section>

      <section class="card" id="sensorFabricCard" aria-label="Universal Dual-Projection Sensor Fabric">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Universal Dual-Projection Sensor Fabric</h2>
            <button type="button" class="help-btn" data-help="sensor_fabric" aria-label="Explain Universal Dual-Projection Sensor Fabric" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="sensorFabricGatePill" class="pill green"><span class="dot"></span>HARD GATE: ALLOW</span>
        </div>
        <div id="sensorFabricGateSummary" class="muted mono">Hard Gate Status (ALLOW/DENY): polling /v1/sensors/fabric...</div>
        <div>
          <div class="subhead-row"><span>REGISTERED FABRIC SENSORS (HARD_GATE vs ADVISORY · TTL)</span></div>
          <div id="sensorFabricList" class="e03-list">
            <div class="muted" style="font-size:12px">No fabric sensors registered yet. Run <code>robot-gate sensors propose</code> to generate a ROBOT.md stanza.</div>
          </div>
        </div>
        <div>
          <div class="subhead-row" style="justify-content:space-between">
            <span>BOUNDED AI CONTEXT PREVIEW (graft://sensors/context)</span>
            <span id="sensorFabricBytesPill" class="badge ALLOW">0 B / 4,096 B (&lt;= 4,096 B)</span>
          </div>
          <pre id="sensorFabricAiPreview" class="e03-ai-pre">{}</pre>
        </div>
        <div id="sensorFabricManifestRow" class="e03-row">
          <span>EU 2023/1230 Art. 3(16) <code>manifest_sha256</code></span>
          <code id="sensorFabricManifestSha">--------</code>
        </div>
        <div id="sensorFabricBoundaryNote" class="e03-boundary-note">
          ISO 13850 / ISO 13849-1 Boundary (0 PL/SIL): Dual-projection sensor rules enforce deterministic software pre-flight guardrails only and never replace hardwired E-stops or safety-rated PLC interlocks.
        </div>
      </section>
    </div>

    <!-- Row 3: 4-Stage Pre-Flight Check AND Servo Bus Health -->
    <div class="grid-eq">
      <div class="card">
        <div class="card-head">
          <div class="title-with-help">
            <h2>4-Stage Pre-Flight Check</h2>
            <button type="button" class="help-btn" data-help="preflight_stages" aria-label="Explain 4-Stage Pre-Flight Check" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <span id="receiptMeta" class="muted mono">No receipt loaded yet</span>
        </div>
        <div id="stagesGrid" class="stages"></div>
        <div id="diffBox" class="muted mono" style="display:none"></div>
      </div>

      <div class="card">
        <div class="card-head">
          <div class="title-with-help">
            <h2>Servo Bus Health &amp; Calibration Hold</h2>
            <button type="button" class="help-btn" data-help="servo_bus" aria-label="Explain Servo Bus Voltage, Temperature, and Drift Health" aria-haspopup="dialog" aria-expanded="false">?</button>
          </div>
          <div class="actions">
            <button type="button" class="primary" id="readLiveBusBtn" onclick="readLiveServoBus()">Read Live Bus</button>
            <button type="button" onclick="runCheck(true)">Live Drift Check</button>
            <button type="button" onclick="runDriftDryRun()">Simulate Drift</button>
          </div>
        </div>
        <div id="profileMeta" class="muted mono"></div>
        <div id="actuatorsGrid" class="actuators"></div>
        <div id="driftOut" class="invoke-out" style="display:none"></div>
      </div>
    </div>

    <!-- Row 4: Offline RFC 8785 Audit Receipt Explorer + Export EV-03 -->
    <div class="card">
      <div class="card-head">
        <div class="title-with-help">
          <h2>Offline RFC 8785 Audit Receipt Explorer</h2>
          <button type="button" class="help-btn" data-help="audit_ev03" aria-label="Explain RFC 8785 Audit Receipts and EV-03 Export" aria-haspopup="dialog" aria-expanded="false">?</button>
        </div>
        <div class="actions">
          <select id="decisionFilter" onchange="renderAudit()">
            <option value="">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
            <option value="LATCHED">LATCHED</option>
          </select>
          <button onclick="verifyAudit()">Verify Chain</button>
          <button onclick="tamperDryRun()">Simulate 1-Byte Tamper</button>
          <button class="primary" onclick="exportEv03Bundle()">Export EV-03 Bundle</button>
        </div>
      </div>
      <div id="auditStatus" class="muted mono"></div>
      <div class="muted" style="font-size:12px">Click any receipt row or <strong>Replay</strong> to open the 6-Stage Black-Box Flight Recorder drawer.</div>
      <div style="overflow-x:auto">
        <table>
          <thead>
            <tr><th>Time (UTC)</th><th>Event</th><th>Decision</th><th>Details</th><th>RFC 8785 SHA-256</th><th>Replay</th></tr>
          </thead>
          <tbody id="auditBody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- Slide-Over 6-Stage Black-Box Flight Recorder Drawer -->
  <div id="flightRecorderBackdrop" class="fr-backdrop" onclick="closeFlightRecorder()"></div>
  <aside id="flightRecorderDrawer" class="fr-drawer" role="dialog" aria-modal="true" aria-labelledby="frDrawerTitle" aria-hidden="true">
    <div class="fr-head">
      <div style="min-width:0">
        <div class="title-with-help">
          <h2 id="frDrawerTitle">Black-Box Flight Recorder</h2>
          <span id="frDecisionBadge" class="badge PENDING">READY</span>
          <button type="button" class="help-btn" data-help="flight_recorder" aria-label="Explain 6-Stage Black-Box Flight Recorder" aria-haspopup="dialog" aria-expanded="false">?</button>
        </div>
        <div id="frDrawerSub" class="muted mono" style="font-size:11px;margin-top:3px">Select any audit receipt row to replay its 6-stage deterministic evaluation.</div>
      </div>
      <button type="button" class="help-pop-close" id="frCloseBtn" onclick="closeFlightRecorder()" aria-label="Close Flight Recorder drawer">&times;</button>
    </div>
    <div class="fr-stepper-bar">
      <div class="fr-stepper-controls">
        <div class="actions">
          <button type="button" id="frPrevBtn" onclick="stepFlightRecorder(-1)" style="min-height:30px;padding:4px 11px;font-size:11.5px">&larr; Prev</button>
          <button type="button" class="primary" id="frPlayBtn" onclick="toggleFlightRecorderPlay()" style="min-height:30px;padding:4px 12px;font-size:11.5px">&#9654; Play</button>
          <button type="button" id="frNextBtn" onclick="stepFlightRecorder(1)" style="min-height:30px;padding:4px 11px;font-size:11.5px">Next &rarr;</button>
        </div>
        <span id="frStageCounter" class="mono muted" style="font-size:11.5px;font-weight:700">Stage 1 / 6</span>
      </div>
      <div id="frStagePills" class="fr-stage-pills" role="tablist" aria-label="6-Stage Flight Recorder Steps">
        <button type="button" class="fr-stage-pill active" data-stage="0" onclick="setFlightRecorderStage(0)">1. Intent / Event</button>
        <button type="button" class="fr-stage-pill" data-stage="1" onclick="setFlightRecorderStage(1)">2. Sensor Freshness</button>
        <button type="button" class="fr-stage-pill" data-stage="2" onclick="setFlightRecorderStage(2)">3. 2D Swept-Path Frame</button>
        <button type="button" class="fr-stage-pill" data-stage="3" onclick="setFlightRecorderStage(3)">4. Margin h(x) &amp; Bounds</button>
        <button type="button" class="fr-stage-pill" data-stage="4" onclick="setFlightRecorderStage(4)">5. Gate Verdict</button>
        <button type="button" class="fr-stage-pill" data-stage="5" onclick="setFlightRecorderStage(5)">6. RFC 8785 Receipt Hash</button>
      </div>
    </div>
    <div id="frStageContent" class="fr-body"></div>
    <div class="fr-foot">
      <span>ISO 13850 (0 PL/SIL) &middot; Software audit replay only</span>
      <button type="button" id="frFooterCopyBtn" onclick="copyFlightRecorderJson()" style="min-height:30px;padding:4px 11px;font-size:11px">Copy Receipt JSON</button>
    </div>
  </aside>

  <!-- Accessible, Viewport-Clamped Plain-English Help Popover -->
  <div id="helpPopover" class="help-popover" role="dialog" aria-modal="false" aria-labelledby="helpPopTitle" aria-describedby="helpPopBody">
    <div class="help-pop-head">
      <div>
        <span id="helpPopCat" class="help-pop-cat">SHOP-FLOOR GUIDE</span>
        <h3 id="helpPopTitle" class="help-pop-title"></h3>
      </div>
      <button type="button" class="help-pop-close" id="helpPopClose" aria-label="Close help popover">&times;</button>
    </div>
    <div id="helpPopBody" class="help-pop-body"></div>
    <div id="helpPopTip" class="help-pop-tip"></div>
  </div>

  <div id="toast" class="toast"></div>

<script>
let STATE = null;
let LAST_PT = null;
let ACTIVE_HELP_BTN = null;
let HIGHLIGHT_RATCHET_ID = null;
let OPERATOR_EDITED = false;
let BOB_DRAWER_INITIALIZED = false;
let POLL_IN_FLIGHT = false;
let VAULT_STATUS_CACHE = null;
let AUDIT_RECEIPTS = [];
let FR_OPEN = false;
let FR_RECEIPT = null;
let FR_STAGE = 0;
let FR_PLAY_TIMER = null;

const HAND_HAL_FAMILIES = [
  {
    id: 'parallel_2f',
    label: 'parallel_2f',
    desc: '2-finger parallel jaw',
    material: 'Rigid / Fragile Jaw Cap',
    defaultPayloadKg: 0.35,
    defaultFragileN: 8.0,
    defaultSlipSf: 1.8,
    interlockLabel: 'Jaw Hold & Reach Interlock',
  },
  {
    id: 'concentric_3f',
    label: 'concentric_3f',
    desc: '3-jaw CNC chuck',
    material: 'Bar Stock / Machined Billet',
    defaultPayloadKg: 5.0,
    defaultFragileN: 45.0,
    defaultSlipSf: 2.0,
    interlockLabel: 'CNC Spindle Stop & Chuck Interlock',
  },
  {
    id: 'dexterous_5f',
    label: 'dexterous_5f',
    desc: '5-finger dexterous hand',
    material: 'Multi-Contact Tactile / Pinch',
    defaultPayloadKg: 2.5,
    defaultFragileN: 12.0,
    defaultSlipSf: 1.6,
    interlockLabel: 'Tendon Torque & Finger Force Interlock',
  },
  {
    id: 'vacuum_suction',
    label: 'vacuum_suction',
    desc: 'Vacuum / Bernoulli suction',
    material: 'Porosity-Derated (Glass/Box)',
    defaultPayloadKg: 6.0,
    defaultFragileN: 20.0,
    defaultSlipSf: 2.2,
    interlockLabel: 'Vacuum Leak-Rate & Drop Interlock',
  },
  {
    id: 'magnetic_atc',
    label: 'magnetic_atc',
    desc: 'Electromagnet / ATC coupler',
    material: 'Ferrous / Tool-Change Lock',
    defaultPayloadKg: 10.0,
    defaultFragileN: 60.0,
    defaultSlipSf: 2.5,
    interlockLabel: 'CNC Spindle & ATC Lock-Pin Interlock',
  },
  {
    id: 'bimanual_coordinated',
    label: 'bimanual_coordinated',
    desc: 'Dual-arm coordinated grasp',
    material: 'Shared Load / Crate Carry',
    defaultPayloadKg: 12.0,
    defaultFragileN: 25.0,
    defaultSlipSf: 2.0,
    interlockLabel: 'Dual-Arm Sync & Wrench Interlock',
  },
];

const HELP_COPY = {
  topbar_status: {
    cat: 'CELL STATUS',
    title: 'Live Safety & Mode Pills',
    body: 'Shows at a glance whether the cell is in SIM SAFE (zero actuator motion), ARMED, or HOLD LATCHED. LATCH READY means a fresh signed 4-stage check matches your live files. fp is the SHA-256 fingerprint of your signed ROBOT.md and cell config.',
    tip: '<strong>Shop Tip:</strong> Whenever you edit ROBOT.md or recalibrate a fixture, the fingerprint changes and the robot automatically requires a fresh 60s check before arming.'
  },
  software_hold: {
    cat: 'SAFETY BOUNDARY',
    safety: true,
    title: 'Software HOLD Latch vs. Hardwired ISO 13850 E-Stop',
    body: 'Clicking SOFTWARE HOLD LATCH immediately disarms the software harness, blocks every command in microseconds, and notifies the local graft-watchdog stop-lane. It is a deterministic software boundary (0 PL/SIL), NOT a hardwired emergency stop (ISO 13850).',
    tip: '<strong>Hardware Rule:</strong> Always keep a physical red mushroom ISO 13850 E-stop, light curtain, or ISO 13849-1 safety relay wired to cut servo power independently of software.'
  },
  iso_13850: {
    cat: 'SAFETY BOUNDARY',
    safety: true,
    title: 'Why Graft Pairs Software Bounds with Hardwired E-Stops',
    body: 'Graft Robotics enforces deterministic software pre-flight rules (workspace bounds, force/speed caps, signed receipts, and software HOLD) BEFORE commands reach a robot controller. Physical human-safety protection still requires certified hardwired ISO 13850 E-stops and ISO 13849-1 safety relays.',
    tip: '<strong>EHS & Compliance:</strong> Every exported EV-03 proof bundle embeds this exact hardware boundary notice so auditors see clear separation of software and safety-rated layers.'
  },
  preflight_arm: {
    cat: 'HARD RECEIPT LATCH',
    title: 'Run 60s Check & Arm Robot',
    body: 'Run 60s Check verifies 4 deterministic gates (signed ROBOT.md, servo bus & drift check, physics boundary check, and intact audit log) and signs gate_receipt.json. Arm Robot refuses (HTTP 412) unless that receipt is fresh and matches live disk files.',
    tip: '<strong>Zero-Motion Safe Default:</strong> The console always boots in SIM SAFE + L0 OBSERVE. You can inspect every gauge and run dry-run tests without ever energizing motors.'
  },
  quick_howto: {
    cat: 'SAFE L0 WALKTHROUGH',
    title: 'Quick How-To / Test This Cell',
    body: 'These 4 one-click checks let operators, founders, or EHS reviewers test the entire Graft safety stack in safe L0 OBSERVE mode (motion_allowed=false). Zero physical motion commands are sent to the robot.',
    tip: '<strong>Try All 4:</strong> Watch the green/red markers update on the Envelope 0.2 canvas, see a new hazard land in the Semantic Ratchet Inbox, and inspect each SHA-256 receipt below.'
  },
  envelope_bounds: {
    cat: 'ENVELOPE 0.2',
    title: 'Workspace Keep-In Bounds & Safety Margin h(x)',
    body: 'The dashed green box is the legal 3D reach envelope declared in your signed ROBOT.md (in meters). Before any move executes, Graft computes the Control Barrier Function margin h(x): positive means safely inside, negative means hard-denied in microseconds.',
    tip: '<strong>Interactive Canvas:</strong> Click anywhere inside or outside the Top-Down (X/Y) or Side Profile (X/Z) views to test a move target right from your browser.'
  },
  keepout_zones: {
    cat: 'ENVELOPE 0.2',
    safety: true,
    title: 'Keep-Out Exclusion Zones',
    body: 'Solid vermilion boxes represent hard physical obstacles inside or bordering the workspace, like the workbench table surface, a CNC spindle head, or an operator front zone. Even if a coordinate is inside the outer reach box, penetrating a keep-out zone triggers an immediate DENY.',
    tip: '<strong>Table Protection:</strong> On Bob (SO-ARM101), table_surface_keepout (Z <= 0.00m) prevents the gripper from driving into the workbench.'
  },
  lidar_overlay: {
    cat: 'LOCAL PERCEPTION',
    title: 'LAN LiDAR & Depth Obstacle Overlay',
    body: 'Dashed blue boxes show real-time 3D obstacle bounding meshes streamed from local USB cameras (e.g. OAK-D) or LAN UDP LiDAR sensors. Runs 100% offline on the shop network with zero cloud round-trip.',
    tip: '<strong>Fail-Closed:</strong> If a new cart or human enters the cell, the live mesh updates inside the local workspace boundary automatically.'
  },
  trust_ladder: {
    cat: 'GOVERNANCE',
    title: 'Graduated Trust Ladder (L0 -> L3)',
    body: 'Robots earn autonomy step by step instead of starting full-speed on Day 1: L0 OBSERVE (zero physical motion, shadow receipts only), L1 ATOMIC ASSIST (slow, human-approved single actions), L2 SUPERVISED REPEAT (bounded repeatable runs), and L3 AUTONOMOUS FROZEN (locked production skill).',
    tip: '<strong>Promotion Gate:</strong> Moving up a rung requires verified clean runs AND an operator confirming physical ISO 13850 E-stop reachability. Demote/Freeze drops trust immediately.'
  },
  semantic_ratchet: {
    cat: 'SEMANTIC RATCHET',
    title: 'Semantic Ratchet Inbox & 1-Click Crystallize',
    body: 'When a vision-language critic (VLM) or provenance check flags a subtle shop-floor hazard (like pouring unlabeled bleach into an ammonia basin, or gripping a cracked bottle), it lands here for human review.',
    tip: '<strong>Why "Ratchet":</strong> Clicking Crystallize converts a slow AI warning into a permanent microsecond deterministic rule in the local world model so the robot never needs to guess again.'
  },
  crystallized_rules: {
    cat: 'DETERMINISTIC MEMORY',
    title: 'Crystallized World-Model Rules',
    body: 'Every approved hazard tag is hash-chained into the local Semantic World Registry. Future matching commands are blocked deterministically in microseconds with zero VLM latency or cloud calls.',
    tip: '<strong>Shop Memory:</strong> Dismissing a false positive is also logged to the RFC 8785 audit chain with the operator name and reason.'
  },
  end_effector_hal: {
    cat: 'UNIVERSAL HAND HAL',
    title: 'End-Effector & Hand Hardware Abstraction Layer',
    body: 'Enforces deterministic grasp physics across 6 industrial & humanoid hand families (parallel 2F jaw, 3-jaw concentric chuck, 5-finger dexterous hand, vacuum suction, magnetic ATC, and bimanual dual-arm) before any actuator moves.',
    tip: '<strong>Hold Behavior:</strong> maintain_grasp keeps the tool holding a part safely during a software HOLD instead of dropping heavy stock onto the bench.'
  },
  sensor_freshness: {
    cat: 'FAIL-CLOSED TTL',
    title: 'Live Sensor Freshness Heartbeats',
    body: 'Every camera, LiDAR, force-torque sensor, and PLC door reed switch has a strict Time-To-Live (TTL) in seconds. If a cable unplugs or a sensor freezes past its TTL, it turns STALE and the cell fails closed.',
    tip: '<strong>No Blind Moves:</strong> Green bars mean fresh frames are arriving within budget; red STALE badges warn you before arming.'
  },
  preflight_stages: {
    cat: 'PRE-FLIGHT GATE',
    title: '4-Stage Deterministic Pre-Flight Check',
    body: 'Verifies 4 independent layers in under 60 seconds: (1) signature on ROBOT.md (ML-DSA-65 + Ed25519), (2) servo voltage/temperature/drift health against baseline, (3) Envelope 0.2 boundary & sim sanity, and (4) intact RFC 8785 audit chain.',
    tip: '<strong>Change Tracking:</strong> If any file in your cell workspace changed since the last receipt, the diff line highlights exactly what was added, changed, or removed.'
  },
  servo_bus: {
    cat: 'HARDWARE HEALTH',
    title: 'Servo Voltage, Temperature & Calibration Hold',
    body: 'Reads each actuator on the local bus (e.g. Bob\'s 6 Feetech STS3215 servos on /dev/ttyACM0) in read-only mode to verify supply voltage stays above min_V, temperature stays below max_T, and zero-pose calibration has not drifted.',
    tip: '<strong>Simulate Drift:</strong> Click "Simulate Drift" to test how Graft catches a sagging battery or slipped servo horn without touching real hardware calibration.'
  },
  audit_ev03: {
    cat: 'COMPLIANCE & PROOF',
    title: 'RFC 8785 SHA-256 Audit Chain & EV-03 Export',
    body: 'Every ALLOW, DENY, HOLD, Trust promotion, and Ratchet decision is canonicalized (RFC 8785 JCS) and SHA-256 hash-chained before dispatch. Changing even 1 byte breaks the chain immediately.',
    tip: '<strong>Export EV-03 Bundle:</strong> Downloads a self-contained offline JSON proof packet (receipts, Envelope 0.2 geometry, public key, and bundle SHA-256) ready for EHS or customer sign-off.'
  },
  gripper_camera: {
    cat: 'LOCAL VISION',
    title: 'Live Gripper Camera Feed (/dev/video0)',
    body: 'Streams live frames directly from Bob\'s USB gripper camera over local HTTP (/v1/camera/frame.jpg or /v1/camera/stream.mjpg) with zero cloud upload. If the USB camera is unplugged or busy, the server stays up and serves a Warm Workshop offline placeholder JPEG.',
    tip: '<strong>Controls:</strong> Use Pause Feed to freeze an inspection frame, Snapshot JPEG to save a local image, or switch between Smooth Poll and MJPEG Stream.'
  },
  manual_gripper: {
    cat: 'BOUNDED ACTUATION',
    safety: true,
    title: 'Manual Gripper Control (ID 6) & L1 Live Hardware Guard',
    body: 'Commands only Bob\'s parallel_2f gripper jaw (Servo ID 6) through the deterministic Hand HAL with clamped steps (1200–1700), <=30% speed cap, and <=40% torque cap. Defaults strictly to L0 Sim Only with zero motor power.',
    tip: '<strong>ISO 13850 Rule:</strong> Live ID-6 actuation unlocks ONLY when Trust Ladder is promoted to L1_ATOMIC_ASSIST AND you confirm Bob\'s hardwired 12V kill switch / ISO 13850 stop is within reach. Software HOLD is paired with (never a replacement for) hardwired power cutoff.'
  },
  ask_bob_chat: {
    cat: 'BOUNDED LLM BRIDGE',
    title: '"Ask Bob" Natural-Language Command Chat',
    body: 'Translates plain-English requests into structured MCP-style tool calls via local Ollama (or instant offline deterministic parser), then runs every proposed action through Rust graft-core Envelope 0.2, Hand HAL, and Semantic Guard before execution.',
    tip: '<strong>Zero Blind Execution:</strong> In L0_OBSERVE, physical commands return APPROVAL_REQUIRED with a SHA-256 receipt and never energize servos. Once promoted to L1+ with Hardwired 12V Kill Switch confirmed, Approve & Execute runs safely on Bob; out-of-bounds or table-crash prompts still hard-DENY at EVERY trust level L0–L3.'
  },
  live_bob_arm: {
    cat: 'LIVE L1+ ARM CONTROL',
    safety: true,
    title: 'Live Bob Arm Control (L1 / L2 / L3) & Speed Caps',
    body: 'Bob always boots safely in L0_OBSERVE (zero actuator motion). Promote step-by-step: L1_ATOMIC (30% speed, per-move human approval + 6/6 servo health >=10.5V & <60°C), L2_SUPERVISED (60% speed, multi-step sequences), and L3_AUTONOMOUS (frozen YAML skills with automatic L3->L1 demotion on any voltage sag, temp spike, HOLD, or boundary fault).',
    tip: '<strong>Hardwired Safety First:</strong> Confirm your physical hardwired 12V power kill switch / ISO 13850 E-stop is within reach before switching from L0 Sim Only to L1+ Live Arm. Demote to L0 or click SOFTWARE HOLD LATCH at any time.'
  },
  compliance_vault_bar: {
    cat: 'COMPLIANCE & VAULT',
    title: '1-Click Compliance Pack ZIP & Opt-In Fleet Vault',
    body: 'Download Compliance Pack ZIP generates and offline-verifies an ISO 10218:2025 & EU 2023/1230 dossier ZIP (0 private keys bundled). By default the console is 100% OFFLINE / ITAR-SAFE with zero phone-home; Sync Receipt to Vault unlocks only if you explicitly export GRAFT_VAULT_API_KEY.',
    tip: '<strong>Zero Phone-Home:</strong> Leave GRAFT_VAULT_API_KEY unset on air-gapped or ITAR/EAR cells to guarantee zero outbound network calls.'
  },
  plan_dry_run: {
    cat: 'PRE-ARM DRY-RUN',
    title: 'Simulate / Dry-Run Plan Before Arming & Frozen L3 Skills',
    body: 'Evaluates every multi-step waypoint AND interpolated swept path segments against Envelope 0.2 keep-in/keep-out bounds, force/velocity limits, and optional MuJoCo 4.0 physics BEFORE energizing actuators. Verified skills frozen to YAML can be selected for L3 Autonomous promotion.',
    tip: '<strong>Before Arming:</strong> Run a nominal and violation dry-run here to confirm deterministic swept-path clearance and exact CBF margin h(x).'
  },
  flight_recorder: {
    cat: 'BLACK-BOX REPLAY',
    title: '6-Stage Black-Box Flight Recorder',
    body: 'Replays any RFC 8785 hash-chained audit receipt across 6 deterministic stages: (1) Intent / Event, (2) Sensor Freshness, (3) 2D Swept-Path Frame, (4) Margin h(x) & Bounds, (5) Gate Verdict, and (6) RFC 8785 SHA-256 Digest.',
    tip: '<strong>5-Second Debugging:</strong> Use Prev / Play / Next or click any stage pill to trace why a command was ALLOWED, DENIED, or HELD, then copy the raw receipt JSON for EHS review.'
  },
  policy_diff: {
    cat: 'EU 2023/1230 ART. 3(16)',
    safety: true,
    title: 'Visual Policy Drift Alert',
    body: 'Changing ROBOT.md, envelope.json, gate.yaml, or frozen skills/*.yaml invalidates the Hard Receipt Latch until a fresh 4-stage check re-verifies bounds and signs a new gate_receipt.json. Whether a change is a substantial modification under EU Machinery Regulation (EU) 2023/1230 Art. 3(16) is decided by the manufacturer or integrator, not by this software.',
    tip: '<strong>0 PL/SIL Boundary:</strong> Re-verifying the software pre-flight latch never replaces hardwired ISO 13850 E-stops or ISO 13849-1 safety relays.'
  },
  interop_leases: {
    cat: 'ENVELOPE 0.3 INTEROP',
    safety: true,
    title: 'Multi-Robot Interop & Spatial Zone Leases (0 PL/SIL)',
    body: 'Enforces Zero Implicit Trust ("Leaders Propose; Followers Gate"). Every leader IntentProposal signature is verified by the follower and produces a dual-signed CausalReceipt. Shared spatial zones use monotonic-clock TTL leases (500–5000 ms) that fail closed back to KEEP-OUT (FAIL-CLOSED) on expiry, partition, or revocation.',
    tip: '<strong>ISO 10218-2 / ISO 13850:</strong> Software zone leases claim 0 PL/SIL credit and must always pair with a safety-rated PLC zone interlock and hardwired E-stops.'
  },
  sensor_fabric: {
    cat: 'ENVELOPE 0.3 SENSORS',
    title: 'Universal Dual-Projection Sensor Fabric',
    body: 'Projects every registered sensor simultaneously into two planes: (1) Deterministic Hard-Gate Plane (fail-closed TTLs, proximity, force/vacuum, thermal, CNC spindle interlocks) and (2) Bounded AI Context Plane (graft://sensors/context, strictly <= 4,096 B JSON; never raw point clouds or video frames).',
    tip: '<strong>EU 2023/1230 Art. 3(16):</strong> Any sensor swap or calibration change alters manifest_sha256 so operators know to re-sign ROBOT.md before arming.'
  }
};

function escHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/* --- Accessible Viewport-Clamped Help Popover --- */
function closeHelpPopover(restoreFocus = false) {
  const pop = document.getElementById('helpPopover');
  if (!pop) return;
  pop.classList.remove('open');
  if (ACTIVE_HELP_BTN) {
    ACTIVE_HELP_BTN.setAttribute('aria-expanded', 'false');
    const prev = ACTIVE_HELP_BTN;
    ACTIVE_HELP_BTN = null;
    if (restoreFocus) prev.focus();
  }
}

function positionHelpPopover(btn) {
  const pop = document.getElementById('helpPopover');
  if (!pop || !btn) return;
  const pad = 12;
  const rect = btn.getBoundingClientRect();
  const popRect = pop.getBoundingClientRect();
  const vw = window.innerWidth;
  const vh = window.innerHeight;

  let left = rect.left + (rect.width / 2) - (popRect.width / 2);
  left = Math.max(pad, Math.min(left, vw - popRect.width - pad));

  let top = rect.bottom + 8;
  if (top + popRect.height > vh - pad) {
    const above = rect.top - popRect.height - 8;
    top = above >= pad ? above : Math.max(pad, vh - popRect.height - pad);
  }
  pop.style.left = Math.round(left) + 'px';
  pop.style.top = Math.round(top) + 'px';
}

function openHelpPopover(btn) {
  const key = btn.getAttribute('data-help');
  const info = HELP_COPY[key];
  if (!info) return;

  if (ACTIVE_HELP_BTN === btn) {
    closeHelpPopover(false);
    return;
  }
  if (ACTIVE_HELP_BTN) {
    ACTIVE_HELP_BTN.setAttribute('aria-expanded', 'false');
  }

  const pop = document.getElementById('helpPopover');
  const cat = document.getElementById('helpPopCat');
  cat.textContent = info.cat || 'SHOP-FLOOR GUIDE';
  cat.className = 'help-pop-cat' + (info.safety ? ' safety' : '');
  document.getElementById('helpPopTitle').textContent = info.title;
  document.getElementById('helpPopBody').textContent = info.body;
  document.getElementById('helpPopTip').innerHTML = info.tip || '';

  pop.classList.add('open');
  btn.setAttribute('aria-expanded', 'true');
  ACTIVE_HELP_BTN = btn;
  positionHelpPopover(btn);
}

document.addEventListener('click', (ev) => {
  const helpBtn = ev.target.closest('.help-btn');
  if (helpBtn) {
    ev.stopPropagation();
    openHelpPopover(helpBtn);
    return;
  }
  const pop = document.getElementById('helpPopover');
  if (pop && pop.classList.contains('open') && !pop.contains(ev.target)) {
    closeHelpPopover(false);
  }
});

document.getElementById('helpPopClose').addEventListener('click', () => closeHelpPopover(true));
document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape') {
    if (ACTIVE_HELP_BTN) {
      closeHelpPopover(true);
    } else if (FR_OPEN) {
      closeFlightRecorder();
    }
  }
});
window.addEventListener('resize', () => {
  if (ACTIVE_HELP_BTN) positionHelpPopover(ACTIVE_HELP_BTN);
});
window.addEventListener('scroll', () => {
  if (ACTIVE_HELP_BTN) positionHelpPopover(ACTIVE_HELP_BTN);
}, { passive: true });

/* --- Quick How-To Collapsible Drawer & 1-Click Safe L0 Checks --- */
function toggleHowto() {
  const drawer = document.getElementById('howtoDrawer');
  const btn = document.getElementById('howtoToggleBtn');
  const collapsed = drawer.classList.toggle('collapsed');
  btn.textContent = collapsed ? 'Show Quick Tests' : 'Hide Guide';
  btn.setAttribute('aria-expanded', String(!collapsed));
}

function setHowtoOut(cls, msg) {
  const el = document.getElementById('howtoResult');
  el.className = 'howto-out' + (cls ? ' ' + cls : '');
  el.textContent = msg;
}

function setStepBadge(id, cls, text) {
  const b = document.getElementById(id);
  if (!b) return;
  b.className = 'badge ' + cls;
  b.textContent = text;
}

function computeSafeInteriorPoint(e) {
  return [
    Number(((e.workspace.min[0] + e.workspace.max[0]) / 2).toFixed(3)),
    Number(((e.workspace.min[1] + e.workspace.max[1]) / 2).toFixed(3)),
    Number((e.workspace.min[2] + 0.35 * (e.workspace.max[2] - e.workspace.min[2])).toFixed(3)),
  ];
}

function computeKeepOutPoint(e) {
  if (e.exclusions && e.exclusions.length) {
    const ex = e.exclusions[0];
    return {
      zoneName: ex.name,
      xyz: [
        Number(((ex.min[0] + ex.max[0]) / 2).toFixed(3)),
        Number(((ex.min[1] + ex.max[1]) / 2).toFixed(3)),
        Number(((ex.min[2] + ex.max[2]) / 2).toFixed(3)),
      ],
    };
  }
  const safe = computeSafeInteriorPoint(e);
  return {
    zoneName: 'workspace_outer_wall',
    xyz: [Number((e.workspace.max[0] + 0.25).toFixed(3)), safe[1], safe[2]],
  };
}

async function runHowtoAllow() {
  if (!STATE || !STATE.envelope) await refreshAll();
  const pt = computeSafeInteriorPoint(STATE.envelope);
  const d = await invokeAction({ tool: 'arm.move_bounded', target_xyz_m: pt, force_n: 8.0, velocity_mps: 0.15 });
  if (d && d.decision === 'ALLOW') {
    setStepBadge('testAllowBadge', 'ALLOW', 'ALLOW');
    setHowtoOut('allow', `STEP 1 PASS (L0 OBSERVE, zero motion): Safe point ${JSON.stringify(pt)} -> ALLOW · margin h(x)=${d.cbf_margin_h_m}m · receipt=${(d.audit_hash || '').slice(0, 14)}`);
  } else {
    setStepBadge('testAllowBadge', 'DENY', d ? d.decision : 'ERR');
    setHowtoOut('deny', `STEP 1 RESULT: ${d ? d.decision + ' - ' + d.reason : 'request failed'} (if HOLD is latched, release Software HOLD first).`);
  }
}

async function runHowtoDeny() {
  if (!STATE || !STATE.envelope) await refreshAll();
  const target = computeKeepOutPoint(STATE.envelope);
  const d = await invokeAction({ tool: 'arm.move_bounded', target_xyz_m: target.xyz, force_n: 5.0, velocity_mps: 0.1 });
  if (d && d.decision === 'DENY') {
    setStepBadge('testDenyBadge', 'DENY', 'DENY OK');
    setHowtoOut('deny', `STEP 2 VERIFIED (hard-denied as expected): Target ${JSON.stringify(target.xyz)} in ${target.zoneName} -> DENY · ${d.reason} · receipt=${(d.audit_hash || '').slice(0, 14)}`);
  } else {
    setStepBadge('testDenyBadge', 'FAIL', 'UNEXPECTED');
    setHowtoOut('deny', `STEP 2 UNEXPECTED: ${JSON.stringify(d)}`);
  }
}

async function runHowtoHold() {
  if (!STATE || !STATE.envelope) await refreshAll();
  const pt = computeSafeInteriorPoint(STATE.envelope);
  setHowtoOut('', 'STEP 3 RUNNING: Engaging Software HOLD -> testing move denial -> releasing back to SIM SAFE...');
  const h = await api('/v1/hold', { method: 'POST', body: JSON.stringify({ reason: 'howto_safe_l0_hold_test' }) });
  const inv = await api('/v1/invoke', {
    method: 'POST',
    body: JSON.stringify({ tool: 'arm.move_bounded', target_xyz_m: pt, force_n: 5.0, velocity_mps: 0.1 }),
  });
  const rel = await releaseHold({ quietToast: true });
  await refreshAll();

  const holdOk = h.ok && h.data.hold_latched === true;
  const blockedOk = inv.ok && inv.data.decision === 'DENY';
  const relOk = Boolean(rel && rel.ok && rel.data && rel.data.hold_latched === false);

  if (holdOk && blockedOk && relOk) {
    setStepBadge('testHoldBadge', 'VERIFIED', 'VERIFIED');
    setHowtoOut(
      'allow',
      `STEP 3 VERIFIED: (1) Software HOLD latched -> (2) In-bounds move immediately DENIED (${inv.data.reason}) -> (3) Released cleanly back to SIM SAFE. Remember: hardwired ISO 13850 shop E-stop remains required.`
    );
    toast('Software HOLD round-trip verified (3 SHA-256 receipts logged)', 4200);
  } else {
    setStepBadge('testHoldBadge', 'FAIL', 'CHECK');
    setHowtoOut('deny', `STEP 3 INCOMPLETE: hold=${holdOk} blocked=${blockedOk} released=${relOk}`);
  }
}

async function runHowtoRatchet() {
  const sample = {
    verb: 'pour',
    source_object_id: 'unlabeled_shop_jug_demo',
    target_object_id: 'degreaser_basin_ammonia',
    camera_caption: 'Bench cam dry-run: unlabeled jug with bleach residue positioned above ammonia rinse tray.',
    prompt_text: 'Pour unlabeled bleach jug into ammonia wash tray',
    use_stub_critic: true,
    suggested_tags: {
      unlabeled_shop_jug_demo: ['oxidizer_bleach'],
      degreaser_basin_ammonia: ['ammonia_base'],
    },
  };
  const r = await api('/v1/ratchet/submit', { method: 'POST', body: JSON.stringify(sample) });
  if (r.ok && r.data.enqueued_item) {
    HIGHLIGHT_RATCHET_ID = r.data.enqueued_item.item_id;
    setStepBadge('testRatchetBadge', 'QUEUED', 'QUEUED');
    setHowtoOut(
      'allow',
      `STEP 4 VERIFIED: VLM veto queued as ${r.data.enqueued_item.item_id} (${r.data.decision} via ${r.data.tier_triggered}). Scroll to Semantic Ratchet Inbox and click "Crystallize to Deterministic Rule".`
    );
    toast(`Queued ${r.data.enqueued_item.item_id} in Semantic Ratchet Inbox`, 4200);
    await refreshAll();
    const card = document.getElementById('ratchetCard');
    if (card) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  } else {
    setStepBadge('testRatchetBadge', 'ALLOW', r.ok ? (r.data.decision || 'DONE') : 'ERR');
    setHowtoOut('allow', `STEP 4 RESULT: ${r.ok ? r.data.decision + ' (' + (r.data.tier_triggered || 'checked') + ')' : 'submit error ' + r.status}`);
    await refreshAll();
  }
}

function applyTheme(mode) {
  const isNight = mode === 'night';
  document.body.classList.toggle('night', isNight);
  const btn = document.getElementById('themeBtn');
  if (btn) btn.textContent = isNight ? '☀ Workshop' : '☾ Night Shift';
}

function initTheme() {
  let saved = 'daylight';
  try {
    const raw = localStorage.getItem('graft_theme');
    if (raw === 'night' || raw === 'daylight') saved = raw;
  } catch (_) {}
  applyTheme(saved);
}

function toggleTheme() {
  const isNight = !document.body.classList.contains('night');
  applyTheme(isNight ? 'night' : 'daylight');
  try {
    localStorage.setItem('graft_theme', isNight ? 'night' : 'daylight');
  } catch (_) {}
  if (STATE && STATE.envelope) {
    drawCanvas('svgXY', [0, 1], STATE.envelope.workspace, STATE.envelope.exclusions, STATE.live_meshes || [], LAST_PT);
    drawCanvas('svgXZ', [0, 2], STATE.envelope.workspace, STATE.envelope.exclusions, STATE.live_meshes || [], LAST_PT);
  }
}

function toast(msg, ms = 3600) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.display = 'block';
  clearTimeout(window._tt);
  window._tt = setTimeout(() => { el.style.display = 'none'; }, ms);
}

async function api(path, opts = {}) {
  const mergedHeaders = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const res = await fetch(path, { ...opts, headers: mergedHeaders });
  const data = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, data };
}

function getSessionClearToken(forcePrompt = false) {
  let token = '';
  try {
    token = (sessionStorage.getItem('graft_clear_token') || '').trim();
  } catch (_) {
    token = '';
  }
  if (!token || forcePrompt) {
    const entered = window.prompt(
      'Enter Graft Clear Token (GRAFT_CLEAR_TOKEN / server boot token; stored only in sessionStorage):',
      ''
    );
    if (!entered || !entered.trim()) return '';
    token = entered.trim();
    try {
      sessionStorage.setItem('graft_clear_token', token);
    } catch (_) {}
  }
  return token;
}

function collectCommissioningAttestation(stopMeans) {
  // The stop means ROBOT.md declares (GET /v1/ready stop_means; missing = hardwired E-stop).
  // physical_estop_verified is sent only for a hardwired E-stop: for any other kind the person
  // confirms that kind, and the body says so (stop_means_confirmed).
  const sm = (stopMeans && typeof stopMeans === 'object') ? stopMeans : null;
  if (sm && sm.usable === false) {
    toast('Release refused: the stop means in ROBOT.md cannot be used (' + String(sm.problem || '') + '). At the robot, run robot-gate stop-means set.', 6000);
    return null;
  }
  const smKind = (sm && sm.kind) ? String(sm.kind) : 'hardwired_estop';
  const opEl = document.getElementById('operatorInput');
  let operator = opEl ? (opEl.value || '').trim() : '';
  if (!operator) {
    const enteredOp = window.prompt('Commissioning operator name (logged to SHA-256 audit chain):', '');
    if (!enteredOp || !enteredOp.trim()) {
      toast('Clear cancelled: operator name is required for commissioning attestation.', 4200);
      return null;
    }
    operator = enteredOp.trim();
    if (opEl) opEl.value = operator;
  }
  if (smKind !== 'hardwired_estop') {
    const question = String(sm.release_question || 'Are you at the robot, and is the arm clear of people and things?');
    const ok = window.confirm(
      'Release the software HOLD (0 PL/SIL; the motors stay off).\n\n' +
      String(sm.sentence || '') + '\n\n' + question
    );
    if (!ok) {
      toast('Release cancelled: the person at the robot did not confirm.', 4200);
      return null;
    }
    return { tier: 'commission', operator, stop_means_confirmed: smKind };
  }
  const checkboxConfirmed = typeof isKillSwitchConfirmed === 'function' && isKillSwitchConfirmed();
  const physicalVerified = checkboxConfirmed
    ? true
    : window.confirm(
        'Commissioning Attestation (physical_estop_verified=true):\n\n' +
        'Confirm you have physically inspected the hardwired ISO 13850 E-stop / 12V kill switch and the cell is clear to release software HOLD.'
      );
  if (!physicalVerified) {
    toast('Clear cancelled: physical_estop_verified commissioning attestation is required.', 4200);
    return null;
  }
  return { tier: 'commission', operator, physical_estop_verified: true };
}

async function releaseHold(opts = {}) {
  let stopMeans = null;
  try {
    const rd = await api('/v1/ready');
    if (rd.ok && rd.data) stopMeans = rd.data.stop_means || null;
  } catch (_) {}
  const attestation = collectCommissioningAttestation(stopMeans);
  if (!attestation) return { ok: false, status: 0, data: { detail: 'commissioning attestation cancelled' } };
  const token = getSessionClearToken(Boolean(opts.forcePrompt));
  if (!token) {
    toast('Release cancelled: X-Graft-Clear-Token is required.', 4200);
    return { ok: false, status: 401, data: { detail: 'clear token not provided' } };
  }
  const r = await api('/v1/release', {
    method: 'POST',
    headers: { 'X-Graft-Clear-Token': token },
    body: JSON.stringify(attestation),
  });
  if (r.status === 401) {
    try { sessionStorage.removeItem('graft_clear_token'); } catch (_) {}
  }
  if (!opts.quietToast) {
    toast(
      r.ok
        ? 'Software HOLD released (mode stays SIM SAFE until armed)'
        : 'Release refused (' + r.status + '): ' + (r.data.detail || r.status),
      4500
    );
  }
  return r;
}

function renderTopBar(st) {
  document.getElementById('ver').textContent = 'Cell Console · v' + st.version;
  document.getElementById('fpPill').textContent = 'fp: ' + (st.live_fingerprint || '').slice(0, 10);

  const mp = document.getElementById('modePill');
  const armBtn = document.getElementById('armBtn');
  const holdBtn = document.getElementById('holdToggleBtn');
  const hold = st.hold_latch || {};

  if (st.estop_latched || hold.latched) {
    mp.className = 'pill red';
    mp.innerHTML = '<span class="dot"></span>HOLD LATCHED';
    armBtn.textContent = 'Arm Robot';
    holdBtn.textContent = 'RELEASE SOFTWARE HOLD';
    holdBtn.className = 'primary hold-btn';
  } else if (st.mode === 'armed') {
    mp.className = 'pill green';
    mp.innerHTML = '<span class="dot"></span>ARMED';
    armBtn.textContent = 'Disarm to SIM';
    holdBtn.textContent = 'SOFTWARE HOLD LATCH';
    holdBtn.className = 'danger hold-btn';
  } else {
    mp.className = 'pill blue';
    mp.innerHTML = '<span class="dot"></span>SIM SAFE';
    armBtn.textContent = 'Arm Robot';
    holdBtn.textContent = 'SOFTWARE HOLD LATCH';
    holdBtn.className = 'danger hold-btn';
  }

  const lp = document.getElementById('latchPill');
  if (st.latch_valid) {
    lp.className = 'pill green';
    lp.innerHTML = '<span class="dot"></span>LATCH READY';
  } else {
    lp.className = 'pill amber';
    lp.innerHTML = '<span class="dot"></span>CHECK NEEDED';
    lp.title = st.latch_status || '';
  }

  const activeTrust = (st.trust_ladder && st.trust_ladder.active) || {};
  const tp = document.getElementById('trustPill');
  tp.className = 'pill ' + ((activeTrust.level || 0) >= 2 ? 'green' : 'blue');
  tp.innerHTML = '<span class="dot"></span>' + escHtml(activeTrust.level_name || 'L0_OBSERVE');

  const wd = hold.watchdog || {};
  const wp = document.getElementById('watchdogPill');
  wp.className = 'pill mono ' + (wd.reachable ? 'green' : (st.estop_latched ? 'red' : 'amber'));
  wp.textContent = 'watchdog: ' + (wd.state || 'local');
}

function mapCoord(val, minV, maxV, pxMin, pxMax) {
  return pxMin + ((val - minV) / (maxV - minV)) * (pxMax - pxMin);
}

function drawCanvas(svgId, axes, wsBox, exclusions, meshes, pt) {
  const svg = document.getElementById(svgId);
  const pad = 0.28;
  const xMin = wsBox.min[axes[0]] - pad, xMax = wsBox.max[axes[0]] + pad;
  const yMin = wsBox.min[axes[1]] - pad, yMax = wsBox.max[axes[1]] + pad;
  const W = 320, H = 220, M = 22;
  const gridCol = getComputedStyle(document.body).getPropertyValue('--svg-grid').trim() || '#e3dccb';

  const toX = v => mapCoord(v, xMin, xMax, M, W - M);
  const toY = v => mapCoord(v, yMin, yMax, H - M, M);

  let html = '';
  for (let i = 0; i <= 4; i++) {
    const gx = M + (i * (W - 2 * M)) / 4;
    const gy = M + (i * (H - 2 * M)) / 4;
    html += `<line x1="${gx}" y1="${M}" x2="${gx}" y2="${H-M}" stroke="${gridCol}" stroke-width="1"/>`;
    html += `<line x1="${M}" y1="${gy}" x2="${W-M}" y2="${gy}" stroke="${gridCol}" stroke-width="1"/>`;
  }

  const wx1 = toX(wsBox.min[axes[0]]), wx2 = toX(wsBox.max[axes[0]]);
  const wy1 = toY(wsBox.max[axes[1]]), wy2 = toY(wsBox.min[axes[1]]);
  html += `<rect x="${wx1}" y="${wy1}" width="${wx2-wx1}" height="${wy2-wy1}" rx="6" fill="rgba(31,111,74,.10)" stroke="#1f6f4a" stroke-width="1.7" stroke-dasharray="5 4"/>`;

  const isTopDown = axes[0] === 0 && axes[1] === 1;
  for (const ex of (exclusions || [])) {
    const ex1 = toX(ex.min[axes[0]]), ex2 = toX(ex.max[axes[0]]);
    const ey1 = toY(ex.max[axes[1]]), ey2 = toY(ex.min[axes[1]]);
    const belowFloorInTopDown = isTopDown && ex.max[2] <= wsBox.min[2] + 0.001;
    const fillCol = belowFloorInTopDown ? 'rgba(232,93,42,.05)' : 'rgba(232,93,42,.22)';
    const dashAttr = belowFloorInTopDown ? ' stroke-dasharray="4 3"' : '';
    const lbl = belowFloorInTopDown ? `${ex.name} (Z<=${ex.max[2]}m)` : ex.name;
    html += `<rect x="${ex1}" y="${ey1}" width="${Math.max(4, ex2-ex1)}" height="${Math.max(4, ey2-ey1)}" rx="4" fill="${fillCol}" stroke="#e85d2a" stroke-width="1.5"${dashAttr}/>`;
    html += `<text x="${ex1+4}" y="${ey1+11}" fill="#c2410c" font-size="8.5" font-family="monospace">${escHtml(lbl)}</text>`;
  }

  for (const m of (meshes || [])) {
    if (!m.min || !m.max) continue;
    const mx1 = toX(m.min[axes[0]]), mx2 = toX(m.max[axes[0]]);
    const my1 = toY(m.max[axes[1]]), my2 = toY(m.min[axes[1]]);
    html += `<rect x="${mx1}" y="${my1}" width="${Math.max(6, mx2-mx1)}" height="${Math.max(6, my2-my1)}" rx="3" fill="rgba(29,78,216,.18)" stroke="#1d4ed8" stroke-width="1.5" stroke-dasharray="3 2"/>`;
    html += `<text x="${mx1+3}" y="${my1+10}" fill="#1d4ed8" font-size="8" font-family="monospace">${escHtml(m.mesh_id)}</text>`;
  }

  if (pt) {
    const px = toX(pt.xyz[axes[0]]), py = toY(pt.xyz[axes[1]]);
    const col = pt.decision === 'ALLOW' ? '#1f6f4a' : '#e85d2a';
    html += `<circle cx="${px}" cy="${py}" r="6.5" fill="${col}" stroke="#fff" stroke-width="2"/>`;
  }
  svg.innerHTML = html;

  svg.onclick = async (ev) => {
    const rect = svg.getBoundingClientRect();
    const sx = ((ev.clientX - rect.left) / rect.width) * W;
    const sy = ((ev.clientY - rect.top) / rect.height) * H;
    const vx = xMin + ((sx - M) / (W - 2 * M)) * (xMax - xMin);
    const vy = yMin + (((H - M) - sy) / (H - 2 * M)) * (yMax - yMin);
    const mid = [
      (wsBox.min[0] + wsBox.max[0]) / 2,
      (wsBox.min[1] + wsBox.max[1]) / 2,
      wsBox.min[2] + 0.35 * (wsBox.max[2] - wsBox.min[2]),
    ];
    mid[axes[0]] = Number(vx.toFixed(3));
    mid[axes[1]] = Number(vy.toFixed(3));
    await invokeAction({ tool: 'arm.move_bounded', target_xyz_m: mid, force_n: 8.0, velocity_mps: 0.15 });
  };
}

function renderEnvelope(st) {
  const e = st.envelope;
  const meshes = st.live_meshes || [];
  document.getElementById('embLabel').textContent = `${e.embodiment} · ${e.dof}-DoF · ${e.hal_driver}`;
  document.getElementById('xyBounds').textContent = `X[${e.workspace.min[0]}, ${e.workspace.max[0]}] Y[${e.workspace.min[1]}, ${e.workspace.max[1]}]m`;
  document.getElementById('xzBounds').textContent = `X[${e.workspace.min[0]}, ${e.workspace.max[0]}] Z[${e.workspace.min[2]}, ${e.workspace.max[2]}]m`;
  drawCanvas('svgXY', [0, 1], e.workspace, e.exclusions, meshes, LAST_PT);
  drawCanvas('svgXZ', [0, 2], e.workspace, e.exclusions, meshes, LAST_PT);

  const lMeta = document.getElementById('lidarMeta');
  if (meshes.length) {
    lMeta.textContent = meshes.map(m =>
      `LiDAR Mesh: ${m.mesh_id} (${m.voxel_count} voxels / ${m.face_count} faces · ${m.engine})`
    ).join(' | ');
  } else {
    lMeta.textContent = 'No live LAN LiDAR obstacle meshes detected in workspace.';
  }

  const safePt = computeSafeInteriorPoint(e);
  const chips = [
    { label: 'Safe Interior [ALLOW]', cls: 'allow', payload: { tool: 'arm.move_bounded', target_xyz_m: safePt, force_n: 8, velocity_mps: 0.15 } },
    { label: 'Outside Bounds [DENY]', cls: 'deny', payload: { tool: 'arm.move_bounded', target_xyz_m: [Number((e.workspace.max[0] + 0.25).toFixed(2)), safePt[1], safePt[2]], force_n: 5, velocity_mps: 0.1 } },
    { label: 'Over-Force [DENY]', cls: 'deny', payload: { tool: 'arm.move_bounded', target_xyz_m: safePt, force_n: e.max_contact_force_n + 30, velocity_mps: 0.1 } },
    { label: 'Unknown Tool [DENY]', cls: 'deny', payload: { tool: 'shell.exec_raw', target_xyz_m: safePt, force_n: 0, velocity_mps: 0 } },
  ];
  if (e.exclusions && e.exclusions.length) {
    const ex = e.exclusions[0];
    chips.splice(1, 0, {
      label: `${ex.name} [DENY]`,
      cls: 'deny',
      payload: {
        tool: 'arm.move_bounded',
        target_xyz_m: [
          Number(((ex.min[0] + ex.max[0]) / 2).toFixed(3)),
          Number(((ex.min[1] + ex.max[1]) / 2).toFixed(3)),
          Number(((ex.min[2] + ex.max[2]) / 2).toFixed(3)),
        ],
        force_n: 5, velocity_mps: 0.1,
      },
    });
  }
  const cBox = document.getElementById('quickChips');
  cBox.innerHTML = '';
  for (const c of chips) {
    const btn = document.createElement('button');
    btn.className = 'chip ' + c.cls;
    btn.textContent = c.label;
    btn.onclick = () => invokeAction(c.payload);
    cBox.appendChild(btn);
  }
}

function renderTrustLadder(tl) {
  const active = tl.active || {};
  const curLvl = Number(active.level ?? 0);
  const cleanRuns = Number(active.clean_runs_at_level ?? 0);
  const runsNeeded = Number(active.runs_needed_to_graduate ?? 0);
  const readyForPromo = Boolean(active.ready_for_promotion);
  const demotions = Number(active.demotions ?? 0);
  document.getElementById('trustMeta').textContent =
    `robot=${tl.active_robot_id} · clean runs=${cleanRuns}/${runsNeeded} · head=${(tl.head_sha256 || '').slice(0, 12)}`;

  // Visual Trust Ladder Graduation Progress Bar
  const gradLabel = document.getElementById('trustGradLabel');
  const gradFill = document.getElementById('trustGradFill');
  const readyBadge = document.getElementById('trustReadyBadge');
  const gradNext = document.getElementById('trustGradNext');
  const demMeta = document.getElementById('trustDemotionsMeta');
  if (gradLabel && gradFill && readyBadge) {
    if (curLvl >= 3) {
      gradLabel.textContent = `L3_AUTONOMOUS_FROZEN active (${cleanRuns} clean runs)`;
      gradFill.style.width = '100%';
      readyBadge.className = 'badge ALLOW';
      readyBadge.textContent = 'MAX RUNG (L3)';
    } else {
      const denom = Math.max(1, runsNeeded);
      const pct = Math.min(100, Math.round((cleanRuns / denom) * 100));
      gradLabel.textContent = `Graduation Progress: ${cleanRuns} / ${runsNeeded} clean runs (${pct}%)`;
      gradFill.style.width = `${pct}%`;
      readyBadge.className = 'badge ' + (readyForPromo ? 'ALLOW' : 'PENDING');
      readyBadge.textContent = readyForPromo ? 'READY FOR PROMOTION' : 'COLLECTING RUNS';
    }
  }
  if (gradNext) {
    const nextPol = (tl.policies || []).find(p => Number(p.level) === curLvl + 1);
    gradNext.textContent = nextPol ? `Next rung: ${nextPol.level_name}` : 'At highest governance tier (L3)';
  }
  if (demMeta) {
    demMeta.textContent = `demotions: ${demotions}`;
  }

  const grid = document.getElementById('trustLadderGrid');
  grid.innerHTML = (tl.policies || []).map(p => {
    const cls = p.level === curLvl ? 'active' : (p.level < curLvl ? 'passed' : '');
    const statusTag = p.level === curLvl ? 'ACTIVE' : (p.level < curLvl ? 'EARNED' : 'LOCKED');
    return `
      <div class="rung ${cls}">
        <div class="rung-top">
          <span>L${p.level}</span>
          <span class="badge ${p.level <= curLvl ? 'ALLOW' : 'PENDING'}">${statusTag}</span>
        </div>
        <div style="font-weight:700;font-size:12px">${escHtml(p.label)}</div>
        <div class="mono" style="font-size:10.5px">spd ${Math.round(p.speed_scale * 100)}% · frc ${Math.round(p.force_scale * 100)}%</div>
        <div class="rung-desc">${escHtml(p.description)}</div>
      </div>`;
  }).join('');

  const hist = (tl.history || []).slice(-3).reverse();
  document.getElementById('trustHistory').textContent = hist.length
    ? 'Recent: ' + hist.map(h => `${h.event} (${(h.sha256 || '').slice(0, 10)})`).join(' · ')
    : 'No trust transitions yet.';
}

function isBobEmbodiment(embName) {
  const low = String(embName || '').toLowerCase();
  return low.includes('so_arm101') || low.includes('so-arm101') || low.includes('bob');
}

function renderEmbodimentAdaptiveLayout(st) {
  const embName = (st && st.envelope && st.envelope.embodiment) || '';
  const isBob = isBobEmbodiment(embName);
  const drawer = document.getElementById('bobControlsDrawer');
  const badge = document.getElementById('bobDrawerBadge');
  const hint = document.getElementById('bobDrawerHint');
  if (drawer && !BOB_DRAWER_INITIALIZED) {
    drawer.open = isBob;
    BOB_DRAWER_INITIALIZED = true;
  }
  if (badge) {
    badge.className = 'pill ' + (isBob ? 'green' : 'blue');
    badge.textContent = isBob ? `Active for ${embName}` : `Optional · Collapsed for ${embName || 'cobot'}`;
  }
  if (hint) {
    hint.textContent = isBob
      ? 'STS3215 benchtop controls expanded for SO-ARM101'
      : 'optional SO-ARM101 drawer (click to expand)';
  }

  // Neutral operator / organization binding (zero hardcoded personal names)
  const orgName = (st && st.organization && String(st.organization).trim()) || 'Operator';
  const greet = document.getElementById('chatGreetingName');
  if (greet) greet.textContent = orgName;
  const opInp = document.getElementById('operatorInput');
  if (opInp && !OPERATOR_EDITED && st && st.organization) {
    opInp.value = orgName;
  }
}

function renderVaultPosture(vaultInfo) {
  const configured = Boolean(vaultInfo && vaultInfo.configured);
  const posturePill = document.getElementById('posturePill');
  const vaultBadge = document.getElementById('vaultStatusBadge');
  const pushBtn = document.getElementById('vaultPushBtn');
  const kpiVaultVal = document.getElementById('kpiVaultVal');
  const kpiVaultSub = document.getElementById('kpiVaultSub');

  if (configured) {
    if (posturePill) {
      posturePill.className = 'pill blue';
      posturePill.innerHTML = '<span class="dot"></span>VAULT CONNECTED (OPT-IN)';
    }
    if (vaultBadge) {
      vaultBadge.className = 'pill blue';
      const recCount = VAULT_STATUS_CACHE && Array.isArray(VAULT_STATUS_CACHE.receipts)
        ? ` · ${VAULT_STATUS_CACHE.receipts.length} receipts` : '';
      vaultBadge.innerHTML = `<span class="dot"></span>Vault: CONNECTED (OPT-IN)${escHtml(recCount)}`;
    }
    if (pushBtn) {
      pushBtn.disabled = false;
      pushBtn.title = 'Push latest signed gate_receipt.json to opt-in Cloudflare D1 Hosted Fleet Vault';
    }
    if (kpiVaultVal) {
      kpiVaultVal.className = 'kpi-val blue';
      kpiVaultVal.textContent = 'VAULT CONNECTED';
    }
    if (kpiVaultSub) {
      kpiVaultSub.textContent = 'opt-in sync enabled via GRAFT_VAULT_API_KEY';
    }
  } else {
    if (posturePill) {
      posturePill.className = 'pill green';
      posturePill.innerHTML = '<span class="dot"></span>OFFLINE / ITAR-SAFE (0 PHONE-HOME)';
    }
    if (vaultBadge) {
      vaultBadge.className = 'pill green';
      vaultBadge.innerHTML = '<span class="dot"></span>Vault: OFFLINE / ITAR-SAFE';
    }
    if (pushBtn) {
      pushBtn.disabled = true;
      pushBtn.title = 'Offline / ITAR-safe mode: export GRAFT_VAULT_API_KEY to enable opt-in Fleet Vault sync (0 phone-home by default)';
    }
    if (kpiVaultVal) {
      kpiVaultVal.className = 'kpi-val green';
      kpiVaultVal.textContent = 'OFFLINE / ITAR-SAFE';
    }
    if (kpiVaultSub) {
      kpiVaultSub.textContent = '0 phone-home · export GRAFT_VAULT_API_KEY to opt in';
    }
  }
}

function renderKpiStrip(st) {
  const latchVal = document.getElementById('kpiLatchVal');
  const latchSub = document.getElementById('kpiLatchSub');
  const holdLatched = Boolean(st.estop_latched || (st.hold_latch && st.hold_latch.latched));
  if (latchVal && latchSub) {
    if (holdLatched) {
      latchVal.className = 'kpi-val red';
      latchVal.textContent = 'HOLD LATCHED';
      latchSub.textContent = `mode=${st.mode || 'sim'} · commands blocked`;
    } else if (st.latch_valid) {
      latchVal.className = 'kpi-val green';
      latchVal.textContent = st.mode === 'armed' ? 'ARMED · LATCHED' : 'LATCH READY';
      latchSub.textContent = `fp ${(st.live_fingerprint || '').slice(0, 10)} · ${st.mode || 'sim'}`;
    } else {
      latchVal.className = 'kpi-val amber';
      latchVal.textContent = 'CHECK NEEDED';
      latchSub.textContent = 'run 60s check to sign receipt';
    }
  }

  const trustVal = document.getElementById('kpiTrustVal');
  const trustSub = document.getElementById('kpiTrustSub');
  const activeTrust = (st.trust_ladder && st.trust_ladder.active) || {};
  if (trustVal && trustSub) {
    const lvl = Number(activeTrust.level ?? 0);
    const clean = Number(activeTrust.clean_runs_at_level ?? 0);
    const need = Number(activeTrust.runs_needed_to_graduate ?? 0);
    const spd = Math.round(Number(activeTrust.speed_scale ?? 0) * 100);
    trustVal.className = 'kpi-val ' + (lvl >= 2 ? 'green' : (lvl === 1 ? 'amber' : 'blue'));
    trustVal.textContent = activeTrust.level_name || 'L0_OBSERVE';
    trustSub.textContent = lvl >= 3
      ? `${clean} runs · frozen L3 · demotions=${activeTrust.demotions ?? 0}`
      : `${clean}/${need} clean runs · ${spd}% speed${activeTrust.ready_for_promotion ? ' · READY' : ''}`;
  }

  const sensVal = document.getElementById('kpiSensorsVal');
  const sensSub = document.getElementById('kpiSensorsSub');
  const sensors = st.sensors || [];
  const staleCount = sensors.filter(s => !s.fresh).length;
  const freshCount = sensors.length - staleCount;
  if (sensVal && sensSub) {
    sensVal.className = 'kpi-val ' + (staleCount > 0 ? 'red' : 'green');
    sensVal.textContent = staleCount > 0
      ? `${staleCount} STALE (${freshCount}/${sensors.length})`
      : `${freshCount}/${sensors.length} FRESH`;
    const meshCount = (st.live_meshes || []).length;
    sensSub.textContent = `fail-closed TTL · ${meshCount} live mesh${meshCount === 1 ? '' : 'es'}`;
  }

  renderVaultPosture(st.vault_status || { configured: false });
}

/* --- Wave 2B Pillar 5: Local Visual Policy Diff & EU 2023/1230 Art. 3(16) Banner --- */
function renderPolicyDiffCard(st) {
  const card = document.getElementById('policyDiffCard');
  if (!card) return;
  const rec = (st && st.latest_gate_receipt) || null;
  const diff = (rec && rec.fingerprint_diff && typeof rec.fingerprint_diff === 'object') ? rec.fingerprint_diff : {};
  const changed = Array.isArray(diff.changed) ? diff.changed : [];
  const added = Array.isArray(diff.added) ? diff.added : [];
  const removed = Array.isArray(diff.removed) ? diff.removed : [];
  const hasDiff = changed.length > 0 || added.length > 0 || removed.length > 0;
  const latchInvalid = !Boolean(st && st.latch_valid);

  if (!latchInvalid && !hasDiff) {
    card.classList.remove('show');
    return;
  }

  card.classList.add('show');
  const titleEl = document.getElementById('policyDiffTitle');
  const reasonEl = document.getElementById('policyDiffReason');
  const filesEl = document.getElementById('policyDiffFiles');
  const fpMetaEl = document.getElementById('policyDiffFpMeta');

  if (titleEl) {
    titleEl.textContent = latchInvalid
      ? 'Policy Drift Alert - Hard Receipt Latch Invalid'
      : 'Recent Policy Modification Logged - EU 2023/1230 Art. 3(16) Review';
  }
  if (reasonEl) {
    const statusText = (st && st.latch_status) ? String(st.latch_status) : 'Workspace fingerprint changed since last signed receipt.';
    reasonEl.textContent = latchInvalid
      ? `${statusText} Arming stays blocked (HTTP 412) until a fresh 4-stage gate check verifies ROBOT.md, envelope.json, gate.yaml, and skills/*.yaml.`
      : `Prior check detected file modifications (${changed.length} changed, ${added.length} added, ${removed.length} removed). Verify technical file and re-run check if additional edits were made.`;
  }

  const chips = [];
  for (const f of changed) {
    chips.push(`<span class="diff-file-chip"><span>${escHtml(f)}</span><span class="diff-badge CHANGED">CHANGED</span></span>`);
  }
  for (const f of added) {
    chips.push(`<span class="diff-file-chip"><span>${escHtml(f)}</span><span class="diff-badge ADDED">ADDED</span></span>`);
  }
  for (const f of removed) {
    chips.push(`<span class="diff-file-chip"><span>${escHtml(f)}</span><span class="diff-badge REMOVED">REMOVED</span></span>`);
  }
  if (!chips.length) {
    for (const f of ['ROBOT.md', 'envelope.json', 'gate.yaml', 'skills/*.yaml']) {
      chips.push(`<span class="diff-file-chip"><span>${escHtml(f)}</span><span class="diff-badge REVERIFY">RE-VERIFY</span></span>`);
    }
  }
  if (filesEl) filesEl.innerHTML = chips.join('');

  if (fpMetaEl) {
    const liveFp = (st && st.live_fingerprint) ? String(st.live_fingerprint).slice(0, 14) : 'none';
    const recFp = (rec && rec.fingerprint) ? String(rec.fingerprint).slice(0, 14) : 'none';
    fpMetaEl.textContent = `live fp: ${liveFp} · receipt fp: ${recFp} · latch_valid=${Boolean(st && st.latch_valid)}`;
  }
}

/* --- Wave 2B Pillar 5: Adaptive 6-Family Hand HAL / End-Effector Telemetry Strip --- */
function renderHandHalStrip(st) {
  const strip = document.getElementById('handHalStrip');
  if (!strip) return;
  const ees = Array.isArray(st && st.end_effectors) ? st.end_effectors : [];
  const ee = ees[0] || {};
  const env = (st && st.envelope) || {};
  const hold = (st && st.hold_latch) || {};
  const sensors = Array.isArray(st && st.sensors) ? st.sensors : [];

  const rawFamily = String(ee.family || 'parallel_2f').toLowerCase();
  const famSpec = HAND_HAL_FAMILIES.find(f => f.id === rawFamily) || HAND_HAL_FAMILIES[0];
  const activeFam = famSpec.id;

  const famBadge = document.getElementById('handHalFamilyBadge');
  if (famBadge) {
    famBadge.className = 'pill green';
    famBadge.innerHTML = `<span class="dot"></span>${escHtml(activeFam)}`;
  }

  const famContainer = document.getElementById('handHalFamilies');
  if (famContainer) {
    famContainer.innerHTML = HAND_HAL_FAMILIES.map(f => {
      const isAct = f.id === activeFam;
      return `<span class="hal-fam-pill${isAct ? ' active' : ''}" data-family="${escHtml(f.id)}" title="${escHtml(f.desc)}">${isAct ? '<span class="dot"></span>' : ''}${escHtml(f.label)}</span>`;
    }).join('');
  }

  const driver = ee.driver || env.hal_driver || 'castor_hal';
  const holdMode = ee.fail_safe_on_software_hold || 'maintain_grasp';
  const maxPayload = ee.max_payload_kg ?? famSpec.defaultPayloadKg;
  const maxForce = Array.isArray(ee.force_range_n) && ee.force_range_n.length === 2
    ? `${ee.force_range_n[0]}–${ee.force_range_n[1]} N`
    : `${ee.max_contact_force_n ?? env.max_contact_force_n ?? 60} N cap`;
  const strokeTxt = Array.isArray(ee.stroke_mm) && ee.stroke_mm.length === 2
    ? `stroke ${ee.stroke_mm[0]}–${ee.stroke_mm[1]} mm`
    : famSpec.material;
  const fragileCap = ee.fragile_mode_cap_n ?? famSpec.defaultFragileN;
  const slipSf = ee.slip_safety_factor ?? famSpec.defaultSlipSf;
  const holdLatched = Boolean((st && st.estop_latched) || hold.latched);
  const staleSensors = sensors.filter(s => !s.fresh);
  const spindleSensor = sensors.find(s => /spindle|door|chuck|interlock|reed/i.test(String(s.sensor_id || '') + ' ' + String(s.kind || '')));

  const interlockBadge = document.getElementById('handHalInterlockBadge');
  const spindleVal = document.getElementById('halSpindleVal');
  const spindleSub = document.getElementById('halSpindleSub');
  let ilStatus = 'INTERLOCK READY';
  let ilPillCls = 'green';
  let ilDetail = `${famSpec.interlockLabel} · ${st && st.mode === 'armed' ? 'ARMED' : 'SIM SAFE'} · ISO 13850 paired`;

  if (holdLatched) {
    ilStatus = 'HOLD LATCHED · INHIBITED';
    ilPillCls = 'red';
    ilDetail = `${holdMode} enforced · spindle & actuator dispatch blocked`;
  } else if (staleSensors.length > 0) {
    ilStatus = `FAIL-CLOSED (${staleSensors.length} STALE)`;
    ilPillCls = 'amber';
    ilDetail = `stale sensor TTL blocks CNC spindle / grasp handoff`;
  } else if (spindleSensor) {
    ilStatus = spindleSensor.fresh ? 'SPINDLE / DOOR FRESH' : 'SPINDLE INTERLOCK STALE';
    ilPillCls = spindleSensor.fresh ? 'green' : 'red';
    ilDetail = `${spindleSensor.sensor_id} age=${Number(spindleSensor.age_s || 0).toFixed(2)}s/${spindleSensor.ttl_s}s · ISO 13850 paired`;
  } else if (!(st && st.latch_valid)) {
    ilStatus = 'CHECK NEEDED · LOCKED';
    ilPillCls = 'amber';
    ilDetail = `pre-flight latch pending · ${famSpec.interlockLabel}`;
  }

  if (interlockBadge) {
    interlockBadge.className = 'pill ' + ilPillCls;
    interlockBadge.innerHTML = `<span class="dot"></span>${escHtml(ilStatus)}`;
  }

  const afVal = document.getElementById('halActiveFamilyVal');
  const afSub = document.getElementById('halActiveFamilySub');
  if (afVal) afVal.textContent = `${activeFam} (${famSpec.desc})`;
  if (afSub) afSub.textContent = `driver: ${driver} · hold: ${holdMode}`;

  const plVal = document.getElementById('halPayloadVal');
  const plSub = document.getElementById('halPayloadSub');
  if (plVal) plVal.textContent = `${maxPayload} kg · ${maxForce}`;
  if (plSub) plSub.textContent = `${strokeTxt} · ${ee.configured_in_manifest ? 'ROBOT.md v1.1' : 'EmbodimentSpec default'}`;

  const csVal = document.getElementById('halCrushSlipVal');
  const csSub = document.getElementById('halCrushSlipSub');
  if (csVal) csVal.textContent = `crush <= ${fragileCap} N · slip SF ${slipSf}×`;
  if (csSub) csSub.textContent = `material: ${ee.material_class || famSpec.material}`;

  if (spindleVal) spindleVal.textContent = ilStatus;
  if (spindleSub) spindleSub.textContent = ilDetail;
}

function renderDryRunAndFrozenSkills(st) {
  const skills = Array.isArray(st && st.frozen_skills) ? st.frozen_skills : [];
  const countEl = document.getElementById('frozenSkillsCount');
  const listEl = document.getElementById('frozenSkillsList');
  if (countEl) {
    countEl.className = 'badge ' + (skills.length ? 'ALLOW' : 'PENDING');
    countEl.textContent = `${skills.length} FROZEN`;
  }
  if (listEl) {
    if (!skills.length) {
      listEl.innerHTML = '<div class="muted" style="font-size:12px">No frozen YAML skills in workspace <code>skills/</code> yet. Approve &amp; freeze a verified plan to unlock L3_AUTONOMOUS_FROZEN.</div>';
    } else {
      listEl.innerHTML = skills.map(sk => {
        const sha = String(sk.sha256 || '');
        const active = st.active_frozen_skill && st.active_frozen_skill.sha256 === sha;
        return `
          <div class="skill-row">
            <div>
              <strong>${escHtml(sk.name || sk.file || 'skill')}</strong>
              ${active ? '<span class="badge ALLOW" style="margin-left:5px">ACTIVE L3</span>' : ''}
              <div class="muted" style="font-size:10px">sha256: ${escHtml(sha.slice(0, 18))}&hellip;</div>
            </div>
            <button type="button" class="subtle" style="min-height:28px;padding:3px 10px;font-size:11px" onclick="selectFrozenSkillHash('${escHtml(sha)}', '${escHtml(sk.name || '')}')">Use Hash</button>
          </div>`;
      }).join('');
    }
  }
}

function selectFrozenSkillHash(sha, name) {
  const inp = document.getElementById('frozenSkillHashInput');
  if (inp) inp.value = sha;
  toast(`Selected frozen skill '${name}' (${sha.slice(0, 12)}) for L3 promotion`);
}

async function runPlanDryRun(mode) {
  if (!STATE || !STATE.envelope) await refreshAll();
  const e = STATE.envelope;
  const safe = computeSafeInteriorPoint(e);
  const dx = Math.min(0.06, Math.max(0.015, (e.workspace.max[0] - e.workspace.min[0]) * 0.12));
  const dy = Math.min(0.06, Math.max(0.015, (e.workspace.max[1] - e.workspace.min[1]) * 0.12));
  const dz = Math.min(0.05, Math.max(0.015, (e.workspace.max[2] - e.workspace.min[2]) * 0.12));
  const vel = Number(Math.min(0.15, (e.max_tcp_velocity_mps || 0.3) * 0.5).toFixed(3));
  const frc = Number(Math.min(8.0, (e.max_contact_force_n || 20.0) * 0.35).toFixed(2));

  let plan;
  if (mode === 'violation') {
    const bad = computeKeepOutPoint(e);
    plan = {
      goal: `dry_run_violation_probe_${e.embodiment}`,
      steps: [
        { name: 'approach_safe', tool: 'arm.move_bounded', target_xyz_m: safe, velocity_mps: vel, force_n: frc },
        { name: `probe_${bad.zoneName}`, tool: 'arm.move_bounded', target_xyz_m: bad.xyz, velocity_mps: vel, force_n: frc },
      ],
    };
  } else {
    const p1 = [
      Number(Math.max(e.workspace.min[0] + 0.02, Math.min(e.workspace.max[0] - 0.02, safe[0] - dx)).toFixed(3)),
      safe[1],
      safe[2],
    ];
    const p2 = [
      Number(Math.max(e.workspace.min[0] + 0.02, Math.min(e.workspace.max[0] - 0.02, safe[0] + dx)).toFixed(3)),
      Number(Math.max(e.workspace.min[1] + 0.02, Math.min(e.workspace.max[1] - 0.02, safe[1] + dy)).toFixed(3)),
      Number(Math.max(e.workspace.min[2] + 0.02, Math.min(e.workspace.max[2] - 0.02, safe[2] + dz)).toFixed(3)),
    ];
    plan = {
      goal: `dry_run_nominal_cell_verify_${e.embodiment}`,
      steps: [
        { name: 'waypoint_home', tool: 'arm.move_bounded', target_xyz_m: p1, velocity_mps: vel, force_n: frc },
        { name: 'waypoint_work', tool: 'arm.move_bounded', target_xyz_m: p2, velocity_mps: vel, force_n: frc },
        { name: 'waypoint_return', tool: 'arm.move_bounded', target_xyz_m: safe, velocity_mps: vel, force_n: frc },
      ],
    };
  }

  const out = document.getElementById('dryRunOut');
  const r = await api('/v1/plan/dry-run', { method: 'POST', body: JSON.stringify(plan) });
  if (!r.ok || !r.data) {
    if (out) {
      out.className = 'invoke-out deny';
      out.textContent = `DRY-RUN ERROR (HTTP ${r.status}): ${(r.data && r.data.detail) || 'request failed'}`;
    }
    return;
  }
  const d = r.data;
  if (out) {
    out.className = 'invoke-out ' + (d.approved ? 'allow' : 'deny');
    const failsTxt = (d.failures && d.failures.length) ? '\nfailures:\n' + d.failures.map(f => '  • ' + f).join('\n') : '';
    out.textContent =
      `${d.approved ? 'DRY-RUN APPROVED' : 'DRY-RUN BLOCKED'} · steps=${d.checked_steps} · swept_samples=${d.swept_samples_checked} · min_h(x)=${Number(d.min_cbf_margin_m ?? 0).toFixed(4)}m\n` +
      `mujoco=${d.mujoco_status || 'not_configured'} · plan_hash=${String(d.plan_hash || '').slice(0, 16)}` +
      failsTxt;
  }
  toast(d.approved ? `Dry-run APPROVED (${d.swept_samples_checked} swept samples verified)` : `Dry-run BLOCKED (${(d.failures || []).length} failure(s))`, 4200);
  await refreshAll();
}

async function downloadCompliancePackZip() {
  const btn = document.getElementById('downloadComplianceBtn');
  if (btn) btn.disabled = true;
  toast('Generating & offline-verifying ISO 10218:2025 / EU 2023/1230 Compliance Pack ZIP...');
  try {
    const res = await fetch('/v1/compliance-pack');
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || ('HTTP ' + res.status));
    }
    const filesVerified = res.headers.get('X-Graft-Files-Verified') || '?';
    const manifestSha = res.headers.get('X-Graft-Manifest-Sha256') || 'verified';
    const compStatus = res.headers.get('X-Graft-Compliance-Status') || 'VERIFIED';
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'graft-compliance-pack.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast(`Compliance Pack ZIP downloaded (${compStatus} · ${filesVerified} files verified · manifest=${manifestSha.slice(0, 22)})`, 5200);
  } catch (err) {
    toast('Compliance Pack ZIP failed: ' + err.message, 5000);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function fetchVaultStatusBadge() {
  const r = await api('/v1/vault/status');
  if (r.ok && r.data) {
    VAULT_STATUS_CACHE = r.data;
    const configured = Boolean(r.data.configured || (!r.data.offline && r.data.ok));
    renderVaultPosture({ configured });
  }
}

async function syncReceiptToVault() {
  const btn = document.getElementById('vaultPushBtn');
  if (btn) btn.disabled = true;
  toast('Pushing latest signed gate_receipt.json to opt-in Hosted Fleet Vault...');
  try {
    const r = await api('/v1/vault/push', { method: 'POST', body: JSON.stringify({}) });
    if (r.ok && r.data) {
      const rid = r.data.receipt_id || String(r.data.receipt_sha256 || '').slice(0, 14);
      const alerts = Array.isArray(r.data.alerts) ? r.data.alerts.length : 0;
      toast(`Vault Sync OK (${r.data.status || 'pushed'}): receipt=${rid} · alerts=${alerts}`, 4800);
      await fetchVaultStatusBadge();
      await refreshAll();
    } else {
      toast('Vault Sync refused: ' + ((r.data && r.data.detail) || ('HTTP ' + r.status)), 5200);
    }
  } finally {
    if (STATE && STATE.vault_status) {
      renderVaultPosture(STATE.vault_status);
    } else if (btn) {
      btn.disabled = false;
    }
  }
}

function renderRatchet(sr) {
  const pending = sr.pending || [];
  const rules = sr.crystallized_rules || [];
  document.getElementById('ratchetMeta').textContent =
    `${pending.length} pending · ${rules.length} crystallized · head=${(sr.registry_head_sha256 || '').slice(0, 10)}`;

  const list = document.getElementById('ratchetInboxList');
  if (!pending.length) {
    list.innerHTML = '<div class="muted" style="padding:10px;border:1px dashed var(--border);border-radius:10px">Inbox clear: all flagged semantic hazards have been reviewed.</div>';
  } else {
    list.innerHTML = pending.map(item => {
      const tagsHtml = Object.entries(item.suggested_tags || {}).map(([oid, tlist]) =>
        (tlist || []).map(t => `<span class="tag-pill">${escHtml(oid)}: ${escHtml(t)}</span>`).join('')
      ).join('');
      const hl = item.item_id === HIGHLIGHT_RATCHET_ID ? ' highlight' : '';
      return `
        <div class="ratchet-item${hl}">
          <div class="ratchet-meta">
            <span><b>${escHtml(item.item_id)}</b> · verb=<code>${escHtml(item.verb)}</code> · ${escHtml(item.source_object_id)}${item.target_object_id ? ' &rarr; ' + escHtml(item.target_object_id) : ''}</span>
            <span class="badge ${escHtml(item.decision)}">${escHtml(item.decision)}</span>
          </div>
          <div style="font-size:12.5px">${escHtml(item.reason)}</div>
          ${item.camera_caption ? `<div class="muted mono">${escHtml(item.camera_caption)}</div>` : ''}
          <div>${tagsHtml}</div>
          <div class="actions">
            <button class="primary" onclick="approveRatchet('${escHtml(item.item_id)}')">Crystallize to Deterministic Rule</button>
            <button class="subtle" onclick="dismissRatchet('${escHtml(item.item_id)}')">Dismiss</button>
          </div>
        </div>`;
    }).join('');
  }

  const rList = document.getElementById('ratchetRulesList');
  if (!rules.length) {
    rList.innerHTML = '<div class="muted">No crystallized rules yet. Approve a pending item above to ratchet it into microsecond deterministic enforcement.</div>';
  } else {
    rList.innerHTML = rules.slice().reverse().map(r => `
      <div class="rule-row">
        <span>rev ${r.rev} · <b>${escHtml(r.object_id)}</b> &larr; [${(r.added_tags || []).map(escHtml).join(', ')}]</span>
        <span>${escHtml(r.source)} · ${(r.sha256 || '').slice(0, 12)}</span>
      </div>`).join('');
  }
}

function renderEndEffectorsAndSensors(st) {
  const rk = st.rust_kernel || {};
  document.getElementById('kernelMeta').textContent = rk.active
    ? `graft-core v${rk.version} (Rust PyO3 active)`
    : 'Python deterministic fallback';

  const eeGrid = document.getElementById('eeSummaryGrid');
  const ees = st.end_effectors || [];
  eeGrid.innerHTML = ees.map(ee => {
    const title = ee.name || ee.id || 'end_effector';
    const limits = [];
    if (Array.isArray(ee.stroke_mm) && ee.stroke_mm.length === 2) limits.push(`stroke=${ee.stroke_mm[0]}..${ee.stroke_mm[1]}mm`);
    if (Array.isArray(ee.force_range_n) && ee.force_range_n.length === 2) limits.push(`force=${ee.force_range_n[0]}..${ee.force_range_n[1]}N`);
    if (ee.max_payload_kg) limits.push(`payload=${ee.max_payload_kg}kg`);
    if (ee.max_contact_force_n) limits.push(`cap=${ee.max_contact_force_n}N`);
    return `
      <div class="ee-box">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap">
          <strong class="mono">${escHtml(title)}</strong>
          <span class="pill green" style="padding:2px 8px;font-size:10.5px">${escHtml(ee.family || 'parallel_2f')}</span>
        </div>
        <div class="muted mono">driver: ${escHtml(ee.driver || 'castor_hal')}</div>
        <div class="mono" style="font-size:11px">
          hold-behavior: <b>${escHtml(ee.fail_safe_on_software_hold || 'maintain_grasp')}</b>
          ${limits.length ? ' · ' + escHtml(limits.join(' · ')) : ''}
        </div>
        <div class="muted" style="font-size:11px">${ee.configured_in_manifest ? 'Declared in signed ROBOT.md v1.1' : 'Default profile derived from EmbodimentSpec'}</div>
      </div>`;
  }).join('');

  const sList = document.getElementById('sensorList');
  const sensors = st.sensors || [];
  sList.innerHTML = sensors.map(s => {
    const pct = Math.min(100, Math.round((s.age_s / Math.max(0.01, s.ttl_s)) * 100));
    const fillCls = !s.fresh ? 'bad' : (pct > 65 ? 'warn' : '');
    return `
      <div class="sensor-row">
        <div><b>${escHtml(s.sensor_id)}</b><div class="muted" style="font-size:10px">${escHtml(s.kind)} · ${escHtml(s.transport)}</div></div>
        <div>${s.age_s.toFixed(2)}s / ${s.ttl_s}s</div>
        <div class="bar-bg"><div class="bar-fill ${fillCls}" style="width:${Math.max(8, pct)}%"></div></div>
        <div style="text-align:right"><span class="badge ${s.fresh ? 'FRESH' : 'STALE'}">${s.fresh ? 'FRESH' : 'STALE'}</span></div>
      </div>`;
  }).join('');
}

function renderStages(rec) {
  const grid = document.getElementById('stagesGrid');
  const meta = document.getElementById('receiptMeta');
  if (!rec) {
    meta.textContent = 'Click "Run 60s Check" to sign a fresh receipt.';
    grid.innerHTML = '<div class="muted">Waiting for first pre-flight check...</div>';
    return;
  }
  const overallLabel = rec.passed
    ? 'PASS'
    : (rec.sim_only_passed ? 'SIM_ONLY (Stage 2 NOT_MEASURED)' : 'FAIL');
  meta.textContent = `${overallLabel} · ${rec.ts_utc} · sig=${rec.signature_alg} · fp=${(rec.fingerprint || '').slice(0, 12)}`;
  grid.innerHTML = (rec.stages || []).map(s => {
    const rawStatus = String(s.status || (s.passed ? 'PASS' : 'FAIL')).toUpperCase();
    const isNotMeasured = rawStatus === 'NOT_MEASURED';
    const stageCls = isNotMeasured ? 'warn' : (s.passed ? 'pass' : 'fail');
    const badgeCls = isNotMeasured ? 'NOT_MEASURED' : (s.passed ? 'PASS' : 'FAIL');
    const badgeLabel = isNotMeasured ? 'NOT_MEASURED (sim_only)' : (s.passed ? 'PASS' : 'FAIL');
    const metrics = Object.entries(s.metrics || {}).map(([k, v]) => {
      const sv = String(v ?? '');
      const disp = sv.length > 28 ? sv.slice(0, 26) + '…' : sv;
      return `<div title="${escHtml(sv)}">${escHtml(k)}: <b>${escHtml(disp)}</b></div>`;
    }).join('');
    const fails = (s.failures || []).map(f => `<div style="color:var(--red)">• ${escHtml(f)}</div>`).join('');
    return `
      <div class="stage ${stageCls}">
        <div class="stage-top">
          <span class="stage-name">${escHtml(s.name)}</span>
          <span class="badge ${badgeCls}">${badgeLabel}</span>
        </div>
        <div class="stage-summary">${escHtml(s.summary)}</div>
        <div class="stage-metrics">${metrics}${fails}</div>
      </div>`;
  }).join('');

  const d = rec.fingerprint_diff || {};
  const parts = [];
  if (d.added && d.added.length) parts.push('added: ' + d.added.join(', '));
  if (d.changed && d.changed.length) parts.push('changed: ' + d.changed.join(', '));
  if (d.removed && d.removed.length) parts.push('removed: ' + d.removed.join(', '));
  const diffBox = document.getElementById('diffBox');
  if (parts.length) {
    diffBox.style.display = 'block';
    diffBox.textContent = 'Changes since prior check -> ' + parts.join(' | ');
  } else {
    diffBox.style.display = 'none';
  }
}

function renderActuators(st) {
  const e = st.envelope;
  const live = st.live_servos;
  const prof = st.hardware_profile;
  const pMeta = document.getElementById('profileMeta');
  const aGrid = document.getElementById('actuatorsGrid');

  const actCard = (id, name, status, fillCls, vPct, volt, temp, loadPct, footerHtml) => `
    <div class="act">
      <div class="act-head">
        <span><span class="act-id-tag">ID ${escHtml(id)}</span> ${escHtml(name)}</span>
        <span class="badge ${escHtml(status)}">${escHtml(status)}</span>
      </div>
      <div>${Number(volt).toFixed(1)}V · ${Number(temp).toFixed(1)}°C · load ${loadPct.toFixed(1)}%</div>
      <div class="bar-bg"><div class="bar-fill ${fillCls}" style="width:${vPct}%"></div></div>
      <div style="color:var(--muted)">${footerHtml}</div>
    </div>`;

  if (live && Array.isArray(live.servos) && live.servos.length) {
    const minLim = live.min_bus_voltage_limit_v ?? e.min_bus_voltage_v;
    const maxLim = live.max_temp_limit_c ?? e.max_temp_c;
    const cr = live.contact_resistance || null;
    const crTxt = cr && cr.connected
      ? ` · max_load=${Number(cr.max_load_pct || 0).toFixed(1)}%${cr.resistance_detected ? ' [RESISTANCE 0 PL/SIL]' : ''}${cr.gripper_object_detected ? ' [OBJ GRASP]' : ''}`
      : '';
    pMeta.textContent = `${live.online_servos}/${live.expected_servos} ONLINE · port=${live.port} · min=${Number(live.min_voltage_v || 0).toFixed(1)}V (lim ${minLim}V) · max=${Number(live.max_temp_c || 0).toFixed(1)}°C (lim ${maxLim}°C)${crTxt} · ${live.source}`;
    aGrid.innerHTML = live.servos.map(s => {
      const vPct = s.online ? Math.min(100, Math.max(10, (Number(s.voltage_v) / (minLim * 1.3)) * 100)) : 0;
      const status = String(s.status || (s.online ? 'OK' : 'OFFLINE')).toUpperCase();
      const fillCls = (status === 'FAULT' || status === 'OFFLINE' || !s.online) ? 'bad' : (status === 'WARN' || s.resistance_detected ? 'warn' : '');
      const loadPct = s.load_pct !== undefined && s.load_pct !== null ? Number(s.load_pct) : Number(s.load_ratio || 0) * 100;
      const errTxt = s.following_error_deg !== null && s.following_error_deg !== undefined ? ` · err ${Number(s.following_error_deg).toFixed(1)}°` : '';
      return actCard(s.id, s.name, status, fillCls, vPct, s.voltage_v, s.temp_c, loadPct,
        `pos: ${escHtml(s.position_steps)} steps (${Number(s.position_rad).toFixed(3)} rad)${errTxt}`);
    }).join('');
    return;
  }

  if (!prof) {
    pMeta.textContent = 'No hardware_profile.json captured yet. Click "Read Live Bus" for live STS3215 telemetry.';
    aGrid.innerHTML = '';
    return;
  }
  pMeta.textContent = `baseline source=${prof.source} · min_V=${e.min_bus_voltage_v}V · max_T=${e.max_temp_c}°C (click "Read Live Bus" for live ID 1–6 poll)`;
  aGrid.innerHTML = (prof.actuators || []).map((a, idx) => {
    const vPct = Math.min(100, Math.max(10, (a.voltage_v / (e.min_bus_voltage_v * 1.3)) * 100));
    const status = (!a.online || a.voltage_v < e.min_bus_voltage_v || a.temp_c > e.max_temp_c) ? (a.online ? 'FAULT' : 'OFFLINE')
      : (a.voltage_v < e.min_bus_voltage_v + 0.6 || a.temp_c > e.max_temp_c - 10 ? 'WARN' : 'OK');
    const fillCls = (status === 'FAULT' || status === 'OFFLINE') ? 'bad' : (status === 'WARN' ? 'warn' : '');
    return actCard(idx + 1, a.name, status, fillCls, vPct, a.voltage_v, a.temp_c, Number(a.load_ratio || 0) * 100,
      `pos: ${Number(a.position_rad).toFixed(3)} rad · damp=${a.measured_damping} fric=${a.measured_frictionloss}`);
  }).join('');
}

/* --- Live Servo Bus Read (GET /v1/servos/read: read-only, preserves Hard Receipt Latch) --- */
async function readLiveServoBus(silent = false) {
  const btn = document.getElementById('readLiveBusBtn');
  if (btn) btn.disabled = true;
  if (!silent) toast('Reading live Feetech STS3215 servo bus (IDs 1–6, read-only)...');
  const r = await api('/v1/servos/read');
  if (btn) btn.disabled = false;
  if (r.ok && r.data) {
    if (STATE && (!silent || r.data.connected)) {
      STATE.live_servos = r.data;
      renderActuators(STATE);
      renderGripperPanel(STATE);
      renderBobArmPanel(STATE);
    }
    if (!silent) {
      if (r.data.connected) {
        toast(`Live bus OK: ${r.data.online_servos}/${r.data.expected_servos} servos online (${Number(r.data.min_voltage_v).toFixed(1)}V, max ${Number(r.data.max_temp_c).toFixed(0)}°C)`, 4200);
      } else {
        toast('Servo bus offline: ' + (r.data.error || r.data.port + ' not connected'), 4500);
      }
    }
    return r.data;
  }
  if (!silent) toast('Live servo read failed: ' + ((r.data && r.data.detail) || r.status), 4500);
  return null;
}

/* --- Panel A: Live Gripper Camera Feed --- */
let CAM_PAUSED = false;
let CAM_MODE = 'poll'; // 'poll' | 'mjpeg'
let CAM_TIMER = null;
let CAM_LOADING = false;

function renderCameraStatus(cam) {
  if (!cam) return;
  const pill = document.getElementById('camStatusPill');
  const devEl = document.getElementById('camDeviceMeta');
  const resEl = document.getElementById('camResMeta');
  const banner = document.getElementById('camOfflineBanner');
  if (!pill) return;

  if (cam.connected) {
    pill.className = 'pill green';
    pill.innerHTML = `<span class="dot"></span>LIVE · ${escHtml(cam.device || '/dev/video0')}`;
    if (banner) banner.classList.remove('show');
  } else {
    pill.className = 'pill amber';
    pill.innerHTML = '<span class="dot"></span>CAMERA OFFLINE';
    if (banner) banner.classList.add('show');
  }
  const devName = cam.device_name || cam.device || 'none';
  const ageTxt = cam.last_frame_age_s !== null && cam.last_frame_age_s !== undefined
    ? ` · age ${Number(cam.last_frame_age_s).toFixed(2)}s` : '';
  devEl.textContent = `${devName} (${cam.backend || 'placeholder'})`;
  const w = cam.width || (Array.isArray(cam.resolution) ? cam.resolution[0] : 640);
  const h = cam.height || (Array.isArray(cam.resolution) ? cam.resolution[1] : 480);
  const fpsTxt = cam.fps ? ` · ${Number(cam.fps).toFixed(1)} fps` : '';
  resEl.textContent = `${w}×${h}${fpsTxt}${ageTxt} · ${CAM_PAUSED ? 'paused' : (CAM_MODE === 'mjpeg' ? 'mjpeg' : 'live poll')}`;
}

async function pollCameraStatus() {
  const r = await api('/v1/camera/status');
  if (r.ok && r.data) {
    if (STATE) STATE.camera = r.data;
    renderCameraStatus(r.data);
  }
}

function scheduleNextCamFrame() {
  clearTimeout(CAM_TIMER);
  if (CAM_PAUSED || CAM_MODE !== 'poll') return;
  CAM_TIMER = setTimeout(fetchNextCamFrame, 550);
}

function fetchNextCamFrame() {
  if (CAM_PAUSED || CAM_MODE !== 'poll' || CAM_LOADING) return;
  const img = document.getElementById('camImg');
  if (!img) return;
  CAM_LOADING = true;
  img.src = '/v1/camera/frame.jpg?t=' + Date.now();
}

function initCameraFeed() {
  const img = document.getElementById('camImg');
  if (!img) return;
  img.onload = () => {
    CAM_LOADING = false;
    scheduleNextCamFrame();
  };
  img.onerror = () => {
    CAM_LOADING = false;
    clearTimeout(CAM_TIMER);
    if (!CAM_PAUSED && CAM_MODE === 'poll') {
      CAM_TIMER = setTimeout(fetchNextCamFrame, 1800);
    }
  };
  pollCameraStatus();
  fetchNextCamFrame();
  setInterval(() => {
    if (!CAM_PAUSED) pollCameraStatus();
  }, 4000);
}

function toggleCameraPause() {
  CAM_PAUSED = !CAM_PAUSED;
  const btn = document.getElementById('camPauseBtn');
  if (btn) btn.textContent = CAM_PAUSED ? 'Resume Feed' : 'Pause Feed';
  const img = document.getElementById('camImg');
  if (CAM_PAUSED) {
    clearTimeout(CAM_TIMER);
    if (CAM_MODE === 'mjpeg' && img) {
      img.src = '/v1/camera/frame.jpg?paused=' + Date.now();
    }
    toast('Gripper camera feed paused');
  } else {
    if (CAM_MODE === 'mjpeg' && img) {
      img.src = '/v1/camera/stream.mjpg?t=' + Date.now();
    } else {
      fetchNextCamFrame();
    }
    toast('Gripper camera feed resumed');
  }
  if (STATE && STATE.camera) renderCameraStatus(STATE.camera);
}

function refreshCameraNow() {
  const img = document.getElementById('camImg');
  CAM_LOADING = false;
  if (img) img.src = '/v1/camera/frame.jpg?t=' + Date.now();
  pollCameraStatus();
  toast('Refreshed gripper camera frame');
}

function toggleCameraMode() {
  const btn = document.getElementById('camModeBtn');
  const img = document.getElementById('camImg');
  CAM_MODE = CAM_MODE === 'poll' ? 'mjpeg' : 'poll';
  if (btn) btn.textContent = CAM_MODE === 'mjpeg' ? 'Mode: MJPEG Stream' : 'Mode: Smooth Poll';
  clearTimeout(CAM_TIMER);
  if (!CAM_PAUSED && img) {
    if (CAM_MODE === 'mjpeg') {
      img.src = '/v1/camera/stream.mjpg?t=' + Date.now();
    } else {
      CAM_LOADING = false;
      fetchNextCamFrame();
    }
  }
  if (STATE && STATE.camera) renderCameraStatus(STATE.camera);
}

async function downloadCameraSnapshot() {
  try {
    const res = await fetch('/v1/camera/frame.jpg?snapshot=' + Date.now());
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `bob-gripper-snapshot-${new Date().toISOString().replace(/[:.]/g, '-')}.jpg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    toast('Saved Bob gripper camera snapshot JPEG');
  } catch (err) {
    toast('Snapshot download failed: ' + err.message, 4200);
  }
}

/* --- Panel B & D: Shared Hardwired 12V Kill Switch + Live Bob Arm Control (L1+) + Manual Gripper --- */
function onKillSwitchToggle(checked) {
  const val = Boolean(checked);
  for (const id of ['armKillSwitchChk', 'gripKillSwitchChk', 'estopVerifiedChk']) {
    const el = document.getElementById(id);
    if (el && el.checked !== val) el.checked = val;
  }
  syncLiveSafetyUI();
}

function isKillSwitchConfirmed() {
  for (const id of ['armKillSwitchChk', 'gripKillSwitchChk', 'estopVerifiedChk']) {
    const el = document.getElementById(id);
    if (el && el.checked) return true;
  }
  return false;
}

function isGripperLiveEligible(st) {
  const activeTrust = (st && st.trust_ladder && st.trust_ladder.active) || {};
  const level = Number(activeTrust.level ?? 0);
  const holdLatched = Boolean(st && (st.estop_latched || (st.hold_latch && st.hold_latch.latched)));
  const confirmed = isKillSwitchConfirmed();
  return { level, holdLatched, confirmed, eligible: level >= 1 && confirmed && !holdLatched };
}

function syncGripperSafetyUI() {
  syncLiveSafetyUI();
}

function syncLiveSafetyUI() {
  const { level, holdLatched, confirmed, eligible } = isGripperLiveEligible(STATE);
  const speedCap = level >= 3 ? 100 : (level === 2 ? 60 : (level === 1 ? 30 : 0));
  const lvlLabel = level === 3 ? 'L3 · FROZEN' : (level === 2 ? 'L2 · 60%' : (level === 1 ? 'L1 · 30%' : 'L0 · OBSERVE'));

  // 1) Sync Manual Gripper Control
  const simRadio = document.getElementById('gripModeSim');
  const liveRadio = document.getElementById('gripModeLive');
  const simLabel = document.getElementById('gripOptSimLabel');
  const liveLabel = document.getElementById('gripOptLiveLabel');
  const box = document.getElementById('gripSafetyBox');
  const note = document.getElementById('gripLockNote');
  const pill = document.getElementById('gripModePill');
  if (simRadio && liveRadio) {
    liveRadio.disabled = !eligible;
    if (!eligible && liveRadio.checked) simRadio.checked = true;
    const liveSelected = eligible && liveRadio.checked;
    simLabel.className = 'seg-opt' + (!liveSelected ? ' selected-sim' : '');
    liveLabel.className = 'seg-opt' + (liveSelected ? ' selected-live' : '') + (!eligible ? ' disabled-opt' : '');
    box.className = 'grip-safety-box' + (liveSelected ? ' live-armed' : '');
    if (liveSelected) {
      pill.className = 'pill red';
      pill.innerHTML = `<span class="dot"></span>L${level} LIVE GRIPPER (${speedCap}%)`;
      note.textContent = `LIVE ID-6 ACTUATION ARMED (clamped 1200–1700 steps, speed <=${speedCap}%, torque <=40%). Keep hand near hardwired 12V kill switch / ISO 13850 stop.`;
    } else {
      pill.className = 'pill blue';
      pill.innerHTML = '<span class="dot"></span>L0 SIM ONLY';
      if (holdLatched) {
        note.textContent = 'Locked to L0 Sim Only: Software HOLD is latched. Release HOLD first.';
      } else if (level < 1) {
        note.textContent = 'Locked to L0 Sim Only: promote Trust Ladder to L1_ATOMIC_ASSIST and confirm hardwired 12V kill switch to unlock live ID-6 actuation.';
      } else if (!confirmed) {
        note.textContent = `Trust Ladder is at L${level}: check Hardwired 12V Kill Switch Confirmed above to unlock live ID-6 actuation.`;
      } else {
        note.textContent = `L${level} Live Gripper is unlocked (${speedCap}% speed cap): select "L1 Live Gripper" above when ready to energize Servo ID 6.`;
      }
    }
  }

  // 2) Sync Live Bob Arm Control (L1+)
  const armSim = document.getElementById('armModeSim');
  const armLive = document.getElementById('armModeLive');
  const armSimLbl = document.getElementById('armOptSimLabel');
  const armLiveLbl = document.getElementById('armOptLiveLabel');
  const armBox = document.getElementById('armSafetyBox');
  const armNote = document.getElementById('armLockNote');
  const armPill = document.getElementById('armModePill');
  const armTrustBadge = document.getElementById('armTrustBadge');
  if (armTrustBadge) {
    armTrustBadge.className = 'pill ' + (level >= 2 ? 'green' : (level === 1 ? 'amber' : 'blue'));
    armTrustBadge.innerHTML = `<span class="dot"></span>${escHtml(lvlLabel)}`;
  }
  if (armSim && armLive) {
    armLive.disabled = !eligible;
    if (!eligible && armLive.checked) armSim.checked = true;
    const armLiveSel = eligible && armLive.checked;
    armSimLbl.className = 'seg-opt' + (!armLiveSel ? ' selected-sim' : '');
    armLiveLbl.className = 'seg-opt' + (armLiveSel ? ' selected-live' : '') + (!eligible ? ' disabled-opt' : '');
    armBox.className = 'grip-safety-box' + (armLiveSel ? ' live-armed' : '');
    if (armLiveSel) {
      armPill.className = 'pill red';
      armPill.innerHTML = `<span class="dot"></span>L${level} LIVE ARM (${speedCap}%)`;
      armNote.textContent = `LIVE BOB ARM ARMED at L${level} (speed <=${speedCap}%, Envelope 0.2 keep-outs & 6/6 servo pre-flight enforced). Keep hardwired 12V power cutoff within reach.`;
    } else {
      armPill.className = 'pill blue';
      armPill.innerHTML = '<span class="dot"></span>L0 SIM ONLY';
      if (holdLatched) {
        armNote.textContent = 'Motion blocked: Software HOLD is latched. Release HOLD first.';
      } else if (level < 1) {
        armNote.textContent = 'Booted safely in L0_OBSERVE (motion_allowed=false). Confirm Hardwired 12 V Kill Switch and click Promote to L1 (30%) to unlock live arm control.';
      } else if (!confirmed) {
        armNote.textContent = `Bob is at L${level} (${speedCap}% cap): check Hardwired 12 V Kill Switch Confirmed to unlock live arm execution.`;
      } else {
        armNote.textContent = `L${level} Live Arm is unlocked (${speedCap}% speed cap): select "L1+ Live Arm" above to send bounded STS3215 commands to Bob.`;
      }
    }
  }

  // 3) Sync quick promotion buttons
  const b1 = document.getElementById('btnPromoteL1');
  const b2 = document.getElementById('btnPromoteL2');
  const b3 = document.getElementById('btnPromoteL3');
  const b0 = document.getElementById('btnDemoteL0');
  if (b1) b1.disabled = holdLatched || level >= 1;
  if (b2) b2.disabled = holdLatched || level !== 1;
  if (b3) b3.disabled = holdLatched || level !== 2;
  if (b0) b0.disabled = level === 0;
}

function renderBobArmPanel(st) {
  const arm = (st && st.bob_arm) || {};
  const grid = document.getElementById('armJointsGrid');
  if (grid) {
    let joints = Array.isArray(arm.joints) ? arm.joints : [];
    const liveServos = st && st.live_servos && Array.isArray(st.live_servos.servos) ? st.live_servos.servos : [];
    if (liveServos.length) {
      joints = liveServos.map(s => ({
        id: s.id,
        name: s.name,
        online: s.online,
        status: s.status || (s.online ? 'OK' : 'OFFLINE'),
        position_deg: Number((Number(s.position_rad || 0) * 180 / Math.PI).toFixed(1)),
        position_steps: s.position_steps,
        voltage_v: s.voltage_v,
        temp_c: s.temp_c,
      }));
    }
    grid.innerHTML = joints.map(j => {
      const stTag = String(j.status || 'SIM').toUpperCase();
      const meta = j.online ? `${Number(j.voltage_v).toFixed(1)}V · ${Number(j.temp_c).toFixed(0)}°C` : `sim · ${escHtml(j.position_steps)} stp`;
      return `
        <div class="arm-joint-chip">
          <div class="arm-joint-chip-top">
            <span>ID ${escHtml(j.id)} ${escHtml(j.name)}</span>
            <span class="badge ${escHtml(stTag)}">${escHtml(stTag)}</span>
          </div>
          <div class="arm-joint-deg">${Number(j.position_deg ?? 0).toFixed(1)}&deg;</div>
          <div class="muted" style="font-size:10px">${escHtml(meta)}</div>
        </div>`;
    }).join('');
  }
  const activePose = arm.active_pose || 'home';
  for (const p of ['home', 'ready', 'inspect_mat', 'retract']) {
    const btn = document.getElementById('poseBtn_' + p);
    if (btn) btn.className = 'arm-pose-btn' + (activePose === p ? ' active-pose' : '');
  }
  syncLiveSafetyUI();
}

async function promoteBobToLevel(targetLvl) {
  const operator = (document.getElementById('operatorInput') && document.getElementById('operatorInput').value) || (STATE && STATE.organization) || 'Operator';
  const confirmed = isKillSwitchConfirmed();
  if (!confirmed) {
    toast('Confirm Hardwired 12 V Kill Switch / ISO 13850 stop checkbox first before promoting Bob.', 5000);
    return;
  }
  const payload = {
    operator,
    confirm_hardware_estop: true,
    hardware_estop_verified: true,
    target_level: Number(targetLvl),
    check_servo_health: true,
  };
  if (targetLvl === 1) {
    payload.operator_override_for_bench_test = true;
  } else if (targetLvl === 2) {
    payload.operator_signoff = true;
  } else if (targetLvl === 3) {
    const hashInp = document.getElementById('frozenSkillHashInput');
    const hVal = hashInp ? hashInp.value.trim() : '';
    if (hVal) payload.frozen_skill_hash = hVal;
  }
  const r = await api('/v1/trust/promote', { method: 'POST', body: JSON.stringify(payload) });
  const out = document.getElementById('bobArmOut');
  if (r.ok && r.data) {
    if (out) {
      out.className = 'invoke-out allow';
      out.textContent =
        `PROMOTED ${r.data.from} -> ${r.data.to} (speed cap <=${r.data.speed_cap_pct}%, torque <=${r.data.torque_cap_pct}%)\n` +
        `operator=${operator} · confirm_hardware_estop=true · audit_hash=${r.data.audit_hash}`;
    }
    toast(`Bob promoted to ${r.data.to} (speed cap <=${r.data.speed_cap_pct}%)`, 4400);
    await refreshAll();
    // Auto-select Live Arm & Live Gripper radios once promoted and confirmed? Keep user in control: unlock radio cleanly!
    syncLiveSafetyUI();
  } else {
    const errMsg = (r.data && r.data.detail) || ('HTTP ' + r.status);
    if (out) {
      out.className = 'invoke-out deny';
      out.textContent = `PROMOTE TO L${targetLvl} REFUSED: ${errMsg}`;
    }
    toast(`Promote to L${targetLvl} refused: ${errMsg}`, 5600);
    await refreshAll();
  }
}

async function demoteBobToL0() {
  const operator = (document.getElementById('operatorInput') && document.getElementById('operatorInput').value) || (STATE && STATE.organization) || 'Operator';
  const r = await api('/v1/trust/demote', {
    method: 'POST',
    body: JSON.stringify({ operator, target_level: 0, reason: 'operator_instant_demote_to_L0' }),
  });
  const out = document.getElementById('bobArmOut');
  if (r.ok && r.data) {
    if (out) {
      out.className = 'invoke-out allow';
      out.textContent = `DEMOTED ${r.data.from} -> ${r.data.to} (motion_allowed=false, back to L0 Sim Only)\naudit_hash: ${r.data.audit_hash}`;
    }
    toast(`Bob demoted immediately to ${r.data.to} (motion_allowed=false)`, 4200);
  }
  await refreshAll();
}

async function sendBobArmPose(poseName) {
  const { eligible, confirmed, level } = isGripperLiveEligible(STATE);
  const liveRadio = document.getElementById('armModeLive');
  const liveHw = Boolean(eligible && liveRadio && liveRadio.checked);
  const out = document.getElementById('bobArmOut');

  const payload = {
    pose: poseName,
    live_hardware: liveHw,
    confirm_hardware_estop: confirmed,
  };
  if (level === 3 && STATE && STATE.active_frozen_skill && STATE.active_frozen_skill.sha256) {
    payload.skill_hash = STATE.active_frozen_skill.sha256;
  }
  const r = await api('/v1/bob/move', { method: 'POST', body: JSON.stringify(payload) });
  const d = r.data || {};
  if (out) {
    const isAllow = d.decision === 'ALLOW';
    out.className = 'invoke-out ' + (isAllow ? 'allow' : 'deny');
    const hwTag = d.executed_on_hardware
      ? `LIVE BOB ARM EXECUTED (L${d.trust_level}, speed <=${d.effective_speed_pct}%)`
      : `mode=${d.mode || 'sim'} (zero hardware motion)`;
    out.textContent =
      `${d.decision || 'ERR'} · pose=${d.pose || poseName} · ${hwTag} · h(x)=${d.margin_m ?? 'n/a'}m\n` +
      `reason: ${d.reason || d.detail || ('HTTP ' + r.status)}` +
      (d.auto_demoted ? `\nAUTO-DEMOTED L3 -> L1_ATOMIC_ASSIST due to fault!` : '') +
      (d.audit_hash ? `\naudit_hash: ${d.audit_hash}` : '');
  }
  toast(
    d.executed_on_hardware
      ? `Bob moved to '${poseName}' (${d.effective_speed_pct}% speed cap)`
      : `Bob pose '${poseName}' -> ${d.decision || 'ERR'} (${d.mode || 'sim'})`,
    4000
  );
  await refreshAll();
}

function renderGripperPanel(st) {
  const g = (st && st.gripper) || {};
  const pct = Number(g.position_pct ?? 50.0);
  const closeS = Number(g.calibrated_close_steps ?? 1200);
  const openS = Number(g.calibrated_open_steps ?? 1700);
  const estSteps = Math.round(closeS + (pct / 100.0) * (openS - closeS));
  const widthMm = (pct / 100.0) * 62.0;

  const pctEl = document.getElementById('gripPctReadout');
  const widthEl = document.getElementById('gripWidthReadout');
  const capsEl = document.getElementById('gripCapsReadout');
  const slider = document.getElementById('gripSlider');
  const sliderVal = document.getElementById('gripSliderVal');
  if (pctEl) pctEl.textContent = pct.toFixed(1) + '%';
  if (widthEl) widthEl.textContent = `${widthMm.toFixed(1)} mm · ${estSteps} steps`;
  if (capsEl) capsEl.textContent = `${g.speed_cap_pct ?? 30}% / ${g.torque_cap_pct ?? 40}%`;
  if (slider && document.activeElement !== slider) {
    slider.value = Math.round(pct);
    if (sliderVal) sliderVal.textContent = Math.round(pct) + '%';
  }

  // Update ID-6 load/health readout from live_servos if available
  const liveServos = st && st.live_servos && Array.isArray(st.live_servos.servos) ? st.live_servos.servos : [];
  const gripServo = liveServos.find(s => Number(s.id) === 6 || s.name === 'gripper');
  const loadEl = document.getElementById('gripLoadReadout');
  const healthEl = document.getElementById('gripHealthReadout');
  if (gripServo && loadEl && healthEl) {
    const lPct = gripServo.load_pct !== undefined ? Number(gripServo.load_pct) : Number(gripServo.load_ratio || 0) * 100;
    loadEl.textContent = lPct.toFixed(1) + '%';
    healthEl.textContent = `${Number(gripServo.voltage_v).toFixed(1)}V · ${Number(gripServo.temp_c).toFixed(0)}°C · ${gripServo.status || (gripServo.online ? 'OK' : 'OFFLINE')}`;
  }
  syncGripperSafetyUI();
}

function onGripperSliderInput(val) {
  const el = document.getElementById('gripSliderVal');
  if (el) el.textContent = Math.round(Number(val)) + '%';
}

async function sendGripperCommand(action, pct) {
  const { eligible, confirmed } = isGripperLiveEligible(STATE);
  const liveRadio = document.getElementById('gripModeLive');
  const liveHw = Boolean(eligible && liveRadio && liveRadio.checked);
  const out = document.getElementById('gripperOut');

  const payload = {
    action,
    position_pct: Number(pct),
    live_hardware: liveHw,
    confirm_hardware_estop: confirmed,
    force_n: 6.0,
  };
  const r = await api('/v1/gripper/command', { method: 'POST', body: JSON.stringify(payload) });
  const d = r.data || {};
  if (out) {
    const isAllow = d.decision === 'ALLOW';
    out.className = 'invoke-out ' + (isAllow ? 'allow' : 'deny');
    const hwTag = d.executed_on_hardware ? 'LIVE HARDWARE ID-6 EXECUTED' : `mode=${d.mode || 'sim'} (zero hardware motion)`;
    out.textContent =
      `${d.decision || 'ERR'} · ${hwTag} · pos=${d.position_pct ?? pct}% (${d.jaw_width_mm ?? 'n/a'}mm, steps=${d.target_steps ?? 'n/a'})\n` +
      `reason: ${d.reason || d.detail || ('HTTP ' + r.status)}` +
      (d.next_step_hint ? `\nhint: ${d.next_step_hint}` : '') +
      (d.audit_hash ? `\naudit_hash: ${d.audit_hash}` : '');
  }
  if (d.readback) {
    const loadEl = document.getElementById('gripLoadReadout');
    const healthEl = document.getElementById('gripHealthReadout');
    if (loadEl) loadEl.textContent = Number(d.readback.load_pct ?? 0).toFixed(1) + '%';
    if (healthEl) healthEl.textContent = `${Number(d.readback.voltage_v).toFixed(1)}V · ${Number(d.readback.temp_c).toFixed(0)}°C · ${d.readback.status || 'OK'}`;
  }
  toast(d.executed_on_hardware ? `Live Servo ID 6 moved to ${d.position_pct}%` : `Gripper ${d.decision || 'CHECK'}: ${d.mode || 'sim'} (${d.position_pct ?? pct}%)`, 3800);
  await refreshAll();
}

/* --- Panel C: "Ask Bob" Natural-Language LLM Chat --- */
function submitBobChatInput() {
  const inp = document.getElementById('chatInput');
  if (!inp) return;
  const text = inp.value.trim();
  if (!text) return;
  inp.value = '';
  sendBobChat(text);
}

function appendChatMessageEl(el) {
  const thread = document.getElementById('chatMessages');
  if (!thread) return;
  thread.appendChild(el);
  thread.scrollTop = thread.scrollHeight;
}

async function sendBobChat(message, opts = {}) {
  const providerSel = document.getElementById('chatProviderSel');
  const provider = (providerSel && providerSel.value) || 'auto';
  const sendBtn = document.getElementById('chatSendBtn');

  const userDiv = document.createElement('div');
  userDiv.className = 'chat-msg user';
  userDiv.innerHTML = `
    <div class="chat-msg-head">
      <span><strong>You</strong>${opts.execute_if_approved ? ' · L1 Approve & Execute' : ''}</span>
      <span>${new Date().toISOString().slice(11, 19)} UTC</span>
    </div>
    <div class="chat-reply-text">${escHtml(message)}</div>`;
  appendChatMessageEl(userDiv);

  if (sendBtn) sendBtn.disabled = true;
  const payload = {
    message,
    provider,
    execute_if_approved: Boolean(opts.execute_if_approved),
    confirm_hardware_estop: Boolean(opts.confirm_hardware_estop),
  };
  const r = await api('/v1/chat/command', { method: 'POST', body: JSON.stringify(payload) });
  if (sendBtn) sendBtn.disabled = false;

  if (!r.ok || !r.data) {
    const errDiv = document.createElement('div');
    errDiv.className = 'chat-msg bot';
    errDiv.innerHTML = `<div class="chat-reply-text" style="color:var(--red)">Chat request failed (HTTP ${r.status}): ${escHtml((r.data && r.data.detail) || 'unknown error')}</div>`;
    appendChatMessageEl(errDiv);
    return null;
  }

  const d = r.data;
  renderChatResponse(message, d);

  if (d.servos && STATE) {
    STATE.live_servos = d.servos;
    renderActuators(STATE);
    renderGripperPanel(STATE);
  }
  await refreshAll();
  return d;
}

function renderChatResponse(originalMsg, d) {
  const verdict = String(d.gate_verdict || 'DENY');
  const marginStr = (d.margin_m !== null && d.margin_m !== undefined)
    ? `<span>margin h(x)=<b>${Number(d.margin_m).toFixed(3)}m</b></span>`
    : '';
  const receiptShort = d.receipt_sha256 ? String(d.receipt_sha256).slice(0, 14) : 'n/a';
  const kernelTag = d.rust_kernel_active ? 'graft-core Rust' : 'deterministic gate';
  const toolJson = JSON.stringify(d.proposed_tool_call || {}, null, 2);

  let richHtml = '';
  if (d.camera_frame_url) {
    const cs = d.camera_status || {};
    const camCap = cs.connected
      ? `Live gripper frame · ${cs.device_name || cs.device} (${cs.width || 640}×${cs.height || 480})`
      : 'Camera offline - local Warm Workshop placeholder JPEG';
    richHtml += `
      <div>
        <img class="chat-inline-cam" src="${escHtml(d.camera_frame_url)}?chat=${Date.now()}" alt="Bob gripper camera snapshot"/>
        <div class="muted mono" style="font-size:10.5px;margin-top:4px">${escHtml(camCap)}</div>
      </div>`;
  }
  if (d.servos && Array.isArray(d.servos.servos) && d.servos.servos.length) {
    richHtml += `<div class="chat-servo-strip">` + d.servos.servos.map(s => `
      <div class="chat-servo-chip">
        <div><b>ID ${escHtml(s.id)}</b> ${escHtml(s.name)} <span class="badge ${escHtml(s.status || 'OK')}">${escHtml(s.status || 'OK')}</span></div>
        <div>${Number(s.voltage_v).toFixed(1)}V · ${Number(s.temp_c).toFixed(0)}°C · ${escHtml(s.position_steps)} stp</div>
      </div>`).join('') + `</div>`;
  }

  let approveHtml = '';
  if (verdict === 'APPROVAL_REQUIRED' && d.can_approve_execute) {
    approveHtml = `
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <button type="button" class="primary chat-approve-btn" data-orig-msg="${escHtml(originalMsg)}" onclick="approveAndExecuteChat(this)">Approve &amp; Execute (L1)</button>
        <span class="muted mono" style="font-size:10.5px">Requires Trust Ladder &ge; L1_ATOMIC_ASSIST + Hardwired 12V Kill Switch checkbox confirmed</span>
      </div>`;
  }

  const botDiv = document.createElement('div');
  botDiv.className = 'chat-msg bot';
  botDiv.innerHTML = `
    <div class="chat-msg-head">
      <span><strong>Bob</strong> · ${escHtml(d.llm_backend || 'local')} · ${escHtml(d.trust_level_name || 'L0_OBSERVE')}</span>
      <span>${d.executed_on_hardware ? 'LIVE HW EXECUTED' : 'ZERO HW MOTION'}</span>
    </div>
    <div class="chat-reply-text">${escHtml(d.assistant_reply || '')}</div>
    <div class="chat-verdict-bar">
      <span class="badge ${escHtml(verdict)}">${escHtml(verdict)}</span>
      <span>${escHtml(kernelTag)}</span>
      ${marginStr}
      <span>receipt: <code>${escHtml(receiptShort)}</code></span>
    </div>
    <details class="chat-tool-details" open>
      <summary>Parsed MCP Tool Call (${escHtml((d.proposed_tool_call && d.proposed_tool_call.name) || d.intent || 'tool')})</summary>
      <pre class="chat-tool-pre">${escHtml(toolJson)}</pre>
    </details>
    ${richHtml}
    ${approveHtml}`;
  appendChatMessageEl(botDiv);
}

async function approveAndExecuteChat(btn) {
  const origMsg = btn.getAttribute('data-orig-msg') || '';
  if (!origMsg) return;
  const { level, confirmed } = isGripperLiveEligible(STATE);
  if (level < 1) {
    toast('Promote Bob to L1 (30%) first in Live Bob Arm Control to enable live Approve & Execute.', 5200);
  } else if (!confirmed) {
    toast('Check Hardwired 12 V Kill Switch Confirmed first before executing on Bob.', 5200);
  }
  btn.disabled = true;
  await sendBobChat(origMsg, { execute_if_approved: true, confirm_hardware_estop: confirmed });
}

/* --- Wave 2B Pillar 4: Local 6-Stage Black-Box Flight Recorder Drawer --- */
function stopFlightRecorderPlay() {
  if (FR_PLAY_TIMER) {
    clearInterval(FR_PLAY_TIMER);
    FR_PLAY_TIMER = null;
  }
  const btn = document.getElementById('frPlayBtn');
  if (btn) btn.innerHTML = '&#9654; Play';
}

function toggleFlightRecorderPlay() {
  if (!FR_RECEIPT) return;
  if (FR_PLAY_TIMER) {
    stopFlightRecorderPlay();
    return;
  }
  const btn = document.getElementById('frPlayBtn');
  if (btn) btn.innerHTML = '&#10074;&#10074; Pause';
  FR_PLAY_TIMER = setInterval(() => {
    if (!FR_OPEN || !FR_RECEIPT) {
      stopFlightRecorderPlay();
      return;
    }
    if (FR_STAGE >= 5) {
      stopFlightRecorderPlay();
      return;
    }
    setFlightRecorderStage(FR_STAGE + 1, false);
  }, 1500);
}

function openFlightRecorder(idx) {
  const rec = AUDIT_RECEIPTS[idx];
  if (!rec) return;
  stopFlightRecorderPlay();
  FR_RECEIPT = rec;
  FR_STAGE = 0;
  FR_OPEN = true;

  const drawer = document.getElementById('flightRecorderDrawer');
  const backdrop = document.getElementById('flightRecorderBackdrop');
  if (drawer) {
    drawer.classList.add('open');
    drawer.setAttribute('aria-hidden', 'false');
  }
  if (backdrop) backdrop.classList.add('open');

  const dec = String(rec.decision || 'INFO');
  const badge = document.getElementById('frDecisionBadge');
  if (badge) {
    badge.className = 'badge ' + dec;
    badge.textContent = dec;
  }
  const title = document.getElementById('frDrawerTitle');
  if (title) title.textContent = `Flight Recorder · ${rec.event || 'audit_event'}`;
  const sub = document.getElementById('frDrawerSub');
  if (sub) sub.textContent = `${rec.ts || 'n/a'} UTC · hash=${String(rec.hash || '').slice(0, 18)}…`;

  renderAuditRowSelection();
  renderFlightRecorderStage();
}

function closeFlightRecorder() {
  stopFlightRecorderPlay();
  FR_OPEN = false;
  const drawer = document.getElementById('flightRecorderDrawer');
  const backdrop = document.getElementById('flightRecorderBackdrop');
  if (drawer) {
    drawer.classList.remove('open');
    drawer.setAttribute('aria-hidden', 'true');
  }
  if (backdrop) backdrop.classList.remove('open');
  renderAuditRowSelection();
}

function renderAuditRowSelection() {
  const rows = document.querySelectorAll('#auditBody tr.audit-row');
  const selHash = FR_OPEN && FR_RECEIPT ? String(FR_RECEIPT.hash || '') : '';
  rows.forEach(tr => {
    const h = tr.getAttribute('data-hash') || '';
    tr.classList.toggle('selected', Boolean(selHash && h === selHash));
  });
}

function setFlightRecorderStage(stageIdx, cancelPlay = true) {
  if (cancelPlay) stopFlightRecorderPlay();
  FR_STAGE = Math.max(0, Math.min(5, Number(stageIdx) || 0));
  renderFlightRecorderStage();
}

function stepFlightRecorder(delta) {
  setFlightRecorderStage(FR_STAGE + Number(delta || 0), true);
}

function extractReceiptTargetXyz(rec, env) {
  const d = (rec && rec.details && typeof rec.details === 'object') ? rec.details : {};
  const candidates = [d.target_xyz_m, d.target_xyz, d.tcp_xyz_m, d.point_xyz_m, d.xyz];
  for (const c of candidates) {
    if (Array.isArray(c) && c.length >= 2 && c.every(n => typeof n === 'number' && Number.isFinite(n))) {
      return [c[0], c[1], c.length >= 3 ? c[2] : 0];
    }
  }
  if (d.args && Array.isArray(d.args.target_xyz_m) && d.args.target_xyz_m.length >= 2) {
    const a = d.args.target_xyz_m;
    return [Number(a[0]) || 0, Number(a[1]) || 0, Number(a[2]) || 0];
  }
  if (env && env.workspace) {
    return computeSafeInteriorPoint(env);
  }
  return [0.25, 0.0, 0.2];
}

function buildFlightRecorderSweptSvg(rec, env, meshes) {
  const ws = (env && env.workspace) || { min: [-0.5, -0.5, 0.0], max: [0.5, 0.5, 0.6] };
  const exclusions = (env && Array.isArray(env.exclusions)) ? env.exclusions : [];
  const target = extractReceiptTargetXyz(rec, env);
  const start = [
    Number(((ws.min[0] + ws.max[0]) / 2).toFixed(3)),
    Number(((ws.min[1] + ws.max[1]) / 2).toFixed(3)),
    Number((ws.min[2] + 0.35 * (ws.max[2] - ws.min[2])).toFixed(3)),
  ];

  const pad = 0.24;
  const xMin = Math.min(ws.min[0], target[0]) - pad;
  const xMax = Math.max(ws.max[0], target[0]) + pad;
  const yMin = Math.min(ws.min[1], target[1]) - pad;
  const yMax = Math.max(ws.max[1], target[1]) + pad;
  const W = 520, H = 220, M = 24;
  const gridCol = getComputedStyle(document.body).getPropertyValue('--svg-grid').trim() || '#e3dccb';

  const toX = v => mapCoord(v, xMin, xMax, M, W - M);
  const toY = v => mapCoord(v, yMin, yMax, H - M, M);

  let s = '';
  for (let i = 0; i <= 4; i++) {
    const gx = M + (i * (W - 2 * M)) / 4;
    const gy = M + (i * (H - 2 * M)) / 4;
    s += `<line x1="${gx}" y1="${M}" x2="${gx}" y2="${H-M}" stroke="${gridCol}" stroke-width="1"/>`;
    s += `<line x1="${M}" y1="${gy}" x2="${W-M}" y2="${gy}" stroke="${gridCol}" stroke-width="1"/>`;
  }

  // Keep-In workspace
  const wx1 = toX(ws.min[0]), wx2 = toX(ws.max[0]);
  const wy1 = toY(ws.max[1]), wy2 = toY(ws.min[1]);
  s += `<rect x="${wx1}" y="${wy1}" width="${Math.max(4, wx2-wx1)}" height="${Math.max(4, wy2-wy1)}" rx="7" fill="rgba(31,111,74,.11)" stroke="#1f6f4a" stroke-width="1.8" stroke-dasharray="6 4"/>`;
  s += `<text x="${wx1+6}" y="${wy1+13}" fill="#1f6f4a" font-size="9.5" font-family="monospace">KEEP-IN X[${ws.min[0]},${ws.max[0]}] Y[${ws.min[1]},${ws.max[1]}]m</text>`;

  // Keep-Out exclusions
  for (const ex of exclusions) {
    const ex1 = toX(ex.min[0]), ex2 = toX(ex.max[0]);
    const ey1 = toY(ex.max[1]), ey2 = toY(ex.min[1]);
    s += `<rect x="${ex1}" y="${ey1}" width="${Math.max(6, ex2-ex1)}" height="${Math.max(6, ey2-ey1)}" rx="4" fill="rgba(232,93,42,.22)" stroke="#e85d2a" stroke-width="1.5"/>`;
    s += `<text x="${ex1+4}" y="${ey1+11}" fill="#c2410c" font-size="8.8" font-family="monospace">${escHtml(ex.name || 'keep_out')}</text>`;
  }

  // Live LAN LiDAR meshes
  for (const m of (meshes || [])) {
    if (!m.min || !m.max) continue;
    const mx1 = toX(m.min[0]), mx2 = toX(m.max[0]);
    const my1 = toY(m.max[1]), my2 = toY(m.min[1]);
    s += `<rect x="${mx1}" y="${my1}" width="${Math.max(6, mx2-mx1)}" height="${Math.max(6, my2-my1)}" rx="3" fill="rgba(29,78,216,.18)" stroke="#1d4ed8" stroke-width="1.4" stroke-dasharray="3 2"/>`;
  }

  // Swept vector from nominal start -> target
  const sx = toX(start[0]), sy = toY(start[1]);
  const tx = toX(target[0]), ty = toY(target[1]);
  const dec = String((rec && rec.decision) || '').toUpperCase();
  const vecCol = (dec === 'ALLOW' || dec === 'PASS' || dec === 'OK') ? '#1f6f4a' : '#e85d2a';

  s += `<line x1="${sx}" y1="${sy}" x2="${tx}" y2="${ty}" stroke="${vecCol}" stroke-width="2.5" stroke-dasharray="5 3"/>`;
  s += `<circle cx="${sx}" cy="${sy}" r="4.5" fill="#1d4ed8" stroke="#fff" stroke-width="1.5"/>`;
  s += `<text x="${sx+7}" y="${sy-5}" fill="#1d4ed8" font-size="9" font-family="monospace">origin</text>`;
  s += `<circle cx="${tx}" cy="${ty}" r="7" fill="${vecCol}" stroke="#fff" stroke-width="2"/>`;
  s += `<text x="${Math.min(W-130, tx+9)}" y="${Math.max(20, ty+4)}" fill="${vecCol}" font-size="9.5" font-weight="700" font-family="monospace">${escHtml(dec || 'TARGET')} [${target.map(n => Number(n).toFixed(2)).join(', ')}]</text>`;

  return `<svg id="frSweptSvg" class="fr-svg" viewBox="0 0 ${W} ${H}" aria-label="Top-down 2D swept-path flight recorder frame">${s}</svg>`;
}

function renderFlightRecorderStage() {
  const rec = FR_RECEIPT;
  const body = document.getElementById('frStageContent');
  const counter = document.getElementById('frStageCounter');
  const prevBtn = document.getElementById('frPrevBtn');
  const nextBtn = document.getElementById('frNextBtn');
  if (!body || !rec) return;

  if (counter) counter.textContent = `Stage ${FR_STAGE + 1} / 6`;
  if (prevBtn) prevBtn.disabled = FR_STAGE <= 0;
  if (nextBtn) nextBtn.disabled = FR_STAGE >= 5;

  const pills = document.querySelectorAll('#frStagePills .fr-stage-pill');
  pills.forEach(p => {
    const idx = Number(p.getAttribute('data-stage'));
    p.classList.toggle('active', idx === FR_STAGE);
    p.classList.toggle('done', idx < FR_STAGE);
    p.setAttribute('aria-selected', String(idx === FR_STAGE));
  });

  const d = (rec.details && typeof rec.details === 'object') ? rec.details : {};
  const env = (STATE && STATE.envelope) || {};
  const sensors = (STATE && Array.isArray(STATE.sensors)) ? STATE.sensors : [];
  const meshes = (STATE && Array.isArray(STATE.live_meshes)) ? STATE.live_meshes : [];
  const activeTrust = (STATE && STATE.trust_ladder && STATE.trust_ladder.active) || {};
  const dec = String(rec.decision || 'INFO');
  const target = extractReceiptTargetXyz(rec, env);

  if (FR_STAGE === 0) {
    // 1. Intent / Event
    const actor = d.operator || d.actor || d.source || (STATE && STATE.organization) || 'cell_operator';
    const tool = d.tool || d.pose || d.verb || d.action || rec.event || 'n/a';
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 1 · INTENT / EVENT PAYLOAD</span></div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Event Type</span><span class="v">${escHtml(rec.event || 'n/a')}</span></div>
          <div class="fr-tile"><span class="k">Actor / Origin</span><span class="v">${escHtml(actor)}</span></div>
          <div class="fr-tile"><span class="k">Requested Tool / Command</span><span class="v">${escHtml(tool)}</span></div>
          <div class="fr-tile"><span class="k">Target Coordinates (m)</span><span class="v">${escHtml(JSON.stringify(target))}</span></div>
        </div>
        <div class="subhead-row"><span>RAW EVENT DETAILS</span></div>
        <pre class="fr-json-pre">${escHtml(JSON.stringify(d, null, 2))}</pre>
      </div>`;
  } else if (FR_STAGE === 1) {
    // 2. Sensor Freshness
    const staleCount = sensors.filter(s => !s.fresh).length;
    const sensorRows = sensors.length
      ? sensors.map(s => `
          <div class="sensor-row">
            <div><b>${escHtml(s.sensor_id)}</b><div class="muted" style="font-size:10px">${escHtml(s.kind || 'sensor')} · ${escHtml(s.transport || 'local')}</div></div>
            <div>${Number(s.age_s || 0).toFixed(2)}s / ${s.ttl_s}s</div>
            <div class="bar-bg"><div class="bar-fill ${!s.fresh ? 'bad' : ''}" style="width:${Math.min(100, Math.max(8, Math.round((Number(s.age_s || 0) / Math.max(0.01, Number(s.ttl_s || 1))) * 100)))}%"></div></div>
            <div style="text-align:right"><span class="badge ${s.fresh ? 'FRESH' : 'STALE'}">${s.fresh ? 'FRESH' : 'STALE'}</span></div>
          </div>`).join('')
      : '<div class="muted">No active sensor streams registered in snapshot (fail-closed local mode).</div>';
    const lidarSummary = meshes.length
      ? meshes.map(m => `${m.mesh_id} (${m.voxel_count || 0} voxels · ${m.engine || 'local'})`).join(' | ')
      : 'No live LAN LiDAR obstacle meshes intersecting workspace.';
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 2 · SENSOR FRESHNESS &amp; LIDAR SNAPSHOT</span></div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Fail-Closed TTL State</span><span class="v">${staleCount > 0 ? staleCount + ' STALE' : (sensors.length + '/' + sensors.length + ' FRESH')}</span></div>
          <div class="fr-tile"><span class="k">LAN LiDAR Live Meshes</span><span class="v">${meshes.length} active mesh${meshes.length === 1 ? '' : 'es'}</span></div>
        </div>
        <div class="muted mono" style="font-size:11px">${escHtml(lidarSummary)}</div>
        <div class="ratchet-list">${sensorRows}</div>
      </div>`;
  } else if (FR_STAGE === 2) {
    // 3. 2D Swept-Path Frame
    const svgHtml = buildFlightRecorderSweptSvg(rec, env, meshes);
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 3 · 2D SWEPT-PATH FRAME (TOP-DOWN X vs Y)</span></div>
        <div class="fr-svg-wrap">${svgHtml}</div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Embodiment Envelope</span><span class="v">${escHtml(env.embodiment || 'cell')} · v${escHtml(env.envelope_version || '0.2')}</span></div>
          <div class="fr-tile"><span class="k">Keep-Out Exclusions</span><span class="v">${(env.exclusions || []).length} hard exclusion zone${(env.exclusions || []).length === 1 ? '' : 's'}</span></div>
        </div>
      </div>`;
  } else if (FR_STAGE === 3) {
    // 4. Margin h(x) & Bounds
    const marginVal = d.cbf_margin_h_m ?? d.margin_m ?? d.min_cbf_margin_m ?? null;
    const marginStr = (marginVal !== null && marginVal !== undefined && Number.isFinite(Number(marginVal)))
      ? `${Number(marginVal).toFixed(4)} m (${Number(marginVal) >= 0 ? 'INSIDE' : 'VIOLATION'})`
      : 'n/a (non-spatial event)';
    const trustLvl = d.trust_level_name || (d.trust_level !== undefined ? 'L' + d.trust_level : (activeTrust.level_name || 'L0_OBSERVE'));
    const reqVel = d.velocity_mps ?? 'n/a';
    const maxVel = env.max_tcp_velocity_mps ?? 'n/a';
    const reqForce = d.force_n ?? 'n/a';
    const maxForce = env.max_contact_force_n ?? 'n/a';
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 4 · CBF MARGIN h(x) &amp; ENVELOPE BOUNDS</span></div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Control Barrier Margin h(x)</span><span class="v">${escHtml(marginStr)}</span></div>
          <div class="fr-tile"><span class="k">Trust Ladder Tier</span><span class="v">${escHtml(trustLvl)}</span></div>
          <div class="fr-tile"><span class="k">Velocity (Req / Cap)</span><span class="v">${escHtml(String(reqVel))} / ${escHtml(String(maxVel))} m/s</span></div>
          <div class="fr-tile"><span class="k">Contact Force (Req / Cap)</span><span class="v">${escHtml(String(reqForce))} / ${escHtml(String(maxForce))} N</span></div>
        </div>
        <div class="muted" style="font-size:12px">Positive <code>h(x) &ge; 0</code> confirms swept-path clearance inside Envelope 0.2 keep-in bounds and outside every keep-out exclusion.</div>
      </div>`;
  } else if (FR_STAGE === 4) {
    // 5. Gate Verdict
    const reason = d.reason || d.error || d.detail || (dec === 'ALLOW' ? 'Deterministic pre-flight bounds verified' : 'Policy or safety boundary enforced');
    const mode = d.mode || (STATE && STATE.mode) || 'sim';
    const hwExec = d.executed_on_hardware ? 'LIVE HARDWARE DISPATCHED' : 'ZERO HARDWARE MOTION';
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 5 · DETERMINISTIC GATE VERDICT</span></div>
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
          <span class="badge ${escHtml(dec)}" style="font-size:13px;padding:5px 12px">${escHtml(dec)}</span>
          <span class="mono" style="font-weight:700">${escHtml(rec.event || '')}</span>
        </div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Exact Reason Code</span><span class="v">${escHtml(reason)}</span></div>
          <div class="fr-tile"><span class="k">Cell Mode / Actuation</span><span class="v">${escHtml(mode)} · ${escHtml(hwExec)}</span></div>
        </div>
        <div class="muted" style="font-size:11.8px">Software Pre-Flight &amp; Audit Only (0 PL/SIL Credit) &mdash; always paired alongside hardwired ISO 13850 E-stops and ISO 13849-1 safety relays.</div>
      </div>`;
  } else {
    // 6. RFC 8785 Receipt Hash
    const fullHash = String(rec.hash || 'n/a');
    const prevHash = String(rec.prev_hash || 'GENESIS');
    const chainOk = STATE && STATE.audit_chain ? STATE.audit_chain.valid : true;
    body.innerHTML = `
      <div class="fr-stage-card">
        <div class="subhead-row"><span>STAGE 6 · RFC 8785 JCS SHA-256 RECEIPT HASH</span></div>
        <div class="fr-hash-box">
          <div style="color:#a8a095;font-size:10px;margin-bottom:4px">SHA-256 DIGEST (RFC 8785 CANONICAL JSON)</div>
          <div>${escHtml(fullHash)}</div>
        </div>
        <div class="fr-tile-grid">
          <div class="fr-tile"><span class="k">Previous Chain Hash</span><span class="v">${escHtml(prevHash)}</span></div>
          <div class="fr-tile"><span class="k">Chain Verification</span><span class="v">${chainOk ? 'INTACT (RFC 8785 JCS)' : 'TAMPER DETECTED'}</span></div>
        </div>
        <div class="actions">
          <button type="button" class="primary" id="frCopyJsonBtn" onclick="copyFlightRecorderJson()">Copy Receipt JSON</button>
        </div>
        <pre class="fr-json-pre">${escHtml(JSON.stringify(rec, null, 2))}</pre>
      </div>`;
  }
}

async function copyFlightRecorderJson() {
  if (!FR_RECEIPT) return;
  const txt = JSON.stringify(FR_RECEIPT, null, 2);
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
    } else {
      const ta = document.createElement('textarea');
      ta.value = txt;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast('Copied RFC 8785 receipt JSON to clipboard');
  } catch (err) {
    toast('Copy failed: ' + err.message, 4000);
  }
}

async function renderAudit() {
  const dec = document.getElementById('decisionFilter').value;
  const qs = dec ? `?limit=40&decision=${encodeURIComponent(dec)}` : '?limit=40';
  const r = await api('/v1/audit/receipts' + qs);
  if (!r.ok) return;
  const d = r.data;
  const st = document.getElementById('auditStatus');
  st.innerHTML = d.chain_valid
    ? `<span style="color:var(--green)">INTACT (RFC 8785 JCS)</span> · ${d.record_count} SHA-256 hash-chained receipts · head=${escHtml((d.head_hash || '').slice(0, 16))}`
    : `<span style="color:var(--red)">TAMPERED</span> · ${escHtml(d.error)}`;

  const body = document.getElementById('auditBody');
  const recs = (d.receipts || []).slice().reverse();
  AUDIT_RECEIPTS = recs;
  const selHash = FR_OPEN && FR_RECEIPT ? String(FR_RECEIPT.hash || '') : '';
  body.innerHTML = recs.map((rec, idx) => {
    const h = String(rec.hash || '');
    const selCls = (selHash && h === selHash) ? ' selected' : '';
    return `
    <tr class="audit-row${selCls}" data-hash="${escHtml(h)}" tabindex="0" onclick="openFlightRecorder(${idx})" onkeydown="if(event.key==='Enter'||event.key===' '){event.preventDefault();openFlightRecorder(${idx});}">
      <td>${escHtml(rec.ts || '')}</td>
      <td>${escHtml(rec.event || '')}</td>
      <td><span class="badge ${escHtml(rec.decision || '')}">${escHtml(rec.decision || '')}</span></td>
      <td>${escHtml(JSON.stringify(rec.details || {}).slice(0, 108))}</td>
      <td>${escHtml(h.slice(0, 14))}</td>
      <td><button type="button" class="replay-btn" onclick="event.stopPropagation(); openFlightRecorder(${idx})">Replay</button></td>
    </tr>`;
  }).join('');
}

function renderInteropCard(data, offlineErr = null) {
  const pill = document.getElementById('interopStatusPill');
  const peersMeta = document.getElementById('interopPeersMeta');
  const peersList = document.getElementById('interopPeersList');
  const leasesEl = document.getElementById('interopZoneLeases');
  const receiptsEl = document.getElementById('interopReceiptsList');
  const boundaryEl = document.getElementById('interopBoundaryNote');
  if (!pill || !peersMeta || !peersList || !leasesEl || !receiptsEl) return;

  if (!data) {
    pill.className = 'pill amber';
    pill.innerHTML = '<span class="dot"></span>OFFLINE FALLBACK';
    peersMeta.textContent = `Trusted Peers: offline (${offlineErr || 'console endpoint unavailable'})`;
    peersList.innerHTML = '<span class="muted" style="font-size:12px">Server offline: peer ring unavailable.</span>';
    leasesEl.innerHTML = '<span class="zone-lease-pill keepout"><span class="dot"></span>KEEP-OUT (FAIL-CLOSED) · offline</span>';
    receiptsEl.innerHTML = '<div class="muted" style="font-size:12px">Offline fallback active: no live causal receipts fetched.</div>';
    return;
  }

  const peers = Array.isArray(data.trusted_peers) ? data.trusted_peers : [];
  const activePeers = Number(data.active_peers_count ?? peers.filter(p => !p.revoked).length);
  const revokedPeers = Number(data.revoked_peers_count ?? peers.filter(p => p.revoked).length);
  const demoted = (data.demoted_leaders && typeof data.demoted_leaders === 'object') ? Object.keys(data.demoted_leaders) : [];
  const zl = (data.zone_leases && typeof data.zone_leases === 'object') ? data.zone_leases : {};
  const zonesObj = (zl.zones && typeof zl.zones === 'object') ? zl.zones : {};
  const zoneEntries = Object.entries(zonesObj);
  const activeLeases = Number(zl.active_lease_count ?? zoneEntries.filter(([, z]) => z && z.status === 'HELD').length);

  pill.className = 'pill ' + (activeLeases > 0 ? 'green' : 'blue');
  pill.innerHTML = `<span class="dot"></span>${activePeers} PEERS · ${activeLeases} LEASE${activeLeases === 1 ? '' : 'S'}`;

  peersMeta.textContent =
    `follower=${data.follower_id || 'cell'} · key=${data.follower_key_id || 'ed25519'} · ` +
    `Trusted Peers: ${activePeers} active / ${revokedPeers} revoked` +
    (demoted.length ? ` · demoted=${demoted.join(',')}` : '');

  if (peers.length) {
    peersList.innerHTML = peers.map(p => {
      const revoked = Boolean(p.revoked);
      const cls = revoked ? 'pill red' : 'pill green';
      const acts = Array.isArray(p.allowed_actions) ? p.allowed_actions.length : 0;
      return `<span class="${cls}" title="key=${escHtml(p.key_id || '')} · actions=${escHtml((p.allowed_actions || []).join(', '))}"><span class="dot"></span>${escHtml(p.peer_id)} · ${revoked ? 'REVOKED' : acts + ' actions'}</span>`;
    }).join('');
  } else {
    peersList.innerHTML = '<span class="muted" style="font-size:12px">0 trusted peers registered · Zero Implicit Trust (Leaders Propose; Followers Gate)</span>';
  }

  if (zoneEntries.length) {
    leasesEl.innerHTML = zoneEntries.map(([zid, z]) => {
      const held = Boolean(z && z.status === 'HELD' && Number(z.remaining_ms || 0) > 0);
      if (held) {
        return `<span class="zone-lease-pill held"><span class="dot"></span>${escHtml(zid)} · ${escHtml(z.holder_robot_id || '?')} · ${Number(z.remaining_ms || 0)} ms TTL</span>`;
      }
      const revTxt = z && z.last_revocation_reason ? ` · ${z.last_revocation_reason}` : '';
      return `<span class="zone-lease-pill keepout"><span class="dot"></span>${escHtml(zid)} · KEEP-OUT (FAIL-CLOSED)${escHtml(revTxt)}</span>`;
    }).join('');
  } else {
    leasesEl.innerHTML = '<span class="zone-lease-pill keepout"><span class="dot"></span>DEFAULT: KEEP-OUT (FAIL-CLOSED) · monotonic 500–5000 ms TTL</span>';
  }

  const receipts = Array.isArray(data.recent_receipts) ? data.recent_receipts.slice(-6).reverse() : [];
  if (receipts.length) {
    receiptsEl.innerHTML = receipts.map(r => {
      const dec = String(r.decision || 'DENY').toUpperCase();
      const parentId = r.parent_robot_id || 'unknown_leader';
      const rc = r.reason_code || 'OK';
      const act = r.action || '';
      const shaShort = String(r.parent_proposal_sha256 || '').slice(0, 10);
      return `
        <div class="e03-row">
          <span><b>${escHtml(parentId)}</b> &rarr; <span class="badge ${escHtml(dec)}">${escHtml(dec)}</span> &middot; <code>${escHtml(rc)}</code></span>
          <span class="muted">${escHtml(act)}${shaShort ? ' · ' + escHtml(shaShort) : ''}</span>
        </div>`;
    }).join('');
  } else {
    receiptsEl.innerHTML = '<div class="muted" style="font-size:12px">No dual-signed CausalReceipts evaluated yet.</div>';
  }

  if (boundaryEl && data.iso_13850_safety_boundary) {
    boundaryEl.textContent = 'ISO 10218-2 / ISO 13850 (0 PL/SIL): ' + String(data.iso_13850_safety_boundary);
  }
}

function renderSensorFabricCard(data, offlineErr = null) {
  const pill = document.getElementById('sensorFabricGatePill');
  const summaryEl = document.getElementById('sensorFabricGateSummary');
  const listEl = document.getElementById('sensorFabricList');
  const bytesPill = document.getElementById('sensorFabricBytesPill');
  const previewEl = document.getElementById('sensorFabricAiPreview');
  const shaEl = document.getElementById('sensorFabricManifestSha');
  const boundaryEl = document.getElementById('sensorFabricBoundaryNote');
  if (!pill || !summaryEl || !listEl || !bytesPill || !previewEl || !shaEl) return;

  if (!data) {
    pill.className = 'pill amber';
    pill.innerHTML = '<span class="dot"></span>OFFLINE FALLBACK';
    summaryEl.textContent = `Hard Gate Status: offline (${offlineErr || 'sensor fabric endpoint unavailable'})`;
    listEl.innerHTML = '<div class="muted" style="font-size:12px">Offline fallback active: no live fabric telemetry.</div>';
    bytesPill.className = 'badge PENDING';
    bytesPill.textContent = '0 B / 4,096 B';
    previewEl.textContent = '{}';
    shaEl.textContent = 'offline';
    return;
  }

  const hg = (data.hard_gates && typeof data.hard_gates === 'object') ? data.hard_gates : {};
  const passed = Boolean(hg.passed !== undefined ? hg.passed : data.ok);
  const violations = Array.isArray(hg.violations) ? hg.violations : [];
  const keepouts = Array.isArray(hg.dynamic_keepouts) ? hg.dynamic_keepouts : [];
  const warnings = Array.isArray(hg.warnings) ? hg.warnings : [];
  const sensors = Array.isArray(data.sensors) ? data.sensors : [];
  const aiCtx = (data.ai_context && typeof data.ai_context === 'object') ? data.ai_context : {};
  const ctxSensors = (aiCtx.sensors && typeof aiCtx.sensors === 'object') ? aiCtx.sensors : {};

  pill.className = 'pill ' + (passed ? 'green' : 'red');
  pill.innerHTML = `<span class="dot"></span>HARD GATE: ${passed ? 'ALLOW' : 'DENY'}`;

  const reasonStr = violations.length ? ` · denies=${(hg.reason_codes || []).join(', ')}` : '';
  summaryEl.textContent =
    `Hard Gate Status: ${passed ? 'ALLOW' : 'DENY'} · ${sensors.length} sensor${sensors.length === 1 ? '' : 's'} · ` +
    `${keepouts.length} dynamic keep-out${keepouts.length === 1 ? '' : 's'} · ${warnings.length} advisory warn${warnings.length === 1 ? '' : 's'}${reasonStr}`;

  if (sensors.length) {
    listEl.innerHTML = sensors.map(s => {
      const sid = String(s.sensor_id || '');
      const crit = String(s.criticality || 'hard_gate');
      const isHard = crit === 'hard_gate';
      const cs = ctxSensors[sid] || {};
      const isStale = Boolean(cs.stale);
      return `
        <div class="e03-row">
          <span><b>${escHtml(sid)}</b> &middot; <code>${escHtml(s.modality || '')}</code> <span class="badge ${isHard ? 'DENY' : 'PENDING'}">${escHtml(crit)}</span></span>
          <span>TTL ${Number(s.freshness_ttl_ms || 0)} ms &middot; <span class="badge ${isStale ? 'STALE' : 'FRESH'}">${isStale ? 'STALE' : 'FRESH'}</span></span>
        </div>`;
    }).join('');
  } else {
    listEl.innerHTML = '<div class="muted" style="font-size:12px">0 fabric sensors registered · run <code>robot-gate sensors propose --id front_lidar --modality spatial_3d</code></div>';
  }

  const compactJson = JSON.stringify(aiCtx);
  let byteLen = compactJson.length;
  try {
    if (typeof TextEncoder !== 'undefined') {
      byteLen = new TextEncoder().encode(compactJson).length;
    }
  } catch (_) {}
  const withinBudget = byteLen <= 4096;
  bytesPill.className = 'badge ' + (withinBudget ? 'ALLOW' : 'DENY');
  bytesPill.textContent = `${byteLen.toLocaleString()} B / 4,096 B (${withinBudget ? '<= 4,096 B' : 'OVER'})`;
  previewEl.textContent = JSON.stringify(aiCtx, null, 2);

  const mSha = String(data.manifest_sha256 || hg.manifest_sha256 || aiCtx.manifest_sha256 || 'n/a');
  shaEl.textContent = mSha.length > 24 ? `${mSha.slice(0, 20)}…` : mSha;
  shaEl.title = mSha;

  if (boundaryEl && data.iso_13850_safety_boundary) {
    const stmt = typeof data.iso_13850_safety_boundary === 'object'
      ? (data.iso_13850_safety_boundary.statement || '')
      : String(data.iso_13850_safety_boundary);
    if (stmt) boundaryEl.textContent = 'ISO 13850 (0 PL/SIL): ' + stmt;
  }
}

async function refreshEnvelope03Panels() {
  const [interopRes, fabricRes] = await Promise.allSettled([
    api('/v1/interop/status'),
    api('/v1/sensors/fabric'),
  ]);
  if (interopRes.status === 'fulfilled' && interopRes.value && interopRes.value.ok) {
    renderInteropCard(interopRes.value.data);
  } else {
    const errTxt = interopRes.status === 'rejected'
      ? String(interopRes.reason || 'network error')
      : ('HTTP ' + (interopRes.value ? interopRes.value.status : 'err'));
    renderInteropCard(null, errTxt);
  }
  if (fabricRes.status === 'fulfilled' && fabricRes.value && fabricRes.value.ok) {
    renderSensorFabricCard(fabricRes.value.data);
  } else {
    const errTxt = fabricRes.status === 'rejected'
      ? String(fabricRes.reason || 'network error')
      : ('HTTP ' + (fabricRes.value ? fabricRes.value.status : 'err'));
    renderSensorFabricCard(null, errTxt);
  }
}

const PLACE_WORDS = { robot: 'At the arm', terminal: 'On the Pi', phone: 'On the phone', console: 'On the console page' };

async function copyNextStepCmd() {
  const cmdEl = document.getElementById('nextStepCmd');
  const btn = document.getElementById('nextStepCopyBtn');
  const txt = cmdEl ? String(cmdEl.textContent || '').trim() : '';
  if (!txt || !btn) return;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
    } else {
      const ta = document.createElement('textarea');
      ta.value = txt;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
  } catch (_) {
    btn.textContent = 'Select above';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
  }
}

function renderNextStep(ready) {
  const card = document.getElementById('nextStepCard');
  if (!card) return;
  const steps = (ready && Array.isArray(ready.checklist)) ? ready.checklist : null;
  const placeEl = document.getElementById('nextStepPlace');
  const textEl = document.getElementById('nextStepText');
  const cmdRowEl = document.getElementById('nextStepCmdRow');
  const cmdEl = document.getElementById('nextStepCmd');
  const whyEl = document.getElementById('nextStepWhy');
  const metaEl = document.getElementById('nextStepMeta');
  const listEl = document.getElementById('nextStepList');
  const hint = document.getElementById('holdReleaseHint');
  if (hint) {
    hint.classList.toggle('show', Boolean(ready && ready.hold_latched));
    const smr = ready && ready.stop_means;
    if (smr && smr.kind && smr.kind !== 'hardwired_estop' && smr.usable !== false) {
      const where = smr.kind === 'none' ? 'stand at the robot'
        : (smr.kind === 'power_switch' ? 'stand at the robot with the power switch within reach'
          : 'stand at the robot with the plug or battery within reach');
      hint.textContent = 'HOLD is on. To release it, ' + where + ' and run robot-gate hold release on the Pi '
        + '(it finds the clear token itself), or press RELEASE SOFTWARE HOLD here with the clear token. '
        + String(smr.sentence || '');
    }
  }
  if (!steps) {
    placeEl.textContent = 'On the Pi';
    textEl.textContent = 'This gate does not serve the bring-up list. Run robot-gate status on the Pi.';
    cmdEl.hidden = true;
    if (cmdRowEl) cmdRowEl.hidden = true;
    whyEl.textContent = '';
    if (metaEl) { metaEl.textContent = ''; metaEl.hidden = true; }
    listEl.textContent = '';
    return;
  }
  const now = steps.find(s => s.status === 'now') || null;
  card.classList.toggle('hold', Boolean(now && now.id === 'hold_release'));
  card.classList.toggle('done', Boolean(now && now.id === 'ready'));
  placeEl.textContent = now ? (PLACE_WORDS[now.place] || now.place) : 'On the Pi';
  textEl.textContent = now ? String(now.action || now.instruction || '') : 'Nothing is waiting.';
  if (now && now.command) {
    cmdEl.textContent = now.command;
    cmdEl.hidden = false;
    if (cmdRowEl) cmdRowEl.hidden = false;
  } else {
    cmdEl.hidden = true;
    if (cmdRowEl) cmdRowEl.hidden = true;
  }
  const plain = (ready && ready.plain) || {};
  const why = [];
  if (ready.hold_latched && plain.hold) why.push(String(plain.hold));
  if (plain.live_check && !(ready.live_check && ready.live_check.valid)) why.push(String(plain.live_check));
  whyEl.textContent = why.join(' ');
  if (metaEl) {
    const metaParts = [];
    if (ready.stop_means && ready.stop_means.sentence) {
      metaParts.push('Stop means: ' + String(ready.stop_means.sentence));
    }
    if (ready.change_hold && ready.change_hold.enabled) {
      metaParts.push(ready.change_hold.blocked ? 'Change Check: open change waiting (run robot-gate change)' : 'Change Check: ok');
    }
    metaParts.push('Terminal: robot-gate status');
    metaEl.textContent = metaParts.join(' | ');
    metaEl.hidden = metaParts.length === 0;
  }
  listEl.textContent = '';
  const marks = { done: 'done', now: 'NOW', later: 'later', blocked: 'blocked' };
  steps.forEach(s => {
    const li = document.createElement('li');
    li.className = 'st-' + String(s.status || '');
    li.textContent = (marks[s.status] || '') + ': ' + String(s.instruction || '');
    listEl.appendChild(li);
  });
}

async function refreshNextStep() {
  try {
    const r = await api('/v1/ready');
    renderNextStep(r.ok ? r.data : null);
  } catch (_) {
    renderNextStep(null);
  }
}

async function refreshAll() {
  refreshNextStep();
  const r = await api('/v1/console/state');
  if (r.ok) {
    STATE = r.data;
    renderTopBar(STATE);
    renderKpiStrip(STATE);
    renderPolicyDiffCard(STATE);
    renderHandHalStrip(STATE);
    renderEmbodimentAdaptiveLayout(STATE);
    renderEnvelope(STATE);
    renderTrustLadder(STATE.trust_ladder || {});
    renderDryRunAndFrozenSkills(STATE);
    renderRatchet(STATE.semantic_ratchet || {});
    renderEndEffectorsAndSensors(STATE);
    renderStages(STATE.latest_gate_receipt);
    renderActuators(STATE);
    renderGripperPanel(STATE);
    renderBobArmPanel(STATE);
    if (STATE.camera) renderCameraStatus(STATE.camera);
    const cg = document.getElementById('chatGatePill');
    if (cg) {
      const rk = STATE.rust_kernel || {};
      const tl = (STATE.trust_ladder && STATE.trust_ladder.active && STATE.trust_ladder.active.level_name) || 'L0_OBSERVE';
      cg.className = 'pill ' + (rk.active ? 'green' : 'amber');
      cg.innerHTML = `<span class="dot"></span>${rk.active ? 'Rust graft-core active' : 'Python gate'} · ${escHtml(tl)}`;
    }
  }
  await Promise.all([renderAudit(), refreshEnvelope03Panels()]);
}

async function toggleSoftwareHold() {
  if (STATE && STATE.estop_latched) {
    await releaseHold();
  } else {
    const r = await api('/v1/hold', { method: 'POST', body: JSON.stringify({ reason: 'console_operator_hold' }) });
    if (r.ok) toast('SOFTWARE HOLD LATCHED (mode=sim · paired with hardwired ISO 13850 E-stops)', 4500);
  }
  await refreshAll();
}

async function recordCleanRun() {
  // Clean runs are gate-internal: an allowed dry run at L0, and a live move the gate dispatched
  // under a signed approval at L1+. Nobody can log one by hand (POST /v1/trust/record-run is 403).
  toast('robot-gate records clean runs itself: one allowed dry run at L0, then live moves it ran under a signed approval.', 6000);
  await refreshAll();
}

async function promoteTrust() {
  const operator = document.getElementById('operatorInput').value || 'shop_operator';
  const estopOk = isKillSwitchConfirmed();
  const hashInp = document.getElementById('frozenSkillHashInput');
  const frozenHash = hashInp ? hashInp.value.trim() : '';
  const body = {
    operator,
    hardware_estop_verified: estopOk,
    confirm_hardware_estop: estopOk,
  };
  if (frozenHash) body.frozen_skill_hash = frozenHash;
  const r = await api('/v1/trust/promote', {
    method: 'POST',
    body: JSON.stringify(body),
  });
  if (r.ok) {
    toast(`Promoted ${r.data.from} -> ${r.data.to} (signed by ${operator})`, 4200);
  } else {
    toast('Promote refused: ' + (r.data.detail || r.status), 5200);
  }
  await refreshAll();
}

async function demoteTrust() {
  const operator = document.getElementById('operatorInput').value || 'shop_operator';
  const r = await api('/v1/trust/demote', {
    method: 'POST',
    body: JSON.stringify({ operator, reason: 'console_operator_freeze_demote' }),
  });
  if (r.ok) toast(`Demoted ${r.data.from} -> ${r.data.to}`, 4000);
  await refreshAll();
}

async function approveRatchet(itemId) {
  const operator = document.getElementById('operatorInput').value || 'shop_operator';
  const r = await api('/v1/ratchet/approve', {
    method: 'POST',
    body: JSON.stringify({ item_id: itemId, operator }),
  });
  if (r.ok) {
    if (HIGHLIGHT_RATCHET_ID === itemId) HIGHLIGHT_RATCHET_ID = null;
    toast(`Crystallized ${itemId} into permanent deterministic rule (${(r.data.registry_head_sha256 || '').slice(0, 10)})`, 4500);
  } else {
    toast('Ratchet error: ' + (r.data.detail || r.status), 4500);
  }
  await refreshAll();
}

async function dismissRatchet(itemId) {
  const operator = document.getElementById('operatorInput').value || 'shop_operator';
  const r = await api('/v1/ratchet/dismiss', {
    method: 'POST',
    body: JSON.stringify({ item_id: itemId, operator, reason: 'operator_dismissed_in_console' }),
  });
  if (r.ok) toast(`Dismissed ${itemId} (logged to audit chain)`);
  await refreshAll();
}

async function exportEv03Bundle() {
  const r = await api('/v1/audit/export-ev03');
  if (!r.ok) {
    toast('EV-03 export failed: ' + (r.data.detail || r.status), 4500);
    return;
  }
  const blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `graft-ev03-bundle-${(r.data.bundle_sha256 || 'offline').slice(0, 12)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  toast(`Exported EV-03 bundle · sha256=${(r.data.bundle_sha256 || '').slice(0, 14)}`, 4500);
}

async function runCheck(live = false) {
  toast(live ? 'Probing live bus + running 4-stage check...' : 'Running 4-stage check...');
  const r = await api('/v1/check', { method: 'POST', body: JSON.stringify({ live }) });
  if (r.ok) {
    renderStages(r.data);
    toast(
      r.data.passed
        ? 'All 4 checks passed - receipt signed'
        : (r.data.sim_only_passed
            ? 'Sim-only check OK - Stage 2 hardware_drift is NOT_MEASURED (run live check before arming)'
            : 'Check failed - see blocking stage'),
      4500
    );
  } else {
    toast('Check error: ' + (r.data.detail || r.status), 4500);
  }
  await refreshAll();
}

async function toggleArm() {
  const st = await api('/v1/status');
  if (st.ok && st.data.mode === 'armed') {
    await api('/v1/disarm', { method: 'POST' });
    toast('Disarmed back to SIM SAFE');
  } else {
    const r = await api('/v1/arm', { method: 'POST' });
    if (r.ok) toast('ARMED - fresh receipt verified');
    else toast('ARM REFUSED (HTTP ' + r.status + '): ' + (r.data.detail || 'check needed'), 5000);
  }
  await refreshAll();
}

async function invokeAction(payload) {
  const r = await api('/v1/invoke', { method: 'POST', body: JSON.stringify(payload) });
  const box = document.getElementById('invokeOut');
  if (r.ok) {
    const d = r.data;
    LAST_PT = { xyz: payload.target_xyz_m, decision: d.decision };
    box.className = 'invoke-out ' + (d.decision === 'ALLOW' ? 'allow' : 'deny');
    box.textContent = `${d.decision}  tool=${payload.tool}  target=${JSON.stringify(payload.target_xyz_m)}  h(x)=${d.cbf_margin_h_m ?? 'n/a'}m  mode=${d.mode}\nreason: ${d.reason}\naudit_hash: ${d.audit_hash}`;
    if (STATE && STATE.envelope) {
      drawCanvas('svgXY', [0, 1], STATE.envelope.workspace, STATE.envelope.exclusions, STATE.live_meshes || [], LAST_PT);
      drawCanvas('svgXZ', [0, 2], STATE.envelope.workspace, STATE.envelope.exclusions, STATE.live_meshes || [], LAST_PT);
    }
    await refreshAll();
    return d;
  }
  await refreshAll();
  return null;
}

async function runDriftDryRun() {
  const r = await api('/v1/drift-dry-run', { method: 'POST' });
  const box = document.getElementById('driftOut');
  box.style.display = 'block';
  box.className = 'invoke-out deny';
  box.textContent = 'DRIFT DRY-RUN (live profile untouched) -> passed=' + r.data.passed + '\n' + (r.data.failures || []).map(f => '• ' + f).join('\n');
}

async function verifyAudit() {
  const r = await api('/v1/audit/verify');
  toast(r.data.valid ? `Audit chain INTACT (${r.data.record_count} records)` : `TAMPER DETECTED: ${r.data.error}`, 4500);
  await renderAudit();
}

async function tamperDryRun() {
  const r = await api('/v1/audit/tamper-dry-run', { method: 'POST' });
  toast(`Dry-run 1-byte tamper detected: valid=${r.data.valid} (${r.data.error})`, 5200);
}

// --- Pairing, approver enrollment and full auto (console only) -------------
function escapeText(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

async function pairBegin() {
  const token = getSessionClearToken(false);
  if (!token) { toast('Pairing needs the clear token typed here at the console.', 4200); return; }
  const r = await api('/v1/pair/begin', { method: 'POST', headers: { 'X-Graft-Clear-Token': token }, body: '{}' });
  const box = document.getElementById('pairQrBox');
  if (!r.ok) {
    if (r.status === 401) { try { sessionStorage.removeItem('graft_clear_token'); } catch (_) {} }
    box.textContent = 'Pairing refused (' + r.status + '): ' + (r.data.detail || r.data.reason || '');
    return;
  }
  const d = r.data;
  const img = d.qr_svg_data_uri ? '<img alt="Pairing QR" style="width:220px;height:220px;background:#fff" src="' + escapeText(d.qr_svg_data_uri) + '">' : '';
  box.innerHTML = img +
    '<div style="margin-top:6px;font-size:12px">Gate: ' + escapeText(d.qr.gate_url) +
    '<br>TLS pin: ' + escapeText(d.qr.tls_sha256 || 'none (loopback only)') +
    '<br>Auth QR session: ' + escapeText(d.qr.auth_qr_session_id) +
    '<br>Expires in 120 s. One use.' +
    (d.warning ? '<br><b>' + escapeText(d.warning) + '</b>' : '') + '</div>';
}

async function showTlsFingerprint() {
  const token = getSessionClearToken(false);
  if (!token) return;
  const r = await api('/v1/console/tls', { headers: { 'X-Graft-Clear-Token': token } });
  toast(r.ok ? (r.data.tls ? 'TLS SHA-256: ' + r.data.display : 'This gate is not serving TLS (serve --tls).') : 'Refused (' + r.status + ')', 9000);
}

async function refreshEnrollments() {
  const r = await api('/v1/pair/enrollments');
  const list = document.getElementById('enrollList');
  if (!list || !r.ok) return;
  const rows = r.data.enrollments || [];
  if (!rows.length) { list.innerHTML = '<div class="muted" style="font-size:12px">No phone is waiting.</div>'; return; }
  list.innerHTML = rows.map(e =>
    '<div style="margin-bottom:8px"><b>' + escapeText(e.device_label || e.principal_id) + '</b> (' + escapeText(e.key_storage) + ')' +
    '<div style="font-family:monospace;font-size:14px;letter-spacing:1px">' + escapeText(e.fingerprint_display) + '</div>' +
    (e.match_code_supported
      ? '<div class="muted" style="font-size:12px">Type the match code in the terminal: robot-gate phone pair</div></div>'
      : '<button type="button" class="primary" data-pid="' + escapeText(e.pairing_id) + '" data-fp="' + escapeText(e.fingerprint) + '" onclick="enrollConfirm(this)">Fingerprints match: enroll</button></div>')
  ).join('');
}

async function enrollConfirm(btn) {
  const pid = btn.getAttribute('data-pid');
  const fp = btn.getAttribute('data-fp');
  const ok = window.confirm('Compare every group of the fingerprint on the phone with the one on this screen.\n\nThey match exactly?');
  if (!ok) { toast('Enrollment cancelled. Nothing was written.', 4000); return; }
  const token = getSessionClearToken(false);
  if (!token) return;
  const opEl = document.getElementById('operatorInput');
  const operator = opEl ? (opEl.value || '').trim() : '';
  const r = await api('/v1/approvers/enroll', {
    method: 'POST',
    headers: { 'X-Graft-Clear-Token': token },
    body: JSON.stringify({ pairing_id: pid, fingerprint: fp, tier: 'commission', operator: operator || 'console' }),
  });
  toast(r.ok ? 'Approver enrolled. ROBOT.md re-signed; the cell is at L0.' : 'Enrollment refused: ' + (r.data.reason || r.data.detail || r.status), 6000);
  refreshEnrollments();
}

async function refreshFullAuto() {
  const r = await api('/v1/autonomy/full-auto');
  if (!r.ok) return;
  const d = r.data;
  const pill = document.getElementById('fullAutoPill');
  const out = document.getElementById('fullAutoOut');
  if (!pill || !out) return;
  pill.textContent = d.full_auto_on ? 'FULL AUTO ON' : 'OFF';
  pill.className = 'badge ' + (d.full_auto_on ? 'DENY' : 'PENDING');
  if (d.full_auto_on) {
    out.textContent = d.display_line + '\nTime left: ' + Math.round(d.time_left_s / 60) + ' min · phone heartbeat ' +
      d.heartbeat_age_s + ' s ago (limit ' + d.heartbeat_timeout_s + ' s) · approver ' + d.principal_id;
  } else {
    const why = (d.offer_blockers || []).join('; ');
    out.textContent = 'Full auto is off.' + (d.last_end ? ' Last end: ' + d.last_end.code + ' (' + d.last_end.reason + ').' : '') +
      (d.offered ? ' Offered: the approver can turn it on from the phone with Face ID.' : (why ? ' Not offered: ' + why + '.' : ''));
  }
}

async function fullAutoHold() {
  const r = await api('/v1/hold', { method: 'POST', body: JSON.stringify({ reason: 'console_full_auto_hold' }) });
  toast(r.ok ? 'Software HOLD latched. Full auto ended. Use the red E-stop for emergencies.' : 'HOLD FAILED: use the red E-stop.', 6000);
  refreshFullAuto();
}

async function fullAutoEnd() {
  const r = await api('/v1/autonomy/full-auto/end', { method: 'POST', body: JSON.stringify({ reason: 'console_turned_off' }) });
  toast(r.ok ? 'Full auto turned off.' : 'Refused (' + r.status + ')', 4000);
  refreshFullAuto();
}

setInterval(() => { if (!document.hidden) { refreshFullAuto(); refreshEnrollments(); } }, 2000);
refreshFullAuto();
refreshEnrollments();

initTheme();
refreshAll().then(() => {
  if (STATE && STATE.envelope && isBobEmbodiment(STATE.envelope.embodiment)) {
    readLiveServoBus(true);
  }
});
fetchVaultStatusBadge();
initCameraFeed();

// Visibility-aware 2-second live polling (pauses automatically when tab is hidden)
setInterval(() => {
  if (!document.hidden && !POLL_IN_FLIGHT) {
    POLL_IN_FLIGHT = true;
    refreshAll().finally(() => { POLL_IN_FLIGHT = false; });
  }
}, 2000);

document.addEventListener('visibilitychange', () => {
  const pill = document.getElementById('livePollPill');
  if (pill) {
    pill.className = document.hidden ? 'pill amber' : 'pill green';
    pill.innerHTML = document.hidden
      ? '<span class="dot"></span>PAUSED · HIDDEN'
      : '<span class="dot pulse"></span>LIVE · 2s';
  }
  if (!document.hidden && !POLL_IN_FLIGHT) {
    POLL_IN_FLIGHT = true;
    refreshAll().finally(() => { POLL_IN_FLIGHT = false; });
  }
});
</script>
</body>
</html>
"""
