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
<title>GRAFT ROBOTICS Cell Console</title>
<style>
:root {
  color-scheme: light;
  --bg: #f5f2eb; --card: #fffdf9; --ink: #181715; --quiet: #57524a; --line: #cfc5b3; --edge: #6e685e;
  --moss: #1f6f4a; --stop: #b3261e; --amber: #9a4a06; --blue: #1d4ed8; --svg-grid: #e3dccb;
  --sans: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
}
body.night {
  color-scheme: dark;
  --bg: #141311; --card: #1d1b18; --ink: #f3efe6; --quiet: #b9b1a5; --line: #4a443b; --edge: #948b7d;
  --moss: #34d399; --stop: #ff7a6b; --amber: #fbbf24; --blue: #93b4ff; --svg-grid: #37322b;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
html { scroll-padding-top: 110px; -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 16px/1.5 var(--sans); }
h1, h2, h3, h4, p, ol, ul, dl, dd, figure { margin: 0; padding: 0; }
h2 { font-size: 24px; line-height: 1.25; letter-spacing: -.01em; }
h3 { font-size: 19px; line-height: 1.3; }
h4 { font-size: 16px; }
.quiet { color: var(--quiet); }
.num { font-variant-numeric: tabular-nums; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
a { color: inherit; }
:focus-visible { outline: 3px solid var(--ink); outline-offset: 3px; border-radius: 4px; }

button, select, input[type=text] {
  min-height: 44px; padding: 8px 16px; border: 1.5px solid var(--edge); border-radius: 6px;
  background: var(--card); color: var(--ink); font: 600 16px/1.25 var(--sans);
}
button { cursor: pointer; }
button:hover { border-color: var(--ink); }
button:disabled { border-style: dashed; color: var(--quiet); cursor: not-allowed; }
input[type=text] { font-weight: 400; min-width: 0; }
.row { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
.link { display: inline-flex; align-items: center; min-height: 44px; font-weight: 600; }

/* The quiet row, under the status block. */
#viewRow { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; padding: 8px 22px; border-top: 1px solid var(--line); border-bottom: 1px solid var(--line); }
#viewRow h1 { flex: 1 1 auto; display: flex; align-items: center; gap: 10px; font-size: 16px; font-weight: 600; color: var(--quiet); }
#oldNote { padding: 14px 22px 0; font-weight: 600; }

.page { padding: 26px 22px 60px; max-width: 1500px; }
.page > section { margin-bottom: 34px; }
.now-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 24px 48px; margin-top: 14px; }
.now-grid.alone { grid-template-columns: minmax(0, 1fr); max-width: 860px; }
.now-grid > div { display: flex; flex-direction: column; gap: 20px; }
.now-grid p { font-size: 18px; line-height: 1.45; }
#camBox img { display: block; width: 100%; max-width: 640px; border-radius: 6px; background: #181715; }
#camBox figcaption { margin-top: 6px; }
#oldNote { font-size: 18px; }

/* Getting ready: a shape and a word for each step. */
#stepsBox > summary { min-height: 44px; display: flex; align-items: center; gap: 10px; cursor: pointer; list-style: none; font-size: 19px; font-weight: 700; }
#stepsBox > summary::before { content: ""; width: 0; height: 0; border: 6px solid transparent; border-left: 9px solid var(--ink); border-right: 0; }
#stepsBox[open] > summary::before { transform: rotate(90deg); }
.steps { list-style: none; }
.steps li { display: grid; grid-template-columns: 24px 84px minmax(0, 1fr) auto; align-items: baseline; gap: 4px 8px; padding: 9px 0; border-bottom: 1px solid var(--line); }
.steps svg { width: 18px; height: 18px; align-self: center; }
.steps .word { font-size: 15px; }
.steps .where { color: var(--quiet); font-size: 15px; }
.steps .say { grid-column: 3 / -1; }
.steps li[data-s=now] { font-weight: 700; }
.steps li[data-s=now] .say, .steps li[data-s=now] .where { font-weight: 400; }
.steps li[data-s=later], .steps li[data-s=blocked], .steps li[data-s=done] { color: var(--quiet); }
.steps li[data-s=done] svg { color: var(--moss); }

/* Details: five closed groups. */
.group { border-top: 1.5px solid var(--edge); }
.group:last-of-type { border-bottom: 1.5px solid var(--edge); }
.group > summary { display: grid; grid-template-columns: 14px auto minmax(0, 1fr); align-items: center; gap: 12px; min-height: 60px; padding: 8px 4px; cursor: pointer; list-style: none; }
.group > summary::-webkit-details-marker, #stepsBox > summary::-webkit-details-marker { display: none; }
.group > summary::before { content: ""; width: 0; height: 0; border: 7px solid transparent; border-left: 10px solid var(--ink); border-right: 0; }
.group[open] > summary::before { transform: rotate(90deg); }
.group > summary b { font-size: 20px; }
.group > summary span { color: var(--quiet); font-size: 15px; }
.parts { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr)); gap: 34px 48px; padding: 12px 4px 34px; }
.part { min-width: 0; }
.part.wide { grid-column: 1 / -1; }
.part > * + * { margin-top: 12px; }
.part > .head { display: flex; align-items: center; gap: 6px; }
.help-btn { min-width: 44px; padding: 0; border-color: transparent; background: transparent; color: var(--quiet); font-size: 17px; }

.out { padding: 10px 14px; border-left: 4px solid var(--edge); background: var(--card); white-space: pre-line; overflow-wrap: anywhere; }
.out[data-ok=yes] { border-left-color: var(--moss); }
.out[data-ok=no] { border-left-color: var(--amber); }
code, pre, .hash { font-family: var(--mono); font-size: 15px; overflow-wrap: anywhere; }
pre { margin: 0; padding: 12px 14px; max-height: 460px; overflow: auto; border: 1px solid var(--line); border-radius: 6px; background: var(--card); font-size: 14px; white-space: pre-wrap; }
.cmd { display: flex; flex-wrap: wrap; gap: 8px; align-items: stretch; }
.cmd code { display: flex; align-items: center; min-height: 44px; padding: 8px 12px; border: 1.5px solid var(--line); border-radius: 6px; background: var(--card); font-weight: 600; user-select: all; }

.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 8px 10px 8px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: middle; }
th { color: var(--quiet); font-size: 15px; font-weight: 600; }
td.n, th.n { padding-right: 28px; text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
#actuatorsGrid table { max-width: 860px; }
.old td { color: var(--quiet); }
tr.selected td { background: var(--card); }
.replay-btn { min-width: 72px; }
dl.facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 18px; }
dl.facts dt { color: var(--quiet); }
dl.facts dd { overflow-wrap: anywhere; }
.list { list-style: none; }
.list > li { padding: 10px 0; border-bottom: 1px solid var(--line); }
.list > li > * + * { margin-top: 6px; }

.maps { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: 16px 28px; max-width: 1000px; }
.maps svg, .fr-svg { display: block; width: 100%; height: auto; border: 1px solid var(--line); border-radius: 6px; background: var(--card); }
.maps svg { cursor: crosshair; }
body.motors-on .maps svg { cursor: default; }
input[type=range] { width: 100%; height: 44px; accent-color: var(--ink); }
.check { display: flex; align-items: center; gap: 10px; min-height: 44px; }
.check input { width: 24px; height: 24px; }
.levels { list-style: none; }
.levels li { padding: 9px 0 9px 14px; border-left: 4px solid var(--line); color: var(--quiet); }
.levels li[aria-current] { border-left-color: var(--ink); color: var(--ink); }
.track { height: 12px; border: 1.5px solid var(--edge); border-radius: 6px; overflow: hidden; }
.track > i { display: block; height: 100%; background: var(--moss); }
#pairQrBox img { display: block; width: 240px; max-width: 100%; margin-bottom: 8px; background: #fff; }
.chat { max-height: 420px; overflow: auto; }
.chat:empty { display: none; }

/* One message line. It stays until it is closed or replaced. */
#toast { position: fixed; z-index: 58; left: 16px; bottom: 16px; max-width: min(620px, calc(100vw - 32px)); display: flex; align-items: center; gap: 12px; padding: 10px 10px 10px 18px; border-radius: 6px; background: var(--ink); color: var(--bg); font-size: 17px; }
#toast button { flex: none; border-color: var(--bg); background: transparent; color: var(--bg); }
#toast :focus-visible { outline-color: var(--bg); outline-offset: -6px; }

#helpPopover { position: fixed; z-index: 57; width: min(400px, calc(100vw - 24px)); padding: 16px 18px; border: 1.5px solid var(--edge); border-radius: 6px; background: var(--card); }
#helpPopover > * + * { margin-top: 8px; }

/* The record viewer opens under the status bar, never over HOLD. */
#flightRecorderBackdrop { position: fixed; z-index: 40; inset: 0; background: rgba(24, 23, 21, .45); }
#flightRecorderDrawer { position: fixed; z-index: 41; right: 0; bottom: 0; top: var(--bar-h, 88px); width: min(680px, 100vw); overflow: auto; padding: 18px 22px 28px; background: var(--bg); border-left: 1.5px solid var(--edge); }
#flightRecorderDrawer > * + * { margin-top: 14px; }
.fr-stage-pill { font-size: 15px; font-weight: 500; }
.fr-stage-pill[aria-pressed=true] { border-color: var(--ink); border-width: 2.5px; font-weight: 700; }

/* The big view: only the status block, for a screen on the wall. */
#leaveBig { display: none; }
body.big > *:not(#ggBar):not(#ggBody):not(#leaveBig):not(#toast) { display: none !important; }
/* A little smaller than the block's own wall sizes, so that the trust and stop lines still fit. */
body.big .gg-bar { min-height: 30vh; }
body.big .gg-strip { flex-wrap: wrap; padding: 2vh 4vw; }
body.big .gg-mark { width: max(40px, min(20vh, 10vw)); height: max(40px, min(20vh, 10vw)); }
body.big .gg-word { font-size: max(40px, min(20vh, 10vw)); }
body.big .gg-bar[data-status=hold_failed] .gg-word { font-size: max(30px, min(14vh, 6.5vw)); }
body.big .gg-name { font-size: 3.4vh; }
body.big .gg-body { padding: 3vh 4vw 9vh; }
body.big .gg-reason, body.big .gg-urgent { max-width: none; font-size: max(28px, min(7.6vh, 4.6vw)); }
body.big .gg-urgent:not([hidden]) + .gg-reason { font-size: max(22px, min(4.6vh, 3vw)); }
body.big .gg-step { font-size: max(20px, min(4.6vh, 2.8vw)); }
body.big .gg-code, body.big .gg-screen, body.big .gg-trust, body.big .gg-stop { font-size: max(17px, min(3.4vh, 2.4vw)); }
body.big .gg-act { font-size: max(17px, min(3vh, 2.2vw)); }
body.big .gg-next, body.big .gg-trust { margin-top: 2.4vh; }
body.big #leaveBig { display: block; position: fixed; right: 16px; bottom: 16px; z-index: 30; color: var(--quiet); }

/* With no camera picture, the steps stand beside the card and the last move. */
@media (min-width: 1000px) {
  .now-grid.alone:has(#waitBox:not([hidden]), #lastBox:not([hidden])) { max-width: none; }
  .now-grid.alone:has(#waitBox:not([hidden]), #lastBox:not([hidden])) > div { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 20px 48px; align-items: start; }
  .now-grid.alone:has(#waitBox:not([hidden]), #lastBox:not([hidden])) #stepsBox { grid-column: 2; grid-row: 1 / span 3; margin-top: -8px; }
  .now-grid.alone #waitBox, .now-grid.alone #lastBox { grid-column: 1; }
}
@media (max-width: 820px) {
  #viewRow, .page { padding-left: 14px; padding-right: 14px; }
  #viewRow svg { display: none; }
  #viewRow button { padding: 8px 12px; }
  #oldNote { padding-left: 14px; }
  .now-grid { grid-template-columns: minmax(0, 1fr); }
  .steps li { grid-template-columns: 22px 70px minmax(0, 1fr); }
  .steps .where { grid-column: 3; }
  .group > summary { grid-template-columns: 14px minmax(0, 1fr); }
  .group > summary span { grid-column: 2; }
}
@media (max-width: 430px) { #viewRow { gap: 8px; } #viewRow button { padding: 8px; font-size: 15px; } }
@media (prefers-reduced-motion: no-preference) { .group > summary::before, #stepsBox > summary::before { transition: transform .12s; } }
/* glance-card.css: copy, edit ui/glance-card.css */
/* The status block (ui/glance-card.js). This is the source; scripts/sync-glance-card.mjs copies it.
   The strip carries the status, like the light on top of a machine. Everything else is plain text. */
.gg {
  --gg-ink: #181715; --gg-quiet: #57524a; --gg-plate: #fffdf9; --gg-line: #bfb5a3;
  --gg-green: #1f6f4a; --gg-amber: #9a4a06; --gg-hold: #b3261e; --gg-failed: #181715; --gg-on: #ffffff;
  --gg-button: #c8321f; --gg-fill: var(--gg-amber);
  color: var(--gg-ink); font-family: var(--sans, var(--font-sans, system-ui, sans-serif));
}
.gg[data-theme="dark"] {
  --gg-ink: #f3efe6; --gg-quiet: #b9b1a5; --gg-plate: #1d1b18; --gg-line: #5b5449;
  --gg-green: #34d399; --gg-amber: #fbbf24; --gg-hold: #ff7a6b; --gg-failed: #ffffff; --gg-on: #181715;
}
.gg[data-status="green"] { --gg-fill: var(--gg-green); }
.gg[data-status="hold"] { --gg-fill: var(--gg-hold); }
.gg[data-status="hold_failed"] { --gg-fill: var(--gg-failed); }
.gg [hidden] { display: none; }
:where(.gg p) { margin: 0; }
.gg-one { white-space: nowrap; }

.gg-bar { position: sticky; top: 0; z-index: 60; display: flex; align-items: stretch; background: var(--gg-plate); border-bottom: 2px solid var(--gg-fill); }
.gg-strip {
  flex: 1 1 auto; min-width: 0; min-height: 84px; padding: 10px 20px;
  display: flex; align-items: center; gap: 4px 14px;
  background: var(--gg-fill); color: var(--gg-on); border: 3px solid var(--gg-fill);
}
/* Not a real cell: the same shape and color as an outline, never a filled strip. */
.gg[data-kind="practice"] .gg-strip { background: var(--gg-plate); color: var(--gg-fill); border-style: dashed; }
.gg-mark { flex: none; width: 48px; height: 48px; }
.gg-mark svg { display: block; width: 100%; height: 100%; }
.gg-word { flex: none; font-size: 34px; line-height: 1; font-weight: 800; letter-spacing: .01em; }
.gg-kind { flex: none; padding: 5px 9px; border: 2px solid currentColor; font-size: 16px; line-height: 1; font-weight: 700; }
.gg-name { flex: 1 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 18px; font-weight: 600; }
.gg-age { flex: none; font-size: 15px; font-variant-numeric: tabular-nums; }

.gg-plate { flex: none; display: flex; align-items: center; padding: 8px 12px; }
.gg-hold {
  min-width: 184px; min-height: 68px; padding: 0 24px; border: 0; border-radius: 6px; cursor: pointer;
  background: var(--gg-button); color: #fff; font: 800 28px/1 var(--sans, var(--font-sans, system-ui, sans-serif)); letter-spacing: .03em;
}
.gg-hold:hover { background: #a82716; }
.gg-hold:active { transform: translateY(1px); }
.gg-sending { flex: none; padding: 6px 10px; border-radius: 4px; background: var(--gg-ink); color: var(--gg-plate); font-size: 17px; line-height: 1.2; font-weight: 700; }
.gg button:focus-visible { outline: 4px solid var(--gg-ink); outline-offset: 3px; }

/* Wide: the reason, and beside it what to do. Below them the two quiet lines. */
.gg-body { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 26px 48px; align-items: start; padding: 30px 22px 28px; }
.gg-urgent { margin-bottom: 12px; font-size: 42px; line-height: 1.08; font-weight: 800; letter-spacing: -.015em; text-wrap: balance; }
.gg-reason { font-size: 34px; line-height: 1.18; font-weight: 700; letter-spacing: -.015em; text-wrap: balance; }
.gg-urgent:not([hidden]) + .gg-reason { font-size: 24px; line-height: 1.3; font-weight: 600; letter-spacing: 0; }
.gg-moving, .gg-also { margin-top: 10px; font-size: 20px; line-height: 1.35; font-weight: 600; }
.gg-next { padding-left: 24px; border-left: 4px solid var(--gg-fill); }
.gg-step { max-width: 52ch; font-size: 21px; line-height: 1.4; }
.gg-place { margin-right: .3em; font-weight: 700; }
.gg-screen { margin-top: 2px; color: var(--gg-quiet); font-size: 17px; line-height: 1.4; }
.gg-cmd { display: flex; flex-wrap: wrap; align-items: stretch; gap: 8px; margin-top: 12px; }
.gg-code {
  min-height: 48px; padding: 11px 14px; border: 1.5px solid var(--gg-line); border-radius: 6px; white-space: pre-wrap;
  background: var(--gg-plate); font: 600 18px/1.3 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; user-select: all;
}
.gg-copy, .gg-act { min-height: 48px; padding: 0 20px; border-radius: 6px; cursor: pointer; font: 700 17px/1.2 var(--sans, var(--font-sans, system-ui, sans-serif)); }
.gg-copy { border: 1.5px solid var(--gg-ink); background: transparent; color: var(--gg-ink); }
.gg-act { margin-top: 14px; border: 0; background: var(--gg-ink); color: var(--gg-plate); }
.gg-trust, .gg-stop { font-size: 17px; line-height: 1.45; }
.gg-trust { font-weight: 600; }
.gg-stop { padding-left: 28px; color: var(--gg-quiet); }
.gg-said { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }

.gg-flash { animation: gg-flash 1.2s ease-out 1; }
@keyframes gg-flash { 0%, 100% { box-shadow: inset 0 0 0 0 var(--gg-on); } 30% { box-shadow: inset 0 0 0 16px var(--gg-on); } }
@media (prefers-reduced-motion: reduce) { .gg-flash { animation: none; } }

/* A card inside a chat: less room, the same words. HOLD keeps its height. */
.gg-compact .gg-strip { min-height: 78px; padding: 6px 14px; gap: 2px 12px; }
.gg-compact .gg-mark { width: 38px; height: 38px; }
.gg-compact .gg-word { font-size: 27px; }
.gg-compact .gg-name { font-size: 16px; }
.gg-compact .gg-hold { min-width: 140px; min-height: 64px; font-size: 25px; }
.gg-body.gg-compact { gap: 14px 28px; padding: 18px 16px 16px; }
.gg-compact .gg-urgent { margin-bottom: 8px; font-size: 30px; }
.gg-compact .gg-reason { font-size: 23px; }
.gg-compact .gg-urgent:not([hidden]) + .gg-reason { font-size: 18px; }
.gg-compact .gg-moving, .gg-compact .gg-also { margin-top: 8px; font-size: 16px; }
.gg-compact .gg-next { padding-left: 16px; }
.gg-compact .gg-step { font-size: 17px; }
.gg-compact .gg-screen, .gg-compact .gg-trust, .gg-compact .gg-stop { font-size: 15px; }
.gg-compact .gg-stop { padding-left: 20px; }
.gg-compact .gg-code { min-height: 44px; padding: 10px 12px; font-size: 16px; }
.gg-compact .gg-copy, .gg-compact .gg-act { min-height: 44px; padding: 0 16px; font-size: 16px; }

@media (max-width: 820px) {
  .gg-strip { flex-wrap: wrap; align-content: center; padding: 8px 12px; gap: 2px 10px; }
  .gg-mark { width: 34px; height: 34px; }
  .gg-word { font-size: 25px; }
  .gg-name { flex: 1 1 100%; font-size: 15px; }
  .gg-age { display: none; }
  .gg-sending { padding: 3px 8px; font-size: 15px; }
  .gg-plate { padding: 8px; }
  .gg-hold { min-width: 116px; padding: 0 14px; font-size: 24px; }
  .gg-body { display: block; padding: 20px 14px; }
  .gg-urgent { font-size: 32px; }
  .gg-reason { font-size: 26px; }
  .gg-next { margin-top: 18px; padding-left: 14px; }
  .gg-step { font-size: 19px; }
  .gg-trust { margin-top: 20px; }
  .gg-stop, .gg-compact .gg-stop { padding-left: 0; }
}

/* The big view: read it from across the room. */
.gg-bar.gg-wall { min-height: 46vh; }
.gg-wall .gg-strip { flex-wrap: wrap; align-content: center; gap: 1vh 3vw; padding: 3vh 4vw; }
.gg-wall .gg-mark { width: min(24vh, 13vw); height: min(24vh, 13vw); }
.gg-wall .gg-word { font-size: min(24vh, 13vw); }
.gg-wall[data-status="hold_failed"] .gg-word { font-size: min(14vh, 7.4vw); }
.gg-wall[data-status="hold_failed"] .gg-mark { width: min(15vh, 8vw); height: min(15vh, 8vw); }
.gg-wall .gg-kind { font-size: 4vh; padding: 1vh; }
.gg-wall .gg-name { flex: 1 1 100%; font-size: 4vh; }
.gg-wall .gg-age, .gg-wall .gg-sending { font-size: 3vh; }
.gg-wall .gg-hold { min-width: 22vw; min-height: 22vh; font-size: min(11vh, 6vw); }
.gg-body.gg-wall { display: block; padding: 4vh 4vw; }
.gg-wall .gg-reason, .gg-wall .gg-urgent { font-size: min(8vh, 5.2vw); }
.gg-wall .gg-urgent:not([hidden]) + .gg-reason { font-size: min(4.6vh, 3.2vw); }
.gg-wall .gg-next { margin-top: 3vh; padding-left: 2vw; border-left-width: 1vh; }
.gg-wall .gg-step { max-width: none; font-size: min(4.6vh, 3.2vw); }
.gg-wall .gg-code { font-size: min(3.6vh, 2.6vw); }
.gg-wall .gg-copy { display: none; }
.gg-wall .gg-screen, .gg-wall .gg-trust { font-size: min(3.4vh, 2.4vw); }
.gg-wall .gg-trust { margin-top: 3vh; }
.gg-wall .gg-stop { padding-left: 0; font-size: min(3.4vh, 2.4vw); }

/* A screen in high-contrast mode paints its own colors: keep the edges. */
@media (forced-colors: active) {
  .gg-strip, .gg-hold, .gg-act { border: 3px solid CanvasText; }
}
/* end glance-card.css */
</style>
</head>
<body>
<header id="ggBar"></header>
<section id="ggBody" aria-label="Status of this cell"></section>
<button type="button" id="leaveBig" onclick="setBig(false)">Leave the big view</button>

<div id="viewRow">
  <h1>
    <svg width="28" height="28" viewBox="0 0 128 128" fill="none" aria-hidden="true">
      <rect width="128" height="128" rx="28" fill="#181715"/>
      <path d="M 96.5 41.5 A 40 40 0 1 0 104 64 H 70" fill="none" stroke="#FFFDF9" stroke-width="15"/>
      <path d="M 64 24 A 40 40 0 0 1 92.3 35.7" fill="none" stroke="#3FB27F" stroke-width="15"/>
      <line x1="60" y1="14" x2="68" y2="38" stroke="#181715" stroke-width="4.5"/>
      <circle cx="64" cy="64" r="9.5" fill="#E85D2A"/>
    </svg>
    Cell Console
  </h1>
  <button type="button" id="bigBtn" onclick="setBig(true)" title="Key B. Only the status and HOLD, to read from across the shop.">Big view</button>
  <button type="button" id="themeBtn" onclick="toggleTheme()">Light or dark</button>
</div>
<p id="oldNote" hidden>Everything below is as old as the last answer.</p>

<main class="page">
<section id="nextStepCard" aria-labelledby="nowH" hidden>
  <h2 id="nowH">Now and next</h2>
  <div class="now-grid alone" id="nowGrid">
    <div>
      <div id="waitBox" hidden>
        <h3>Waiting for approval</h3>
        <p id="waitWhat"></p>
        <p id="waitWho" class="num"></p>
        <p id="waitDo"></p>
      </div>
      <div id="lastBox" hidden>
        <h3>Last move</h3>
        <p id="lastWhat"></p>
        <p id="lastHow"></p>
      </div>
      <details id="stepsBox" open>
        <summary id="stepsSum">Getting ready</summary>
        <ol id="stepsList" class="steps"></ol>
      </details>
    </div>
    <figure id="camBox" tabindex="-1" hidden>
      <img id="camImg" alt="Picture from the camera at the gripper"/>
      <figcaption id="camTime" class="quiet num"></figcaption>
    </figure>
  </div>
</section>

<section id="howtoDrawer" aria-labelledby="howH" hidden>
  <h2 id="howH">Try this practice cell</h2>
  <p>No robot is connected, and nothing moves. Press the buttons in order.</p>
  <ol class="list" style="max-width:860px">
    <li><button type="button" onclick="runHowtoAllow()">Try a point inside the bounds</button><p id="howtoAllow" class="out" hidden></p></li>
    <li><button type="button" onclick="runHowtoDeny()">Try a point in the keep-out zone</button><p id="howtoDeny" class="out" hidden></p></li>
    <li><button type="button" onclick="runHowtoHold()">Try HOLD</button><p id="howtoHold" class="out" hidden></p></li>
    <li><button type="button" onclick="runHowtoRatchet()">Add a sample hazard note</button><p id="howtoRatchet" class="out" hidden></p></li>
  </ol>
</section>

<section id="details" aria-labelledby="detH" hidden>
<h2 id="detH" style="margin-bottom:12px">Details</h2>

<details id="bobControlsDrawer" class="group">
  <summary><b>Bench</b><span>Camera, arm poses, gripper, Signed Bounds, dry run</span></summary>
  <div class="parts">
    <div class="part" id="camPart" hidden>
      <div class="head"><h3>Camera at the gripper</h3><button type="button" class="help-btn" data-help="gripper_camera" aria-label="About the camera" aria-expanded="false">?</button></div>
      <p id="camMeta" class="quiet"></p>
      <div class="row">
        <button type="button" id="camPauseBtn" onclick="toggleCameraPause()">Pause</button>
        <button type="button" onclick="refreshCameraNow()">Take a new picture</button>
        <button type="button" id="camModeBtn" onclick="toggleCameraMode()">Show video</button>
        <button type="button" onclick="downloadCameraSnapshot()">Save this picture</button>
      </div>
    </div>
    <div class="part" id="armPart" hidden>
      <div class="head"><h3>Arm poses</h3><button type="button" class="help-btn" data-help="live_bob_arm" aria-label="About arm poses" aria-expanded="false">?</button></div>
      <p>Check a pose against the Signed Bounds. <span id="armSay">The arm does not move from here.</span> A real move is a card on the phone.</p>
      <div class="row">
        <button type="button" onclick="sendBobArmPose('home')">Home</button>
        <button type="button" onclick="sendBobArmPose('ready')">Ready</button>
        <button type="button" onclick="sendBobArmPose('inspect_mat')">Inspect Mat</button>
        <button type="button" onclick="sendBobArmPose('retract')">Retract</button>
      </div>
      <label class="check" id="liveBox" hidden><input type="checkbox" id="liveChk"/> <span>Full auto is on: run it on the arm</span></label>
      <p id="bobArmOut" class="out" hidden></p>
    </div>
    <div class="part" id="gripPart" hidden>
      <div class="head"><h3>Gripper</h3><button type="button" class="help-btn" data-help="manual_gripper" aria-label="About the gripper" aria-expanded="false">?</button></div>
      <p id="gripMeta" class="num"></p>
      <label for="gripSlider">Open the jaw to <b id="gripSliderVal" class="num">50%</b></label>
      <input id="gripSlider" type="range" min="0" max="100" value="50" oninput="onGripperSliderInput(this.value)"/>
      <div class="row">
        <button type="button" onclick="sendGripperCommand('set', document.getElementById('gripSlider').value)">Check this opening</button>
        <button type="button" onclick="sendGripperCommand('open', 100)">Open (100%)</button>
        <button type="button" onclick="sendGripperCommand('set', 50)">Half (50%)</button>
        <button type="button" onclick="sendGripperCommand('close', 0)">Close (0%)</button>
      </div>
      <p id="gripperOut" class="out" hidden></p>
    </div>
    <div class="part wide">
      <div class="head"><h3>Signed Bounds</h3><button type="button" class="help-btn" data-help="envelope_bounds" aria-label="About the Signed Bounds" aria-expanded="false">?</button></div>
      <p id="boundsMeta" class="num"></p>
      <div class="maps">
        <figure><svg id="svgXY" viewBox="0 0 320 220" role="img" aria-label="The Signed Bounds from above"></svg><figcaption class="quiet">From above</figcaption></figure>
        <figure><svg id="svgXZ" viewBox="0 0 320 220" role="img" aria-label="The Signed Bounds from the side"></svg><figcaption class="quiet">From the side</figcaption></figure>
      </div>
      <p id="lidarMeta" hidden></p>
      <p id="testWhy"></p>
      <div class="row" id="quickChips"></div>
      <p id="invokeOut" class="out" hidden></p>
    </div>
    <div class="part" id="dryRunCard">
      <div class="head"><h3>Dry run before the motors are on</h3><button type="button" class="help-btn" data-help="plan_dry_run" aria-label="About the dry run" aria-expanded="false">?</button></div>
      <p>Checks a short plan, step by step, against the Signed Bounds. Nothing moves.</p>
      <div class="row">
        <button type="button" id="dryRunNominalBtn" onclick="runPlanDryRun('nominal')">Check a 3-step plan</button>
        <button type="button" id="dryRunViolationBtn" onclick="runPlanDryRun('violation')">Check a plan that breaks the bounds</button>
      </div>
      <p id="dryRunOut" class="out" hidden></p>
    </div>
    <div class="part" id="skillsPart" hidden>
      <h3>Frozen skills</h3>
      <ul id="frozenSkillsList" class="list"></ul>
    </div>
  </div>
</details>

<details id="gChecks" class="group">
  <summary><b>Checks and maintenance</b><span>Live check, HOLD, servos, changes to this cell</span></summary>
  <div class="parts">
    <div class="part">
      <div class="head"><h3>Live check</h3><button type="button" class="help-btn" data-help="live_check" aria-label="About the live check" aria-expanded="false">?</button></div>
      <p id="liveCheckSay"></p>
      <div class="row"><button type="button" id="liveCheckBtn" onclick="runCheck()">Run the live check</button><span id="liveCheckWhy"></span></div>
      <p id="liveCheckOut" class="out" hidden></p>
      <div id="stagesBox" hidden><h4 id="receiptMeta"></h4><ul id="stagesGrid" class="list"></ul><p id="diffBox" class="quiet" hidden></p></div>
    </div>
    <div class="part" id="holdPart">
      <div class="head"><h3>HOLD</h3><button type="button" class="help-btn" data-help="software_hold" aria-label="About HOLD" aria-expanded="false">?</button></div>
      <p id="holdSay"></p>
      <ul id="holdErrors" class="list" hidden></ul>
      <div id="releaseBox" class="row" hidden><button type="button" id="releaseBtn" onclick="releaseHold()">Release the HOLD here</button><span class="quiet">It asks first, and needs the clear token.</span></div>
      <p id="releaseOut" class="out" hidden></p>
    </div>
    <div class="part wide">
      <div class="head"><h3>Servos</h3><button type="button" class="help-btn" data-help="servo_bus" aria-label="About the servo readings" aria-expanded="false">?</button></div>
      <p id="profileMeta"></p>
      <div id="actuatorsGrid" class="scroll"></div>
      <div class="row">
        <button type="button" id="readLiveBusBtn" onclick="readLiveServoBus()">Read again</button>
        <button type="button" onclick="runDriftDryRun()">Try the drift check on made-up numbers</button>
      </div>
      <p id="driftOut" class="out" hidden></p>
    </div>
    <div class="part" id="policyDiffCard" hidden>
      <div class="head"><h3>Files changed since the last check</h3><button type="button" class="help-btn" data-help="policy_diff" aria-label="About changed files" aria-expanded="false">?</button></div>
      <p>A file this cell depends on is not the one the last check read: ROBOT.md, envelope.json, gate.yaml, or a file in skills/*.yaml. The live check no longer counts.</p>
      <dl class="facts"><dt>Files now</dt><dd id="policyFpLive" class="hash"></dd><dt>At the last check</dt><dd id="policyFpReceipt" class="hash"></dd></dl>
    </div>
    <div class="part" id="changePart" hidden>
      <h3>Change check</h3>
      <div id="changeSay"></div>
    </div>
    <div class="part" id="sensorPart" hidden>
      <h3>Sensors</h3>
      <div id="sensorList" class="scroll"></div>
    </div>
    <div class="part" id="ratchetCard" hidden>
      <div class="head"><h3>Hazard notes</h3><button type="button" class="help-btn" data-help="semantic_ratchet" aria-label="About hazard notes" aria-expanded="false">?</button></div>
      <ul id="ratchetInboxList" class="list"></ul>
      <div id="ratchetRulesBox" hidden><h4>Rules made from notes</h4><ul id="ratchetRulesList" class="list"></ul></div>
    </div>
  </div>
</details>

<details id="gSetup" class="group">
  <summary><b>Set up</b><span>Pair a phone, trust level, full auto, this screen</span></summary>
  <div class="parts">
    <div class="part" id="pairingCard">
      <h3>Pair a phone</h3>
      <p>Do it on the Pi. The command shows the code to scan, and asks for the match code.</p>
      <div class="cmd"><code>robot-gate phone pair</code><button type="button" data-copy>Copy</button></div>
      <p>Or show the code to scan here. It needs the clear token.</p>
      <div class="row">
        <button type="button" id="pairBeginBtn" onclick="pairBegin()">Show the pairing code</button>
        <button type="button" id="tlsFpBtn" onclick="showTlsFingerprint()">Show the TLS fingerprint</button>
      </div>
      <div id="pairQrBox" class="out" hidden></div>
      <h4>Phones that wait for you</h4>
      <div id="enrollList"></div>
    </div>
    <div class="part">
      <div class="head"><h3>Trust level</h3><button type="button" class="help-btn" data-help="trust_ladder" aria-label="About trust levels" aria-expanded="false">?</button></div>
      <p id="trustNow" style="font-weight:600"></p>
      <div id="trustGradBox" hidden><p id="trustGradLabel" class="num"></p><div class="track" aria-hidden="true"><i id="trustGradFill"></i></div></div>
      <div class="row">
        <button type="button" id="askLevelBtn" onclick="askPhone('L2')" hidden>Ask the phone for L2, with the motors on</button>
        <button type="button" id="disarmBtn" onclick="lockMotors()" hidden>Disarm (lock the motors)</button>
        <button type="button" id="btnDemoteL0" onclick="demoteBobToL0()" hidden>Demote to L0</button>
        <button type="button" id="demoteOneBtn" onclick="demoteTrust()" hidden>One level down</button>
      </div>
      <p id="trustOut" class="out" hidden></p>
      <ol id="trustLadderGrid" class="levels"></ol>
    </div>
    <div class="part">
      <h3>Full auto</h3>
      <p id="fullAutoOut"></p>
      <button type="button" id="fullAutoEndBtn" onclick="fullAutoEnd()" hidden>Turn off full auto</button>
    </div>
    <div class="part">
      <h3>This screen</h3>
      <p>For a tablet on the wall, open this address. It starts in the big view.</p>
      <div class="cmd"><code id="bigAddress"></code><button type="button" data-copy>Copy</button></div>
      <button type="button" onclick="toggleTheme()">Light or dark</button>
      <div class="row"><label for="operatorInput">Your name, for the records</label>
      <input id="operatorInput" type="text" value="Operator" oninput="OPERATOR_EDITED=true"/></div>
    </div>
  </div>
</details>

<details id="gRecords" class="group">
  <summary><b>Records</b><span>Audit log, record viewer, files to download</span></summary>
  <div class="parts">
    <div class="part wide">
      <div class="head"><h3>Audit log</h3><button type="button" class="help-btn" data-help="audit_ev03" aria-label="About the audit log" aria-expanded="false">?</button></div>
      <div id="auditStatus"></div>
      <div class="row">
        <label for="decisionFilter">Show</label>
        <select id="decisionFilter" onchange="renderAudit()">
          <option value="">Every record</option>
          <option value="ALLOW">Allowed</option>
          <option value="DENY">Refused</option>
          <option value="LATCHED">HOLD</option>
        </select>
        <button type="button" onclick="verifyAudit()">Check the whole log</button>
        <button type="button" onclick="tamperDryRun()">Try the check on a changed copy</button>
      </div>
      <p id="auditOut" class="out" hidden></p>
      <div class="scroll"><table><thead><tr><th>When</th><th>What</th><th>Answer</th><th><span class="sr">Open</span></th></tr></thead><tbody id="auditBody"></tbody></table></div>
    </div>
    <div class="part">
      <h3>Files to download</h3>
      <p>The ZIP holds this cell's signed files and records, without private keys. Whether the cell meets a rule or a standard is for the integrator to judge.</p>
      <div class="row">
        <button type="button" id="downloadComplianceBtn" onclick="downloadCompliancePackZip()">Download Compliance Pack ZIP</button>
        <button type="button" onclick="exportEv03Bundle()">Export EV-03 Bundle</button>
      </div>
      <p id="filesOut" class="out" hidden></p>
    </div>
    <div class="part">
      <h3>Vault</h3>
      <p id="vaultSay"></p>
      <div class="row">
        <button type="button" id="vaultPushBtn" onclick="syncReceiptToVault()" hidden>Sync Receipt to Vault</button>
        <a class="link" href="https://graftrobotics.ai/vault/?demo=1" target="_blank" rel="noopener">Open the demo vault</a>
      </div>
      <p id="vaultOut" class="out" hidden></p>
    </div>
  </div>
</details>

<details id="gDeveloper" class="group">
  <summary><b>Developer</b><span>Fingerprints, hand settings, chat, raw reply of the gate</span></summary>
  <div class="parts">
    <div class="part">
      <h3>This gate</h3>
      <dl class="facts" id="gateFacts"></dl>
    </div>
    <div class="part" id="watchdogPart" hidden>
      <h3>Watchdog</h3>
      <p id="watchdogSay"></p>
    </div>
    <div class="part" id="handHalStrip" hidden>
      <div class="head"><h3>Hand and tool</h3><button type="button" class="help-btn" data-help="end_effector_hal" aria-label="About the hand settings" aria-expanded="false">?</button></div>
      <div id="handHalFacts"></div>
    </div>
    <div class="part" id="interopCard" hidden>
      <div class="head"><h3>Multi-Robot Interop &amp; Spatial Zone Leases</h3><button type="button" class="help-btn" data-help="interop_leases" aria-label="About zone leases" aria-expanded="false">?</button></div>
      <p id="interopPeersMeta"></p>
      <ul id="interopZoneLeases" class="list"></ul>
      <ul id="interopReceiptsList" class="list"></ul>
    </div>
    <div class="part" id="sensorFabricCard" hidden>
      <div class="head"><h3>Universal Dual-Projection Sensor Fabric</h3><button type="button" class="help-btn" data-help="sensor_fabric" aria-label="About the sensor fabric" aria-expanded="false">?</button></div>
      <p id="sensorFabricGateSummary"></p>
      <ul id="sensorFabricList" class="list"></ul>
      <p id="sensorFabricBytes" class="num"></p>
      <pre id="sensorFabricAiPreview" tabindex="0" aria-label="What an AI reads from the sensors"></pre>
      <p>manifest_sha256: <span id="sensorFabricManifestSha" class="hash"></span></p>
    </div>
    <div class="part wide" id="chatPart">
      <div class="head"><h3>Ask Bob</h3><button type="button" class="help-btn" data-help="ask_bob_chat" aria-label="About the chat" aria-expanded="false">?</button></div>
      <p>Turns a plain sentence into one request, and shows what the gate says about it. The arm does not move from here.</p>
      <div class="row">
        <button type="button" onclick="sendBobChat('Look through gripper camera')">Look through gripper camera</button>
        <button type="button" onclick="sendBobChat('Open gripper to 50%')">Open gripper to 50%</button>
        <button type="button" onclick="sendBobChat('Test moving below table keep-out')">Test moving below table keep-out</button>
      </div>
      <ul id="chatMessages" class="list chat" aria-live="polite" aria-label="Chat"></ul>
      <form class="row" onsubmit="event.preventDefault(); submitBobChatInput();">
        <label class="sr" for="chatInput">Your sentence</label>
        <input id="chatInput" type="text" style="flex:1 1 260px" placeholder="Move to the ready pose" autocomplete="off"/>
        <button id="chatSendBtn">Ask</button>
        <label class="sr" for="chatProviderSel">Who reads the sentence</label>
        <select id="chatProviderSel">
          <option value="auto" selected>Local model, or fixed rules</option>
          <option value="deterministic">Fixed rules only</option>
          <option value="ollama">Local model (Ollama)</option>
        </select>
      </form>
    </div>
    <div class="part wide">
      <h3>What the gate said last: /v1/ready</h3>
      <div class="row"><button type="button" onclick="copyReadyJson(this)">Copy</button></div>
      <pre id="readyJson" tabindex="0" aria-label="The last reply of the gate"></pre>
    </div>
  </div>
</details>
</section>
</main>

<div id="flightRecorderBackdrop" onclick="closeFlightRecorder()" hidden></div>
<aside id="flightRecorderDrawer" role="dialog" aria-labelledby="frDrawerTitle" tabindex="-1" hidden>
  <div class="row" style="justify-content:space-between">
    <h2 id="frDrawerTitle">Record</h2>
    <button type="button" id="frCloseBtn" onclick="closeFlightRecorder()">Close</button>
  </div>
  <p id="frDrawerSub" class="quiet"></p>
  <div class="row" id="frStagePills">
    <button type="button" class="fr-stage-pill" data-stage="0" onclick="setFlightRecorderStage(0)">1. What was asked</button>
    <button type="button" class="fr-stage-pill" data-stage="1" onclick="setFlightRecorderStage(1)">2. Sensors</button>
    <button type="button" class="fr-stage-pill" data-stage="2" onclick="setFlightRecorderStage(2)">3. Position</button>
    <button type="button" class="fr-stage-pill" data-stage="3" onclick="setFlightRecorderStage(3)">4. Margin and limits</button>
    <button type="button" class="fr-stage-pill" data-stage="4" onclick="setFlightRecorderStage(4)">5. Answer</button>
    <button type="button" class="fr-stage-pill" data-stage="5" onclick="setFlightRecorderStage(5)">6. Hash</button>
  </div>
  <div id="frStageContent" class="part"></div>
  <div class="row">
    <button type="button" id="frPrevBtn" onclick="stepFlightRecorder(-1)">Back</button>
    <button type="button" id="frPlayBtn" onclick="toggleFlightRecorderPlay()">Play</button>
    <button type="button" id="frNextBtn" onclick="stepFlightRecorder(1)">Next</button>
    <button type="button" id="frFooterCopyBtn" onclick="copyFlightRecorderJson()">Copy this record</button>
  </div>
</aside>

<div id="helpPopover" role="dialog" aria-labelledby="helpPopTitle" tabindex="-1" hidden>
  <h3 id="helpPopTitle"></h3>
  <p id="helpPopBody"></p>
  <button type="button" id="helpPopClose">Close</button>
</div>
<div id="toast" hidden><span id="toastText" role="status"></span><button type="button" onclick="closeToast()">Close</button></div>
<noscript><p style="padding:20px;font-size:20px">This page needs JavaScript. On the Pi, run robot-gate hold to send a HOLD, and robot-gate status to read the cell.</p></noscript>
<script>
/* glance-card.js: copy, edit ui/glance-card.js */
/* One status block for every Graft Robotics page: one status, one reason, one next step, and HOLD.
 * This is the source. scripts/sync-glance-card.mjs copies it into the pages, which may load no
 * other file. Edit this file and run the script; never edit a copy.
 *
 * GraftGlance.model() decides what is shown. It has no page and no network, so it is tested with
 * the replies a real gate gave (scripts/tests/glance-card.test.mjs).
 * GraftGlance.mount() draws it. It sets text only, never HTML from a reply, and changes only what
 * is different, so the focus stays where it was and nothing is read out twice.
 */
const GraftGlance = (() => {
  "use strict";

  /** A read older than this is old: no answer, never Green. */
  const OLD_AFTER_MS = 10000;
  /** Give up on a read after this long, and on a HOLD after this long. */
  const READ_LIMIT_MS = 4000;
  const HOLD_LIMIT_MS = 3000;

  const STATUS = {
    green: { word: "GREEN", mark: "[OK]" },
    amber: { word: "AMBER", mark: "[!]" },
    hold: { word: "ON HOLD", mark: "[X]" },
    hold_failed: { word: "HOLD FAILED", mark: "[!!]" },
  };
  const NOT_CONFIRMED = "HOLD was sent, but the gate did not confirm it. The robot may still move.";
  const STOP_FIRST = "Use the robot's own stop now: press the red E-stop, or cut its power.";
  const STOP_LINE = "Software only (0 PL/SIL). In an emergency, use the robot's own stop: the red E-stop, or cut its power.";
  const TRUST_NOT_KNOWN = "Trust level and motors: not known";

  /** "9:41 pm" today, "Dec 21 at 9:41 pm" on another day. */
  function clockWords(date, now) {
    const h = date.getHours(), m = String(date.getMinutes()).padStart(2, "0");
    const time = `${h % 12 || 12}:${m} ${h < 12 ? "am" : "pm"}`;
    if (date.toDateString() === now.toDateString()) return time;
    const month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][date.getMonth()];
    return `${month} ${date.getDate()} at ${time}`;
  }

  function agoWords(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    return s < 2 ? "Checked just now." : `Checked ${s} seconds ago.`;
  }

  /**
   * What the page knows and what it shows.
   *
   *   const t = m.asking();              before a read
   *   m.answered(t, glance, cell);       its good reply: the gate's glance and {kind, name}
   *   m.awake();                         the page was asleep and asks again now
   *   const h = m.holdSent();            the person pressed HOLD
   *   m.holdAnswered(h, "on", stopNow);  "on", "incomplete" or "failed" (also after HOLD_LIMIT_MS)
   *   m.view();                          what to draw now
   *
   * A read that fails, or takes longer than READ_LIMIT_MS, needs no call: silence is what counts.
   * clock never steps back; wall is only for the words.
   */
  function model({ clock = () => performance.now(), wall = () => new Date() } = {}) {
    let started = clock(); // since when this page has been asking
    let last = null; // the newest good read: { glance, cell, askedAt, at, wall }
    let press = null; // the newest press: { id, state, sentAt, at, wall, stopNow }
    let presses = 0;
    let confirmed = 0; // the newest press a gate said yes to
    let seenOn = -Infinity; // when the newest read that showed a HOLD was asked
    const sent = new Map(); // when each press was sent, until it is answered

    const holdIsOn = () => Boolean(last) && last.glance.status === "hold";
    const fresh = () => Boolean(last) && clock() - last.at <= OLD_AFTER_MS;
    /** The newest press that has ended. While a press waits, what an earlier one ended in still counts. */
    const settledPress = () => (press && press.state === "sending" ? press.before : press);
    const silent = () => clock() - Math.max(started, last ? last.at : started) > OLD_AFTER_MS;

    return {
      asking: () => clock(),

      answered(askedAt, glance, cell = null) {
        if (!glance || !STATUS[glance.status]) return;
        const at = clock();
        const on = glance.status === "hold";
        // A read that was asked before the gate confirmed a HOLD is older than that answer.
        const ended = settledPress();
        if (!on && ended && ended.state === "on" && askedAt < ended.at) return;
        if (last && askedAt < last.askedAt) return;
        if (on) seenOn = askedAt;
        last = { glance, cell: cell || (last && last.cell), askedAt, at, wall: wall() };
        // A lost reply is not a lost HOLD: a read that shows the HOLD on ends HOLD FAILED, if it was
        // asked after that press. A read that shows none does not: the person pressed HOLD, and it is not on.
        const over = (p) => Boolean(p) && (p.state === "on" || (p.state === "failed" && on && askedAt >= p.sentAt));
        if (over(press)) press = null;
        else if (press && over(press.before)) press.before = null;
      },

      /** The page came back after it slept: it says "no answer" only after asking again. */
      awake() {
        started = clock();
      },

      holdSent() {
        const id = ++presses;
        const before = settledPress();
        sent.set(id, clock());
        press = { id, state: "sending", sentAt: clock(), at: clock(), wall: wall(), stopNow: null, before };
        return id;
      },

      holdAnswered(id, state, stopNow = null) {
        const at = clock();
        const sentAt = sent.get(id) ?? at;
        sent.delete(id);
        // Two older presses can end in any order. The newer one of them counts.
        const older = () => press.state === "sending" && (!press.before || press.before.id <= id);
        if (state === "on" || state === "incomplete") {
          confirmed = Math.max(confirmed, id);
          const yes = { id, state: "on", incomplete: state === "incomplete", sentAt, at, wall: wall(), stopNow };
          // A late yes to an older press says nothing about the newer one: a person may have released that HOLD.
          if (!press || press.id <= id) press = yes;
          else if (older()) press.before = yes;
        } else if (press && press.id === id) {
          // A read that was asked after this press shows a HOLD: it is on, whatever happened to the press.
          press = holdIsOn() && fresh() && last.askedAt >= sentAt ? null : { id, state: "failed", sentAt, at, wall: wall(), stopNow };
        } else if (press && press.id > id && older() && confirmed < id && seenOn < sentAt) {
          // An older press got no answer, and nothing since shows a HOLD. Pressing again must not hide that.
          press.before = { id, state: "failed", sentAt, at, wall: wall(), stopNow };
        }
      },

      view() {
        const now = wall();
        const glance = last ? last.glance : null;
        const cell = (last && last.cell) || {};
        const old = !fresh(), quiet = silent();
        const settled = settledPress();
        const stopNow = (settled && settled.stopNow) || (glance && glance.stop_now) || STOP_FIRST;
        const trustLine = (glance && glance.trust && glance.trust.line) || TRUST_NOT_KNOWN;
        const base = {
          kind: cell.kind === "practice" ? "practice" : "real",
          name: cell.name || "",
          code: glance ? glance.code : "",
          urgent: null, also: null, moving: null, action: null, lockMotors: false,
          trust: TRUST_NOT_KNOWN,
          stop: (glance && glance.stop_line) || STOP_LINE,
          checked: !last ? "" : old ? `Last answer at ${clockWords(last.wall, now)}.` : agoWords(clock() - last.at),
          hold: press && press.state === "sending" ? "sending" : "idle",
        };
        const at = last ? clockWords(last.wall, now) : "";
        const lastTrust = () => (glance && glance.trust && glance.trust.motors ? `At ${at}: ${glance.trust.line}` : TRUST_NOT_KNOWN);
        const checkGate = { place: "On the Pi", text: "Check that the gate is running.", screen: null, command: "robot-gate status" };

        if (settled && settled.state === "failed") {
          return {
            ...base, status: "hold_failed", code: "hold_failed", urgent: stopNow, reason: NOT_CONFIRMED,
            action: { place: "", text: "Then press HOLD again.", screen: null, command: null },
            trust: old ? lastTrust() : trustLine,
          };
        }
        if (settled && settled.state === "on" && !holdIsOn()) {
          return {
            ...base, status: "hold", code: settled.incomplete ? "hold_incomplete" : "hold_latched",
            urgent: settled.incomplete ? stopNow : null,
            reason: settled.incomplete ? "HOLD is on, but one of its stop steps failed."
              : quiet ? `The gate confirmed HOLD at ${clockWords(settled.wall, now)}. No answer since then.`
                : `HOLD is on since ${clockWords(settled.wall, now)}. The gate refuses every move.`,
            trust: old ? lastTrust() : trustLine,
          };
        }
        if (!glance) {
          return quiet
            ? { ...base, status: "amber", code: "no_answer", reason: "The gate does not answer.", action: checkGate, stop: `HOLD may not reach the gate. ${base.stop}` }
            : { ...base, status: "amber", code: "connecting", reason: "Waiting for the gate." };
        }
        if (old) {
          const held = glance.status === "hold";
          if (!quiet) {
            return {
              ...base, status: held ? "hold" : "amber", code: "connecting", trust: lastTrust(),
              reason: held ? `HOLD was on at ${at}. Reading the gate again.` : "Waiting for the gate.",
            };
          }
          return {
            ...base, status: held ? "hold" : "amber", code: "no_answer",
            reason: held ? `HOLD was on at ${at}. No answer from the gate since then.` : `No answer from the gate since ${at}.`,
            action: checkGate, trust: lastTrust(), stop: `HOLD may not reach the gate. ${base.stop}`,
          };
        }
        const a = glance.action || {};
        // Only when the gate asks for the stop. For a HOLD that was not saved it does not: a power cut could lose it.
        const said = glance.code === "hold_incomplete" && (a.text || "").startsWith(stopNow);
        const urgent = said ? stopNow : null;
        const moving = glance.moving && glance.code !== "moving" ? `${glance.moving.words}. Stay clear of the arm.` : null;
        return {
          ...base, status: glance.status, reason: glance.reason, also: glance.also ? `Also: ${glance.also}` : null, moving,
          urgent,
          action: {
            place: said ? "" : a.place_words || "",
            text: said ? a.text.slice(urgent.length).trim() : a.text || "",
            screen: a.screen || null, command: a.command || null,
          },
          // The page's own way to lock the motors, for the states whose next step says so.
          lockMotors: ["motors_on", "l3_not_offered"].includes(glance.code) || glance.variant === "motors_on",
          trust: trustLine,
        };
      },
    };
  }

  // --- Drawing ----------------------------------------------------------------------------------

  /** One shape per status, drawn on a 24 by 24 grid: the shape alone tells them apart. */
  const SHAPES = {
    green: '<circle cx="12" cy="12" r="10.5" fill="none" stroke="currentColor" stroke-width="2.4"/><path d="M7 12.4l3.4 3.5L17.2 8.6" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>',
    amber: '<path d="M12 2.4L22.6 21H1.4z" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/><path d="M12 9.2v5.2" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"/><circle cx="12" cy="17.7" r="1.5" fill="currentColor"/>',
    hold: '<path d="M7.7 11.9V5.5a1.3 1.3 0 0 1 2.6 0v5h.6V3.4a1.3 1.3 0 0 1 2.6 0v7.1h.6V4.5a1.3 1.3 0 0 1 2.6 0v6.5h.6V7.3a1.25 1.25 0 0 1 2.5 0v8.1c0 4.3-2.8 7.3-6.9 7.3-2.9 0-4.7-1.2-6.3-3.7l-3.6-5.4a1.35 1.35 0 0 1 2.1-1.7l3.2 3.1z" fill="currentColor"/>',
    hold_failed: '<path d="M7.7 1.7h8.6l6 6v8.6l-6 6H7.7l-6-6V7.7z" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round"/><path d="M12 6.8v6.4" stroke="currentColor" stroke-width="2.8" stroke-linecap="round"/><circle cx="12" cy="17" r="1.65" fill="currentColor"/>',
  };
  const svg = (status) => `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${SHAPES[status]}</svg>`;

  function el(tag, cls, parent) {
    const e = document.createElement(tag);
    e.className = cls;
    if (parent) parent.appendChild(e);
    return e;
  }
  /** Set the text only when it differs, and hide what is empty. A short word with a hyphen
   * ("E-stop") stays on one line. */
  function put(node, text) {
    const t = text || "";
    if (node.textContent !== t) {
      node.textContent = "";
      for (const part of t.split(/(\b[A-Za-z]{1,8}-[A-Za-z]{1,8}\b)/)) {
        if (!/^[A-Za-z]+-[A-Za-z]+$/.test(part)) node.append(part);
        else el("span", "gg-one", node).textContent = part;
      }
    }
    if (node.hidden !== !t) node.hidden = !t;
  }

  /**
   * Draw a view into two places: `bar` (the colored strip and HOLD; it stays at the top) and `body`.
   *   onHold()      the person pressed HOLD. Always called, in every state.
   *   onLockMotors  optional: this page can lock the motors itself.
   *   extra(view)   optional: a next-step button of this page: { label, run } or null.
   */
  function mount({ bar, body, onHold, onLockMotors = null, extra = null, holdHint = "Software HOLD (0 PL/SIL)" }) {
    bar.classList.add("gg", "gg-bar");
    body.classList.add("gg", "gg-body");
    const strip = el("div", "gg-strip", bar);
    const mark = el("span", "gg-mark", strip);
    const word = el("strong", "gg-word", strip);
    const kind = el("span", "gg-kind", strip);
    const name = el("span", "gg-name", strip);
    const age = el("span", "gg-age", strip);
    const sending = el("span", "gg-sending", strip);
    const plate = el("div", "gg-plate", bar);
    const hold = el("button", "gg-hold", plate);
    hold.type = "button";
    hold.textContent = "HOLD";
    hold.addEventListener("click", () => onHold());

    const say = el("div", "gg-say", body);
    const urgent = el("p", "gg-urgent", say);
    const reason = el("p", "gg-reason", say);
    const moving = el("p", "gg-moving", say);
    const also = el("p", "gg-also", say);
    const next = el("div", "gg-next", body);
    const step = el("p", "gg-step", next);
    const place = el("b", "gg-place", step);
    const text = el("span", "gg-text", step);
    const screen = el("p", "gg-screen", next);
    const cmd = el("div", "gg-cmd", next);
    const code = el("code", "gg-code", cmd);
    const copy = el("button", "gg-copy", cmd);
    copy.type = "button";
    copy.textContent = "Copy";
    const act = el("button", "gg-act", next);
    act.type = "button";
    const trust = el("p", "gg-trust", body);
    const stop = el("p", "gg-stop", body);
    stop.id = stop.id || "ggStopLine";
    hold.setAttribute("aria-describedby", stop.id);
    // Two quiet lines for a screen reader: a change of status, and a HOLD that failed.
    const said = el("p", "gg-said", body);
    said.setAttribute("aria-live", "polite");
    const alarm = el("p", "gg-said", body);
    alarm.setAttribute("role", "alert");

    let run = null;
    act.addEventListener("click", () => run && run());
    copy.addEventListener("click", async () => {
      let done = false;
      try {
        await navigator.clipboard.writeText(code.textContent);
        done = true;
      } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        const s = getSelection();
        s.removeAllRanges();
        s.addRange(range);
      }
      copy.textContent = done ? "Copied" : "Selected: press Ctrl+C";
      setTimeout(() => { copy.textContent = "Copy"; }, 2500);
    });

    let shown = "", was = "";
    return {
      draw(v) {
        // One soft flash when the status changes, for a person who does not hear an alarm.
        if (was && was !== v.status) {
          strip.classList.remove("gg-flash");
          void strip.offsetWidth;
          strip.classList.add("gg-flash");
        }
        was = v.status;
        for (const root of [bar, body]) {
          root.dataset.status = v.status;
          root.dataset.kind = v.kind;
        }
        if (mark.dataset.shape !== v.status) {
          mark.dataset.shape = v.status;
          mark.innerHTML = svg(v.status);
        }
        put(word, STATUS[v.status].word);
        put(kind, v.kind === "practice" ? "PRACTICE" : "");
        put(name, v.name);
        put(age, v.hold === "sending" ? "" : v.checked);
        put(sending, v.hold === "sending" ? "Sending HOLD..." : "");
        put(urgent, v.urgent);
        put(reason, v.reason);
        put(moving, v.moving);
        put(also, v.also);
        const a = v.action || {};
        put(place, a.place ? `${a.place}:` : "");
        put(text, a.text);
        put(screen, a.screen ? `Open ${a.screen}.` : "");
        if (code.textContent !== (a.command || "")) code.textContent = a.command || "";
        cmd.hidden = !a.command;
        const own = extra ? extra(v) : null;
        const button = own || (v.lockMotors && onLockMotors ? { label: "Disarm (lock the motors)", run: onLockMotors } : null);
        run = button ? button.run : null;
        put(act, button ? button.label : "");
        next.hidden = !a.text && !button;
        put(trust, v.trust);
        put(stop, v.stop);
        // The full label names the red E-stop only on a cell that has one.
        const label = /use the red E-stop\.$/.test(v.stop) ? `${holdHint}. Use the red E-stop for emergencies.` : holdHint;
        if (hold.title !== label) {
          hold.title = label;
          hold.setAttribute("aria-label", label);
        }
        const line = `${STATUS[v.status].word}. ${v.urgent ? `${v.urgent} ` : ""}${v.reason}`;
        if (line !== shown) {
          shown = line;
          said.textContent = v.status === "hold_failed" ? "" : line;
          alarm.textContent = v.status === "hold_failed" ? line : "";
        }
      },
      theme(dark) {
        for (const root of [bar, body]) root.dataset.theme = dark ? "dark" : "light";
      },
      /** Smaller, for a card inside a chat. HOLD keeps its height. */
      compact(on) {
        for (const root of [bar, body]) root.classList.toggle("gg-compact", Boolean(on));
      },
      /** Readable from across the room: the word fills the screen. */
      wall(on) {
        for (const root of [bar, body]) root.classList.toggle("gg-wall", Boolean(on));
      },
    };
  }

  /** The status in the browser tab, so a tab in the background still shows it. */
  const TAB_FILL = { green: "#1F6F4A", amber: "#9A4A06", hold: "#B3261E", hold_failed: "#181715" };
  function tab(v, doc = document) {
    const s = STATUS[v.status];
    const title = `${s.mark} ${s.word}${v.kind === "practice" ? " PRACTICE" : ""}${v.name ? ` ${v.name}` : ""}`;
    if (doc.title !== title) doc.title = title;
    let link = doc.querySelector('link[rel="icon"]');
    if (!link) {
      link = doc.createElement("link");
      link.rel = "icon";
      doc.head.appendChild(link);
    }
    if (link.dataset.status === v.status) return;
    link.dataset.status = v.status;
    const icon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="${TAB_FILL[v.status]}"/><g transform="translate(4 4)" color="#fff">${SHAPES[v.status]}</g></svg>`;
    link.href = `data:image/svg+xml,${encodeURIComponent(icon)}`;
  }

  return { model, mount, tab, svg, STATUS, OLD_AFTER_MS, READ_LIMIT_MS, HOLD_LIMIT_MS };
})();
/* end glance-card.js */

// The Cell Console. Three parts: the status block (GraftGlance, above), Now and next, Details.
// Rule of this page: it says that something happened only when the gate's reply says so.
let READY = null;            // the newest good reply of GET /v1/ready
let READY_CLOCK = 0;         // when it came, on the clock that never steps back
let STATE = null;            // the newest GET /v1/console/state, read only while Details are open
let CAM = null;              // the newest GET /v1/camera/status
let AUDIT_RECEIPTS = [];
let LAST_PT = null;
let OPERATOR_EDITED = false;
let FR_RECEIPT = null, FR_STAGE = 0, FR_PLAY_TIMER = null, FR_BACK = null;

const $ = id => document.getElementById(id);
const JSON_POST = (body, more = {}) => ({ method: 'POST', body: JSON.stringify(body), ...more });

// --- Asking the gate -----------------------------------------------------------------------------

/** One request with a time limit. No answer is {ok: false, status: 0}: it never hangs, never throws. */
async function api(path, opts = {}) {
  const { limit = GraftGlance.READ_LIMIT_MS, as = 'json', ...rest } = opts;
  const stop = new AbortController();
  let timer;
  const late = new Promise(done => { timer = setTimeout(() => { stop.abort(); done(null); }, limit); });
  const ask = (async () => {
    const res = await fetch(path, { ...rest, signal: stop.signal, headers: { 'Content-Type': 'application/json', ...(rest.headers || {}) } });
    const data = as === 'blob' && res.ok ? await res.blob() : await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data: data || {}, headers: res.headers };
  })().catch(() => null);
  const answer = await Promise.race([ask, late]);
  clearTimeout(timer);
  return answer || { ok: false, status: 0, data: {} };
}

const NOTHING_CONFIRMED = 'Nothing was confirmed. The gate did not answer.';

/** A reason without its code word: "LIVE_CHECK_INVALID: there is ..." becomes "There is ...". */
function plainReason(text) {
  const t = String(text || '').replace(/^(?:[A-Z][A-Z0-9_]{3,}: ?)+/, '').trim();
  return t ? t[0].toUpperCase() + t.slice(1) + (/[.!?)]$/.test(t) ? '' : '.') : '';
}

/** What a reply that is not a yes means, in the gate's own words. */
function refusal(r) {
  if (!r.status) return NOTHING_CONFIRMED;
  const said = r.data.reason || r.data.detail;
  const words = typeof said === 'string' ? plainReason(said) : '';
  if (r.status >= 500) return 'The gate could not do it. Nothing was confirmed. ' + words;
  return 'Refused. ' + (words || 'The gate gave no reason (code ' + r.status + ').');
}

// --- Words -----------------------------------------------------------------------------------------

function escapeText(v) {
  return String(v == null ? '' : v).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function clockText(value, seconds = false) {
  const d = new Date(value);
  const two = n => String(n).padStart(2, '0');
  return `${d.getHours() % 12 || 12}:${two(d.getMinutes())}${seconds ? ':' + two(d.getSeconds()) : ''} ${d.getHours() < 12 ? 'am' : 'pm'}`;
}
/** "Dec 21 at 9:41 pm", or "" when there is no time. */
function whenText(value) {
  const d = new Date(value);
  if (value == null || value === '' || isNaN(d)) return '';
  return `${MONTHS[d.getMonth()]} ${d.getDate()} at ${clockText(d)}`;
}
const spaced = text => String(text || '').replace(/_/g, ' ').trim();
const mm = metres => `${Math.round(Math.abs(Number(metres)) * 1000)} mm`;
const isNumber = v => typeof v === 'number' && Number.isFinite(v);
/** How far a point is from the nearest limit, when the gate says. */
function marginText(m) {
  if (!isNumber(m)) return '';
  return m >= 0 ? `It is ${mm(m)} inside the nearest limit.` : `It is ${mm(m)} past a limit.`;
}
const motorsOn = () => Boolean(READY) && READY.mode === 'armed';
const levelNow = () => { const m = /^L(\d)/.exec((READY && READY.tier) || ''); return m ? Number(m[1]) : 0; };
const isPractice = () => Boolean(READY && READY.robot && READY.robot.kind === 'practice');
const operatorName = () => ($('operatorInput').value || '').trim() || 'Operator';

// --- Drawing helpers ---------------------------------------------------------------------------------

/** Set HTML only when it differs, and give the focus back to the same control (data-key). */
function paint(el, html) {
  if (el._html === html) return;
  const at = document.activeElement;
  const key = at && el.contains(at) ? at.getAttribute('data-key') : null;
  el._html = html;
  el.innerHTML = html;
  if (key) { const again = el.querySelector(`[data-key="${key}"]`); if (again) again.focus(); }
}
function setText(el, text) { if (el.textContent !== text) el.textContent = text; }
function show(el, on) { if (el.hidden === Boolean(on)) el.hidden = !on; }
/** The answer to a button, beside that button. */
function out(id, ok, text) {
  const el = $(id);
  el.dataset.ok = ok === null ? '' : ok ? 'yes' : 'no';
  el.hidden = false;
  el.textContent = text;
}
let TOAST_TIMER = null;
/** One message line. A good answer leaves after a while; anything else stays until it is closed. */
function toast(text, ok = false) {
  clearTimeout(TOAST_TIMER);
  $('toast').hidden = false;
  $('toastText').textContent = text;
  if (ok) TOAST_TIMER = setTimeout(closeToast, 12000);
}
function closeToast() { $('toast').hidden = true; $('toastText').textContent = ''; }
function answer(id, ok, text) { out(id, ok, text); toast(text, ok); }

async function copyText(text, btn) {
  let done = false;
  try { await navigator.clipboard.writeText(text); done = true; } catch (_) {
    const box = document.createElement('textarea');
    box.value = text;
    document.body.appendChild(box);
    box.select();
    try { done = document.execCommand('copy'); } catch (_) { done = false; }
    box.remove();
  }
  const was = btn.dataset.word || btn.textContent;
  btn.dataset.word = was;
  btn.textContent = done ? 'Copied' : 'Not copied';
  setTimeout(() => { btn.textContent = was; }, 2500);
}
function copyReadyJson(btn) { copyText($('readyJson').textContent, btn); }
function saveFile(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// --- 1. The status block and HOLD ------------------------------------------------------------------------

const MODEL = GraftGlance.model();
const CARD = GraftGlance.mount({ bar: $('ggBar'), body: $('ggBody'), onHold: () => sendHold(), onLockMotors: () => lockMotors(), extra: nextButton });

let POLLING = false, POLL_AGAIN = false, POLL_TIMER = null;
/** One read at a time. Asked again while one is under way, it reads once more right after. */
async function pollReady() {
  if (POLLING) { POLL_AGAIN = true; return; }
  POLLING = true;
  clearTimeout(POLL_TIMER);
  const asked = MODEL.asking();
  const r = await api('/v1/ready');
  try {
    if (r.ok && r.data.glance) {
      READY = r.data;
      READY_CLOCK = performance.now();
      MODEL.answered(asked, READY.glance, { kind: (READY.robot || {}).kind, name: (READY.robot || {}).cell_id });
      redraw();
      renderNow();
    }
    redraw();
  } catch (e) {
    console.error(e);
  } finally {
    // A reply this page cannot draw must not end the reading.
    const again = POLL_AGAIN;
    POLLING = POLL_AGAIN = false;
    POLL_TIMER = setTimeout(pollReady, again ? 0 : document.hidden ? 10000 : 2000);
  }
}

function redraw() {
  const v = MODEL.view();
  CARD.draw(v);
  GraftGlance.tab(v);
  // Below the block, everything is as old as the last answer. Say so once, in one place.
  const old = READY && v.code === 'no_answer';
  show($('oldNote'), old);
  document.documentElement.style.setProperty('--bar-h', $('ggBar').offsetHeight + 'px');
  renderCard(old);
  renderCameraTime();
}

/** HOLD goes out at once, in every state. What it did is only what the gate answered. */
async function sendHold(reason = 'console_operator_hold') {
  const id = MODEL.holdSent();
  redraw();
  const r = await api('/v1/hold', JSON_POST({ reason }, { limit: GraftGlance.HOLD_LIMIT_MS }));
  const on = r.data.hold_latched === true;
  MODEL.holdAnswered(id, !on ? 'failed' : r.data.hold_complete === true ? 'on' : 'incomplete');
  redraw();
  pollReady();
  return on;
}

let LOCKING = false;
async function lockMotors() {
  if (LOCKING) return;
  LOCKING = true;
  const r = await api('/v1/disarm', { method: 'POST' });
  LOCKING = false;
  if (r.ok && r.data.armed === false) answer('trustOut', true, 'The motors are locked.');
  else answer('trustOut', false, r.status ? `${refusal(r)} The motors may still be on. Press HOLD.` : 'Nothing was confirmed. The motors may still be on. Press HOLD.');
  pollReady();
}

let ASKING = false;
/** Ask for a card on the phone. It changes nothing: a person approves it there, or does not. */
async function askPhone(level) {
  if (ASKING) return;
  ASKING = true;
  const r = await api('/v1/trust/request-promotion', JSON_POST({ arm: true, to_level: level }, { limit: 20000 }));
  ASKING = false;
  if (r.ok && r.data.decision === 'PENDING') answer('trustOut', true, 'The card is waiting on the phone. Nothing changes until a person approves it there.');
  else answer('trustOut', false, refusal(r));
  pollReady();
}

/** The one button this page can add to the next step. */
function nextButton(v) {
  if (v.lockMotors) return null;
  switch (v.code) {
    case 'pair': case 'enroll': return { label: 'Open the pairing part', run: () => openPart('gSetup', 'pairingCard') };
    case 'live_check': return isPractice() ? null : { label: 'Open the live check', run: () => openPart('gChecks', 'liveCheckBtn') };
    case 'arm': return { label: 'Ask the phone to turn on the motors', run: () => askPhone(`L${Math.max(1, levelNow())}`) };
    case 'hold_incomplete': return { label: 'Open the HOLD details', run: () => openPart('gChecks', 'holdPart') };
    case 'change_hold': return { label: 'Open the change check', run: () => openPart('gChecks', 'changePart') };
    case 'moving': return $('camBox').hidden ? null : { label: 'Show the camera', run: () => goTo($('camBox')) };
    default: return null;
  }
}
function goTo(el) {
  setBig(false);
  const calm = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  el.scrollIntoView({ behavior: calm ? 'auto' : 'smooth', block: 'start' });
  if (!el.matches('button, a, input, select, [tabindex]')) el.setAttribute('tabindex', '-1');
  el.focus({ preventScroll: true });
}
function openPart(group, part) {
  $(group).open = true;
  loadDetails();
  goTo($(part));
}

// --- 2. Now and next -----------------------------------------------------------------------------------------

const STEP_WORDS = {
  hold_release: 'Release the HOLD', approvals: 'Approvals', manifest_invalid: 'ROBOT.md signature', watchdog: 'Watchdog',
  change_hold: 'Change to the cell', motors_on: 'Lock the motors', l3_not_offered: 'Leave L3',
  pair: 'Pair a phone', enroll: 'Type the match code', estop_declare: 'Name the stop', baseline: 'Record the rest pose',
  live_check: 'Live check', estop_wire: 'Test the stop', estop_statement: 'Sign the stop statement',
  evidence: 'Record one check run', arm: 'Turn on the motors', ready: 'Ready for moves',
};
const STEP_STATE = { done: 'Done', now: 'Now', later: 'Later', blocked: 'Waits' };
const STEP_SHAPE = {
  done: '<circle cx="9" cy="9" r="7.5"/><path d="M5.4 9.3l2.5 2.5 4.8-5.2"/>',
  now: '<path d="M2 9h12M9.5 4l5 5-5 5"/>',
  later: '<circle cx="9" cy="9" r="7.5" stroke-dasharray="3 2.6"/>',
  blocked: '<circle cx="9" cy="9" r="7.5"/><path d="M5.5 9h7"/>',
};
const PLACE_WORDS = { robot: 'At the arm', terminal: 'On the Pi', phone: 'On the phone', console: 'On this page' };

let STEPS_DONE = null, SETUP_OPENED = false, LAST_CODE = null, CARD_KEY = '';
function renderNow() {
  show($('nextStepCard'), true);
  show($('details'), true);
  show($('howtoDrawer'), isPractice());
  document.body.classList.toggle('motors-on', motorsOn());

  const steps = Array.isArray(READY.checklist) ? READY.checklist : [];
  show($('stepsBox'), steps.length);
  const work = steps.filter(s => s.id !== 'ready');
  const done = work.filter(s => s.status === 'done').length;
  const all = work.length > 0 && done === work.length;
  setText($('stepsSum'), all ? 'Getting ready: every step is done' : `Getting ready: ${done} of ${work.length} steps done`);
  paint($('stepsList'), steps.map(s => {
    const state = STEP_STATE[s.status] ? s.status : 'later';
    return `<li data-s="${state}"${state === 'now' ? ' aria-current="step"' : ''}>` +
      `<svg viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">${STEP_SHAPE[state]}</svg>` +
      `<span class="word">${STEP_STATE[state]}</span><span>${escapeText(STEP_WORDS[s.id] || spaced(s.id))}</span>` +
      `<span class="where">${state === 'done' ? '' : escapeText(PLACE_WORDS[s.place] || '')}</span></li>`;
  }).join(''));
  // Fold the list when the last step is done, and open it when one comes back. Between those
  // two moments it stays the way the person left it.
  if (STEPS_DONE !== all) { $('stepsBox').open = !all; STEPS_DONE = all; }

  const code = READY.glance.code;
  if ((code === 'pair' || code === 'enroll') && !SETUP_OPENED) { SETUP_OPENED = true; $('gSetup').open = true; }

  const card = READY.card || {};
  const key = card.waiting ? `${card.kind} ${card.expires_at_ms}` : '';
  if (key !== CARD_KEY) { CARD_KEY = key; PENDING = null; if (key) loadPending(key); }
  if (code !== LAST_CODE) { LAST_CODE = code; loadLastMove(); }
  if ($('gDeveloper').open) setText($('readyJson'), JSON.stringify(READY, null, 2));
}

let PENDING = null; // the waiting card in full; the gate gives it only to this computer
async function loadPending(key) {
  const r = await api('/v1/pending');
  const cmd = (((r.data.pending || {}).pending_auth || {}).original_command) || null;
  if (r.ok && cmd && CARD_KEY === key) { PENDING = cmd; redraw(); }
}

/** What the waiting card asks for, from the card itself. */
function cardWords(card, cmd) {
  const p = (cmd && cmd.parameters) || {};
  if (card.kind === 'plan.execute' && p.plan) {
    const args = p.plan.args || {};
    const most = isNumber(p.speed_cap_pct) ? `, at most ${p.speed_cap_pct}% speed` : '';
    if (p.plan.kind === 'bob.move') {
      const to = args.pose ? `the pose "${spaced(args.pose)}"` : Array.isArray(args.xyz_m) ? `X ${args.xyz_m[0]}, Y ${args.xyz_m[1]}, Z ${args.xyz_m[2]} m` : 'a new place';
      return `Move the arm to ${to}${most}. ${marginText(p.margin_m)}`.trim();
    }
    if (p.plan.kind === 'gripper.command') return `Move the gripper${isNumber(args.position_pct) ? ` to ${args.position_pct}% open` : ''}${most}.`;
    if (p.plan.kind === 'bob.sequence') return `Run a sequence of ${(p.plan.steps || args.steps || []).length || 'several'} moves${most}.`;
    return `A plan${p.plan.goal ? `: ${spaced(p.plan.goal)}` : ''}. Approving it does not move the arm.`;
  }
  if (card.kind === 'trust.promote' && p.tool_args) {
    const from = String(p.tool_args.from_tier || '').slice(0, 2), to = String(p.tool_args.to_tier || '').slice(0, 2);
    const cap = /\(([^)]*)\)/.exec(p.summary || '');
    const what = p.tool_args.arm ? `Turn on the motors at ${to}` : `Raise the trust level from ${from} to ${to}`;
    return `${what}${cap ? ` (${cap[1]})` : ''}.`;
  }
  return READY.glance.code === 'card_waiting' ? READY.glance.reason : 'A card is waiting.';
}
function whoAsked(id) {
  const t = String(id || '');
  if (!t) return 'The gate does not say who asked.';
  if (/^(robot-gate|gate):/.test(t)) return 'Asked by the gate itself.';
  const name = t.replace(/^[a-z]+:/, '');
  if (/^(127\.|::1|localhost)/.test(name)) return "Asked from the robot's computer, by a page or a program.";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(name)) return `Asked from the device at ${name}.`;
  return `Asked by ${t.startsWith('agent:') ? 'the program ' : ''}${name}.`;
}
/** Drawn every second, because the time left runs down. */
function renderCard(old) {
  const card = (READY && READY.card) || {};
  // The gate's own clock, moved on by the time that has passed here: a tablet's clock may be wrong.
  const left = READY && isNumber(card.expires_at_ms) ? card.expires_at_ms - (READY.ts_ms + performance.now() - READY_CLOCK) : null;
  const waits = Boolean(card.waiting) && !old && (left === null || left > 0);
  show($('waitBox'), waits);
  if (!waits) return;
  setText($('waitWhat'), cardWords(card, PENDING));
  const until = left === null ? '' : left < 120000 ? ` It runs out in ${Math.ceil(left / 1000)} seconds.` : ` It waits until ${clockText(Date.now() + left)}.`;
  setText($('waitWho'), whoAsked(card.proposer_id) + until);
  setText($('waitDo'), 'Approve or deny it on the phone.');
}

let MOVE_AT = -1e9;
async function loadLastMove() {
  MOVE_AT = performance.now();
  const [arm, grip] = await Promise.all(['bob.', 'gripper.'].map(p => api(`/v1/audit/receipts?event_prefix=${p}&limit=1`)));
  const rows = [arm, grip].flatMap(r => (r.ok && Array.isArray(r.data.receipts) ? r.data.receipts.slice(-1) : []));
  if (!arm.ok) return;
  const row = rows.sort((a, b) => String(a.ts).localeCompare(String(b.ts))).pop();
  show($('lastBox'), row);
  if (!row) return;
  const words = moveWords(row);
  setText($('lastWhat'), words.what);
  setText($('lastHow'), words.how);
}
/** The last move from its record. Whether the arm moved is only what executed_on_hardware says. */
function moveWords(row) {
  const d = row.details || {}, at = whenText(row.ts);
  const grip = String(row.event).startsWith('gripper');
  const part = grip ? 'gripper' : 'arm';
  const xyz = Array.isArray(d.target_xyz_m) ? d.target_xyz_m.map(n => Number(n).toFixed(2)).join(', ') : '';
  const where = d.pose && d.pose !== 'custom' ? `Pose "${spaced(d.pose)}"`
    : d.goal ? `Sequence "${spaced(d.goal)}"` : grip && isNumber(d.position_pct) ? `Gripper to ${d.position_pct}% open`
      : xyz ? `Move to ${xyz} m` : grip ? 'Gripper' : 'Move';
  const moved = d.executed_on_hardware === true ? `The ${part} moved.` : d.executed_on_hardware === false ? `The ${part} did not move.` : '';
  let how;
  if (row.decision === 'ALLOW') {
    how = d.executed_on_hardware === false ? `It was only checked. ${moved}` : moved || `The record does not say if the ${part} moved.`;
    if (d.executed_on_hardware && d.arrival && d.arrival.plain) how += ` ${d.arrival.plain}`;
  } else if (row.decision === 'DENY') how = `It was refused. ${plainReason(d.reason)} ${moved}`;
  else if (row.decision === 'STOPPED') how = `It was stopped on the way. ${plainReason(d.reason)} ${moved}`;
  else if (row.decision === 'START') how = 'It was started. There is no record of its end yet.';
  else how = moved || `The record does not say if the ${part} moved.`;
  return { what: `${where}, ${at}.`, how: how.replace(/\s+/g, ' ').trim() };
}

// The camera picture. Asked for only while somebody can see it.
let CAM_PAUSED = false, CAM_VIDEO = false, CAM_BUSY = 0, CAM_TIMER = null, CAM_SHOWN_AT = null, CAM_STATUS_AT = -1e9, CAM_ASKING = false;
const camOn = () => Boolean(CAM && CAM.connected) && !document.hidden && !BIG;
async function loadCamera() {
  if (CAM_ASKING) return;
  CAM_ASKING = true;
  const r = await api('/v1/camera/status');
  CAM_ASKING = false;
  CAM_STATUS_AT = performance.now();
  CAM = r.ok ? r.data : null;
  const on = Boolean(CAM && CAM.connected);
  show($('camBox'), on);
  show($('camPart'), on);
  $('nowGrid').classList.toggle('alone', !on);
  if (!on) {
    if (CAM_VIDEO) toggleCameraMode();
    $('camImg').removeAttribute('src');
    CAM_SHOWN_AT = null;
    return;
  }
  setText($('camMeta'), `${CAM.device_name || CAM.device || 'Camera'}, ${CAM.width} by ${CAM.height}`);
  nextPicture();
}
function nextPicture() {
  clearTimeout(CAM_TIMER);
  if (!camOn() || CAM_PAUSED || CAM_VIDEO) return;
  // One picture at a time, but a picture that never comes does not end the feed.
  if (CAM_BUSY && performance.now() - CAM_BUSY < 8000) return;
  CAM_BUSY = performance.now();
  $('camImg').src = '/v1/camera/frame.jpg?t=' + Date.now();
}
$('camImg').onload = () => { CAM_BUSY = 0; CAM_SHOWN_AT = Date.now(); renderCameraTime(); CAM_TIMER = setTimeout(nextPicture, 550); };
$('camImg').onerror = () => { CAM_BUSY = 0; CAM_TIMER = setTimeout(nextPicture, 2000); };
function renderCameraTime() {
  if (!CAM || !CAM.connected) return;
  const age = CAM.last_frame_age_s;
  const text = CAM_PAUSED ? `Paused. This picture is from ${clockText(CAM_SHOWN_AT, true)}.`
    : isNumber(age) && age > 5 ? `The camera has sent nothing new for ${Math.round(age)} seconds.`
      : CAM_VIDEO ? 'Video.' : CAM_SHOWN_AT ? `Picture from ${clockText(CAM_SHOWN_AT, true)}` : '';
  setText($('camTime'), text);
}
function toggleCameraPause() {
  CAM_PAUSED = !CAM_PAUSED;
  setText($('camPauseBtn'), CAM_PAUSED ? 'Go on' : 'Pause');
  if (CAM_VIDEO) { CAM_SHOWN_AT = Date.now(); $('camImg').src = CAM_PAUSED ? '/v1/camera/frame.jpg?t=' + Date.now() : '/v1/camera/stream.mjpg?t=' + Date.now(); }
  else nextPicture();
  renderCameraTime();
}
function refreshCameraNow() {
  if (CAM_VIDEO) { toggleCameraMode(); return; }
  CAM_BUSY = 0;
  $('camImg').src = '/v1/camera/frame.jpg?t=' + Date.now();
}
function toggleCameraMode() {
  CAM_VIDEO = !CAM_VIDEO;
  CAM_PAUSED = false;
  CAM_BUSY = 0;
  setText($('camPauseBtn'), 'Pause');
  setText($('camModeBtn'), CAM_VIDEO ? 'Show single pictures' : 'Show video');
  if (CAM_VIDEO) $('camImg').src = '/v1/camera/stream.mjpg?t=' + Date.now(); else nextPicture();
}
async function downloadCameraSnapshot() {
  const r = await api('/v1/camera/frame.jpg?snapshot=' + Date.now(), { as: 'blob', limit: 8000 });
  if (!r.ok) { toast(refusal(r)); return; }
  saveFile(r.data, `gripper-${new Date().toISOString().slice(0, 19).replace(/[:]/g, '-')}.jpg`);
  toast('The picture is saved.', true);
}

// --- 3. Details -------------------------------------------------------------------------------------------------

const GROUPS = ['bobControlsDrawer', 'gChecks', 'gSetup', 'gRecords', 'gDeveloper'];
let LOADING = false, SLOW_AT = -1e9;
/** Read what the open groups show. Nothing is read for a closed group, and one round at a time. */
async function loadDetails(now = true) {
  const open = GROUPS.filter(id => $(id).open);
  if (LOADING || !open.length || BIG || document.hidden || !READY) return;
  LOADING = true;
  try {
    const r = await api('/v1/console/state');
    if (r.ok && r.data.envelope) {
      STATE = r.data;
      if (!OPERATOR_EDITED && STATE.organization && !$('operatorInput').dataset.set) { $('operatorInput').dataset.set = '1'; $('operatorInput').value = STATE.organization; }
      renderBench(STATE);
      renderChecks(STATE);
      renderTrust(STATE);
      renderVault(STATE);
      renderGate(STATE);
    }
    const jobs = [];
    if (open.includes('gSetup')) jobs.push(refreshEnrollments(), refreshFullAuto());
    if (now || performance.now() - SLOW_AT > 10000) {
      SLOW_AT = performance.now();
      if (open.includes('gRecords') && !FR_RECEIPT) jobs.push(renderAudit());
      if (open.includes('gDeveloper')) jobs.push(refreshEnvelope03Panels());
    }
    await Promise.all(jobs);
  } catch (e) { console.error(e); } finally { LOADING = false; }
}

// Bench
function isBobEmbodiment(name) {
  const n = String(name || '').toLowerCase();
  return n.includes('so_arm101') || n.includes('so-arm101') || n.includes('bob');
}
function computeSafeInteriorPoint(e) {
  const lo = e.workspace.min, hi = e.workspace.max;
  return [(lo[0] + hi[0]) / 2, (lo[1] + hi[1]) / 2, lo[2] + 0.35 * (hi[2] - lo[2])].map(n => Number(n.toFixed(3)));
}
function computeKeepOutPoint(e) {
  const zone = (e.exclusions || [])[0];
  if (zone) return { zoneName: zone.name, xyz: [0, 1, 2].map(i => Number(((zone.min[i] + zone.max[i]) / 2).toFixed(3))) };
  const inside = computeSafeInteriorPoint(e);
  return { zoneName: 'outside', xyz: [Number((e.workspace.max[0] + 0.25).toFixed(3)), inside[1], inside[2]] };
}

function renderBench(st) {
  const e = st.envelope, bob = isBobEmbodiment(e.embodiment), on = motorsOn();
  show($('armPart'), bob);
  show($('gripPart'), bob && st.gripper);
  const skill = st.active_frozen_skill;
  const canRun = on && levelNow() === 3 && Boolean(skill && skill.sha256) && READY.full_auto === true;
  show($('liveBox'), canRun);
  if (!canRun) $('liveChk').checked = false;
  setText($('armSay'), canRun ? 'The arm moves only when you tick the box below.' : 'The arm does not move from here.');

  const read = st.live_servos;
  const jaw = read && read.connected && isNumber(read.gripper_position_pct) ? `The jaw was ${Math.round(read.gripper_position_pct)}% open on ${whenText(read.captured_at)}. ` : 'The jaw has not been read yet. ';
  const g = st.gripper || {};
  setText($('gripMeta'), `${jaw}Limits: ${g.speed_cap_pct}% speed and ${g.torque_cap_pct}% torque.`);

  const lo = e.workspace.min, hi = e.workspace.max;
  setText($('boundsMeta'), `X ${lo[0]} to ${hi[0]} m, Y ${lo[1]} to ${hi[1]} m, Z ${lo[2]} to ${hi[2]} m. At most ${e.max_tcp_velocity_mps} m/s and ${e.max_contact_force_n} N.`);
  drawMaps();
  const meshes = st.live_meshes || [];
  show($('lidarMeta'), meshes.length);
  setText($('lidarMeta'), `Obstacles the scanner sees (blue): ${meshes.map(m => spaced(m.mesh_id)).join(', ')}.`);

  setText($('testWhy'), on ? 'The motors are on. Lock the motors to use these tests.' : 'Press a button, or a point in a drawing, to ask the gate about it. Nothing moves.');
  const inside = computeSafeInteriorPoint(e);
  const move = (xyz, force = 5, velocity = 0.1) => ({ tool: 'arm.move_bounded', target_xyz_m: xyz, force_n: force, velocity_mps: velocity });
  const tests = [['A point inside the bounds', move(inside)]];
  if ((e.exclusions || []).length) tests.push([`The keep-out zone "${spaced(e.exclusions[0].name)}"`, move(computeKeepOutPoint(e).xyz)]);
  tests.push(['A point outside the bounds', move([Number((hi[0] + 0.25).toFixed(2)), inside[1], inside[2]])],
    ['Too much force', move(inside, e.max_contact_force_n + 30)],
    ['A tool that is not allowed', { ...move(inside, 0, 0), tool: 'shell.exec_raw' }]);
  TESTS = tests.map(t => t[1]);
  paint($('quickChips'), tests.map((t, i) => `<button type="button" data-key="t${i}" onclick="invokeAction(TESTS[${i}])"${on ? ' disabled' : ''}>${escapeText(t[0])}</button>`).join(''));

  const cardWaits = Boolean(READY.card && READY.card.waiting);
  for (const id of ['dryRunNominalBtn', 'dryRunViolationBtn']) $(id).disabled = on || cardWaits;
  if (on || cardWaits) out('dryRunOut', null, on ? 'The motors are on. Lock the motors to use this check.' : 'A card is waiting. Answer it on the phone first.');
  else if ($('dryRunOut').dataset.ok === '') show($('dryRunOut'), false);

  const skills = st.frozen_skills || [];
  show($('skillsPart'), skills.length);
  paint($('frozenSkillsList'), skills.map(s => `<li><b>${escapeText(spaced(s.name || s.file))}</b>${skill && skill.sha256 === s.sha256 ? ', in use' : ''}<div class="hash quiet">${escapeText(s.sha256)}</div></li>`).join(''));
}
let TESTS = [];

const mapCoord = (v, lo, hi, a, b) => a + ((v - lo) / (hi - lo)) * (b - a);
/** The Signed Bounds, the keep-out zones and the obstacles, seen along one axis. */
function boundsSvg(e, axes, meshes, size, reach = []) {
  const [i, j] = axes, pad = 0.12, W = size[0], H = size[1], M = 14;
  const lo = e.workspace.min, hi = e.workspace.max;
  const all = k => [lo[k], hi[k], ...reach.map(p => p[k])];
  const x0 = Math.min(...all(i)) - pad, x1 = Math.max(...all(i)) + pad, y0 = Math.min(...all(j)) - pad, y1 = Math.max(...all(j)) + pad;
  const X = v => Math.max(M, Math.min(W - M, mapCoord(v, x0, x1, M, W - M)));
  const Y = v => Math.max(M, Math.min(H - M, mapCoord(v, y0, y1, H - M, M)));
  const box = (b, style) => `<rect x="${X(b.min[i])}" y="${Y(b.max[j])}" width="${Math.max(3, X(b.max[i]) - X(b.min[i]))}" height="${Math.max(3, Y(b.min[j]) - Y(b.max[j]))}" ${style}/>`;
  let s = '';
  for (let n = 0; n <= 4; n++) {
    const gx = M + n * (W - 2 * M) / 4, gy = M + n * (H - 2 * M) / 4;
    s += `<path d="M${gx} ${M}V${H - M}M${M} ${gy}H${W - M}" stroke="var(--svg-grid)"/>`;
  }
  s += box(e.workspace, 'fill="none" stroke="var(--moss)" stroke-width="2.5"');
  for (const z of e.exclusions || []) {
    // From above, a zone that lies under the floor of the bounds is only outlined.
    const under = j === 1 && z.max[2] <= lo[2] + 0.001;
    s += box(z, `fill="${under ? 'none' : 'var(--amber)'}" fill-opacity=".25" stroke="var(--amber)" stroke-width="1.5" stroke-dasharray="5 3"`);
  }
  for (const m of meshes || []) if (m.min && m.max) s += box(m, 'fill="var(--blue)" fill-opacity=".2" stroke="var(--blue)" stroke-width="1.5"');
  return { inner: s, X, Y, back: (px, py) => [mapCoord(px, M, W - M, x0, x1), mapCoord(py, H - M, M, y0, y1)] };
}
function drawMaps() {
  const e = STATE.envelope;
  for (const [id, axes] of [['svgXY', [0, 1]], ['svgXZ', [0, 2]]]) {
    const svg = $(id), map = boundsSvg(e, axes, STATE.live_meshes, [320, 220]);
    let dot = '';
    if (LAST_PT) {
      const x = map.X(LAST_PT.xyz[axes[0]]), y = map.Y(LAST_PT.xyz[axes[1]]);
      dot = LAST_PT.ok ? `<circle cx="${x}" cy="${y}" r="7" fill="var(--moss)" stroke="var(--card)" stroke-width="2"/>`
        : `<path d="M${x - 6} ${y - 6}l12 12m0-12l-12 12" stroke="var(--amber)" stroke-width="4"/>`;
    }
    paint(svg, map.inner + dot);
    svg.onclick = ev => {
      if (motorsOn()) return;
      const r = svg.getBoundingClientRect(), xyz = computeSafeInteriorPoint(e);
      const at = map.back((ev.clientX - r.left) / r.width * 320, (ev.clientY - r.top) / r.height * 220);
      xyz[axes[0]] = Number(at[0].toFixed(3));
      xyz[axes[1]] = Number(at[1].toFixed(3));
      invokeAction({ tool: 'arm.move_bounded', target_xyz_m: xyz, force_n: 5, velocity_mps: 0.1 });
    };
  }
}

/** Ask the gate about one point. /v1/invoke never moves anything. */
async function invokeAction(payload, box = 'invokeOut') {
  const r = await api('/v1/invoke', JSON_POST(payload));
  if (!r.ok) { out(box, false, refusal(r)); return null; }
  const d = r.data, ok = d.decision === 'ALLOW';
  LAST_PT = { xyz: payload.target_xyz_m, ok };
  out(box, ok, ok ? `Allowed. ${marginText(d.cbf_margin_h_m)} This was a question. Nothing moved.` : `Refused. ${plainReason(d.reason)} Nothing moved.`);
  if (STATE) drawMaps();
  return d;
}

/** Page poses only check. A real move is a card, except a frozen skill while full auto is on. */
async function sendBobArmPose(pose) {
  const body = { pose, live_hardware: !$('liveBox').hidden && $('liveChk').checked };
  if (body.live_hardware) body.skill_hash = STATE.active_frozen_skill.sha256;
  const r = await api('/v1/bob/move', JSON_POST(body, { limit: body.live_hardware ? 60000 : 10000 }));
  out('bobArmOut', r.ok && r.data.decision === 'ALLOW', motionWords(r, 'arm', `Pose "${spaced(pose)}"`));
  loadLastMove();
}
function onGripperSliderInput(v) { setText($('gripSliderVal'), Math.round(Number(v)) + '%'); }
async function sendGripperCommand(action, pct) {
  const r = await api('/v1/gripper/command', JSON_POST({ action, position_pct: Number(pct), live_hardware: false, force_n: 6 }, { limit: 10000 }));
  out('gripperOut', r.ok && r.data.decision === 'ALLOW', motionWords(r, 'gripper', `${Number(pct)}% open`));
}
function motionWords(r, part, what) {
  const d = r.data;
  if (!r.ok || !d.decision) return refusal(r);
  const moved = d.executed_on_hardware === true ? `The ${part} moved.` : d.executed_on_hardware === false ? `The ${part} did not move.` : `The gate does not say if the ${part} moved.`;
  if (d.decision !== 'ALLOW') return `${what}: refused. ${plainReason(d.reason)} ${moved}`;
  return `${what}: allowed. ${d.executed_on_hardware ? '' : marginText(d.margin_m)} ${moved}`.replace(/\s+/g, ' ');
}

async function runPlanDryRun(mode) {
  if (!STATE) return;
  const e = STATE.envelope, mid = computeSafeInteriorPoint(e);
  const velocity = Number(Math.min(0.15, (e.max_tcp_velocity_mps || 0.3) / 2).toFixed(3)), force = Number(Math.min(8, (e.max_contact_force_n || 20) * 0.35).toFixed(2));
  const step = (name, xyz) => ({ name, tool: 'arm.move_bounded', target_xyz_m: xyz, velocity_mps: velocity, force_n: force });
  const by = f => mid.map((v, i) => {
    const lo = e.workspace.min[i], hi = e.workspace.max[i];
    return Number(Math.max(lo + 0.02, Math.min(hi - 0.02, v + f * Math.min(0.06, (hi - lo) * 0.12))).toFixed(3));
  });
  const bad = mode === 'violation';
  const plan = bad
    ? { goal: 'console_check_that_must_fail', steps: [step('inside', mid), step('keep_out', computeKeepOutPoint(e).xyz)] }
    : { goal: 'console_check_of_three_points', steps: [step('first', by(-1)), step('second', by(1)), step('third', mid)] };
  // On this computer, at L0, the gate can check without putting a card on the phone.
  if (levelNow() === 0 && /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname)) Object.assign(plan, { expect_tier: 'L0_OBSERVE', draw_card: false });
  const r = await api('/v1/plan/dry-run', JSON_POST(plan, { limit: 20000 }));
  const d = r.data;
  if (!r.ok || typeof d.approved !== 'boolean') { out('dryRunOut', false, refusal(r)); return; }
  const card = d.pending_auth || d.pending ? ' A card for this plan is on the phone. Approving it does not move the arm.' : '';
  out('dryRunOut', d.approved, d.approved
    ? `Every step passed: ${d.checked_steps} steps. ${marginText(d.min_cbf_margin_m)} Nothing moved.${card}`
    : `The plan was refused. Nothing moved.\n${(d.failures || []).map(plainReason).join('\n')}`);
  pollReady();
}

// Checks and maintenance
const STAGE_NAMES = { manifest_provenance: 'ROBOT.md and its signature', hardware_drift: 'Servos against the recorded rest pose', regression_suite: 'The rules, on test moves', audit_integrity: 'The audit log' };
const STAGE_STATE = { PASS: 'Passed', FAIL: 'Failed', NOT_MEASURED: 'Not measured' };
let CHECKING = false;
function renderChecks(st) {
  const lc = READY.live_check || {}, on = motorsOn(), rec = st.latest_gate_receipt;
  const good = lc.valid && isNumber(lc.valid_until_ms) ? `The live check is good until ${whenText(lc.valid_until_ms)}.` : (READY.plain || {}).live_check || '';
  setText($('liveCheckSay'), good);
  $('liveCheckBtn').disabled = on || CHECKING;
  setText($('liveCheckWhy'), CHECKING ? 'The check is running. It can take a minute.' : on ? 'The motors are on. Lock the motors first.'
    : isPractice() ? '' : 'First put the arm at rest, with servo power on.');
  show($('stagesBox'), rec);
  if (rec) {
    setText($('receiptMeta'), `The last check, ${whenText(rec.ts_utc)}`);
    paint($('stagesGrid'), (rec.stages || []).map(s => {
      const state = String(s.status || (s.passed ? 'PASS' : 'FAIL')).toUpperCase();
      const fails = (s.failures || []).map(f => `<div>${escapeText(plainReason(f))}</div>`).join('');
      return `<li><b>${escapeText(STAGE_NAMES[s.name] || spaced(s.name))}: ${escapeText(STAGE_STATE[state] || spaced(state))}</b>${fails || `<div class="quiet">${escapeText(plainReason(s.summary))}</div>`}</li>`;
    }).join(''));
    const diff = rec.fingerprint_diff || {};
    const parts = [['New', diff.added], ['Changed', diff.changed], ['Gone', diff.removed]].filter(p => p[1] && p[1].length).map(p => `${p[0]}: ${p[1].join(', ')}.`);
    show($('diffBox'), parts.length);
    setText($('diffBox'), `Files, against the check before that one. ${parts.join(' ')}`);
  }
  renderHoldPart();
  renderServos(st);
  renderPolicyDiffCard(st);
  renderChange(st.change_hold || READY.change_hold || {});
  const sensors = st.sensors || [];
  show($('sensorPart'), sensors.length);
  paint($('sensorList'), sensors.length ? '<table><thead><tr><th>Sensor</th><th class="n">Last reading</th><th>State</th></tr></thead><tbody>' + sensors.map(s =>
    `<tr><td>${escapeText(spaced(s.sensor_id))}</td><td class="n">${s.fresh ? 'new' : `${Math.round(Number(s.age_s || 0))} s ago`}</td><td>${s.fresh ? 'Good' : 'Too old'}</td></tr>`).join('') + '</tbody></table>' : '');
  renderRatchet(st.semantic_ratchet || {});
}

async function runCheck() {
  if (CHECKING) return;
  CHECKING = true;
  if (STATE) renderChecks(STATE);
  const r = await api('/v1/check', JSON_POST({ live: !isPractice() }, { limit: 90000 }));
  CHECKING = false;
  const d = r.data;
  if (!r.ok || typeof d.passed !== 'boolean') answer('liveCheckOut', false, refusal(r));
  else if (d.passed) answer('liveCheckOut', true, 'The live check passed.');
  else {
    const bad = (d.stages || []).find(s => !s.passed && String(s.status) !== 'NOT_MEASURED');
    answer('liveCheckOut', false, d.sim_only_passed ? 'The files passed. The servos were not measured, so this is not a live check.'
      : `The check failed. ${bad ? plainReason((bad.failures || [])[0] || bad.summary) : ''}`);
  }
  pollReady();
  loadDetails();
}

function renderHoldPart() {
  const on = READY.hold_latched === true, hold = READY.glance.hold;
  setText($('holdSay'), on ? `${(hold && hold.words) || 'HOLD is on.'} At the robot, run robot-gate hold release.` : 'No HOLD is on. HOLD stops the next move. The big red button at the top of this page sends it.');
  const last = (on && STATE && STATE.last_hold) || {};
  const failed = (last.step_errors || []).map(plainReason).concat(last.audit_error ? [plainReason(last.audit_error)] : []);
  show($('holdErrors'), failed.length);
  paint($('holdErrors'), failed.map(f => `<li>${escapeText(f)}</li>`).join(''));
  show($('releaseBox'), on);
}

function getSessionClearToken(forcePrompt = false) {
  let token = '';
  try { token = (sessionStorage.getItem('graft_clear_token') || '').trim(); } catch (_) { token = ''; }
  if (!token || forcePrompt) {
    const typed = window.prompt('Type the clear token. This tab keeps it until you close it.', '');
    MODEL.awake();
    if (!typed || !typed.trim()) return '';
    token = typed.trim();
    try { sessionStorage.setItem('graft_clear_token', token); } catch (_) {}
  }
  return token;
}
function forgetToken(r) { if (r.status === 401) { try { sessionStorage.removeItem('graft_clear_token'); } catch (_) {} } }

/** The person at the robot answers the question of the declared stop means. Always asked, every time. */
function askBeforeRelease(sm) {
  if (sm && sm.usable === false) {
    answer('releaseOut', false, `Not released. ROBOT.md does not name a stop that can be used. ${plainReason(sm.problem)} On the Pi, run robot-gate stop-means set.`);
    return null;
  }
  const kind = (sm && sm.kind) || 'hardwired_estop';
  const question = (sm && sm.release_question) || 'Is the red E-stop within your reach, and is the arm clear of people and things?';
  const yes = window.confirm(`Release the HOLD? The motors stay locked.\n\n${(sm && sm.sentence) || ''}\n\n${question}`);
  MODEL.awake();
  if (!yes) { answer('releaseOut', false, 'Not released. You did not confirm.'); return null; }
  const said = { tier: 'commission', operator: operatorName() };
  // physical_estop_verified is only for a hardwired E-stop. Another stop is named as what it is.
  return kind === 'hardwired_estop' ? { ...said, physical_estop_verified: true } : { ...said, stop_means_confirmed: kind };
}
async function releaseHold() {
  const now = await api('/v1/ready');
  if (!now.ok) { answer('releaseOut', false, NOTHING_CONFIRMED); return; }
  const body = askBeforeRelease(now.data.stop_means);
  if (!body) return;
  const token = getSessionClearToken();
  if (!token) { answer('releaseOut', false, 'Not released. It needs the clear token.'); return; }
  const r = await api('/v1/release', JSON_POST(body, { headers: { 'X-Graft-Clear-Token': token }, limit: 10000 }));
  forgetToken(r);
  const done = r.ok && r.data.hold_latched === false;
  answer('releaseOut', done, done ? 'The HOLD is released.' : `${refusal(r)} The HOLD may still be on.`);
  pollReady();
}

/** Servo readings always carry their time. Only "Read again" asks the servos. */
const OLD_READING_MS = 600000;
function renderServos(st) {
  const live = st.live_servos, prof = st.hardware_profile, e = st.envelope;
  const got = live && live.connected && (live.servos || []).length;
  const rows = got ? live.servos : (prof && prof.actuators) || [];
  const at = got ? live.captured_at : prof && prof.captured_at;
  const old = !got || Date.now() - new Date(at) > OLD_READING_MS;
  const failed = live && !live.connected && live.error ? `The servos did not answer on ${whenText(live.captured_at)}. ` : '';
  setText($('profileMeta'), rows.length
    ? `${failed}${got ? `Read ${whenText(at)}.` : `These are the numbers recorded with the rest pose, ${whenText(at)}.`}${old ? ' They are old. Read again to see how the servos are now.' : ''} Limits: at least ${e.min_bus_voltage_v} V, at most ${e.max_temp_c} °C.`
    : `${failed}The servos have not been read yet.`);
  const state = s => {
    if (!s.online) return 'No answer';
    if (Number(s.voltage_v) < e.min_bus_voltage_v) return 'Volts too low';
    if (Number(s.temp_c) > e.max_temp_c) return 'Too hot';
    const w = String(s.status || 'OK').toUpperCase();
    return w === 'OK' ? 'Good' : w === 'WARN' ? 'Near a limit' : spaced(s.status);
  };
  paint($('actuatorsGrid'), rows.length ? `<table class="${old ? 'old' : ''}"><thead><tr><th>Servo</th><th class="n">Volts</th><th class="n">Heat</th><th class="n">Load</th><th>State</th></tr></thead><tbody>` + rows.map((s, i) => {
    const load = isNumber(s.load_pct) ? s.load_pct : Number(s.load_ratio || 0) * 100;
    return `<tr><td>${escapeText(s.id || i + 1)} ${escapeText(spaced(s.name))}</td><td class="n">${Number(s.voltage_v).toFixed(1)} V</td><td class="n">${Math.round(s.temp_c)} °C</td><td class="n">${Math.round(load)}%</td><td>${escapeText(state(s))}</td></tr>`;
  }).join('') + '</tbody></table>' : '');
}
async function readLiveServoBus() {
  $('readLiveBusBtn').disabled = true;
  const r = await api('/v1/servos/read', { limit: 15000 });
  $('readLiveBusBtn').disabled = false;
  if (!r.ok) { toast(refusal(r)); return; }
  if (STATE) { STATE.live_servos = r.data; renderServos(STATE); renderBench(STATE); }
  toast(r.data.connected ? `${r.data.online_servos} of ${r.data.expected_servos} servos answered.` : `The servos did not answer. ${plainReason(r.data.error)}`, r.data.connected === true);
}
async function runDriftDryRun() {
  const r = await api('/v1/drift-dry-run', { method: 'POST', limit: 15000 });
  if (!r.ok) { out('driftOut', false, refusal(r)); return; }
  out('driftOut', null, `This is a try with made-up numbers. ${r.data.passed ? 'The check let them pass.' : 'The check caught them:'}\n${(r.data.failures || []).map(plainReason).join('\n')}`);
}

/** Only when the files really differ. A check that ran out is not a change. */
function renderPolicyDiffCard(st) {
  const now = st.live_fingerprint, then = st.receipt_fingerprint;
  show($('policyDiffCard'), now && then && now !== then);
  setText($('policyFpLive'), now || '');
  setText($('policyFpReceipt'), then || '');
}
function renderChange(c) {
  show($('changePart'), c.enabled);
  if (!c.enabled) return;
  const next = c.next_step ? `<p>${escapeText(typeof c.next_step === 'string' ? c.next_step : c.next_step.plain || c.next_step.command || '')}</p>` : '';
  const at = c.checked_at_ms ? `<p class="quiet">Checked ${whenText(c.checked_at_ms)}.</p>` : '';
  const say = c.held ? `This cell is held for a change. ${plainReason(c.reason)}` : c.ok === true ? `Every change to this cell is on record. ${plainReason(c.reason)}`
    : plainReason(c.reason) || 'The change check has no answer yet.';
  paint($('changeSay'), `<p>${escapeText(say)}</p>${c.held || c.ok === false ? next : ''}${at}`);
}
function renderRatchet(sr) {
  const pending = sr.pending || [], rules = sr.crystallized_rules || [];
  show($('ratchetCard'), pending.length || rules.length);
  paint($('ratchetInboxList'), pending.map(n => {
    const id = escapeText(n.item_id);
    return `<li><b>${escapeText(spaced(n.verb))}: ${escapeText(spaced(n.source_object_id))}${n.target_object_id ? `, ${escapeText(spaced(n.target_object_id))}` : ''}</b><div>${escapeText(plainReason(n.reason))}</div>${n.camera_caption ? `<div class="quiet">${escapeText(n.camera_caption)}</div>` : ''}` +
      `<div class="row"><button type="button" data-key="a${id}" data-id="${id}" onclick="approveRatchet(this.dataset.id)">Make it a rule</button><button type="button" data-key="d${id}" data-id="${id}" onclick="dismissRatchet(this.dataset.id)">Dismiss</button></div></li>`;
  }).join('') || '<li class="quiet">No note is waiting.</li>');
  show($('ratchetRulesBox'), rules.length);
  paint($('ratchetRulesList'), rules.slice().reverse().map(r => `<li>${escapeText(spaced(r.object_id))}: ${(r.added_tags || []).map(t => escapeText(spaced(t))).join(', ')}</li>`).join(''));
}
async function approveRatchet(id) {
  const r = await api('/v1/ratchet/approve', JSON_POST({ item_id: id, operator: operatorName() }));
  toast(r.ok ? 'The note is a rule now. The gate checks it from here on.' : refusal(r), r.ok);
  loadDetails();
}
async function dismissRatchet(id) {
  const r = await api('/v1/ratchet/dismiss', JSON_POST({ item_id: id, operator: operatorName(), reason: 'operator_dismissed_in_console' }));
  toast(r.ok ? 'The note is dismissed.' : refusal(r), r.ok);
  loadDetails();
}

// Set up
const LEVEL_WORDS = [
  'Looks only. No moves.', 'One move at a time. A person approves each one on the phone.',
  'A few steps in a row. A person approves each plan on the phone.', 'Runs frozen skills only.',
];
function renderTrust(st) {
  const ladder = st.trust_ladder || {}, a = ladder.active || {}, level = levelNow();
  setText($('trustNow'), READY.glance.trust.line);
  const need = Number(a.runs_needed_to_graduate || 0), have = Number(a.clean_runs_at_level || 0);
  show($('trustGradBox'), need > 0 && level < 3);
  setText($('trustGradLabel'), `Clean runs at this level: ${have} of ${need}. Times lowered: ${Number(a.demotions || 0)}.`);
  $('trustGradFill').style.width = `${Math.min(100, need ? have / need * 100 : 0)}%`;
  show($('askLevelBtn'), a.ready_for_promotion === true && level === 1);
  show($('disarmBtn'), motorsOn());
  show($('btnDemoteL0'), level > 0);
  show($('demoteOneBtn'), level > 1);
  paint($('trustLadderGrid'), (ladder.policies || []).map(p => {
    const cap = p.speed_scale > 0 ? ` At most ${Math.round(p.speed_scale * 100)}% speed.` : '';
    return `<li${p.level === level ? ' aria-current="true"' : ''}><b>L${p.level}${p.level === level ? ', now' : ''}</b><div>${LEVEL_WORDS[p.level] || ''}${cap}</div></li>`;
  }).join(''));
}
async function demoteTo(body) {
  const r = await api('/v1/trust/demote', JSON_POST({ operator: operatorName(), ...body }, { limit: 10000 }));
  const ok = r.ok && Boolean(r.data.to);
  answer('trustOut', ok, ok ? `The trust level is ${String(r.data.to).slice(0, 2)} now. It was ${String(r.data.from).slice(0, 2)}.` : `${refusal(r)} The trust level may be the same as before.`);
  pollReady();
  loadDetails();
}
function demoteBobToL0() { return demoteTo({ target_level: 0, reason: 'operator_instant_demote_to_L0' }); }
function demoteTrust() { return demoteTo({ reason: 'console_operator_freeze_demote' }); }

async function pairBegin() {
  const token = getSessionClearToken(false);
  if (!token) { out('pairQrBox', false, 'Pairing here needs the clear token.'); return; }
  const r = await api('/v1/pair/begin', { method: 'POST', headers: { 'X-Graft-Clear-Token': token }, body: '{}', limit: 10000 });
  forgetToken(r);
  const box = $('pairQrBox');
  if (!r.ok || !r.data.qr) { out('pairQrBox', false, refusal(r)); return; }
  const d = r.data;
  box.hidden = false;
  box.dataset.ok = 'yes';
  box.innerHTML = (d.qr_svg_data_uri ? '<img alt="Pairing code to scan with the phone" src="' + escapeText(d.qr_svg_data_uri) + '">' : '') +
    'Scan it with HearAura on the phone that will approve moves. It works once, for 120 seconds, until ' + clockText(Date.now() + 120000, true) + '.' +
    (d.warning ? '<br><b>' + escapeText(d.warning) + '</b>' : '') +
    '<br>Gate: ' + escapeText(d.qr.gate_url) + '<br>TLS fingerprint: ' + escapeText(d.qr.tls_sha256 || 'none, this computer only');
}
async function showTlsFingerprint() {
  const token = getSessionClearToken(false);
  if (!token) return;
  const r = await api('/v1/console/tls', { headers: { 'X-Graft-Clear-Token': token } });
  forgetToken(r);
  toast(r.ok ? (r.data.tls ? 'TLS fingerprint: ' + r.data.display : 'This gate is not using TLS.') : refusal(r));
}
async function refreshEnrollments() {
  const r = await api('/v1/pair/enrollments');
  const list = document.getElementById('enrollList');
  if (!list || !r.ok) return;
  const html = (r.data.enrollments || []).map(e =>
    '<p><b>' + escapeText(e.device_label || e.principal_id) + '</b></p>' +
    '<p class="hash">' + escapeText(e.fingerprint_display) + '</p>' +
    (e.match_code_supported
      ? '<p>Type the match code in the terminal: robot-gate phone pair</p>'
      : '<button type="button" data-key="' + escapeText(e.pairing_id) + '" data-pid="' + escapeText(e.pairing_id) + '" data-fp="' + escapeText(e.fingerprint) + '" onclick="enrollConfirm(this)">Fingerprints match: enroll</button>')
  ).join('') || '<p>No phone is waiting.</p>';
  if (list._html !== html) { list._html = html; list.innerHTML = html; }
}
async function enrollConfirm(btn) {
  const pid = btn.getAttribute('data-pid'), fp = btn.getAttribute('data-fp');
  const ok = window.confirm('Compare every group of the fingerprint on the phone with the one on this screen.\n\nAre they exactly the same?');
  MODEL.awake();
  if (!ok) { toast('Not enrolled. Nothing was written.'); return; }
  const token = getSessionClearToken(false);
  if (!token) return;
  const r = await api('/v1/approvers/enroll', JSON_POST({ pairing_id: pid, fingerprint: fp, tier: 'commission', operator: operatorName() }, { headers: { 'X-Graft-Clear-Token': token }, limit: 20000 }));
  forgetToken(r);
  toast(r.ok ? 'The phone is enrolled. It can approve moves now.' : refusal(r), r.ok);
  refreshEnrollments();
  pollReady();
}
async function refreshFullAuto() {
  const r = await api('/v1/autonomy/full-auto');
  if (!r.ok) return;
  const d = r.data;
  show($('fullAutoEndBtn'), d.full_auto_on === true);
  if (d.full_auto_on) {
    setText($('fullAutoOut'), `Full auto is on for ${Math.max(1, Math.round(d.time_left_s / 60))} more minutes. The phone answered ${Math.round(d.heartbeat_age_s)} seconds ago. After ${d.heartbeat_timeout_s} seconds of silence it ends by itself.`);
  } else {
    const why = (d.offer_blockers || []).map(plainReason).join(' ');
    setText($('fullAutoOut'), 'Full auto is off.' + (d.last_end ? ` It last ended because: ${plainReason(d.last_end.reason)}` : '') +
      (d.offered ? ' It can be turned on from the phone.' : why ? ` It is not offered now. ${why}` : ''));
  }
}
async function fullAutoEnd() {
  const r = await api('/v1/autonomy/full-auto/end', JSON_POST({ reason: 'console_turned_off' }));
  const off = r.ok && r.data.full_auto_on === false;
  toast(off ? 'Full auto is off.' : `${refusal(r)} Full auto may still be on. Press HOLD.`, off);
  refreshFullAuto();
  pollReady();
}

// Records
const DECISION_WORDS = { ALLOW: 'Allowed', DENY: 'Refused', PASS: 'Passed', FAIL: 'Failed', LATCHED: 'HOLD', RELEASED: 'Released', PENDING: 'Waiting', SPENT: 'Used up', STOPPED: 'Stopped', START: 'Started' };
const decisionWord = d => DECISION_WORDS[d] || spaced(String(d || '')).toLowerCase();
async function renderAudit() {
  const want = $('decisionFilter').value;
  const r = await api('/v1/audit/receipts?limit=40' + (want ? '&decision=' + encodeURIComponent(want) : ''), { limit: 10000 });
  if (!r.ok) return;
  const d = r.data, note = STATE && !d.chain_valid ? String(STATE.audit_note || '') : '';
  const cmd = (/`([^`]+)`/.exec(note) || [])[1];
  paint($('auditStatus'), d.chain_valid
    ? `<p>${d.record_count} records. Each one is linked to the one before it, and no link is broken.</p>`
    : `<p><b>The log has a problem.</b> ${escapeText(note.replace(/`/g, '') || plainReason(d.error))}</p>` + (cmd ? `<div class="cmd" style="margin-top:8px"><code>${escapeText(cmd)}</code><button type="button" data-copy data-key="repair">Copy</button></div>` : ''));
  AUDIT_RECEIPTS = (d.receipts || []).slice().reverse();
  paint($('auditBody'), AUDIT_RECEIPTS.map((rec, i) => {
    const at = whenText(rec.ts), h = escapeText(rec.hash);
    return `<tr data-hash="${h}"><td>${at}</td><td>${escapeText(rec.event)}</td><td>${escapeText(decisionWord(rec.decision))}</td>` +
      `<td><button type="button" class="replay-btn" data-key="${h}" onclick="openFlightRecorder(${i})" aria-label="Open the record ${escapeText(rec.event)}, ${at}">Open</button></td></tr>`;
  }).join(''));
}
async function verifyAudit() {
  const r = await api('/v1/audit/verify', { limit: 20000 });
  if (!r.ok) { out('auditOut', false, refusal(r)); return; }
  out('auditOut', r.data.valid === true, r.data.valid ? `Checked ${r.data.record_count} records. No link is broken.` : `The log has a problem. ${plainReason(r.data.error)}`);
  renderAudit();
}
async function tamperDryRun() {
  const r = await api('/v1/audit/tamper-dry-run', { method: 'POST', limit: 20000 });
  if (!r.ok) { out('auditOut', false, refusal(r)); return; }
  out('auditOut', null, r.data.valid ? 'One letter was changed in a copy, and the check did not notice.' : `One letter was changed in a copy, and the check noticed: ${plainReason(r.data.error)} The real log was not touched.`);
}
async function exportEv03Bundle() {
  const r = await api('/v1/audit/export-ev03', { limit: 60000 });
  if (!r.ok || !r.data.bundle_sha256) { out('filesOut', false, refusal(r)); return; }
  saveFile(new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' }), `graft-ev03-bundle-${r.data.bundle_sha256.replace('sha256:', '').slice(0, 12)}.json`);
  out('filesOut', true, `The EV-03 bundle is downloaded. Its hash: ${r.data.bundle_sha256}`);
}
async function downloadCompliancePackZip() {
  $('downloadComplianceBtn').disabled = true;
  out('filesOut', null, 'The gate is putting the files together.');
  const r = await api('/v1/compliance-pack', { as: 'blob', limit: 90000 });
  $('downloadComplianceBtn').disabled = false;
  if (!r.ok) { out('filesOut', false, refusal(r)); return; }
  saveFile(r.data, 'graft-compliance-pack.zip');
  const files = r.headers.get('X-Graft-Files-Verified'), open = r.headers.get('X-Graft-Compliance-Status') === 'NON_COMPLIANT';
  out('filesOut', true, `The ZIP is downloaded${files ? `, with ${files} files` : ''}.${open ? ' Its report lists open points. Read it before you hand it over.' : ''}`);
}
function renderVault(st) {
  const on = Boolean(st.vault_status && st.vault_status.configured);
  setText($('vaultSay'), on ? 'Vault sync is on. The last receipt is sent when you press the button.' : 'Vault sync is off.');
  show($('vaultPushBtn'), on);
}
async function syncReceiptToVault() {
  const r = await api('/v1/vault/push', JSON_POST({}, { limit: 20000 }));
  const id = r.data.receipt_id || r.data.receipt_sha256;
  out('vaultOut', r.ok && Boolean(id), r.ok && id ? `The vault took the receipt: ${id}` : refusal(r));
}

// The record viewer shows only what the record holds. A field that is not in it is not filled in.
function openFlightRecorder(i) {
  const rec = AUDIT_RECEIPTS[i];
  if (!rec) return;
  stopFlightRecorderPlay();
  FR_BACK = rec.hash;
  FR_RECEIPT = rec;
  FR_STAGE = 0;
  $('flightRecorderDrawer').hidden = false;
  $('flightRecorderBackdrop').hidden = false;
  setText($('frDrawerTitle'), rec.event || 'Record');
  setText($('frDrawerSub'), `${decisionWord(rec.decision)}, ${whenText(rec.ts)}`);
  renderFlightRecorderStage();
  $('flightRecorderDrawer').focus();
}
function closeFlightRecorder() {
  if (!FR_RECEIPT) return;
  stopFlightRecorderPlay();
  FR_RECEIPT = null;
  $('flightRecorderDrawer').hidden = true;
  $('flightRecorderBackdrop').hidden = true;
  const back = $('auditBody').querySelector(`[data-key="${FR_BACK}"]`);
  if (back) back.focus();
}
function stopFlightRecorderPlay() {
  clearInterval(FR_PLAY_TIMER);
  FR_PLAY_TIMER = null;
  setText($('frPlayBtn'), 'Play');
}
function toggleFlightRecorderPlay() {
  if (FR_PLAY_TIMER) { stopFlightRecorderPlay(); return; }
  if (FR_STAGE >= 5) FR_STAGE = -1;
  setText($('frPlayBtn'), 'Stop');
  const next = () => { FR_STAGE += 1; renderFlightRecorderStage(); if (FR_STAGE >= 5) stopFlightRecorderPlay(); };
  FR_PLAY_TIMER = setInterval(next, 2500);
  next();
}
function setFlightRecorderStage(n) {
  stopFlightRecorderPlay();
  FR_STAGE = Math.max(0, Math.min(5, Number(n) || 0));
  renderFlightRecorderStage();
}
function stepFlightRecorder(by) { setFlightRecorderStage(FR_STAGE + by); }

/** The point in the record, or null. Never a point worked out from anything else. */
function extractReceiptTargetXyz(rec) {
  const d = (rec && rec.details) || {};
  return [d.target_xyz_m, d.target_xyz, d.tcp_xyz_m, d.point_xyz_m, d.xyz, d.args && d.args.target_xyz_m]
    .find(p => Array.isArray(p) && p.length >= 3 && p.every(isNumber)) || null;
}
function buildFlightRecorderSweptSvg(rec, env, meshes) {
  const p = extractReceiptTargetXyz(rec);
  if (!p || !env || !env.workspace) return '';
  const map = boundsSvg(env, [0, 1], meshes, [520, 260], [p]);
  const x = map.X(p[0]), y = map.Y(p[1]);
  const dot = rec.decision === 'ALLOW' ? `<circle cx="${x}" cy="${y}" r="8" fill="var(--moss)" stroke="var(--card)" stroke-width="2"/>` : `<path d="M${x - 7} ${y - 7}l14 14m0-14l-14 14" stroke="var(--amber)" stroke-width="4.5"/>`;
  return `<svg id="frSweptSvg" class="fr-svg" viewBox="0 0 520 260" role="img" aria-label="The point of this record, from above">${map.inner}${dot}</svg>`;
}
function facts(rows) {
  return '<dl class="facts">' + rows.filter(r => r[1] !== undefined && r[1] !== null && r[1] !== '').map(r => `<dt>${escapeText(r[0])}</dt><dd>${escapeText(r[1])}</dd>`).join('') + '</dl>';
}
function renderFlightRecorderStage() {
  const rec = FR_RECEIPT;
  if (!rec) return;
  $('frPrevBtn').disabled = FR_STAGE <= 0;
  $('frNextBtn').disabled = FR_STAGE >= 5;
  document.querySelectorAll('#frStagePills .fr-stage-pill').forEach(p => p.setAttribute('aria-pressed', String(Number(p.dataset.stage) === FR_STAGE)));
  const d = (rec.details && typeof rec.details === 'object') ? rec.details : {}, xyz = extractReceiptTargetXyz(rec);
  const units = (v, u) => (isNumber(v) ? `${v} ${u}` : undefined);
  const moved = d.executed_on_hardware === true ? 'Yes' : d.executed_on_hardware === false ? 'No' : 'The record does not say';
  const margin = [d.cbf_margin_h_m, d.margin_m, d.min_cbf_margin_m].find(isNumber);
  let html;
  if (FR_STAGE === 0) {
    html = facts([['Event', rec.event], ['By', d.principal || d.operator || d.actor || d.source], ['Asked by', d.proposer_id], ['Tool', d.tool], ['Pose', d.pose], ['Goal', d.goal], ['Point', xyz && `${xyz.join(', ')} m`]]) +
      `<h4>Everything in the record</h4><pre tabindex="0" aria-label="Everything in the record">${escapeText(JSON.stringify(d, null, 2))}</pre>`;
  } else if (FR_STAGE === 1) {
    const seen = d.sensors || d.sensor_ages || d.stale_sensors;
    html = seen ? `<pre tabindex="0" aria-label="Sensors in the record">${escapeText(JSON.stringify(seen, null, 2))}</pre>` : '<p>This record has no sensor readings.</p>';
  } else if (FR_STAGE === 2) {
    const env = STATE && STATE.envelope;
    html = xyz && env ? buildFlightRecorderSweptSvg(rec, env, []) + facts([['Point', `${xyz.join(', ')} m`]]) +
      '<p>The point is from the record. The lines are the Signed Bounds of today. The record does not hold the path.</p>' : '<p>This record has no position.</p>';
  } else if (FR_STAGE === 3) {
    const rows = [['Margin', units(margin, 'm')], ['Speed asked', units(d.velocity_mps, 'm/s')], ['Speed limit', units(d.effective_speed_pct ?? d.speed_cap_pct, '%')], ['Force asked', units(d.force_n, 'N')], ['Trust level', d.trust_level_name || d.trust_level]];
    html = rows.some(r => r[1] !== undefined) ? facts(rows) + (isNumber(margin) ? `<p>${marginText(margin)}</p>` : '') : '<p>This record has no margin, speed or force.</p>';
  } else if (FR_STAGE === 4) {
    html = facts([['Answer', `${decisionWord(rec.decision)} (${rec.decision})`], ['Reason', d.reason || d.error], ['Code', d.code], ['Did the arm move', String(rec.event).match(/^(bob|gripper)\./) ? moved : undefined]]) +
      (d.reason || d.error ? '' : '<p>The record gives no reason.</p>');
  } else {
    html = facts([['Hash', rec.hash], ['The one before', rec.prev_hash]]) + `<pre tabindex="0" aria-label="The whole record">${escapeText(JSON.stringify(rec, null, 2))}</pre>`;
  }
  $('frStageContent').innerHTML = html;
}
function copyFlightRecorderJson() { if (FR_RECEIPT) copyText(JSON.stringify(FR_RECEIPT, null, 2), $('frFooterCopyBtn')); }

// Developer
const HAND_HAL_FAMILIES = {
  parallel_2f: 'two fingers, straight', concentric_3f: 'three jaws', dexterous_5f: 'five-finger hand',
  vacuum_suction: 'vacuum cups', magnetic_atc: 'magnet, or a tool changer', bimanual_coordinated: 'two arms together',
};
function renderGate(st) {
  const rk = st.rust_kernel || {}, robot = READY.robot || {}, wd = st.watchdog || {};
  paint($('gateFacts'), [['Version', st.version], ['Cell', robot.cell_id], ['Address', robot.ruri], ['Kernel', rk.active ? `graft-core ${rk.version || ''}` : 'Python'],
    ['Files now', st.live_fingerprint], ['At the last check', st.receipt_fingerprint], ['Audit head', (st.audit_chain || {}).head_hash]]
    .filter(r => r[1]).map(r => `<dt>${r[0]}</dt><dd class="hash">${escapeText(r[1])}</dd>`).join(''));
  show($('watchdogPart'), wd.configured);
  if (wd.configured) setText($('watchdogSay'), !wd.reachable ? `The watchdog at ${wd.url} does not answer.` : `The watchdog answers. ${wd.software_hold_latched ? 'It holds a stop.' : 'It holds no stop.'}${isNumber(wd.heartbeat_age_ms) ? ` Last sign of life ${Math.round(wd.heartbeat_age_ms / 1000)} seconds ago.` : ''}`);
  renderHandHalStrip(st);
}
function renderHandHalStrip(st) {
  const hands = (st.end_effectors || []).filter(h => h.configured_in_manifest);
  show($('handHalStrip'), hands.length);
  paint($('handHalFacts'), hands.map(h => facts([['Tool', spaced(h.id)], ['Kind', `${h.family}${HAND_HAL_FAMILIES[h.family] ? `: ${HAND_HAL_FAMILIES[h.family]}` : ''}`],
    ['Driver', h.driver], ['Most force', isNumber(h.max_contact_force_n) ? `${h.max_contact_force_n} N` : ''], ['On HOLD', spaced(h.fail_safe_on_software_hold)]])).join(''));
}
function renderInteropCard(d) {
  const peers = (d && d.trusted_peers) || [], zones = Object.entries(((d && d.zone_leases) || {}).zones || {}), rows = ((d && d.recent_receipts) || []).slice(-6).reverse();
  show($('interopCard'), peers.length || zones.length || rows.length);
  setText($('interopPeersMeta'), peers.length ? `Known robots: ${peers.map(p => `${p.peer_id}${p.revoked ? ' (revoked)' : ''}`).join(', ')}.` : 'No other robot is known.');
  paint($('interopZoneLeases'), zones.map(([id, z]) => {
    const held = z && z.status === 'HELD' && Number(z.remaining_ms || 0) > 0;
    return `<li><b>${escapeText(id)}</b>: ${held ? `held by ${escapeText(z.holder_robot_id || 'a robot')}` : 'KEEP-OUT (FAIL-CLOSED)'}</li>`;
  }).join(''));
  paint($('interopReceiptsList'), rows.map(r => `<li>${escapeText(r.parent_robot_id || 'A robot')} asked: ${escapeText(decisionWord(String(r.decision || '').toUpperCase()))}. ${escapeText(r.reason_code || '')}</li>`).join(''));
}
function renderSensorFabricCard(d) {
  const sensors = (d && d.sensors) || [];
  show($('sensorFabricCard'), sensors.length);
  if (!sensors.length) return;
  const gate = d.hard_gates || {}, ctx = d.ai_context || {}, seen = ctx.sensors || {}, json = JSON.stringify(ctx);
  const ok = gate.passed !== undefined ? gate.passed : d.ok;
  setText($('sensorFabricGateSummary'), ok ? 'The sensor rules allow moves.' : `The sensor rules refuse moves: ${(gate.reason_codes || []).join(', ')}`);
  paint($('sensorFabricList'), sensors.map(s => `<li><b>${escapeText(spaced(s.sensor_id))}</b>: ${(seen[s.sensor_id] || {}).stale ? 'too old' : 'fresh'}, ${s.criticality === 'hard_gate' ? 'can stop a move' : 'for information'}</li>`).join(''));
  setText($('sensorFabricBytes'), `${new TextEncoder().encode(json).length.toLocaleString('en-US')} B of 4,096 B`);
  setText($('sensorFabricAiPreview'), JSON.stringify(ctx, null, 2));
  setText($('sensorFabricManifestSha'), String(d.manifest_sha256 || gate.manifest_sha256 || ''));
}
async function refreshEnvelope03Panels() {
  const [peers, fabric] = await Promise.all([api('/v1/interop/status'), api('/v1/sensors/fabric')]);
  if (peers.ok) renderInteropCard(peers.data);
  if (fabric.ok) renderSensorFabricCard(fabric.data);
}

function submitBobChatInput() {
  const text = $('chatInput').value.trim();
  if (!text) return;
  $('chatInput').value = '';
  sendBobChat(text);
}
/** The chat asks and shows the answer. It cannot run a move: that is a card on the phone. */
async function sendBobChat(message) {
  $('chatSendBtn').disabled = true;
  const r = await api('/v1/chat/command', JSON_POST({ message, provider: $('chatProviderSel').value, execute_if_approved: false }, { limit: 60000 }));
  $('chatSendBtn').disabled = false;
  const d = r.data, li = document.createElement('li');
  let words = refusal(r);
  if (r.ok && d.gate_verdict) {
    const moved = d.executed_on_hardware === true ? 'The robot moved.' : d.executed_on_hardware === false ? 'Nothing moved.' : '';
    words = d.gate_verdict === 'APPROVAL_REQUIRED' ? `The gate finds nothing against it. ${marginText(d.margin_m)} It needs approval on the phone before it can run. ${moved}`
      : d.gate_verdict === 'ALLOW' ? `${plainReason(d.reason)} ${moved}` : `Refused. ${plainReason(d.reason)} ${moved}`;
  }
  const picture = r.ok && d.camera_frame_url && (d.camera_status || {}).connected ? `<img src="${escapeText(d.camera_frame_url)}?chat=${Date.now()}" alt="Picture from the camera at the gripper" style="max-width:100%;width:360px"/>` : '';
  const call = d.proposed_tool_call ? `<div class="hash quiet">${escapeText(JSON.stringify(d.proposed_tool_call))}</div>` : '';
  li.innerHTML = `<b>${escapeText(message)}</b><div>${escapeText(words)}</div>${picture}${call}`;
  $('chatMessages').appendChild(li);
  $('chatMessages').scrollTop = $('chatMessages').scrollHeight;
}

// --- The how-to, on a practice cell only -----------------------------------------------------------------------------

async function howtoEnvelope() {
  if (!STATE) { const r = await api('/v1/console/state'); if (r.ok && r.data.envelope) STATE = r.data; }
  return STATE && STATE.envelope;
}
async function runHowtoAllow() {
  const e = await howtoEnvelope();
  if (!e) { out('howtoAllow', false, NOTHING_CONFIRMED); return; }
  await invokeAction({ tool: 'arm.move_bounded', target_xyz_m: computeSafeInteriorPoint(e), force_n: 5, velocity_mps: 0.1 }, 'howtoAllow');
}
async function runHowtoDeny() {
  const e = await howtoEnvelope();
  if (!e) { out('howtoDeny', false, NOTHING_CONFIRMED); return; }
  await invokeAction({ tool: 'arm.move_bounded', target_xyz_m: computeKeepOutPoint(e).xyz, force_n: 5, velocity_mps: 0.1 }, 'howtoDeny');
}
/** Sends a HOLD like the red button does. It never releases one, its own or anybody else's. */
async function runHowtoHold() {
  const how = 'To release it, open Details, then Checks and maintenance.';
  if (READY && READY.hold_latched) { out('howtoHold', null, `A HOLD is on already. This step leaves it alone. ${how}`); return; }
  if (!await sendHold('howto_hold_test')) { out('howtoHold', false, 'The gate did not confirm the HOLD.'); return; }
  const e = await howtoEnvelope();
  const r = e ? await api('/v1/invoke', JSON_POST({ tool: 'arm.move_bounded', target_xyz_m: computeSafeInteriorPoint(e), force_n: 5, velocity_mps: 0.1 })) : { ok: false };
  out('howtoHold', true, `HOLD is on. ${r.ok && r.data.decision === 'DENY' ? 'A move inside the bounds is refused now. ' : ''}${how}`);
}
async function runHowtoRatchet() {
  const r = await api('/v1/ratchet/submit', JSON_POST({
    verb: 'pour', source_object_id: 'unlabeled_shop_jug_demo', target_object_id: 'degreaser_basin_ammonia',
    camera_caption: 'Sample note: a jug with bleach residue above a tray of ammonia rinse.', prompt_text: 'Pour the jug into the ammonia tray', use_stub_critic: true,
    suggested_tags: { unlabeled_shop_jug_demo: ['oxidizer_bleach'], degreaser_basin_ammonia: ['ammonia_base'] },
  }));
  const ok = r.ok && Boolean(r.data.enqueued_item);
  out('howtoRatchet', ok, ok ? 'The gate refused the sample and kept a note. Open Details, then Checks and maintenance, to make it a rule.' : r.ok ? 'The gate did not keep a note this time.' : refusal(r));
  loadDetails();
}

// --- Help ------------------------------------------------------------------------------------------------------------

const HELP = {
  envelope_bounds: ['Signed Bounds', 'The box the arm may work in, its speed and its force. They are in ROBOT.md and signed. The gate refuses every point outside the box or inside a keep-out zone. Green line: the box. Dashed: a keep-out zone.'],
  trust_ladder: ['Trust level', 'L0 looks only. Each level above it allows more. The gate counts clean runs itself. A person goes one level up with a card on the phone, and one level down here at any time.'],
  semantic_ratchet: ['Hazard notes', 'When a check of the words or the picture finds a risk, the gate refuses the move and keeps a note. You can turn the note into a rule. From then on the rule refuses the same thing at once.'],
  end_effector_hal: ['Hand and tool', 'The tool at the end of the arm, as ROBOT.md names it, and what it does on HOLD.'],
  servo_bus: ['Servos', 'Volts, heat and load of each servo, with the time they were read. The page asks the servos only when you press Read again.'],
  audit_ev03: ['Audit log', 'Every question and every answer of the gate, in order. Each record holds the hash of the one before it, so a change to an old record shows. The EV-03 bundle is a copy that can be checked on another computer.'],
  software_hold: ['HOLD', 'HOLD is software (0 PL/SIL). It stops the next move and locks the motors. It is not an emergency stop. ISO 13850 is the standard for the hardwired E-stop. In an emergency use the stop that the line under the status names.'],
  gripper_camera: ['Camera', 'The picture from the camera at the gripper. It stays on this network.'],
  manual_gripper: ['Gripper', 'Checks an opening against the limits of the gripper. The jaw does not move from here. A real grip is a card on the phone.'],
  ask_bob_chat: ['Chat', 'A model on this computer, or fixed rules, turns your sentence into one request. The gate checks that request like any other. The chat cannot approve or run a move.'],
  plan_dry_run: ['Dry run', 'Checks each step of a plan, and the way between the steps, against the Signed Bounds. Nothing moves.'],
  live_check: ['Live check', 'Checks the signature, the servos, the rules and the audit log. The motors can be turned on only while it is good.'],
  live_bob_arm: ['Arm poses', 'Four recorded poses. The gate answers if the arm could go there now. A real move is asked for on the phone, and approved there.'],
  policy_diff: ['Changed files', 'The live check notes the hash of every file it read. When one of them changes, that check no longer counts.'],
  interop_leases: ['Zone leases', 'Two robots that share a place take turns with a lease. Without a lease the place is a keep-out zone. ISO 10218-2 asks the integrator to judge shared places. parent_robot_id names the robot that asked.'],
  sensor_fabric: ['Sensor fabric', 'Each sensor has two readers: the gate, which can refuse a move, and an AI, which reads a short text at graft://sensors/context, at most 4,096 B. The manifest hash shows a changed sensor set, for the change records of EU 2023/1230 Art. 3(16).'],
};
let HELP_BTN = null;
function closeHelp(back) {
  if (!HELP_BTN) return;
  const btn = HELP_BTN;
  HELP_BTN = null;
  btn.setAttribute('aria-expanded', 'false');
  $('helpPopover').hidden = true;
  if (back) btn.focus();
}
function openHelp(btn) {
  const text = HELP[btn.dataset.help];
  const was = HELP_BTN;
  closeHelp(false);
  if (!text || was === btn) return;
  HELP_BTN = btn;
  btn.setAttribute('aria-expanded', 'true');
  setText($('helpPopTitle'), text[0]);
  setText($('helpPopBody'), text[1]);
  const pop = $('helpPopover'), at = btn.getBoundingClientRect();
  pop.hidden = false;
  const w = pop.offsetWidth, h = pop.offsetHeight;
  pop.style.left = `${Math.max(12, Math.min(innerWidth - w - 12, at.left))}px`;
  const top = at.bottom + 6 + h < innerHeight ? at.bottom + 6 : at.top - h - 6;
  pop.style.top = `${Math.max($('ggBar').offsetHeight + 6, top)}px`;
  pop.focus();
}

// --- Light or dark, and the big view -----------------------------------------------------------------------------------

function applyTheme(mode) {
  const night = mode === 'night';
  document.body.classList.toggle('night', night);
  CARD.theme(night);
}
function initTheme() {
  let mode = 'daylight';
  try { mode = localStorage.getItem('graft_theme') || 'daylight'; } catch (_) {}
  applyTheme(mode);
}
function toggleTheme() {
  const mode = document.body.classList.contains('night') ? 'daylight' : 'night';
  try { localStorage.setItem('graft_theme', mode); } catch (_) {}
  applyTheme(mode);
}

let BIG = false, AWAKE_LOCK = null;
async function keepScreenOn(on) {
  try {
    if (on && !AWAKE_LOCK && navigator.wakeLock) {
      AWAKE_LOCK = await navigator.wakeLock.request('screen');
      AWAKE_LOCK.addEventListener('release', () => { AWAKE_LOCK = null; });
    } else if (!on && AWAKE_LOCK) await AWAKE_LOCK.release();
  } catch (_) { AWAKE_LOCK = null; }
}
/** Only the status block, to read from across the shop. HOLD works the same. */
function setBig(on, focus = true) {
  if (on === BIG) return;
  BIG = on;
  document.body.classList.toggle('big', on);
  CARD.wall(on);
  closeHelp(false);
  closeFlightRecorder();
  const here = location.pathname + location.search;
  history.replaceState(null, '', on ? '#big' : here);
  keepScreenOn(on);
  window.scrollTo(0, 0);
  if (focus) $(on ? 'leaveBig' : 'bigBtn').focus({ preventScroll: true });
  if (!on) loadCamera();
}

// --- Start ---------------------------------------------------------------------------------------------------------------

document.addEventListener('click', ev => {
  const help = ev.target.closest('.help-btn'), copy = ev.target.closest('[data-copy]');
  if (help) openHelp(help);
  else if (!ev.target.closest('#helpPopover')) closeHelp(false);
  if (copy) copyText(copy.parentElement.querySelector('code').textContent, copy);
});
$('helpPopClose').addEventListener('click', () => closeHelp(true));
document.addEventListener('keydown', ev => {
  if (ev.key === 'Escape') {
    if (HELP_BTN) closeHelp(true);
    else if (FR_RECEIPT) closeFlightRecorder();
    else setBig(false);
  } else if ((ev.key === 'b' || ev.key === 'B') && !ev.ctrlKey && !ev.metaKey && !ev.altKey && !ev.repeat && !ev.target.closest('input, select, textarea')) setBig(!BIG);
});
window.addEventListener('hashchange', () => setBig(location.hash === '#big'));
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  // The page may have slept: ask again before it says that the gate does not answer.
  MODEL.awake();
  pollReady();
  keepScreenOn(BIG);
  loadCamera();
});
for (const id of GROUPS) $(id).addEventListener('toggle', () => { if ($(id).open) { if (id === 'gDeveloper' && READY) setText($('readyJson'), JSON.stringify(READY, null, 2)); loadDetails(); } });
document.querySelectorAll('.out').forEach(el => el.setAttribute('role', 'status'));
setText($('bigAddress'), `${location.origin}/#big`);

initTheme();
if (location.hash === '#big') setBig(true, false);
redraw();
pollReady();
loadCamera();

// Once a second: the age counts, and an old answer turns to "no answer" by itself. While the page
// is hidden it is drawn only when a read has ended (pollReady).
let TICKS = 0;
setInterval(() => {
  if (document.hidden) return;
  redraw();
  TICKS += 1;
  if (TICKS % 3 === 0) loadDetails(false);
  // With no camera, look for one now and then.
  if (!BIG && performance.now() - CAM_STATUS_AT > (CAM && CAM.connected ? 4000 : 30000)) loadCamera();
  if (READY && performance.now() - MOVE_AT > 30000) loadLastMove();
}, 1000);
</script>
</body>
</html>
"""
