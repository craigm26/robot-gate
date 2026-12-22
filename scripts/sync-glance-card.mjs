#!/usr/bin/env node
// Copy the shared status block (ui/glance-card.css, ui/glance-card.js) into every page that shows it.
// The pages may load no other file, so each carries its own copy between two marker lines:
//
//   /* glance-card.css: copy, edit ui/glance-card.css */ ... /* end glance-card.css */
//   /* glance-card.js: copy, edit ui/glance-card.js */ ... /* end glance-card.js */
//
//   node scripts/sync-glance-card.mjs           write the copies
//   node scripts/sync-glance-card.mjs --check   exit 1 when a copy differs or a page has none
//   ... --only ui/workbench.html                just this page
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const PAGES = ["robot-gate/src/robot_gate/ui.py", "ui/workbench.html", "ui/motion-approval.html", "ui/cell-scaffolder.html"];
const PARTS = ["glance-card.css", "glance-card.js"];
const begin = (part) => `/* ${part}: copy, edit ui/${part} */`;
const end = (part) => `/* end ${part} */`;

/** The page's text with each copy replaced by its source, or null when a marker is missing. */
export function withCopies(text, read = (part) => fs.readFileSync(path.join(root, "ui", part), "utf8")) {
  let out = text;
  for (const part of PARTS) {
    const from = out.indexOf(begin(part)), to = out.indexOf(end(part));
    if (from < 0 || to < from || out.indexOf(begin(part), from + 1) >= 0) return null;
    out = `${out.slice(0, from)}${begin(part)}\n${read(part).trimEnd()}\n${out.slice(to)}`;
  }
  return out;
}

export function sync({ check = false, pages = PAGES } = {}) {
  const problems = [];
  for (const page of pages) {
    const file = path.join(root, page), text = fs.readFileSync(file, "utf8"), next = withCopies(text);
    if (next === null) problems.push(`${page}: the glance-card markers are missing or doubled`);
    else if (next !== text) {
      if (check) problems.push(`${page}: its copy differs from ui/glance-card.*`);
      else fs.writeFileSync(file, next);
    }
  }
  return problems;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const check = process.argv.includes("--check"), at = process.argv.indexOf("--only");
  const problems = sync({ check, pages: at > 0 ? [process.argv[at + 1]] : PAGES });
  for (const p of problems) console.error(p);
  if (!problems.length) console.log(check ? "the copies are the same as the source" : "copied");
  process.exit(problems.length ? 1 : 0);
}
