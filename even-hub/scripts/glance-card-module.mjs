// ui/glance-card.js is a plain page script: it makes one global, GraftGlance. This app loads the same
// bytes as a module by adding one export line while loading. No copy is written, so none can drift.
// Used by the build (vite.config.ts) and by the tests (tests/helpers/app.mjs).
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CARD_FILE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../ui/glance-card.js");
export const EXPORT_LINE = "\nexport { GraftGlance };\n";

/** @param {string} source */
export const asModule = (source) => source + EXPORT_LINE;

/** The Vite plugin. */
export function glanceCard() {
  return {
    name: "graft-glance-card",
    enforce: /** @type {const} */ ("pre"),
    /** @param {string} code @param {string} id */
    transform(code, id) {
      return path.resolve(id.split("?")[0]) === CARD_FILE ? { code: asModule(code), map: null } : null;
    },
  };
}
