/**
 * How much text fits on the lens.
 *
 * Letter widths in pixels for the characters 32 to 126, read from the font in Even's own simulator
 * 0.9.5 (line height 27 px). Its README says that it may differ a little from real glasses.
 */
const WIDTHS = [
  5, 4, 6, 15, 14, 14, 16, 4, 7, 7, 8, 10, 5, 10, 5, 8, 12, 8, 12,
  12, 13, 12, 12, 13, 12, 12, 4, 5, 10, 10, 10, 12, 17, 14, 12, 12, 12, 11,
  11, 12, 12, 6, 9, 12, 10, 16, 12, 12, 12, 12, 12, 12, 12, 12, 14, 16, 14,
  14, 13, 7, 8, 7, 10, 9, 6, 12, 11, 11, 11, 11, 10, 11, 11, 4, 7, 10,
  4, 16, 11, 11, 11, 11, 8, 11, 8, 12, 12, 16, 12, 12, 10, 9, 4, 9, 16,
];

/** The room inside each box of a page, and how many lines it holds. */
export const ROOM = {
  header: { px: 556, lines: 1 },
  body: { px: 546, lines: 6 },
  footer: { px: 556, lines: 1 },
  item: { px: 536, lines: 1 },
} as const;

/** A text box takes at most this many bytes. */
export const MAX_BYTES = 999;

export function textWidth(text: string): number {
  let px = 0;
  for (const c of text) px += WIDTHS[c.charCodeAt(0) - 32] ?? 17;
  return px;
}

/** The lines the glasses make of a text: they break at spaces, and a very long word mid-word. */
export function wrap(text: string, px: number): string[] {
  const out: string[] = [];
  for (const paragraph of text.split("\n")) {
    let line = "";
    for (let word of paragraph.split(/(?<= )/)) {
      if (line && textWidth((line + word).trimEnd()) > px) {
        out.push(line.trimEnd());
        line = "";
      }
      while (textWidth(word.trimEnd()) > px) {
        let n = word.length;
        while (textWidth(word.slice(0, n)) > px) n -= 1;
        out.push(word.slice(0, n));
        word = word.slice(n);
      }
      line += word;
    }
    out.push(line.trimEnd());
  }
  return out;
}

export function fits(box: keyof typeof ROOM, text: string): boolean {
  return wrap(text, ROOM[box].px).length <= ROOM[box].lines && text.length <= MAX_BYTES;
}

/** Cut a text to one line of a box, with "..." where it was cut. */
export function oneLine(text: string, px: number): string {
  if (textWidth(text) <= px) return text;
  let cut = text;
  while (cut && textWidth(`${cut}...`) > px) cut = cut.slice(0, -1);
  return `${cut.trimEnd()}...`;
}

/** The lens has no other characters: accents are dropped, the rest becomes "?". */
export function plainAscii(text: string): string {
  return text
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[\u00b7\u2010-\u2015]/g, "-")
    .replace(/[^\x20-\x7e\n]/g, "?");
}
