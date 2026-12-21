#!/usr/bin/env node
/**
 * Generate a pixel-exact 24x24 RGBA PNG icon that satisfies Even Hub CLI's
 * strict 4-rule monochrome icon validator:
 *  1. PNG <= 1 MB
 *  2. Exactly 24x24 pixels
 *  3. Every pixel is either transparent (0,0,0,0) or opaque #F4F4F4 (244,244,244,255)
 *  4. Every lit pixel belongs to a raster-aligned 2x2 block (built from a 12x12 grid)
 */

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const GRID_12X12 = [
  "..########..",
  ".##......##.",
  "##........##",
  "##..#####...",
  "##.##.......",
  "##.##.####..",
  "##.##...##..",
  "##.##...##..",
  "##..#####...",
  "##........##",
  ".##......##.",
  "..########..",
];

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (c & 1 ? 0xedb88320 : 0);
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

export function buildEvenHubIconPng() {
  const width = 24;
  const height = 24;
  const raw = Buffer.alloc((1 + width * 4) * height);

  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (1 + width * 4);
    raw[rowStart] = 0; // filter type 0 (None)
    const gy = Math.floor(y / 2);
    for (let x = 0; x < width; x += 1) {
      const gx = Math.floor(x / 2);
      const lit = GRID_12X12[gy][gx] === "#";
      const px = rowStart + 1 + x * 4;
      if (lit) {
        raw[px] = 0xf4;
        raw[px + 1] = 0xf4;
        raw[px + 2] = 0xf4;
        raw[px + 3] = 0xff;
      } else {
        raw[px] = 0x00;
        raw[px + 1] = 0x00;
        raw[px + 2] = 0x00;
        raw[px + 3] = 0x00;
      }
    }
  }

  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // color type RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const idat = zlib.deflateSync(raw, { level: 9 });
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

const isCli =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isCli) {
  const outPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
    "assets",
    "icon-24x24.png"
  );
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const png = buildEvenHubIconPng();
  fs.writeFileSync(outPath, png);
  process.stdout.write(`Wrote ${outPath} (${png.length} bytes, 24x24 RGBA #F4F4F4 2x2 blocks)\n`);
}
