/**
 * Graft Robotics - Zero-Dependency Pure ESM QR Code SVG Generator (ISO/IEC 18004)
 *
 * Implements ISO/IEC 18004 QR Code encoding in Byte mode with Reed-Solomon
 * error correction at Level M across versions 1-10 (up to 213 UTF-8 bytes,
 * covering 80-180+ char otpauth://totp/... URIs), standard finder, alignment,
 * timing, dark module, format, and version patterns, and ISO penalty mask selection.
 *
 * Output <svg> is completely self-contained with zero external URLs and is safe
 * under strict default-deny Content Security Policy (CSP).
 */

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

(function initGaloisField() {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

const RS_POLY_CACHE = new Map();

function rsGeneratorPoly(degree) {
  if (RS_POLY_CACHE.has(degree)) return RS_POLY_CACHE.get(degree);
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  RS_POLY_CACHE.set(degree, poly);
  return poly;
}

function rsComputeEc(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const buf = new Uint8Array(data.length + ecCount);
  buf.set(data, 0);
  for (let i = 0; i < data.length; i += 1) {
    const coef = buf[i];
    if (coef !== 0) {
      for (let j = 1; j <= ecCount; j += 1) {
        buf[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  return buf.slice(data.length);
}

/**
 * ISO/IEC 18004 Table 9 (ECC Level M) and Annex E alignment pattern centers for Versions 1..10.
 * Fields: version, alignCenters, remBits, ecPerBlock, g1Blocks, g1DataCw, g2Blocks, g2DataCw
 */
const VERSION_SPECS_M = [
  null,
  { version: 1, align: [], remBits: 0, ecPerBlock: 10, g1Blocks: 1, g1DataCw: 16, g2Blocks: 0, g2DataCw: 0 },
  { version: 2, align: [6, 18], remBits: 7, ecPerBlock: 16, g1Blocks: 1, g1DataCw: 28, g2Blocks: 0, g2DataCw: 0 },
  { version: 3, align: [6, 22], remBits: 7, ecPerBlock: 26, g1Blocks: 1, g1DataCw: 44, g2Blocks: 0, g2DataCw: 0 },
  { version: 4, align: [6, 26], remBits: 7, ecPerBlock: 18, g1Blocks: 2, g1DataCw: 32, g2Blocks: 0, g2DataCw: 0 },
  { version: 5, align: [6, 30], remBits: 7, ecPerBlock: 24, g1Blocks: 2, g1DataCw: 43, g2Blocks: 0, g2DataCw: 0 },
  { version: 6, align: [6, 34], remBits: 7, ecPerBlock: 16, g1Blocks: 4, g1DataCw: 27, g2Blocks: 0, g2DataCw: 0 },
  { version: 7, align: [6, 22, 38], remBits: 0, ecPerBlock: 18, g1Blocks: 4, g1DataCw: 31, g2Blocks: 0, g2DataCw: 0 },
  { version: 8, align: [6, 24, 42], remBits: 0, ecPerBlock: 22, g1Blocks: 2, g1DataCw: 38, g2Blocks: 2, g2DataCw: 39 },
  { version: 9, align: [6, 26, 46], remBits: 0, ecPerBlock: 22, g1Blocks: 3, g1DataCw: 36, g2Blocks: 2, g2DataCw: 37 },
  { version: 10, align: [6, 28, 50], remBits: 0, ecPerBlock: 26, g1Blocks: 4, g1DataCw: 43, g2Blocks: 1, g2DataCw: 44 },
];

function selectVersionSpec(byteLength) {
  for (let v = 1; v <= 10; v += 1) {
    const spec = VERSION_SPECS_M[v];
    const totalDataCw = spec.g1Blocks * spec.g1DataCw + spec.g2Blocks * spec.g2DataCw;
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + byteLength * 8;
    if (neededBits <= totalDataCw * 8) return { spec, totalDataCw, countBits };
  }
  throw new Error(`QR payload length (${byteLength} bytes) exceeds Version 10 ECC Level M capacity (213 bytes)`);
}

function encodeDataCodewords(bytes, totalDataCw, countBits) {
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };

  // Byte mode indicator (0100) + character count + payload bytes
  pushBits(0b0100, 4);
  pushBits(bytes.length, countBits);
  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8);
  }

  const capacityBits = totalDataCw * 8;
  const termLen = Math.min(4, capacityBits - bits.length);
  pushBits(0, termLen);
  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = new Uint8Array(totalDataCw);
  const dataByteLen = bits.length / 8;
  for (let i = 0; i < dataByteLen; i += 1) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) b = (b << 1) | bits[i * 8 + j];
    codewords[i] = b;
  }

  let padToggle = 0;
  for (let i = dataByteLen; i < totalDataCw; i += 1) {
    codewords[i] = padToggle === 0 ? 0xec : 0x11;
    padToggle ^= 1;
  }
  return codewords;
}

function buildInterleavedBitStream(dataCw, spec) {
  const blocks = [];
  let offset = 0;
  for (let i = 0; i < spec.g1Blocks; i += 1) {
    const slice = dataCw.slice(offset, offset + spec.g1DataCw);
    offset += spec.g1DataCw;
    blocks.push({ data: slice, ec: rsComputeEc(slice, spec.ecPerBlock) });
  }
  for (let i = 0; i < spec.g2Blocks; i += 1) {
    const slice = dataCw.slice(offset, offset + spec.g2DataCw);
    offset += spec.g2DataCw;
    blocks.push({ data: slice, ec: rsComputeEc(slice, spec.ecPerBlock) });
  }

  const interleaved = [];
  const maxDataLen = Math.max(spec.g1DataCw, spec.g2DataCw);
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of blocks) {
      if (i < blk.data.length) interleaved.push(blk.data[i]);
    }
  }
  for (let i = 0; i < spec.ecPerBlock; i += 1) {
    for (const blk of blocks) {
      interleaved.push(blk.ec[i]);
    }
  }

  const outBits = new Uint8Array(interleaved.length * 8 + spec.remBits);
  let bitIdx = 0;
  for (let i = 0; i < interleaved.length; i += 1) {
    const cw = interleaved[i];
    for (let b = 7; b >= 0; b -= 1) {
      outBits[bitIdx] = (cw >>> b) & 1;
      bitIdx += 1;
    }
  }
  return outBits;
}

function computeFormatBitsLevelM(mask) {
  // Format ECC indicator for Level M is 00 (0)
  const data = mask & 7;
  let rem = data;
  for (let i = 0; i < 10; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  }
  return (((data << 10) | rem) ^ 0x5412) & 0x7fff;
}

function computeVersionBits(version) {
  let rem = version;
  for (let i = 0; i < 12; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  }
  return (version << 12) | rem;
}

function createBaseMatrix(spec) {
  const version = spec.version;
  const size = 17 + 4 * version;
  const modules = new Uint8Array(size * size);
  const isFunction = new Uint8Array(size * size);

  const setFunc = (r, c, dark) => {
    if (r < 0 || r >= size || c < 0 || c >= size) return;
    const idx = r * size + c;
    isFunction[idx] = 1;
    modules[idx] = dark ? 1 : 0;
  };

  // 1. Finder patterns (7x7) + 1-module light separators
  const finderOrigins = [
    [0, 0],
    [0, size - 7],
    [size - 7, 0],
  ];
  for (const [r0, c0] of finderOrigins) {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const inFinder = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const dark =
          inFinder &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4));
        setFunc(r0 + dr, c0 + dc, dark);
      }
    }
  }

  // 2. Timing patterns (row 6 & col 6)
  for (let i = 8; i < size - 8; i += 1) {
    const dark = i % 2 === 0;
    setFunc(6, i, dark);
    setFunc(i, 6, dark);
  }

  // 3. Alignment patterns (5x5)
  const centers = spec.align;
  if (centers.length > 0) {
    const last = centers.length - 1;
    for (let i = 0; i < centers.length; i += 1) {
      for (let j = 0; j < centers.length; j += 1) {
        if ((i === 0 && j === 0) || (i === 0 && j === last) || (i === last && j === 0)) continue;
        const cr = centers[i];
        const cc = centers[j];
        for (let dr = -2; dr <= 2; dr += 1) {
          for (let dc = -2; dc <= 2; dc += 1) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(cr + dr, cc + dc, dist !== 1);
          }
        }
      }
    }
  }

  // 4. Reserve format information areas + fixed dark module
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, size - 1 - i, false);
  }
  for (let i = 0; i < 7; i += 1) {
    setFunc(size - 7 + i, 8, false);
  }
  setFunc(size - 8, 8, true); // Dark module at (4*version + 9, 8)

  // 5. Version information blocks (Versions >= 7)
  if (version >= 7) {
    const vBits = computeVersionBits(version);
    for (let i = 0; i < 18; i += 1) {
      const bit = Boolean((vBits >>> i) & 1);
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setFunc(a, b, bit);
      setFunc(b, a, bit);
    }
  }

  return { size, modules, isFunction };
}

function writeFormatInfo(modules, size, mask) {
  const bits = computeFormatBitsLevelM(mask);
  // Copy 1 (around top-left finder)
  for (let i = 0; i <= 5; i += 1) modules[i * size + 8] = (bits >>> i) & 1;
  modules[7 * size + 8] = (bits >>> 6) & 1;
  modules[8 * size + 8] = (bits >>> 7) & 1;
  modules[8 * size + 7] = (bits >>> 8) & 1;
  for (let i = 9; i <= 14; i += 1) modules[8 * size + (14 - i)] = (bits >>> i) & 1;

  // Copy 2 (top-right and bottom-left)
  for (let i = 0; i <= 7; i += 1) modules[8 * size + (size - 1 - i)] = (bits >>> i) & 1;
  for (let i = 8; i <= 14; i += 1) modules[(size - 15 + i) * size + 8] = (bits >>> i) & 1;
}

function placeDataBits(modules, isFunction, size, bitStream) {
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step += 1) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx += 1) {
        const c = right - dx;
        const idx = r * size + c;
        if (!isFunction[idx]) {
          modules[idx] = bitIdx < bitStream.length ? bitStream[bitIdx] : 0;
          bitIdx += 1;
        }
      }
    }
    upward = !upward;
  }
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function applyMask(baseModules, isFunction, size, mask) {
  const out = new Uint8Array(baseModules);
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      const idx = r * size + c;
      if (!isFunction[idx] && maskBit(mask, r, c)) {
        out[idx] ^= 1;
      }
    }
  }
  writeFormatInfo(out, size, mask);
  return out;
}

function scoreLineRule1And3(getBit, size) {
  let penalty = 0;
  let runColor = -1;
  let runLen = 0;
  // Track last 11 bits in a bitmask for Rule 3 finder-like patterns:
  // 10111010000 (0x5d0) and 00001011101 (0x05d)
  let hist = 0;
  for (let i = 0; i < size; i += 1) {
    const bit = getBit(i);
    if (bit === runColor) {
      runLen += 1;
      if (runLen === 5) penalty += 3;
      else if (runLen > 5) penalty += 1;
    } else {
      runColor = bit;
      runLen = 1;
    }
    hist = ((hist << 1) | bit) & 0x7ff;
    if (i >= 10 && (hist === 0x5d0 || hist === 0x05d)) {
      penalty += 40;
    }
  }
  return penalty;
}

function evaluatePenalty(modules, size) {
  let penalty = 0;

  // Rules 1 & 3 across rows and columns
  for (let r = 0; r < size; r += 1) {
    const rowOff = r * size;
    penalty += scoreLineRule1And3((c) => modules[rowOff + c], size);
  }
  for (let c = 0; c < size; c += 1) {
    penalty += scoreLineRule1And3((r) => modules[r * size + c], size);
  }

  // Rule 2: 2x2 same-color blocks
  for (let r = 0; r < size - 1; r += 1) {
    const rowA = r * size;
    const rowB = rowA + size;
    for (let c = 0; c < size - 1; c += 1) {
      const v = modules[rowA + c];
      if (v === modules[rowA + c + 1] && v === modules[rowB + c] && v === modules[rowB + c + 1]) {
        penalty += 3;
      }
    }
  }

  // Rule 4: Balance of dark and light modules
  let darkCount = 0;
  const total = size * size;
  for (let i = 0; i < total; i += 1) darkCount += modules[i];
  const k = Math.floor(Math.abs(darkCount * 20 - total * 10) / total);
  penalty += k * 10;

  return penalty;
}

/**
 * Generate an ISO/IEC 18004 QR Code matrix (Byte mode, ECC Level M, auto version 1-10).
 *
 * @param {string} text
 * @returns {{ version: number, size: number, ecLevel: "M", mask: number, modules: number[][] }}
 */
export function generateQrMatrix(text) {
  const raw = String(text ?? "");
  if (!raw.length) {
    throw new Error("QR text must not be empty");
  }
  const bytes = Buffer.from(raw, "utf8");
  const { spec, totalDataCw, countBits } = selectVersionSpec(bytes.length);
  const dataCw = encodeDataCodewords(bytes, totalDataCw, countBits);
  const bitStream = buildInterleavedBitStream(dataCw, spec);
  const { size, modules: baseModules, isFunction } = createBaseMatrix(spec);
  placeDataBits(baseModules, isFunction, size, bitStream);

  let bestMask = 0;
  let bestScore = Infinity;
  let bestModules = null;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = applyMask(baseModules, isFunction, size, mask);
    const score = evaluatePenalty(candidate, size);
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestModules = candidate;
    }
  }

  const matrix = new Array(size);
  for (let r = 0; r < size; r += 1) {
    const row = new Array(size);
    const off = r * size;
    for (let c = 0; c < size; c += 1) {
      row[c] = bestModules[off + c];
    }
    matrix[r] = row;
  }

  return {
    version: spec.version,
    size,
    ecLevel: "M",
    mask: bestMask,
    modules: matrix,
  };
}

function sanitizeSvgColor(color, fallback) {
  const s = String(color || "").trim();
  if (/^#[0-9a-fA-F]{3,8}$/.test(s) || /^[a-zA-Z]{3,20}$/.test(s)) return s;
  return fallback;
}

/**
 * Render an ISO/IEC 18004 QR Code as a self-contained inline <svg> with zero external URLs.
 *
 * @param {string} text
 * @param {{ moduleSize?: number, quietZone?: number, dark?: string, light?: string }} [options]
 * @returns {string}
 */
export function renderQrSvg(
  text,
  { moduleSize = 4, quietZone = 4, dark = "#111827", light = "#ffffff" } = {},
) {
  const qr = generateQrMatrix(text);
  const rawMod = Number(moduleSize);
  const modPx = Math.max(1, Math.min(20, Math.round(Number.isFinite(rawMod) && rawMod > 0 ? rawMod : 4)));
  const rawQz = quietZone === undefined || quietZone === null ? 4 : Number(quietZone);
  const qz = Math.max(0, Math.min(12, Math.round(Number.isFinite(rawQz) ? rawQz : 4)));
  const fg = sanitizeSvgColor(dark, "#111827");
  const bg = sanitizeSvgColor(light, "#ffffff");

  const dim = (qr.size + qz * 2) * modPx;
  const parts = [];
  for (let r = 0; r < qr.size; r += 1) {
    const row = qr.modules[r];
    let c = 0;
    while (c < qr.size) {
      if (row[c] === 1) {
        const start = c;
        while (c < qr.size && row[c] === 1) c += 1;
        const x = (start + qz) * modPx;
        const y = (r + qz) * modPx;
        const w = (c - start) * modPx;
        parts.push(`M${x} ${y}h${w}v${modPx}h-${w}z`);
      } else {
        c += 1;
      }
    }
  }

  return (
    `<svg viewBox="0 0 ${dim} ${dim}" width="${dim}" height="${dim}" ` +
    `role="img" aria-label="Offline TOTP enrollment QR code" shape-rendering="crispEdges">` +
    `<rect width="${dim}" height="${dim}" fill="${bg}"/>` +
    `<path d="${parts.join("")}" fill="${fg}"/>` +
    `</svg>`
  );
}
