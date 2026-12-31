/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, Versions 1..25, EC Levels L & M).
 * Generates an exact boolean module matrix and single-path inline SVG geometry 100% locally in the browser
 * with zero external QR APIs or network calls.
 */

export type QrEccLevel = "L" | "M";

export interface QrMatrixResult {
  version: number;
  ecc: QrEccLevel;
  size: number;
  quietZone: number;
  totalSize: number;
  mask: number;
  modules: boolean[][];
  svgPath: string;
}

// ISO/IEC 18004 Table 9: [ecCodewordsPerBlock, numBlocks] for Versions 1..25 (index 0 unused)
const EC_TABLE_L: readonly (readonly [number, number])[] = [
  [0, 0],
  [7, 1],
  [10, 1],
  [15, 1],
  [20, 1],
  [26, 1],
  [18, 2],
  [20, 2],
  [24, 2],
  [30, 2],
  [18, 4],
  [20, 4],
  [24, 4],
  [26, 4],
  [30, 4],
  [22, 6],
  [24, 6],
  [28, 6],
  [30, 6],
  [28, 7],
  [28, 8],
  [28, 8],
  [28, 9],
  [30, 9],
  [30, 10],
  [26, 12],
];

const EC_TABLE_M: readonly (readonly [number, number])[] = [
  [0, 0],
  [10, 1],
  [16, 1],
  [26, 1],
  [18, 2],
  [24, 2],
  [16, 4],
  [18, 4],
  [22, 4],
  [22, 5],
  [26, 5],
  [30, 5],
  [22, 8],
  [22, 9],
  [24, 9],
  [24, 10],
  [28, 10],
  [28, 11],
  [26, 13],
  [26, 14],
  [26, 16],
  [26, 17],
  [28, 17],
  [28, 18],
  [28, 20],
  [28, 21],
];

const MAX_QR_VERSION = 25;

// GF(256) multiplication modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11d)
function gfMul(x: number, y: number): number {
  let z = 0;
  for (let i = 7; i >= 0; i--) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

function rsGeneratorPoly(degree: number): Uint8Array {
  const result = new Uint8Array(degree);
  result[degree - 1] = 1;
  let root = 1;
  for (let i = 0; i < degree; i++) {
    for (let j = 0; j < degree; j++) {
      result[j] = gfMul(result[j]!, root);
      if (j + 1 < degree) result[j]! ^= result[j + 1]!;
    }
    root = gfMul(root, 0x02);
  }
  return result;
}

function rsComputeRemainder(data: Uint8Array, divisor: Uint8Array): Uint8Array {
  const result = new Uint8Array(divisor.length);
  for (const b of data) {
    const factor = b ^ result[0]!;
    result.copyWithin(0, 1);
    result[result.length - 1] = 0;
    for (let i = 0; i < divisor.length; i++) {
      result[i]! ^= gfMul(divisor[i]!, factor);
    }
  }
  return result;
}

function alignmentPositions(version: number): number[] {
  if (version === 1) return [];
  const numAlign = Math.floor(version / 7) + 2;
  const size = version * 4 + 17;
  const step = Math.ceil((size - 13) / (numAlign - 1) / 2) * 2;
  const res: number[] = [6];
  for (let pos = size - 7; res.length < numAlign; pos -= step) {
    res.splice(1, 0, pos);
  }
  return res;
}

function numRawDataModules(version: number): number {
  let result = (16 * version + 128) * version + 64;
  if (version >= 2) {
    const numAlign = Math.floor(version / 7) + 2;
    result -= (25 * numAlign - 10) * numAlign - 55;
    if (version >= 7) result -= 36;
  }
  return result;
}

function dataCodewordCapacity(version: number, ecc: QrEccLevel): number {
  const totalCodewords = Math.floor(numRawDataModules(version) / 8);
  const [ecPerBlock, numBlocks] = (ecc === "M" ? EC_TABLE_M : EC_TABLE_L)[version]!;
  return totalCodewords - ecPerBlock * numBlocks;
}

function appendBits(val: number, len: number, out: number[]): void {
  for (let i = len - 1; i >= 0; i--) {
    out.push((val >>> i) & 1);
  }
}

function encodeByteSegment(bytes: Uint8Array, version: number, ecc: QrEccLevel): Uint8Array {
  const dataCapBytes = dataCodewordCapacity(version, ecc);
  const dataCapBits = dataCapBytes * 8;
  const countBits = version <= 9 ? 8 : 16;

  const bits: number[] = [];
  // Byte mode indicator: 0100
  appendBits(0b0100, 4, bits);
  appendBits(bytes.length, countBits, bits);
  for (const b of bytes) appendBits(b, 8, bits);

  // Terminator (up to 4 zero bits)
  const termLen = Math.min(4, dataCapBits - bits.length);
  appendBits(0, termLen, bits);

  // Pad to byte boundary
  while (bits.length % 8 !== 0) bits.push(0);

  // Pack bits into data codewords
  const dataCodewords = new Uint8Array(dataCapBytes);
  const byteCount = bits.length / 8;
  for (let i = 0; i < byteCount; i++) {
    let v = 0;
    for (let j = 0; j < 8; j++) v = (v << 1) | bits[i * 8 + j]!;
    dataCodewords[i] = v;
  }

  // Pad remaining codewords with alternating 0xEC / 0x11
  let padToggle = true;
  for (let i = byteCount; i < dataCapBytes; i++) {
    dataCodewords[i] = padToggle ? 0xec : 0x11;
    padToggle = !padToggle;
  }

  // Split into RS blocks & interleave
  const totalCodewords = Math.floor(numRawDataModules(version) / 8);
  const [ecPerBlock, numBlocks] = (ecc === "M" ? EC_TABLE_M : EC_TABLE_L)[version]!;
  const numShortBlocks = numBlocks - (totalCodewords % numBlocks);
  const shortBlockLen = Math.floor(totalCodewords / numBlocks);
  const shortDataLen = shortBlockLen - ecPerBlock;
  const rsDiv = rsGeneratorPoly(ecPerBlock);

  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;
  for (let b = 0; b < numBlocks; b++) {
    const datLen = shortDataLen + (b < numShortBlocks ? 0 : 1);
    const dat = dataCodewords.subarray(offset, offset + datLen);
    offset += datLen;
    dataBlocks.push(dat);
    ecBlocks.push(rsComputeRemainder(dat, rsDiv));
  }

  const interleaved = new Uint8Array(totalCodewords);
  let k = 0;
  const maxDataLen = shortDataLen + (numShortBlocks < numBlocks ? 1 : 0);
  for (let i = 0; i < maxDataLen; i++) {
    for (let b = 0; b < numBlocks; b++) {
      if (i < dataBlocks[b]!.length) {
        interleaved[k++] = dataBlocks[b]![i]!;
      }
    }
  }
  for (let i = 0; i < ecPerBlock; i++) {
    for (let b = 0; b < numBlocks; b++) {
      interleaved[k++] = ecBlocks[b]![i]!;
    }
  }
  return interleaved;
}

function buildBaseGrid(version: number): { modules: boolean[][]; isFunction: boolean[][] } {
  const size = version * 4 + 17;
  const modules: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const isFunction: boolean[][] = Array.from({ length: size }, () => Array<boolean>(size).fill(false));

  const setFn = (x: number, y: number, dark: boolean) => {
    modules[y]![x] = dark;
    isFunction[y]![x] = true;
  };

  // Timing patterns
  for (let i = 0; i < size; i++) {
    setFn(6, i, i % 2 === 0);
    setFn(i, 6, i % 2 === 0);
  }

  // Three finder patterns + 1-module separators
  const drawFinder = (cx: number, cy: number) => {
    for (let dy = -4; dy <= 4; dy++) {
      for (let dx = -4; dx <= 4; dx++) {
        const xx = cx + dx;
        const yy = cy + dy;
        if (xx < 0 || xx >= size || yy < 0 || yy >= size) continue;
        const dist = Math.max(Math.abs(dx), Math.abs(dy));
        setFn(xx, yy, dist !== 2 && dist !== 4);
      }
    }
  };
  drawFinder(3, 3);
  drawFinder(size - 4, 3);
  drawFinder(3, size - 4);

  // Alignment patterns
  const align = alignmentPositions(version);
  for (let i = 0; i < align.length; i++) {
    for (let j = 0; j < align.length; j++) {
      const isCorner =
        (i === 0 && j === 0) ||
        (i === 0 && j === align.length - 1) ||
        (i === align.length - 1 && j === 0);
      if (isCorner) continue;
      const cx = align[i]!;
      const cy = align[j]!;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          setFn(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Reserve format info cells & dark module (filled per-mask later)
  drawFormatBits(modules, isFunction, size, "L", 0);

  // Version info for version >= 7
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const bit = ((bits >>> i) & 1) !== 0;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFn(a, b, bit);
      setFn(b, a, bit);
    }
  }

  return { modules, isFunction };
}

function drawFormatBits(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  ecc: QrEccLevel,
  mask: number,
): void {
  const eccFormatBits = ecc === "L" ? 0b01 : 0b00;
  const data = (eccFormatBits << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | rem) ^ 0x5412;

  const setFn = (x: number, y: number, dark: boolean) => {
    modules[y]![x] = dark;
    isFunction[y]![x] = true;
  };

  // First copy (around top-left finder)
  for (let i = 0; i <= 5; i++) setFn(8, i, ((bits >>> i) & 1) !== 0);
  setFn(8, 7, ((bits >>> 6) & 1) !== 0);
  setFn(8, 8, ((bits >>> 7) & 1) !== 0);
  setFn(7, 8, ((bits >>> 8) & 1) !== 0);
  for (let i = 9; i < 15; i++) setFn(14 - i, 8, ((bits >>> i) & 1) !== 0);

  // Second copy (top-right + bottom-left + fixed dark module)
  for (let i = 0; i < 8; i++) setFn(size - 1 - i, 8, ((bits >>> i) & 1) !== 0);
  for (let i = 8; i < 15; i++) setFn(8, size - 15 + i, ((bits >>> i) & 1) !== 0);
  setFn(8, size - 8, true);
}

function drawCodewords(modules: boolean[][], isFunction: boolean[][], codewords: Uint8Array): void {
  const size = modules.length;
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        if (!isFunction[y]![x]) {
          let dark = false;
          if (bitIdx < totalBits) {
            dark = ((codewords[bitIdx >>> 3]! >>> (7 - (bitIdx & 7))) & 1) !== 0;
          }
          modules[y]![x] = dark;
          bitIdx++;
        }
      }
    }
  }
}

function maskBit(mask: number, x: number, y: number): boolean {
  switch (mask) {
    case 0:
      return (x + y) % 2 === 0;
    case 1:
      return y % 2 === 0;
    case 2:
      return x % 3 === 0;
    case 3:
      return (x + y) % 3 === 0;
    case 4:
      return (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0;
    case 5:
      return ((x * y) % 2) + ((x * y) % 3) === 0;
    case 6:
      return (((x * y) % 2) + ((x * y) % 3)) % 2 === 0;
    case 7:
      return (((x + y) % 2) + ((x * y) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function applyMask(modules: boolean[][], isFunction: boolean[][], mask: number): void {
  const size = modules.length;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!isFunction[y]![x] && maskBit(mask, x, y)) {
        modules[y]![x] = !modules[y]![x];
      }
    }
  }
}

function penaltyScore(modules: boolean[][]): number {
  const size = modules.length;
  let score = 0;

  // Rule 1: adjacent modules in row/column with same color (>= 5)
  for (let y = 0; y < size; y++) {
    let runColor = modules[y]![0]!;
    let runLen = 1;
    for (let x = 1; x < size; x++) {
      if (modules[y]![x] === runColor) {
        runLen++;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = modules[y]![x]!;
        runLen = 1;
      }
    }
  }
  for (let x = 0; x < size; x++) {
    let runColor = modules[0]![x]!;
    let runLen = 1;
    for (let y = 1; y < size; y++) {
      if (modules[y]![x] === runColor) {
        runLen++;
        if (runLen === 5) score += 3;
        else if (runLen > 5) score += 1;
      } else {
        runColor = modules[y]![x]!;
        runLen = 1;
      }
    }
  }

  // Rule 2: 2x2 blocks of same color
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y]![x]!;
      if (c === modules[y]![x + 1] && c === modules[y + 1]![x] && c === modules[y + 1]![x + 1]) {
        score += 3;
      }
    }
  }

  // Rule 4: balance of dark vs light modules
  let darkCount = 0;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (modules[y]![x]) darkCount++;
    }
  }
  const k = Math.floor(Math.abs(darkCount * 20 - size * size * 10) / (size * size));
  score += k * 10;

  return score;
}

function buildSvgPath(modules: boolean[][], quietZone: number): string {
  const size = modules.length;
  const parts: string[] = [];
  for (let y = 0; y < size; y++) {
    let x = 0;
    while (x < size) {
      if (!modules[y]![x]) {
        x++;
        continue;
      }
      const startX = x;
      while (x < size && modules[y]![x]) x++;
      const runWidth = x - startX;
      parts.push(`M${startX + quietZone},${y + quietZone}h${runWidth}v1h-${runWidth}z`);
    }
  }
  return parts.join("");
}

/**
 * Encodes an arbitrary UTF-8 string into a standards-compliant ISO 18004 QR Code matrix + SVG path.
 * Automatically picks Version 1..25 and Level M (for compact payloads <= 272 bytes) or Level L (up to ~1,270 bytes).
 */
export function encodeQrCode(text: string, opts?: { ecc?: QrEccLevel; quietZone?: number }): QrMatrixResult {
  const bytes = new TextEncoder().encode(text);
  const quietZone = opts?.quietZone ?? 4;
  const preferredEcc: QrEccLevel = opts?.ecc ?? (bytes.length <= 272 ? "M" : "L");

  let chosenVersion = -1;
  let chosenEcc: QrEccLevel = preferredEcc;

  const findVersion = (ecc: QrEccLevel): number => {
    for (let v = 1; v <= MAX_QR_VERSION; v++) {
      const cap = dataCodewordCapacity(v, ecc);
      const overheadBytes = v <= 9 ? 2 : 3; // 4-bit mode + 8/16-bit count + 4-bit terminator
      if (bytes.length + overheadBytes <= cap) return v;
    }
    return -1;
  };

  chosenVersion = findVersion(preferredEcc);
  if (chosenVersion < 0 && !opts?.ecc && preferredEcc === "M") {
    chosenEcc = "L";
    chosenVersion = findVersion("L");
  }
  if (chosenVersion < 0) {
    throw new Error(`QR payload (${bytes.length} bytes) exceeds Version ${MAX_QR_VERSION} capacity`);
  }

  const codewords = encodeByteSegment(bytes, chosenVersion, chosenEcc);
  const { modules, isFunction } = buildBaseGrid(chosenVersion);
  drawCodewords(modules, isFunction, codewords);

  const size = chosenVersion * 4 + 17;
  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  for (let m = 0; m < 8; m++) {
    applyMask(modules, isFunction, m);
    drawFormatBits(modules, isFunction, size, chosenEcc, m);
    const p = penaltyScore(modules);
    if (p < bestPenalty) {
      bestPenalty = p;
      bestMask = m;
    }
    applyMask(modules, isFunction, m); // revert
  }

  applyMask(modules, isFunction, bestMask);
  drawFormatBits(modules, isFunction, size, chosenEcc, bestMask);

  return {
    version: chosenVersion,
    ecc: chosenEcc,
    size,
    quietZone,
    totalSize: size + quietZone * 2,
    mask: bestMask,
    modules,
    svgPath: buildSvgPath(modules, quietZone),
  };
}

/** Builds a standalone downloadable SVG document string (zero external references). */
export function buildStandaloneQrSvgDocument(qr: QrMatrixResult, title: string): string {
  const safeTitle = title.replace(/[<>&"]/g, (ch) =>
    ch === "<" ? "&lt;" : ch === ">" ? "&gt;" : ch === "&" ? "&amp;" : "&quot;",
  );
  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${qr.totalSize} ${qr.totalSize}" width="320" height="320" shape-rendering="crispEdges">`,
    `  <title>${safeTitle}</title>`,
    `  <rect width="${qr.totalSize}" height="${qr.totalSize}" fill="#ffffff"/>`,
    `  <path d="${qr.svgPath}" fill="#0e2238"/>`,
    `</svg>`,
    "",
  ].join("\n");
}
