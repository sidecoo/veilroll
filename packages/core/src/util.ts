import { getAddress, getBytes, hexlify, toUtf8Bytes } from "ethers";

export function toBigInt(v: bigint | string | number): bigint {
  return typeof v === "bigint" ? v : BigInt(v);
}

export function lc(addr: string): string {
  return addr.toLowerCase();
}

export function sameAddr(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

export function checksum(addr: string): string {
  return getAddress(addr.toLowerCase());
}

export function hexToBytes(h: string): Uint8Array {
  return getBytes(h.startsWith("0x") ? h : `0x${h}`);
}

export function bytesToHex(b: Uint8Array): string {
  return hexlify(b);
}

/** Always formats a field element / uint256 as 0x + 64 lowercase hex digits (never strips leading zeroes). */
export function hex64(v: bigint | string): string {
  const n = typeof v === "bigint" ? v : BigInt(v);
  if (n < 0n) throw new Error("hex64 cannot format negative bigint");
  return "0x" + n.toString(16).padStart(64, "0");
}

/** JSON.stringify that writes bigint as decimal strings and sorts object keys deterministically. */
export function canonicalJson(v: unknown): string {
  return JSON.stringify(v, (_k, val) => {
    if (typeof val === "bigint") return val.toString();
    if (val && typeof val === "object" && !Array.isArray(val)) {
      return Object.fromEntries(
        Object.entries(val as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      );
    }
    return val;
  });
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure-JS FIPS 180-4 SHA-256 (zero node:crypto dependency; identical across Node, browsers, and jsdom). */
export function sha256Hex(text: string): string {
  const bytes = toUtf8Bytes(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, "0")).join("");
}

/** Rejects prototype-pollution keys anywhere in a parsed JSON value. */
export function assertNoPrototypePollution(val: unknown, depth = 0): void {
  if (depth > 32) throw new Error("JSON nesting depth exceeds limit (32)");
  if (!val || typeof val !== "object") return;
  if (Array.isArray(val)) {
    for (const item of val) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  for (const key of Object.keys(val as Record<string, unknown>)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      throw new Error(`forbidden object key "${key}"`);
    }
    assertNoPrototypePollution((val as Record<string, unknown>)[key], depth + 1);
  }
}

/** Safe JSON parser enforcing byte size limit and rejecting prototype pollution keys. */
export function parseSafeJson(raw: string, maxBytes = 2 * 1024 * 1024): unknown {
  if (toUtf8Bytes(raw).length > maxBytes) {
    throw new Error(`JSON payload exceeds maximum size of ${maxBytes} bytes`);
  }
  const parsed: unknown = JSON.parse(raw);
  assertNoPrototypePollution(parsed);
  return parsed;
}

/** Minimum valid Unix timestamp (seconds, Nov 2023) accepted for Hinkal `depositAndWithdraw` `txCompletionTime`. */
export const MIN_VALID_TX_COMPLETION_TIME_SEC = 1_700_000_000;

/**
 * Runtime guard for Hinkal SDK `depositAndWithdraw(..., txCompletionTime)`.
 *
 * `@hinkal/common` expects a **Unix timestamp in seconds** representing the completion deadline by which
 * scheduled withdrawals must complete — NOT a relative delay in seconds (such as `300` or `900`, which
 * corresponds to Jan 1, 1970) and NOT a guaranteed minimum wait time.
 */
export function assertValidTxCompletionTime(txCompletionTime: number | undefined): number | undefined {
  if (txCompletionTime === undefined) return undefined;
  if (!Number.isSafeInteger(txCompletionTime) || txCompletionTime < MIN_VALID_TX_COMPLETION_TIME_SEC) {
    throw new Error(
      `Invalid txCompletionTime (${String(txCompletionTime)}): Hinkal depositAndWithdraw expects a Unix timestamp in seconds (>= ${MIN_VALID_TX_COMPLETION_TIME_SEC}, e.g. Math.floor(Date.now()/1000) + windowSeconds), NOT a relative delay like 300. Note: txCompletionTime is a completion deadline, not a minimum wait time.`,
    );
  }
  return txCompletionTime;
}

/**
 * Converts a relative completion window (`windowSeconds >= 0`) into a validated Unix timestamp in seconds
 * (`Math.floor(Date.now() / 1000) + windowSeconds`) for Hinkal `depositAndWithdraw`.
 * Note: `txCompletionTime` is a completion deadline, NOT a guaranteed minimum wait time.
 */
export function computeTxCompletionTimestamp(windowSeconds: number, nowSec?: number): number {
  if (!Number.isSafeInteger(windowSeconds) || windowSeconds < 0 || windowSeconds > 7 * 86_400) {
    throw new Error(
      `Invalid completion window (${String(windowSeconds)}s): expected integer seconds between 0 and ${7 * 86_400}`,
    );
  }
  const baseSec = nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(baseSec) || baseSec < MIN_VALID_TX_COMPLETION_TIME_SEC) {
    throw new Error(`Invalid base Unix timestamp (${String(baseSec)}) for txCompletionTime calculation`);
  }
  return assertValidTxCompletionTime(baseSec + windowSeconds)!;
}
