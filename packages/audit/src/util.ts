import { getAddress, hexlify, getBytes } from "ethers";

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
/** JSON.stringify that writes bigint as decimal strings and sorts object keys (stable hashing). */
export function canonicalJson(v: unknown): string {
  return JSON.stringify(v, (_k, val) => {
    if (typeof val === "bigint") return val.toString();
    if (val && typeof val === "object" && !Array.isArray(val)) {
      return Object.fromEntries(Object.entries(val as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
    }
    return val;
  });
}
