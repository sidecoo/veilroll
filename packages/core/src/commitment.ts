import { getAddress } from "ethers";
import { poseidon2, poseidon4 } from "poseidon-lite";

/** BN254 scalar field prime (SnarkJS / circomlib / Poseidon modulus). */
export const BN254_FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export interface PrivateAddress {
  /** Canonical 0x + 64 lowercase hex digits (< BN254_FIELD_PRIME, > 0). */
  stealthAddress: string;
  H0: [bigint, bigint];
  H1: [bigint, bigint];
  encryptionKey: string;
}

/** Parses and canonicalises a Hinkal private address: `stealth,H0x,H0y,H1x,H1y,encryptionKey`. */
export function parsePrivateAddress(addr: string): PrivateAddress {
  const parts = addr.split(",").map((s) => s.trim());
  if (parts.length !== 6) throw new Error("private address must have 6 comma-separated parts");
  const [stealth, h0x, h0y, h1x, h1y, enc] = parts as [string, string, string, string, string, string];
  if (!/^0x[0-9a-fA-F]+$/.test(stealth)) throw new Error("stealth part must be 0x-hex");
  const stealthVal = BigInt(stealth);
  if (stealthVal <= 0n || stealthVal >= BN254_FIELD_PRIME) {
    throw new Error("stealth part must be in (0, BN254_FIELD_PRIME)");
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(enc)) throw new Error("encryption key must be 32 bytes of 0x-hex");
  const num = (s: string): bigint => {
    if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(s)) throw new Error(`not a number: ${s}`);
    const v = BigInt(s);
    if (v >= BN254_FIELD_PRIME) throw new Error(`coordinate exceeds BN254_FIELD_PRIME: ${s}`);
    return v;
  };
  return {
    stealthAddress: "0x" + stealthVal.toString(16).padStart(64, "0"),
    H0: [num(h0x), num(h0y)],
    H1: [num(h1x), num(h1y)],
    encryptionKey: enc.toLowerCase(),
  };
}

export function canonicalPrivateAddress(a: string): string {
  const p = parsePrivateAddress(a);
  return [
    p.stealthAddress,
    p.H0[0].toString(),
    p.H0[1].toString(),
    p.H1[0].toString(),
    p.H1[1].toString(),
    p.encryptionKey,
  ].join(",");
}

/**
 * Pure BN254 Poseidon4 commitment identical bit-for-bit to @hinkal/common Utxo.getCommitment():
 * Poseidon4(amount, token, stealthAddress, timeStamp).
 */
export function recomputeCommitmentPoseidon(args: {
  amount: bigint;
  token: string;
  recipientPrivateAddress: string;
  timeStamp: bigint | string | number;
}): bigint {
  const parsed = parsePrivateAddress(args.recipientPrivateAddress);
  const tok = BigInt(getAddress(args.token.toLowerCase()));
  const ts = BigInt(args.timeStamp);
  if (args.amount < 0n || args.amount >= BN254_FIELD_PRIME) {
    throw new Error("amount out of BN254 field range");
  }
  if (ts < 0n || ts >= BN254_FIELD_PRIME) {
    throw new Error("timeStamp out of BN254 field range");
  }
  return poseidon4([args.amount, tok, BigInt(parsed.stealthAddress), ts]);
}

/** Dynamic-height Poseidon2 Merkle root identical to Hinkal's on-chain commitment tree. */
export function computePoseidonMerkleRoot(leaves: bigint[]): bigint {
  if (leaves.length === 0) return 0n;
  let r = 0;
  while (1n << BigInt(r) < BigInt(leaves.length)) r++;
  let level = leaves;
  for (let h = 0; h < r; h++) {
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(poseidon2([level[i]!, level[i + 1] ?? 0n]));
    }
    level = next;
  }
  return level[0]!;
}
