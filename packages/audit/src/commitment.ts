import { getAddress } from "ethers";
import { Utxo, initCrypto } from "./sdk.js";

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

/** Parses and canonicalises a Hinkal private address: `stealth,H0x,H0y,H1x,H1y,encryptionKey` (the output of `getRecipientInfo()`). */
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

/**
 * Commitment of the output note a private transfer creates for `recipientPrivateAddress`:
 * Poseidon(amount, token, stealthAddress, timeStamp), built with the SDK's own `Utxo`, exactly as
 * `outputUtxoProcessing` does (first segment of the private address = stealth address).
 */
export async function recomputeOutputCommitment(args: {
  amount: bigint;
  token: string;
  recipientPrivateAddress: string;
  timeStamp: bigint | string | number;
}): Promise<bigint> {
  await initCrypto();
  const a = parsePrivateAddress(args.recipientPrivateAddress);
  const utxo = new Utxo({
    amount: args.amount,
    erc20TokenAddress: getAddress(args.token.toLowerCase()),
    H0: a.H0,
    stealthAddress: a.stealthAddress,
    encryptionKey: a.encryptionKey,
    timeStamp: BigInt(args.timeStamp).toString(),
  });
  return BigInt(utxo.getCommitment());
}
