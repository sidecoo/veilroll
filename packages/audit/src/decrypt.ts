import { AbiCoder, getAddress } from "ethers";
import { BN254_FIELD_PRIME } from "./commitment.js";
import { UserKeys, Utxo, decryptUtxoConstructorArgs, initCrypto } from "./sdk.js";
import { hexToBytes } from "./util.js";

/** Payer's BN254 BabyJub spending public key `[x, y]`, required to prove own-output stealthAddress ownership. */
export type SpendingPublicKey = [bigint, bigint];

/** Read-only audit key material for a single-period payer identity (cannot spend). */
export interface AuditKeyMaterial {
  nullifyingKey: string;
  spendingPublicKey: SpendingPublicKey;
}

/** Optional UserKeys-like handle from which `spendingPublicKey` can be derived when a signature is loaded. */
export interface UserKeysLike {
  hasSignature?(): boolean;
  getSpendingKeyPair?(): { pubSpendingBJJPoint: [bigint, bigint] };
}

/** Parses `"x,y"` (decimal or `0x`-hex coordinates) into a validated BN254 BabyJub spending public key. */
export function parseSpendingPublicKey(raw: string): SpendingPublicKey {
  const parts = raw.split(",").map((s) => s.trim());
  if (parts.length !== 2) throw new Error("spendingPublicKey must have 2 comma-separated coordinates (x,y)");
  const parseCoord = (s: string): bigint => {
    if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(s)) throw new Error("invalid spendingPublicKey coordinate format");
    const v = BigInt(s);
    if (v < 0n || v >= BN254_FIELD_PRIME) throw new Error("spendingPublicKey coordinate out of BN254 field range");
    return v;
  };
  const x = parseCoord(parts[0]!);
  const y = parseCoord(parts[1]!);
  if (x === 0n && y === 0n) throw new Error("spendingPublicKey cannot be the zero point");
  return [x, y];
}

/**
 * Verifies that `stealthAddress` equals `UserKeys.getStealthAddress(H0, nullifyingKey, spendingPublicKey)`.
 * Prevents a dishonest payer from encrypting a foreign wallet's stealthAddress under the payer's own encryption key
 * to misclassify siphoned funds as the payer's closing balance (G5-01).
 */
export function verifyStealthAddress(
  H0: [bigint, bigint],
  stealthAddress: string,
  nullifyingKey: string,
  spendingPublicKey: SpendingPublicKey,
): boolean {
  try {
    const expected = UserKeys.getStealthAddress(H0, nullifyingKey, spendingPublicKey);
    return BigInt(stealthAddress) === BigInt(expected);
  } catch {
    return false;
  }
}

/** Resolves a spendingPublicKey either directly or from a UserKeys instance that carries a signature. */
export function resolveSpendingPublicKey(opts?: {
  spendingPublicKey?: SpendingPublicKey;
  userKeys?: UserKeysLike;
}): SpendingPublicKey | undefined {
  if (opts?.spendingPublicKey) return opts.spendingPublicKey;
  if (opts?.userKeys?.hasSignature?.() && opts.userKeys.getSpendingKeyPair) {
    return opts.userKeys.getSpendingKeyPair().pubSpendingBJJPoint;
  }
  return undefined;
}

/** A note (UTXO) belonging to the key holder, rebuilt locally. */
export interface Note {
  amount: bigint;
  /** Checksummed ERC-20 address. */
  token: string;
  stealthAddress: string;
  timeStamp: bigint;
  H0: [bigint, bigint];
  commitment: bigint;
  nullifier: bigint;
  /** "sealed": libsodium sealed-box output (event index > 0). "onchain": ABI-encoded on-chain output (event index < 0). */
  kind: "sealed" | "onchain";
  /** True iff `stealthAddress` was verified against `UserKeys.getStealthAddress(H0, nullifyingKey, spendingPublicKey)`. */
  stealthVerified: boolean;
}

const ONCHAIN_ABI = ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"];

interface RawNote {
  amount: bigint;
  token: string;
  stealthAddress: string;
  timeStamp: bigint;
  H0: [bigint, bigint];
}

function finish(nullifyingKey: string, raw: RawNote, kind: Note["kind"], stealthVerified: boolean): Note {
  const utxo = new Utxo({
    amount: raw.amount,
    erc20TokenAddress: raw.token,
    nullifyingKey,
    stealthAddress: raw.stealthAddress,
    H0: raw.H0,
    timeStamp: raw.timeStamp.toString(),
  });
  return {
    amount: raw.amount,
    token: raw.token,
    stealthAddress: raw.stealthAddress,
    timeStamp: raw.timeStamp,
    H0: raw.H0,
    commitment: BigInt(utxo.getCommitment()),
    nullifier: BigInt(utxo.getNullifier()),
    kind,
    stealthVerified,
  };
}

/** Decodes ciphertext/on-chain payload without stealthAddress ownership filtering (internal helper). */
async function decryptRawNote(
  nullifyingKey: string,
  encryptedOutput: string,
  isPositive: boolean,
): Promise<{ raw: RawNote; kind: Note["kind"] } | null> {
  await initCrypto();
  try {
    if (isPositive) {
      const keys = new UserKeys(undefined, nullifyingKey);
      const a = decryptUtxoConstructorArgs(hexToBytes(encryptedOutput), keys);
      return {
        raw: {
          amount: a.amount,
          token: getAddress(a.erc20TokenAddress.toLowerCase()),
          stealthAddress: a.stealthAddress,
          timeStamp: BigInt(a.timeStamp),
          H0: a.H0,
        },
        kind: "sealed",
      };
    }
    const [t] = AbiCoder.defaultAbiCoder().decode(ONCHAIN_ABI, encryptedOutput) as unknown as [
      [bigint, string, [bigint, bigint, bigint, bigint, bigint], bigint],
    ];
    const [amount, token, s, ts] = t;
    const h0: [bigint, bigint] = [s[0], s[1]];
    const h1: [bigint, bigint] = [s[2], s[3]];
    if (!UserKeys.verifyStealthPair(h0, h1, nullifyingKey)) return null; // not ours
    return {
      raw: {
        amount,
        token: getAddress(token.toLowerCase()),
        stealthAddress: "0x" + s[4].toString(16),
        timeStamp: ts,
        H0: h0,
      },
      kind: "onchain",
    };
  } catch {
    return null;
  }
}

/**
 * Tries to open one `encryptedOutput` with the account's nullifying key (viewing key).
 * Returns null when the output does not belong to this key, is malformed, or (when `spendingPublicKey`
 * or `userKeys` is supplied) when `stealthAddress !== UserKeys.getStealthAddress(H0, nullifyingKey, spendingPublicKey)`.
 * `isPositive` is the sign of the event's `index`: positive = sealed output, negative = on-chain output
 * (same rule as the SDK's utxo worker).
 */
export async function decryptNote(
  nullifyingKey: string,
  encryptedOutput: string,
  opts: { isPositive?: boolean; spendingPublicKey?: SpendingPublicKey; userKeys?: UserKeysLike } = {},
): Promise<Note | null> {
  const isPositive = opts.isPositive ?? true;
  const decoded = await decryptRawNote(nullifyingKey, encryptedOutput, isPositive);
  if (!decoded) return null;
  const spk = resolveSpendingPublicKey(opts);
  if (spk) {
    if (!verifyStealthAddress(decoded.raw.H0, decoded.raw.stealthAddress, nullifyingKey, spk)) {
      return null;
    }
    return finish(nullifyingKey, decoded.raw, decoded.kind, true);
  }
  return finish(nullifyingKey, decoded.raw, decoded.kind, false);
}

/**
 * Strict audit helper that requires BOTH `nullifyingKey` and `spendingPublicKey` to decrypt an output
 * and verify `stealthAddress === UserKeys.getStealthAddress(H0, nullifyingKey, spendingPublicKey)`.
 */
export async function decryptOwnOutput(
  keys: AuditKeyMaterial,
  encryptedOutput: string,
  opts: { isPositive?: boolean } = {},
): Promise<Note | null> {
  return decryptNote(keys.nullifyingKey, encryptedOutput, {
    isPositive: opts.isPositive,
    spendingPublicKey: keys.spendingPublicKey,
  });
}

/** Splits a signed NewCommitment index into (leaf index, isPositive). Leaf index = |index| - 2^199 (tree offset seen on BSC). */
export const TREE_OFFSET = 1n << 199n;
export function splitIndex(index: bigint): { leaf: bigint; isPositive: boolean } {
  const isPositive = index >= 0n;
  const mag = isPositive ? index : -index;
  return { leaf: mag - TREE_OFFSET, isPositive };
}

export interface NewCommitmentEvent {
  commitment: bigint;
  index: bigint;
  encryptedOutput: string;
  blockNumber: number;
  txHash: string;
  logIndex: number;
}
export interface NullifiedEvent {
  nullifier: bigint;
  blockNumber: number;
  txHash: string;
  logIndex: number;
}

/** A note of the audited account with where it was created and where (if anywhere) it was spent. */
export interface AccountNote extends Note {
  createdTx: string;
  createdBlock: number;
  leafIndex: bigint;
  spentTx?: string;
  spentBlock?: number;
}

export interface BuildAccountNotesOptions {
  /** Payer's BN254 spending public key `[x, y]`. When supplied, every decrypted note's stealthAddress is verified against it. */
  spendingPublicKey?: SpendingPublicKey;
  /** Optional UserKeys instance (derives spendingPublicKey automatically when it carries a signature). */
  userKeys?: UserKeysLike;
}

/**
 * Rebuilds the account's full note history from public events: decrypt every NewCommitment output,
 * keep the ones that open with this key, verify `stealthAddress === UserKeys.getStealthAddress(H0, nk, spendingPublicKey)`
 * (rejecting forged stealth addresses into `rejected`), check that the recomputed commitment equals the event's
 * commitment (otherwise the note is rejected), then find the Nullified event that spent it.
 */
export async function buildAccountNotes(
  nullifyingKey: string,
  commitments: NewCommitmentEvent[],
  nullified: NullifiedEvent[],
  opts: BuildAccountNotesOptions = {},
): Promise<{ notes: AccountNote[]; rejected: { txHash: string; reason: string }[] }> {
  const spk = resolveSpendingPublicKey(opts);
  const spent = new Map<bigint, NullifiedEvent>();
  for (const n of nullified) if (!spent.has(n.nullifier)) spent.set(n.nullifier, n);
  const notes: AccountNote[] = [];
  const rejected: { txHash: string; reason: string }[] = [];
  const seenLeaves = new Set<bigint>();
  for (const ev of commitments) {
    const { leaf, isPositive } = splitIndex(ev.index);
    const decoded = await decryptRawNote(nullifyingKey, ev.encryptedOutput, isPositive);
    if (!decoded) continue;
    let stealthVerified = false;
    if (spk) {
      if (!verifyStealthAddress(decoded.raw.H0, decoded.raw.stealthAddress, nullifyingKey, spk)) {
        rejected.push({
          txHash: ev.txHash,
          reason: "decrypted note stealthAddress does not match payer spendingPublicKey",
        });
        continue;
      }
      stealthVerified = true;
    }
    const note = finish(nullifyingKey, decoded.raw, decoded.kind, stealthVerified);
    if (note.commitment !== ev.commitment) {
      rejected.push({ txHash: ev.txHash, reason: "decrypted note does not hash to the event commitment" });
      continue;
    }
    if (seenLeaves.has(leaf)) continue;
    seenLeaves.add(leaf);
    const s = spent.get(note.nullifier);
    notes.push({
      ...note,
      createdTx: ev.txHash,
      createdBlock: ev.blockNumber,
      leafIndex: leaf,
      ...(s ? { spentTx: s.txHash, spentBlock: s.blockNumber } : {}),
    });
  }
  return { notes, rejected };
}
