// Loads ONLY the pure crypto / data-structure files of @hinkal/common 0.4.2.
// The package's export map does not expose these files, so they are required by absolute path from
// the CommonJS build (the ESM entry fails in Node because of lodash). Nothing under providers/,
// services/, API/, enclave, relayer, snapshot or monitor is ever loaded by this module.
import { createRequire } from "node:module";
import path from "node:path";

const req = createRequire(import.meta.url);
const root = path.dirname(req.resolve("@hinkal/common"));
const load = (rel: string): any => req(path.join(root, "common", "src", rel));

export interface UtxoLike {
  amount: bigint;
  erc20TokenAddress: string;
  timeStamp: string;
  stealthAddress?: string;
  H0?: [bigint, bigint];
  getCommitment(): string;
  getNullifier(): string;
  getStealthAddress(): string;
}
export interface UtxoCtorArgs {
  amount: bigint;
  erc20TokenAddress: string;
  timeStamp?: string;
  nullifyingKey?: string;
  spendingPublicKey?: bigint[];
  H0?: [bigint, bigint];
  stealthAddress?: string;
  encryptionKey?: string;
}

const utxoMod = load("data-structures/utxo/Utxo.cjs");
const keysMod = load("data-structures/crypto-keys/keys.cjs");
const encMod = load("data-structures/crypto-keys/encryptDecryptUtxo.cjs");
const preMod = load("crypto/preProcessing.cjs");

export const Utxo: new (a: UtxoCtorArgs) => UtxoLike = utxoMod.Utxo;
export const UserKeys: {
  new (signature?: string, nullifyingKey?: string): {
    getShieldedPrivateKey(): string;
    hasSignature(): boolean;
    getSpendingKeyPair(): { privSpendingKey: string; pubSpendingBJJPoint: [bigint, bigint] };
  };
  verifyStealthPair(h0: [bigint, bigint], h1: [bigint, bigint], nullifyingKey: string, yOnly?: boolean): boolean;
  getH1FromH0(h0: [bigint, bigint], nullifyingKey: string): [bigint, bigint];
  getStealthAddress(h0: [bigint, bigint], nullifyingKey: string, spendingPublicKey: [bigint, bigint]): string;
  getEncryptionKeyPair(nullifyingKey: string): { privateKey: string; publicKey: string };
  findCorrectRandomization(seed: bigint, nullifyingKey: string): bigint;
  findH0(randomization: bigint, nullifyingKey: string): [bigint, bigint];
} = keysMod.UserKeys;
export const decryptUtxoConstructorArgs: (
  data: Uint8Array,
  keys: unknown,
) => {
  amount: bigint;
  erc20TokenAddress: string;
  stealthAddress: string;
  nullifyingKey: string;
  timeStamp: string;
  H0: [bigint, bigint];
} = encMod.decryptUtxoConstructorArgs;
export const encryptUtxo: (u: UtxoLike) => Uint8Array = encMod.encryptUtxo;

let ready: Promise<void> | undefined;
/** Initialises Poseidon, BabyJub and libsodium (skips the EdDSA module: not needed for auditing). */
export function initCrypto(): Promise<void> {
  ready ??= preMod.preProcessing(true) as Promise<void>;
  return ready as Promise<void>;
}

const poseidonMod = load("crypto/poseidon.cjs");
const merkleMod = load("data-structures/merkle-tree/MerkleTree.cjs");
/** Poseidon over field elements, same function the SDK's MerkleTree uses (needs initCrypto()). */
export const poseidonFunction: (...xs: bigint[]) => bigint = poseidonMod.poseidonFunction;
/** The SDK's own MerkleTree class (reference implementation, used by tests and the cross-check). */
export const SdkMerkleTree: {
  create(hash: (a: bigint, b: bigint) => bigint, def: bigint, levels?: bigint): {
    insert(v: bigint, nodeIndex: bigint): void;
    getRootHash(): bigint | undefined;
    getStartIndex(): bigint;
  };
} = merkleMod.MerkleTree;
