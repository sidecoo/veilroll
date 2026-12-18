// TEST ONLY: fixed seeds, never funded, never used on any chain.
import { createRequire } from "node:module";
import path from "node:path";
import { readFileSync } from "node:fs";
import { Wallet, getAddress, keccak256, toUtf8Bytes } from "ethers";
import { UserKeys, Utxo, initCrypto, encryptUtxo } from "../src/sdk.js";
import type { ParsedHinkalTx } from "../src/txparse.js";
import { HINKAL_BSC } from "../src/txparse.js";
import type { AccountNote } from "../src/decrypt.js";
import type { ManifestLine } from "../src/manifest.js";
import { fileURLToPath } from "node:url";

export const here = path.dirname(fileURLToPath(import.meta.url));
export const fixture = (name: string): any => JSON.parse(readFileSync(path.join(here, "fixtures", name), "utf8")).result;
export const USDT = "0x55d398326f99059fF775485246999027B3197955";
export const USDC = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d";
export const PAYER = getAddress("0x" + "11".repeat(20));
export const RELAY = getAddress("0x" + "22".repeat(20));

/** Deterministic test-only nullifying key from a label. */
export function testKey(label: string): string {
  return "0x" + (BigInt(keccak256(toUtf8Bytes("test only " + label))) >> 8n).toString(16).padStart(62, "0");
}

const privAddrCache = new Map<string, string>();
/** A Hinkal private address (stealth,H0,H1,encKey) for a test-only key. */
export async function privateAddressFor(label: string): Promise<string> {
  const hit = privAddrCache.get(label);
  if (hit) return hit;
  await initCrypto();
  const key = testKey(label);
  const u = new Utxo({ amount: 0n, erc20TokenAddress: USDT, nullifyingKey: key, spendingPublicKey: [1n, 2n] });
  const H1 = UserKeys.getH1FromH0(u.H0!, key);
  const addr = [
    "0x" + BigInt(u.getStealthAddress()).toString(16).padStart(64, "0"),
    u.H0![0].toString(),
    u.H0![1].toString(),
    H1[0].toString(),
    H1[1].toString(),
    UserKeys.getEncryptionKeyPair(key).publicKey.toLowerCase(),
  ].join(",");
  privAddrCache.set(label, addr);
  return addr;
}

const noteTemplateCache = new Map<string, Omit<AccountNote, "createdTx" | "spentTx" | "spentBlock">>();
export async function ownNote(key: string, amount: bigint, token: string, ts: bigint, extra: Partial<AccountNote> & { createdTx: string }): Promise<AccountNote> {
  const ck = `${key}|${amount}|${token.toLowerCase()}|${ts}`;
  let base = noteTemplateCache.get(ck);
  if (!base) {
    await initCrypto();
    const u = new Utxo({ amount, erc20TokenAddress: token, nullifyingKey: key, spendingPublicKey: [1n, 2n], timeStamp: ts.toString() });
    void encryptUtxo;
    base = {
      amount,
      token: getAddress(token.toLowerCase()),
      stealthAddress: u.getStealthAddress(),
      timeStamp: ts,
      H0: u.H0!,
      commitment: BigInt(u.getCommitment()),
      nullifier: BigInt(u.getNullifier()),
      kind: "sealed",
      stealthVerified: true,
      createdBlock: 1,
      leafIndex: 0n,
    };
    noteTemplateCache.set(ck, base);
  }
  return {
    ...base,
    H0: [base.H0[0], base.H0[1]],
    ...extra,
  };
}

let seq = 0;
export function fakeHash(): string {
  seq += 1;
  return keccak256(toUtf8Bytes("tx" + seq));
}

export function baseTx(over: Partial<ParsedHinkalTx>): ParsedHinkalTx {
  return {
    txHash: fakeHash(),
    blockNumber: 100,
    success: true,
    from: RELAY,
    to: HINKAL_BSC,
    toHinkal: true,
    kind: "transact",
    circom: undefined,
    transfers: [],
    payouts: [],
    relayerFees: [],
    depositsIn: [],
    nullified: [],
    newCommitments: [],
    problems: [],
    ...over,
  };
}
export const circomStub = (ts: bigint, outputs: { commitment: bigint; emitted: boolean }[], relay = RELAY, amountChange = 0n): NonNullable<ParsedHinkalTx["circom"]> => ({
  tokens: [getAddress(USDT)],
  amountChanges: [amountChange],
  inputNullifiers: [],
  outputs: outputs.map((o) => ({ ...o, encryptedOutput: "0x", tokenIndex: 0 })),
  timeStamp: ts,
  relay,
  feeToken: getAddress(USDT),
  flatFee: 50n,
  variableRate: 25n,
  onChainCreation: [false],
  originalSender: "0x0000000000000000000000000000000000000000",
  dimensions: { tokenNumber: 1, nullifierAmount: 2, outputAmount: 1 },
});

export const mkLine = (o: Partial<ManifestLine> & { seq: number }): ManifestLine => ({
  lineId: `L${o.seq}`,
  payee: `p${o.seq}`,
  method: "public",
  address: getAddress("0x" + o.seq.toString(16).padStart(40, "a")),
  token: getAddress(USDT),
  amount: 1000n,
  memo: "",
  salt: "0x" + o.seq.toString(16).padStart(64, "0"),
  ...o,
});
void Wallet;
void createRequire;
