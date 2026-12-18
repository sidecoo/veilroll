import { describe, expect, it, beforeAll } from "vitest";
import { AbiCoder, hexlify } from "ethers";
import { buildAccountNotes, decryptNote, decryptOwnOutput, parseSpendingPublicKey, splitIndex, TREE_OFFSET } from "../src/decrypt.js";
import { UserKeys, Utxo, encryptUtxo, initCrypto, type UtxoLike } from "../src/sdk.js";
import { USDT, testKey } from "./helpers.js";
import { readFileSync } from "node:fs";
import path from "node:path";
import { here } from "./helpers.js";

const key = testKey("payer");
const other = testKey("someone else");
const mk = (amount: bigint, k = key) =>
  new Utxo({ amount, erc20TokenAddress: USDT, nullifyingKey: k, spendingPublicKey: [1n, 2n], timeStamp: "1797000000" });

beforeAll(async () => {
  await initCrypto();
});

describe("decryptNote", () => {
  it("opens a sealed output with the owner's key and verifies stealthAddress against spendingPublicKey", async () => {
    const u = mk(12_345n);
    const enc = hexlify(encryptUtxo(u));
    const n = await decryptOwnOutput({ nullifyingKey: key, spendingPublicKey: [1n, 2n] }, enc);
    expect(n).not.toBeNull();
    expect(n!.amount).toBe(12_345n);
    expect(n!.token).toBe(USDT);
    expect(n!.timeStamp).toBe(1797000000n);
    expect(n!.commitment).toBe(BigInt(u.getCommitment()));
    expect(n!.nullifier).toBe(BigInt(u.getNullifier()));
    expect(n!.stealthVerified).toBe(true);
    // Wrong spendingPublicKey rejects the output
    expect(await decryptOwnOutput({ nullifyingKey: key, spendingPublicKey: [3n, 4n] }, enc)).toBeNull();
    // Without spendingPublicKey, note decodes with stealthVerified = false
    const unverified = await decryptNote(key, enc);
    expect(unverified?.stealthVerified).toBe(false);
  });

  it("returns null for another key and for garbage", async () => {
    const enc = hexlify(encryptUtxo(mk(5n)));
    expect(await decryptNote(other, enc)).toBeNull();
    expect(await decryptNote(key, "0x1234")).toBeNull();
    expect(await decryptNote(key, "0x" + "00".repeat(300))).toBeNull();
  });

  it("opens an on-chain (negative index) output only for the stealth-pair owner", async () => {
    const u = mk(777n);
    const H1 = UserKeys.getH1FromH0(u.H0!, key);
    const st = BigInt(u.getStealthAddress());
    const enc = AbiCoder.defaultAbiCoder().encode(
      ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
      [[777n, USDT, [u.H0![0], u.H0![1], H1[0], H1[1], st], 1797000000n], "0x"],
    );
    const n = await decryptNote(key, enc, { isPositive: false, spendingPublicKey: [1n, 2n] });
    expect(n?.amount).toBe(777n);
    expect(n?.kind).toBe("onchain");
    expect(n?.stealthVerified).toBe(true);
    expect(n?.commitment).toBe(BigInt(u.getCommitment()));
    expect(await decryptNote(key, enc, { isPositive: false, spendingPublicKey: [9n, 10n] })).toBeNull();
    expect(await decryptNote(other, enc, { isPositive: false })).toBeNull();
  });

  it("on the real BSC logs: nothing opens with a random test key", async () => {
    const lines = readFileSync(path.join(here, "fixtures/hinkal-logs-400k-blocks.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    let tried = 0;
    for (const l of lines) {
      if (l.topics[0] !== "0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d") continue;
      const [, index, enc] = AbiCoder.defaultAbiCoder().decode(["uint256", "int256", "bytes"], l.data);
      const { isPositive } = splitIndex(index);
      expect(await decryptNote(key, enc, { isPositive })).toBeNull();
      tried++;
    }
    expect(tried).toBe(37);
  });

  it("splitIndex strips the 2^199 tree offset and reads the sign", () => {
    expect(splitIndex(TREE_OFFSET + 5n)).toEqual({ leaf: 5n, isPositive: true });
    expect(splitIndex(-(TREE_OFFSET + 6n))).toEqual({ leaf: 6n, isPositive: false });
  });
});

describe("buildAccountNotes", () => {
  it("keeps own notes, attaches the spending tx, rejects a note whose hash differs from the event", async () => {
    const a = mk(100n);
    const b = mk(200n);
    const foreign = mk(300n, other);
    const ev = (u: UtxoLike, i: number, tx: string, commitment?: bigint) => ({
      commitment: commitment ?? BigInt(u.getCommitment()),
      index: TREE_OFFSET + BigInt(i),
      encryptedOutput: hexlify(encryptUtxo(u)),
      blockNumber: 10 + i,
      txHash: tx,
      logIndex: i,
    });
    const r = await buildAccountNotes(
      key,
      [ev(a, 1, "0xaa"), ev(b, 2, "0xbb"), ev(foreign, 3, "0xcc"), ev(mk(9n), 4, "0xdd", 1234n)],
      [{ nullifier: BigInt(a.getNullifier()), blockNumber: 50, txHash: "0xee", logIndex: 0 }],
      { spendingPublicKey: [1n, 2n] },
    );
    expect(r.notes.map((n) => n.amount)).toEqual([100n, 200n]);
    expect(r.notes.every((n) => n.stealthVerified)).toBe(true);
    expect(r.notes[0]!.spentTx).toBe("0xee");
    expect(r.notes[1]!.spentTx).toBeUndefined();
    expect(r.rejected).toHaveLength(1);
  });

  it("parseSpendingPublicKey accepts decimal/hex BN254 pairs and rejects invalid inputs", () => {
    expect(parseSpendingPublicKey("1,2")).toEqual([1n, 2n]);
    expect(parseSpendingPublicKey("0x10, 0x20")).toEqual([16n, 32n]);
    expect(() => parseSpendingPublicKey("0,0")).toThrow(/zero point/);
    expect(() => parseSpendingPublicKey("1")).toThrow(/2 comma-separated/);
    expect(() => parseSpendingPublicKey("abc,2")).toThrow(/invalid/);
  });
});
