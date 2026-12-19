import { describe, expect, it, beforeAll } from "vitest";
import { createRequire } from "node:module";
import path from "node:path";
import fc from "fast-check";
import { parsePrivateAddress, recomputeCommitmentPoseidon, recomputeOutputCommitment } from "../src/commitment.js";
import { Utxo, initCrypto } from "../src/sdk.js";
import { USDT, USDC, privateAddressFor, testKey } from "./helpers.js";

const req = createRequire(import.meta.url);
const sdkRoot = path.dirname(req.resolve("@hinkal/common"));
const { outputUtxoProcessing } = req(path.join(sdkRoot, "common/src/functions/pre-transaction/outputUtxoProcessing.cjs"));

beforeAll(async () => {
  await initCrypto();
});

describe("recomputeOutputCommitment equals the SDK's transfer output", () => {
  it("matches outputUtxoProcessing for a private transfer (SDK code path, offline)", async () => {
    const key = testKey("payer");
    const recipient = await privateAddressFor("contractor");
    const input = new Utxo({ amount: 50_000n, erc20TokenAddress: USDT, nullifyingKey: key, spendingPublicKey: [1n, 2n] });
    const keys = { getShieldedPrivateKey: () => key, getSpendingKeyPair: () => ({ pubSpendingBJJPoint: [1n, 2n] }) };
    const ts = "1797123456";
    const { outputUtxos } = outputUtxoProcessing(keys, [input], -12_000n, ts, true, [recipient], [12_000n]);
    expect(outputUtxos).toHaveLength(2);
    const sdkRecipientCommitment = BigInt(outputUtxos[1].getCommitment());
    const mine = await recomputeOutputCommitment({ amount: 12_000n, token: USDT, recipientPrivateAddress: recipient, timeStamp: ts });
    expect(mine).toBe(sdkRecipientCommitment);
    // Cross-check @veilroll/core pure Poseidon4 matches @hinkal/common SDK Utxo bit-for-bit
    const pureCore = recomputeCommitmentPoseidon({ amount: 12_000n, token: USDT, recipientPrivateAddress: recipient, timeStamp: ts });
    expect(pureCore).toBe(sdkRecipientCommitment);
  });

  it("any change to amount, token, stealth address or timestamp (even 1 s) changes the commitment", async () => {
    const a = await privateAddressFor("contractor");
    const b = await privateAddressFor("another contractor");
    const base = { amount: 777n, token: USDT, recipientPrivateAddress: a, timeStamp: 1797000000n };
    const c0 = await recomputeOutputCommitment(base);
    expect(await recomputeOutputCommitment({ ...base, amount: 778n })).not.toBe(c0);
    expect(await recomputeOutputCommitment({ ...base, token: USDC })).not.toBe(c0);
    expect(await recomputeOutputCommitment({ ...base, recipientPrivateAddress: b })).not.toBe(c0);
    expect(await recomputeOutputCommitment({ ...base, timeStamp: 1797000001n })).not.toBe(c0);
    expect(await recomputeOutputCommitment({ ...base, timeStamp: "1797000000" })).toBe(c0);
  });

  it("only the first segment (stealth address) of the private address matters", async () => {
    const a = await privateAddressFor("contractor");
    const parts = a.split(",");
    parts[5] = "0x" + "ab".repeat(32); // other encryption key
    const base = { amount: 5n, token: USDT, timeStamp: 1n };
    expect(await recomputeOutputCommitment({ ...base, recipientPrivateAddress: parts.join(",") })).toBe(
      await recomputeOutputCommitment({ ...base, recipientPrivateAddress: a }),
    );
  });

  it("property: commitment is injective in the amount for a fixed recipient", async () => {
    const a = await privateAddressFor("contractor");
    await fc.assert(
      fc.asyncProperty(fc.bigInt({ min: 1n, max: 10n ** 24n }), fc.bigInt({ min: 1n, max: 10n ** 24n }), async (x, y) => {
        const cx = await recomputeOutputCommitment({ amount: x, token: USDT, recipientPrivateAddress: a, timeStamp: 1n });
        const cy = await recomputeOutputCommitment({ amount: y, token: USDT, recipientPrivateAddress: a, timeStamp: 1n });
        return (x === y) === (cx === cy);
      }),
      { numRuns: 25 },
    );
  });

  it("parses valid private addresses (trimming spaces, hex and decimal coordinates) and rejects malformed ones", () => {
    const enc = "0x" + "ab".repeat(32);
    const parsed = parsePrivateAddress(` 0x12ab , 0x10 , 20 , 30 , 0x2a , ${enc} `);
    expect(parsed).toEqual({
      stealthAddress: "0x" + "12ab".padStart(64, "0"),
      H0: [16n, 20n],
      H1: [30n, 42n],
      encryptionKey: enc,
    });
    expect(() => parsePrivateAddress("0x01,1,2")).toThrow("private address must have 6 comma-separated parts");
    expect(() => parsePrivateAddress("0x01,1,2,3,4,5,6")).toThrow("private address must have 6 comma-separated parts");
    expect(() => parsePrivateAddress(`zz,1,2,3,4,${enc}`)).toThrow("stealth part must be 0x-hex");
    expect(() => parsePrivateAddress(`x0x01,1,2,3,4,${enc}`)).toThrow("stealth part must be 0x-hex");
    expect(() => parsePrivateAddress(`0x01z,1,2,3,4,${enc}`)).toThrow("stealth part must be 0x-hex");
    expect(() => parsePrivateAddress(`0x01,1,2,3,4,0x1234`)).toThrow("encryption key must be 32 bytes of 0x-hex");
    expect(() => parsePrivateAddress(`0x01,1,2,3,4,z${enc}`)).toThrow("encryption key must be 32 bytes of 0x-hex");
    expect(() => parsePrivateAddress(`0x01,1,2,3,4,${enc}z`)).toThrow("encryption key must be 32 bytes of 0x-hex");
    expect(() => parsePrivateAddress(`0x01,abc,2,3,4,${enc}`)).toThrow("not a number: abc");
    expect(() => parsePrivateAddress(`0x01,1z,2,3,4,${enc}`)).toThrow("not a number: 1z");
    expect(() => parsePrivateAddress(`0x01,z1,2,3,4,${enc}`)).toThrow("not a number: z1");
    expect(() => parsePrivateAddress(`0x01,0xgg,2,3,4,${enc}`)).toThrow("not a number: 0xgg");
    expect(() => parsePrivateAddress(`0x01,0x,2,3,4,${enc}`)).toThrow("not a number: 0x");
  });
});
