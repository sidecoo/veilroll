import { describe, expect, it } from "vitest";
import { createRequire } from "node:module";
import path from "node:path";
import { readFileSync } from "node:fs";
import { getAddress } from "ethers";
import { HINKAL_ABI_FRAGMENTS, parseHinkalTx } from "../src/txparse.js";
import { fixture } from "./helpers.js";

const load = (h: string) => parseHinkalTx(fixture(`tx-${h}.json`), fixture(`receipt-${h}.json`));

describe("txparse on real BSC transactions", () => {
  it("ABI fragments are verbatim from the SDK", () => {
    const req = createRequire(import.meta.url);
    const root = path.dirname(req.resolve("@hinkal/common"));
    const src = readFileSync(path.join(root, "common/src/constants/deploy-data/shared-deploy-data-evm.json.cjs"), "utf8");
    for (const f of HINKAL_ABI_FRAGMENTS) expect(src).toContain(f);
  });

  it("0x984f7279...d095: withdrawal of 0.2 USDT with relayer fee", () => {
    const p = load("0x984f727984");
    expect(p.txHash).toBe("0x984f7279845f82c3563569560aeb9103c2fda045e07254bc2d3b90eb4dc8d095");
    expect(p.success).toBe(true);
    expect(p.toHinkal).toBe(true);
    expect(p.kind).toBe("transact");
    expect(p.problems).toEqual([]);
    expect(p.nullified).toHaveLength(1);
    expect(p.circom!.relay).toBe(getAddress("0xe6bdf21ecd55358af595d3f5eea912a8e82eca5e"));
    expect(p.circom!.timeStamp).toBe(1797547714n);
    expect(p.payouts).toHaveLength(1);
    expect(p.payouts[0]!.to).toBe(getAddress("0xeb77e716bbbcd52c4e767905abd8f6981ff05d1a"));
    expect(p.payouts[0]!.amount).toBe(200000000000000000n); // 0.2 USDT
    expect(p.payouts[0]!.token).toBe(getAddress("0x55d398326f99059fF775485246999027B3197955"));
    expect(p.relayerFees).toHaveLength(1);
    expect(p.relayerFees[0]!.to).toBe(p.circom!.relay);
    expect(p.relayerFees[0]!.amount).toBe(0x4a9d3768153b50n); // 0.0208... USDT, about 0.021
    expect(Number(p.relayerFees[0]!.amount) / 1e18).toBeCloseTo(0.0209, 3);
    // amountChange = -(payout + fee) up to the SDK's own rounding
    expect(p.circom!.amountChanges[0]).toBe(-221002009571572560n);
  });

  it("the other withdrawals decode with payout and fee", () => {
    for (const h of ["0x0693759e0e", "0xb1de695260"]) {
      const p = load(h);
      expect(p.success).toBe(true);
      expect(p.kind).toBe("transact");
      expect(p.nullified.length).toBeGreaterThan(0);
      expect(p.relayerFees.length).toBe(1);
      expect(p.payouts.length).toBe(1);
      expect(p.problems).toEqual([]);
    }
    expect(load("0xb1de695260").payouts[0]!.amount).toBe(10n ** 18n);
    expect(load("0x0693759e0e").payouts[0]!.amount).toBe(22988691211786075040n);
  });

  it("0xbf233a6e...: a deposit (amountChange > 0, fee paid by the depositor, no payout)", () => {
    const p = load("0xbf233a6e2d");
    expect(p.circom!.amountChanges[0]).toBe(6387115856906922963n);
    expect(p.depositsIn).toHaveLength(1);
    expect(p.depositsIn[0]!.amount).toBe(6387115856906922963n);
    expect(p.payouts).toHaveLength(0);
    expect(p.relayerFees).toHaveLength(0);
    expect(p.newCommitments).toHaveLength(1);
    expect(p.circom!.outputs.filter((o) => o.emitted)).toHaveLength(1);
  });

  it("flags a failed receipt and a wrong destination", () => {
    const tx = fixture("tx-0x984f727984.json");
    const rc = { ...fixture("receipt-0x984f727984.json"), status: "0x0" };
    const p = parseHinkalTx({ ...tx, to: "0x" + "33".repeat(20) }, rc);
    expect(p.success).toBe(false);
    expect(p.toHinkal).toBe(false);
    expect(p.problems).toContain("receipt status is not success");
    expect(p.problems).toContain("transaction is not addressed to the Hinkal contract");
    const nullTo = parseHinkalTx({ ...tx, to: null }, fixture("receipt-0x984f727984.json"));
    expect(nullTo.toHinkal).toBe(false);
    expect(nullTo.to).toBeNull();
  });

  it("garbage calldata and malformed transact calldata are reported, not thrown", () => {
    const p = parseHinkalTx({ from: "0x" + "11".repeat(20), to: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4", input: "0x12345678" }, { status: "0x1", logs: [] });
    expect(p.kind).toBe("unsupported");
    expect(p.circom).toBeUndefined();
    expect(p.problems).toEqual(["selector is not transact()"]);
    const real = fixture("tx-0x984f727984.json");
    const truncated = parseHinkalTx({ ...real, input: real.input.slice(0, 20) }, { status: "0x1", logs: [] });
    expect(truncated.kind).toBe("unsupported");
    expect(truncated.problems[0]).toMatch(/^calldata could not be ABI-decoded:/);
  });

  it("checks exact metadata fields, log filtering, hash fallback, zero relay and nullifier mismatch", () => {
    const tx = fixture("tx-0x984f727984.json");
    const rc = fixture("receipt-0x984f727984.json");
    const p = parseHinkalTx({ from: tx.from, to: tx.to, input: tx.input }, rc);
    expect(p.txHash).toBe(rc.transactionHash.toLowerCase());
    expect(p.blockNumber).toBe(Number(BigInt(rc.blockNumber)));
    expect(p.circom!.tokens).toEqual([getAddress("0x55d398326f99059fF775485246999027B3197955")]);
    expect(p.circom!.dimensions).toEqual({ tokenNumber: 1, nullifierAmount: 2, outputAmount: 1 });
    expect(p.circom!.onChainCreation).toEqual([false]);

    // Missing hash & blockNumber & logIndex
    const bare = parseHinkalTx(
      { from: tx.from, to: tx.to, input: tx.input },
      { status: "0x1", logs: [{ ...rc.logs[0], logIndex: undefined }] },
    );
    expect(bare.txHash).toBe("");
    expect(bare.blockNumber).toBeUndefined();
    expect(bare.transfers[0]!.logIndex).toBe(-1);

    // Non-3-topic Transfer and foreign-address Hinkal-topic logs are ignored; extra Nullified not in calldata is flagged
    const foreignAddr = "0x" + "44".repeat(20);
    const badNullifier = "0x" + "99".repeat(32);
    const moddedLogs = [
      ...rc.logs,
      { address: rc.logs[0].address, topics: [rc.logs[0].topics[0], rc.logs[0].topics[1]], data: "0x01", logIndex: "0x90" },
      { address: foreignAddr, topics: ["0xda5c236f484b8df30f1352feea0a68beb5b0981b991061fdc8cdf3ce135c08fe"], data: badNullifier, logIndex: "0x91" },
      { address: foreignAddr, topics: ["0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d"], data: "0x", logIndex: "0x92" },
      { address: tx.to, topics: ["0xda5c236f484b8df30f1352feea0a68beb5b0981b991061fdc8cdf3ce135c08fe"], data: badNullifier, logIndex: "0x93" },
    ];
    const flagged = parseHinkalTx(tx, { ...rc, logs: moddedLogs });
    expect(flagged.transfers).toHaveLength(p.transfers.length);
    expect(flagged.newCommitments).toHaveLength(p.newCommitments.length);
    expect(flagged.nullified).toHaveLength(p.nullified.length + 1);
    expect(flagged.problems).toEqual(["Nullified event not present in calldata nullifiers"]);

    // Deposit tx: depositor paid relay directly (not from Hinkal), so relayerFees is empty; outputs carry encryptedOutput
    const dep = load("0xbf233a6e2d");
    expect(dep.circom!.relay).toBe(getAddress("0xB8D5E90d8Baf0650e5b9D6bb988c6dd206F4BaaD"));
    expect(dep.relayerFees).toEqual([]);
    expect(dep.circom!.outputs[0]!.encryptedOutput).toMatch(/^0x[0-9a-f]+$/i);

    // ZeroAddress relay: even a transfer from Hinkal to ZeroAddress is treated as a payout, not a relayerFee
    const txZeroRelay = {
      ...tx,
      input: tx.input.replace(p.circom!.relay.slice(2).toLowerCase(), "0".repeat(40)),
    };
    const zeroRelayP = parseHinkalTx(txZeroRelay, {
      ...rc,
      logs: [
        {
          address: rc.logs[0].address,
          topics: [rc.logs[0].topics[0], "0x" + tx.to.slice(2).toLowerCase().padStart(64, "0"), "0x" + "0".repeat(64)],
          data: "0x01",
          logIndex: "0x1",
        },
      ],
    });
    expect(zeroRelayP.circom!.relay).toBe("0x0000000000000000000000000000000000000000");
    expect(zeroRelayP.relayerFees).toEqual([]);
    expect(zeroRelayP.payouts).toHaveLength(1);
  });
});
