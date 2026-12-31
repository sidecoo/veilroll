import { describe, expect, it } from "vitest";
import { recomputeCommitmentPoseidon } from "@veilroll/core/src/commitment.js";
import { compileDenominationSplitAndSchedule, exportSplitManifestCsv } from "@veilroll/core/src/scheduler.js";
import { HINKAL_BSC } from "../src/txparse.js";
import { parseManifestCsv } from "../src/manifest.js";
import { reconcile } from "../src/reconcile.js";
import type { AccountNote } from "../src/decrypt.js";
import type { ParsedHinkalTx } from "../src/txparse.js";
import { PAYER, RELAY, USDT, baseTx, circomStub, ownNote, privateAddressFor, testKey } from "./helpers.js";

describe("Closed-Loop Denomination Split (scheduler.ts -> parentLineId reconcile.ts)", () => {
  it("reconciles split child legs via parentLineId with 0-wei conservation and fails closed if any parent total is short", async () => {
    const payerKey = testKey("payer-split-loop");
    const addrAlice = await privateAddressFor("alice-split");
    const addrBob = await privateAddressFor("bob-split");
    const rawCsv = [
      "seq,lineId,payee,method,address,token,amount,memo,salt",
      `1,EMP-01,Alice Eng,private,"${addrAlice}",${USDT},150,dec-payroll,0x${"11".repeat(32)}`,
      `2,EMP-02,Bob Sec,private,"${addrBob}",${USDT},300,dec-payroll,0x${"22".repeat(32)}`,
    ].join("\n");

    const originalLines = parseManifestCsv(rawCsv, { [USDT]: 18 });
    const schedule = compileDenominationSplitAndSchedule({
      lines: originalLines,
      windowPreset: "24h",
      seed: "closed-loop-reconcile",
      bucketsWei: [100n * 10n ** 18n, 50n * 10n ** 18n],
    });
    const splitExport = exportSplitManifestCsv(schedule, originalLines, { saltSeed: "audit-test-salt" });
    const childLines = parseManifestCsv(splitExport.csv, { [USDT]: 18 });
    expect(childLines.length).toBeGreaterThan(2);

    const feePerLeg = 20_000_000_000_000_000n;
    const depositTotal = 450n * 10n ** 18n + feePerLeg * BigInt(childLines.length);
    const depHash = "0x" + "d0".repeat(32);

    const notes: AccountNote[] = [];
    const txs: ParsedHinkalTx[] = [];

    let curBal = depositTotal;
    let curCreatedTx = depHash;
    let curCreatedBlock = 140_000_010;
    let curNote = await ownNote(payerKey, curBal, USDT, 1798000000n, {
      createdTx: curCreatedTx,
      createdBlock: curCreatedBlock,
      leafIndex: 100n,
    });

    txs.push(
      baseTx({
        txHash: depHash,
        blockNumber: curCreatedBlock,
        from: PAYER,
        depositsIn: [{ token: USDT, from: PAYER, to: HINKAL_BSC, amount: depositTotal, logIndex: 1 }],
        circom: circomStub(1798000000n, [{ commitment: curNote.commitment, emitted: true }], "0x0000000000000000000000000000000000000000", depositTotal),
        newCommitments: [{ commitment: curNote.commitment, index: 100n, encryptedOutput: "0x", logIndex: 2 }],
      }),
    );

    for (let i = 0; i < childLines.length; i++) {
      const leg = childLines[i]!;
      const ts = BigInt(1798000100 + i * 60);
      const outCommit = recomputeCommitmentPoseidon({
        amount: leg.amount,
        token: leg.token,
        recipientPrivateAddress: leg.address,
        timeStamp: ts,
      });
      const spendHash = "0x" + (0xa0 + i).toString(16).padStart(2, "0").repeat(32);
      const spendBlock = 140_000_020 + i * 10;
      const changeAmt = curBal - leg.amount - feePerLeg;

      notes.push({ ...curNote, spentTx: spendHash, spentBlock: spendBlock });

      let nextNote: AccountNote | undefined;
      const outputs: { commitment: bigint; emitted: boolean }[] = [{ commitment: outCommit, emitted: true }];
      if (changeAmt > 0n) {
        nextNote = await ownNote(payerKey, changeAmt, USDT, ts, {
          createdTx: spendHash,
          createdBlock: spendBlock,
          leafIndex: BigInt(101 + i),
        });
        outputs.push({ commitment: nextNote.commitment, emitted: true });
      }

      const cs = circomStub(ts, outputs, RELAY, 0n);
      cs.flatFee = feePerLeg;
      cs.variableRate = 0n;
      cs.inputNullifiers = [curNote.nullifier];

      txs.push(
        baseTx({
          txHash: spendHash,
          blockNumber: spendBlock,
          from: RELAY,
          relayerFees: [{ token: USDT, from: HINKAL_BSC, to: RELAY, amount: feePerLeg, logIndex: 1 }],
          nullified: [curNote.nullifier],
          circom: cs,
          newCommitments: outputs.map((o, idx) => ({
            commitment: o.commitment,
            index: BigInt(200 + i * 2 + idx),
            encryptedOutput: "0x",
            logIndex: 2 + idx,
          })),
        }),
      );

      if (nextNote) {
        curNote = nextNote;
        curBal = changeAmt;
        curCreatedTx = spendHash;
        curCreatedBlock = spendBlock;
      }
    }

    const report = await reconcile({
      lines: childLines,
      notes,
      txs,
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [RELAY],
      rootCheck: { ok: true, problems: [], blockNumber: 140_000_999 },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: 140_000_000, toBlock: 140_000_999 },
      recompute: async (a) => recomputeCommitmentPoseidon(a),
      expectedParentTotals: splitExport.parentTotals,
    });

    expect(report.reasons).toEqual([]);
    expect(report.status).toBe("PASS");
    expect(report.conservation[0]!.difference).toBe(0n);
    expect(report.parentLineSummary).toHaveLength(2);
    const emp01 = report.parentLineSummary!.find((p) => p.parentLineId === "EMP-01")!;
    const emp02 = report.parentLineSummary!.find((p) => p.parentLineId === "EMP-02")!;
    expect(emp01.verdict).toBe("PASS");
    expect(emp01.paidTotalWei).toBe(150n * 10n ** 18n);
    expect(emp02.verdict).toBe("PASS");
    expect(emp02.paidTotalWei).toBe(300n * 10n ** 18n);

    // Negative check: if expectedParentTotals expects 200 USDT for EMP-01 while split legs sum to 150 USDT -> MUST FAIL!
    const shortReport = await reconcile({
      lines: childLines,
      notes,
      txs,
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [RELAY],
      rootCheck: { ok: true, problems: [], blockNumber: 140_000_999 },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: 140_000_000, toBlock: 140_000_999 },
      recompute: async (a) => recomputeCommitmentPoseidon(a),
      expectedParentTotals: { ...splitExport.parentTotals, "EMP-01": 200n * 10n ** 18n },
    });
    expect(shortReport.status).toBe("FAIL");
    expect(shortReport.parentLineSummary!.find((p) => p.parentLineId === "EMP-01")!.verdict).toBe("FAIL");

    // Without expectedParentTotals, reconcile emits explicit warning instead of silently self-referencing
    const inferredReport = await reconcile({
      lines: childLines,
      notes,
      txs,
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      hinkal: HINKAL_BSC,
      relayList: [RELAY],
      rootCheck: { ok: true, problems: [], blockNumber: 140_000_999 },
      preconditions: { signatureOk: true, rootOk: true },
      coverage: { fromBlock: 140_000_000, toBlock: 140_000_999 },
      recompute: async (a) => recomputeCommitmentPoseidon(a),
    });
    expect(inferredReport.status).toBe("PASS");
    expect(inferredReport.warnings.some((w) => w.includes("expectedParentTotals not provided"))).toBe(true);
  });
});
