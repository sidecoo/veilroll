import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEPOSIT_ON_CHAIN_UTXOS_BSC, HINKAL_BSC, USDT_BSC } from "@veilroll/core/src/txparse.js";
import { parseManifestCsv } from "@veilroll/audit/src/manifest.js";
import { LimitError, NeedsHumanError, StepFailedError, plan, runLive } from "../src/runner.js";
import {
  RETIRED_PRIOR_PAYER,
  appendBatchEvidence,
  assertFreshPayerAddress,
  buildBatchQuote,
  validateBatchRecipients,
  verifyBatchWithdrawalReceipts,
} from "../src/run-v6-batch-pr.js";
import type { JournalLike } from "../src/journal.js";
import type { AccountView, ChainReader, JournalRecord, LiveAdapter, RunnerConfig } from "../src/types.js";

const PAYER = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";
const FRESH_PAYER = "0x1111111111111111111111111111111111111111";
const RECIPIENT = "0x020A191d34d12A676d0f911199887c9CBaB88491";
const RECIPIENT_2 = "0xb892BaBCccf960df10f84830060B5287416e2939";

function memJournal(initial: JournalRecord[] = []): JournalLike & { records: JournalRecord[] } {
  const records = [...initial];
  return {
    records,
    append: (r) => void records.push(r),
    read: () => ({ records: [...records], tornTail: false }),
    repairTail: () => false,
  };
}

function baseCfg(): RunnerConfig {
  return {
    chainId: 56,
    hinkal: HINKAL_BSC,
    token: USDT_BSC,
    tokenDecimals: 18,
    period: "2026-12-25-private-routing",
    rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
    limits: { perLineMax: 2_000_000_000_000_000_000n, totalMax: 5_000_000_000_000_000_000n },
    armed: true,
    depositAmount: 1_000_000_000_000_000_000n,
    feeEstimate: { flat: 25_000_000_000_000_000n, bps: 25 },
    refundFeeReserve: 50_000_000_000_000_000n,
    confirmations: 2,
    journalPath: "mem.jsonl",
    manifestPath: "mem.csv",
    startBlock: 141250000,
    privateRoutingDelaySeconds: 900,
    privateRoutingPollMs: 1,
    privateRoutingTimeoutMs: 50,
  };
}

describe("Runner Hinkal Private Routing (depositAndWithdraw)", () => {
  const prCsv = [
    "seq,lineId,payee,method,address,token,amount,memo,salt",
    `1,PR-01,External Studio,private_routing,${RECIPIENT},${USDT_BSC},1.00,private-routing,0x${"33".repeat(32)}`,
  ].join("\n");

  it("plans private_routing lines cleanly and enforces perLineMax / totalMax caps", () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const p = plan(baseCfg(), lines);
    expect(p.privateRoutingLines).toBe(1);
    expect(p.privateLines).toBe(0);
    expect(p.publicLines).toBe(0);
    expect(p.steps).toContain("line 1 PR-01 private_routing");

    const tightCfg = { ...baseCfg(), limits: { perLineMax: 500_000_000_000_000_000n, totalMax: 5_000_000_000_000_000_000n } };
    expect(() => plan(tightCfg, lines)).toThrow(LimitError);
  });

  it("polls checkScheduledStatus and verifies ERC-20 Transfer receipt before marking private_routing paid", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal();
    let shieldedBal = 0n;
    const depositHash = "0x" + "d1".repeat(32);
    const withdrawHash = "0x" + "e1".repeat(32);

    const depositAndWithdraw = vi.fn(async (amounts: bigint[], addrs: string[], delay?: number) => {
      expect(amounts).toEqual([1_000_000_000_000_000_000n]);
      expect(addrs).toEqual([RECIPIENT]);
      expect(delay).toBe(900);
      return {
        depositTxHash: depositHash,
        scheduleId: "sched-001",
      };
    });
    let pollCount = 0;
    const checkScheduledStatus = vi.fn(async (scheduleId: string) => {
      expect(scheduleId).toBe("sched-001");
      pollCount++;
      if (pollCount === 1) return { status: "pending", txHashes: [] };
      return { status: "completed", txHashes: [withdrawHash] };
    });
    const verifySpendTx = vi.fn(async (txHash: string, intent: { method: string; to: string; amount: bigint }) => {
      expect(txHash).toBe(withdrawHash);
      expect(intent.method).toBe("private_routing");
      expect(intent.to).toBe(RECIPIENT);
      expect(intent.amount).toBe(1_000_000_000_000_000_000n);
      return "matched" as const;
    });

    const adapter: LiveAdapter = {
      payerAddress: async () => PAYER,
      buildDepositTx: async () => ({ to: HINKAL_BSC, data: "0x" }),
      deposit: async (amt) => {
        shieldedBal += amt;
        return "0x" + "11".repeat(32);
      },
      transfer: async () => "0x" + "22".repeat(32),
      withdraw: async () => "0x" + "44".repeat(32),
      depositAndWithdraw,
      checkScheduledStatus,
    };
    const view: AccountView = {
      unspentNotes: async () => (shieldedBal > 0n ? [{ commitment: 1n, nullifier: 2n, amount: shieldedBal }] : []),
      spentBy: async () => ({ txHash: "0x" + "44".repeat(32), block: 141250020 }),
      verifySpendTx,
    };
    const chain: ChainReader = {
      waitConfirmed: async () => ({ block: 141250010, success: true }),
    };

    const report = await runLive({
      cfg: baseCfg(),
      lines,
      journal,
      view,
      chain,
      makeAdapter: () => adapter,
      env: { VEILROLL_ARMED: "1" },
    });

    expect(depositAndWithdraw).toHaveBeenCalledTimes(1);
    expect(checkScheduledStatus).toHaveBeenCalledTimes(2);
    expect(verifySpendTx).toHaveBeenCalledTimes(1);
    const prStep = report.steps.find((s) => s.step.kind === "line" && s.step.id === "PR-01");
    expect(prStep?.outcome).toBe("sent");
    expect(prStep?.txHash).toBe(withdrawHash);
    const resultRec = journal.records.find((r) => r.t === "result" && r.step.id === "PR-01");
    expect(resultRec && resultRec.t === "result" && resultRec.success).toBe(true);
    expect(resultRec && resultRec.t === "result" && resultRec.depositTxHash).toBe(depositHash);
    expect(resultRec && resultRec.t === "result" && resultRec.scheduleId).toBe("sched-001");
    expect(DEPOSIT_ON_CHAIN_UTXOS_BSC).toBe("0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0");
  });

  it("NEGATIVE TEST: MUST NOT mark private_routing as paid when deposit confirms but scheduled withdrawal never completes", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal();
    let shieldedBal = 0n;
    const depositHash = "0x" + "d2".repeat(32);

    const adapter: LiveAdapter = {
      payerAddress: async () => PAYER,
      buildDepositTx: async () => ({ to: HINKAL_BSC, data: "0x" }),
      deposit: async (amt) => {
        shieldedBal += amt;
        return "0x" + "11".repeat(32);
      },
      transfer: async () => "0x" + "22".repeat(32),
      withdraw: async () => "0x" + "44".repeat(32),
      depositAndWithdraw: async () => ({ depositTxHash: depositHash, scheduleId: "sched-stuck" }),
      checkScheduledStatus: async () => ({ status: "pending", txHashes: [] }),
    };

    await expect(
      runLive({
        cfg: { ...baseCfg(), privateRoutingPollMs: 5, privateRoutingTimeoutMs: 25 },
        lines,
        journal,
        view: {
          unspentNotes: async () => (shieldedBal > 0n ? [{ commitment: 1n, nullifier: 2n, amount: shieldedBal }] : []),
          spentBy: async () => null,
          verifySpendTx: async () => "matched",
        },
        chain: { waitConfirmed: async () => ({ block: 141250010, success: true }) },
        makeAdapter: () => adapter,
        env: { VEILROLL_ARMED: "1" },
      }),
    ).rejects.toThrow(StepFailedError);

    // Crucial security assertion: ZERO success result recorded for PR-01!
    const paidResults = journal.records.filter((r) => r.t === "result" && r.step.id === "PR-01" && r.success);
    expect(paidResults).toEqual([]);
  });

  it("NEGATIVE TEST: MUST NOT mark private_routing as paid when withdrawal tx confirms but ERC-20 Transfer does not match recipient/amount", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal();
    let shieldedBal = 0n;

    const adapter: LiveAdapter = {
      payerAddress: async () => PAYER,
      buildDepositTx: async () => ({ to: HINKAL_BSC, data: "0x" }),
      deposit: async (amt) => {
        shieldedBal += amt;
        return "0x" + "11".repeat(32);
      },
      transfer: async () => "0x" + "22".repeat(32),
      withdraw: async () => "0x" + "44".repeat(32),
      depositAndWithdraw: async () => ({ depositTxHash: "0x" + "d3".repeat(32), scheduleId: "sched-mismatch" }),
      checkScheduledStatus: async () => ({ status: "completed", txHashes: ["0x" + "e3".repeat(32)] }),
    };

    await expect(
      runLive({
        cfg: baseCfg(),
        lines,
        journal,
        view: {
          unspentNotes: async () => (shieldedBal > 0n ? [{ commitment: 1n, nullifier: 2n, amount: shieldedBal }] : []),
          spentBy: async () => null,
          verifySpendTx: async () => "unmatched",
        },
        chain: { waitConfirmed: async () => ({ block: 141250010, success: true }) },
        makeAdapter: () => adapter,
        env: { VEILROLL_ARMED: "1" },
      }),
    ).rejects.toThrow(StepFailedError);

    const paidResults = journal.records.filter((r) => r.t === "result" && r.step.id === "PR-01" && r.success);
    expect(paidResults).toEqual([]);
  });

  it("halts in NeedsHumanError (never auto-resends) when a private_routing intent lacks a result after crash", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal([
      {
        t: "intent",
        step: { kind: "line", id: "PR-01" },
        method: "private_routing",
        to: RECIPIENT,
        amount: "1000000000000000000",
        token: USDT_BSC,
        inputs: [],
        balanceBefore: "0",
        attempt: 1,
        ts: "2026-12-25T00:00:00Z",
      },
    ]);
    const depositAndWithdraw = vi.fn();
    await expect(
      runLive({
        cfg: baseCfg(),
        lines,
        journal,
        view: { unspentNotes: async () => [], spentBy: async () => null },
        chain: { waitConfirmed: async () => ({ block: 1, success: true }) },
        makeAdapter: () => ({
          payerAddress: async () => PAYER,
          buildDepositTx: async () => ({ to: HINKAL_BSC, data: "0x" }),
          deposit: async () => "0x1",
          transfer: async () => "0x2",
          withdraw: async () => "0x3",
          depositAndWithdraw,
        }),
        env: { VEILROLL_ARMED: "1" },
      }),
    ).rejects.toThrow(NeedsHumanError);
    expect(depositAndWithdraw).not.toHaveBeenCalled();
  });
});

describe("v6 Fresh-Payer Multi-Recipient Batch Private Routing Script (run-v6-batch-pr.ts)", () => {
  it("validates 2..5 distinct recipients, standard denominations, fresh payer guard, and batch quote math", () => {
    expect(() => validateBatchRecipients([RECIPIENT], ["0.50"])).toThrow(/between 2 and 5/);
    expect(() => validateBatchRecipients([RECIPIENT, RECIPIENT], ["0.50", "0.50"])).toThrow(/Duplicate recipient/);
    expect(() => assertFreshPayerAddress(RETIRED_PRIOR_PAYER, false)).toThrow(/Refusing retired payer/);
    expect(() => assertFreshPayerAddress(FRESH_PAYER, false)).not.toThrow();

    const specs = validateBatchRecipients([RECIPIENT, RECIPIENT_2], ["0.50", "0.50"]);
    const quote = buildBatchQuote({
      mode: "quote",
      specs,
      feeStructure: { feeToken: USDT_BSC, flatFee: 21_500_000_000_000_000n, variableRate: 25n },
      gasPriceWei: 100_000_000n,
      delaySeconds: 900,
      maxNetFeeUsd: 1.5,
      bnbUsdEstimate: 650,
    });
    expect(quote.recipientCount).toBe(2);
    expect(quote.standardDenominationsOnly).toBe(true);
    expect(quote.totalNetPayoutUsdt).toBe("1.0");
    expect(quote.withinMaxNetFeeUsd).toBe(true);
  });

  it("verifies real 2026-12-24 raw BSC mainnet Private Routing receipts and appends cleanly to evidence.json", () => {
    const fxPath = path.resolve(__dirname, "../../audit/test/fixtures/private-routing-mainnet-2026-12-24.json");
    const fx = JSON.parse(fs.readFileSync(fxPath, "utf8"));
    const specs = validateBatchRecipients([RECIPIENT_2], ["1.00"], { allowSingleForProbe: true });

    const okRes = verifyBatchWithdrawalReceipts({
      specs,
      depositTx: fx.deposit.tx,
      depositReceipt: fx.deposit.receipt,
      withdrawalPayloads: [{ tx: fx.withdraw.tx, receipt: fx.withdraw.receipt }],
    });
    expect(okRes.ok).toBe(true);
    expect(okRes.depositCommitmentsMatched).toBe(1);
    expect(okRes.matchedRecipients).toHaveLength(1);

    // Missing second recipient must fail verification
    const twoSpecs = validateBatchRecipients([RECIPIENT_2, RECIPIENT], ["1.00", "0.50"]);
    const failRes = verifyBatchWithdrawalReceipts({
      specs: twoSpecs,
      depositTx: fx.deposit.tx,
      depositReceipt: fx.deposit.receipt,
      withdrawalPayloads: [{ tx: fx.withdraw.tx, receipt: fx.withdraw.receipt }],
    });
    expect(failRes.ok).toBe(false);
    expect(failRes.problems.join(" ")).toMatch(/Missing verified ERC-20 Transfer/);

    // appendBatchEvidence appends idempotently to a temp copy
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veilroll-ev-"));
    try {
      const evFile = path.join(tmpDir, "evidence.json");
      fs.writeFileSync(evFile, "[]\n", "utf8");
      const added1 = appendBatchEvidence({
        evidencePath: evFile,
        payerAddress: FRESH_PAYER,
        scheduleId: "sched-v6",
        depositTxHash: fx.deposit.tx.hash,
        depositBlock: 141260155,
        totalGrossUsdt: "1.0240816",
        fixtureRelPath: "packages/audit/test/fixtures/private-routing-batch-2026-12-30.json",
        verification: okRes,
        atIso: "2026-12-30T06:30:00Z",
      });
      expect(added1).toBe(3);
      const added2 = appendBatchEvidence({
        evidencePath: evFile,
        payerAddress: FRESH_PAYER,
        scheduleId: "sched-v6",
        depositTxHash: fx.deposit.tx.hash,
        depositBlock: 141260155,
        totalGrossUsdt: "1.0240816",
        fixtureRelPath: "packages/audit/test/fixtures/private-routing-batch-2026-12-30.json",
        verification: okRes,
        atIso: "2026-12-30T06:30:00Z",
      });
      expect(added2).toBe(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
