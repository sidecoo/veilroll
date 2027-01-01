import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEPOSIT_ON_CHAIN_UTXOS_BSC, HINKAL_BSC, TOPIC_TRANSFER, USDT_BSC } from "@veilroll/core/src/txparse.js";
import {
  MIN_VALID_TX_COMPLETION_TIME_SEC,
  assertValidTxCompletionTime,
  computeTxCompletionTimestamp,
} from "@veilroll/core/src/util.js";
import { parseManifestCsv } from "@veilroll/audit/src/manifest.js";
import { parseConfig } from "../src/config.js";
import { LimitError, NeedsHumanError, StepFailedError, plan, runLive } from "../src/runner.js";
import { normalizeScheduledTxStatus } from "../src/sdk-adapter.js";
import { classifyStep } from "../src/state.js";
import {
  QUOTE_PLACEHOLDER_RECIPIENTS,
  RETIRED_PRIOR_PAYER,
  appendBatchEvidence,
  assertExecuteRecipientsSafe,
  assertFreshPayerAddress,
  assertFreshPayerNonce,
  buildBatchQuote,
  executeBatchPrWithWal,
  parseBatchCliArgs,
  readBatchWal,
  resumeBatchPrFromWal,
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
    // Pure Private Routing manifests skip redundant pool deposit & public refund steps
    expect(p.steps).toEqual(["line 1 PR-01 private_routing"]);
    expect(p.depositAmount).toBe(0n);

    // parseConfig accepts depositAmount: "0" and polling parameters for pure Private Routing
    const parsed = parseConfig({
      chainId: 56,
      hinkal: HINKAL_BSC,
      token: USDT_BSC,
      period: "2026-12-31-pr",
      rpcUrls: ["https://rpc-a.example", "https://rpc-b.example"],
      limits: { perLineMax: "2000000000000000000", totalMax: "5000000000000000000" },
      armed: false,
      depositAmount: "0",
      feeEstimate: { flat: "25000000000000000", bps: 25 },
      refundFeeReserve: "0",
      confirmations: 2,
      journalPath: "mem.jsonl",
      manifestPath: "mem.csv",
      startBlock: 141250000,
      privateRoutingDelaySeconds: 300,
      privateRoutingPollMs: 4000,
      privateRoutingTimeoutMs: 600000,
    });
    expect(parsed.depositAmount).toBe(0n);
    expect(parsed.privateRoutingPollMs).toBe(4000);
    expect(parsed.privateRoutingTimeoutMs).toBe(600000);

    // normalizeScheduledTxStatus surfaces deposit_failed immediately instead of polling to timeout
    expect(normalizeScheduledTxStatus([{ status: "deposit_failed" }]).status).toBe("deposit_failed");

    const tightCfg = { ...baseCfg(), limits: { perLineMax: 500_000_000_000_000_000n, totalMax: 5_000_000_000_000_000_000n } };
    expect(() => plan(tightCfg, lines)).toThrow(LimitError);
  });

  it("polls checkScheduledStatus and verifies ERC-20 Transfer receipt before marking private_routing paid", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal();
    let shieldedBal = 0n;
    const depositHash = "0x" + "d1".repeat(32);
    const withdrawHash = "0x" + "e1".repeat(32);

    const fixedNow = new Date("2027-01-01T12:00:00Z");
    const expectedCompletionTs = Math.floor(fixedNow.getTime() / 1000) + 900;
    const depositAndWithdraw = vi.fn(async (amounts: bigint[], addrs: string[], txCompletionTime?: number) => {
      expect(amounts).toEqual([1_000_000_000_000_000_000n]);
      expect(addrs).toEqual([RECIPIENT]);
      // MUST pass a Unix timestamp in seconds (>= 1_700_000_000), NEVER a relative delay like 900!
      expect(txCompletionTime).toBe(expectedCompletionTs);
      expect(txCompletionTime!).toBeGreaterThanOrEqual(MIN_VALID_TX_COMPLETION_TIME_SEC);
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
      now: () => fixedNow,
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

    // Crucial security assertion: ZERO success result recorded for PR-01, while scheduled depositTxHash & scheduleId ARE journaled!
    const paidResults = journal.records.filter((r) => r.t === "result" && r.step.id === "PR-01" && r.success);
    expect(paidResults).toEqual([]);
    const schedRec = journal.records.find((r) => r.t === "scheduled" && r.step.id === "PR-01");
    expect(schedRec && schedRec.t === "scheduled" && schedRec.depositTxHash).toBe(depositHash);
    expect(schedRec && schedRec.t === "scheduled" && schedRec.scheduleId).toBe("sched-stuck");

    const stAfter = await classifyStep(journal.records, { kind: "line", id: "PR-01" }, { unspentNotes: async () => [], spentBy: async () => null }, USDT_BSC);
    expect(stAfter.state).toBe("unknown");
    if (stAfter.state === "unknown") {
      expect(stAfter.reason).toContain(depositHash);
      expect(stAfter.reason).toContain("sched-stuck");
    }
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

  it("CLI guards: refuses --execute without --recipients, rejects non-numeric --delay-seconds, blocks historical/treasury/placeholder/self recipients & non-zero nonce", () => {
    // Missing --recipients on --execute MUST throw
    expect(() => parseBatchCliArgs(["--execute", "--amounts", "0.50,0.50"])).toThrow(/Missing required --recipients/);

    // Read-only quote without --recipients uses stateless placeholders (never historical/treasury wallets)
    const quoteCli = parseBatchCliArgs(["--amounts", "0.50,0.50", "--delay-seconds", "900"]);
    expect(quoteCli.mode).toBe("quote");
    expect(quoteCli.usingPlaceholderRecipients).toBe(true);
    expect(quoteCli.recipientsRaw).toEqual(QUOTE_PLACEHOLDER_RECIPIENTS.slice(0, 2));

    // Non-numeric / negative / out-of-range --delay-seconds & fee cap rejected before any send
    expect(() => parseBatchCliArgs(["--delay-seconds", "abc"])).toThrow(/Invalid --delay-seconds/);
    expect(() => parseBatchCliArgs(["--delay-seconds", "-5"])).toThrow(/Invalid --delay-seconds/);
    expect(() => parseBatchCliArgs(["--max-net-fee-usd", "NaN"])).toThrow(/Invalid --max-net-fee-usd/);
    expect(() => parseBatchCliArgs(["--max-net-fee-usd", "0"])).toThrow(/Invalid --max-net-fee-usd/);

    // Fresh payer nonce check: nonce !== 0 refused unless --allow-reused-payer
    expect(() => assertFreshPayerNonce(FRESH_PAYER, 0, false)).not.toThrow();
    expect(() => assertFreshPayerNonce(FRESH_PAYER, 1, false)).toThrow(/on-chain nonce is 1/);
    expect(() => assertFreshPayerNonce(FRESH_PAYER, 1, true)).not.toThrow();

    // Execute recipient safety: blocks historical/treasury addresses (0x020A..., 0xb892...), placeholders, and self-pay
    const freshA = "0x2222222222222222222222222222222222222222";
    const freshB = "0x3333333333333333333333333333333333333333";
    expect(() =>
      assertExecuteRecipientsSafe(validateBatchRecipients([RECIPIENT, freshB], ["0.50", "0.50"]), FRESH_PAYER),
    ).toThrow(/prior demo \/ treasury recipient/);
    expect(() =>
      assertExecuteRecipientsSafe(validateBatchRecipients([RECIPIENT_2, freshB], ["0.50", "0.50"]), FRESH_PAYER),
    ).toThrow(/prior demo \/ treasury recipient/);
    expect(() =>
      assertExecuteRecipientsSafe(
        validateBatchRecipients([QUOTE_PLACEHOLDER_RECIPIENTS[0]!, freshB], ["0.50", "0.50"]),
        FRESH_PAYER,
      ),
    ).toThrow(/placeholder address/);
    expect(() =>
      assertExecuteRecipientsSafe(validateBatchRecipients([FRESH_PAYER, freshB], ["0.50", "0.50"]), FRESH_PAYER),
    ).toThrow(/self-payment/);
    expect(() =>
      assertExecuteRecipientsSafe(validateBatchRecipients([freshA, freshB], ["0.50", "0.50"]), FRESH_PAYER),
    ).not.toThrow();
  });

  it("supports 1->3 standard equal-denomination --quote dry-runs (3x0.50 and 3x1.00 USDT <= $1.50 net fee), rejects --quote + --execute conflict, and deduplicates merged 3-recipient withdrawal evidence", () => {
    // Reject conflicting --quote + --execute
    expect(() => parseBatchCliArgs(["--quote", "--execute", "--recipients", `${RECIPIENT},${RECIPIENT_2}`])).toThrow(
      /Conflicting flags/,
    );

    // 1->3 (3 x 0.50 USDT) quote CLI parsing
    const cli3Half = parseBatchCliArgs(["--quote", "--amounts", "0.50,0.50,0.50", "--delay-seconds", "900"]);
    expect(cli3Half.mode).toBe("quote");
    expect(cli3Half.usingPlaceholderRecipients).toBe(true);
    expect(cli3Half.recipientsRaw).toEqual(QUOTE_PLACEHOLDER_RECIPIENTS.slice(0, 3));
    const specs3Half = validateBatchRecipients(cli3Half.recipientsRaw!, cli3Half.amountsRaw!);
    const quote3Half = buildBatchQuote({
      mode: "quote",
      specs: specs3Half,
      feeStructure: { feeToken: USDT_BSC, flatFee: 21_708_789_801_012_453n, variableRate: 25n },
      gasPriceWei: 50_000_000n,
      delaySeconds: 900,
      maxNetFeeUsd: 1.5,
      bnbUsdEstimate: 650,
      usingPlaceholderRecipients: true,
    });
    expect(quote3Half.recipientCount).toBe(3);
    expect(quote3Half.standardDenominationsOnly).toBe(true);
    expect(quote3Half.equalDenominationBatch).toBe(true);
    expect(quote3Half.totalNetPayoutUsdt).toBe("1.5");
    expect(quote3Half.totalNetFeeUsd).toBeLessThanOrEqual(1.5);
    expect(quote3Half.withinMaxNetFeeUsd).toBe(true);

    // 1->3 (3 x 1.00 USDT) quote
    const cli3One = parseBatchCliArgs(["--quote", "--amounts", "1.00,1.00,1.00", "--delay-seconds", "900"]);
    const specs3One = validateBatchRecipients(cli3One.recipientsRaw!, cli3One.amountsRaw!);
    const quote3One = buildBatchQuote({
      mode: "quote",
      specs: specs3One,
      feeStructure: { feeToken: USDT_BSC, flatFee: 21_708_789_801_012_453n, variableRate: 25n },
      gasPriceWei: 50_000_000n,
      delaySeconds: 900,
      maxNetFeeUsd: 1.5,
      bnbUsdEstimate: 650,
      usingPlaceholderRecipients: true,
    });
    expect(quote3One.recipientCount).toBe(3);
    expect(quote3One.standardDenominationsOnly).toBe(true);
    expect(quote3One.equalDenominationBatch).toBe(true);
    expect(quote3One.totalNetPayoutUsdt).toBe("3.0");
    expect(quote3One.totalNetFeeUsd).toBeLessThanOrEqual(1.5);
    expect(quote3One.withinMaxNetFeeUsd).toBe(true);

    // Deduplicated evidence.json appending when 3 recipients share 1 merged withdrawal tx
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veilroll-ev3-"));
    try {
      const evFile = path.join(tmpDir, "evidence.json");
      fs.writeFileSync(evFile, "[]\n", "utf8");
      const mergedWdHash = "0x" + "aa".repeat(32);
      const depHash = "0x" + "bb".repeat(32);
      const added = appendBatchEvidence({
        evidencePath: evFile,
        payerAddress: FRESH_PAYER,
        scheduleId: "sched-3x",
        depositTxHash: depHash,
        depositBlock: 142000000,
        totalGrossUsdt: "1.5688857",
        fixtureRelPath: "packages/audit/test/fixtures/private-routing-batch-2026-12-31.json",
        verification: {
          ok: true,
          depositCommitmentsMatched: 3,
          depositCommitmentsTotal: 3,
          matchedRecipients: [
            { address: "0x2222222222222222222222222222222222222222", amountWei: "500000000000000000", withdrawTxHash: mergedWdHash, blockNumber: 142000100, logIndex: 10, relayerFeeWei: "68885767899277962" },
            { address: "0x3333333333333333333333333333333333333333", amountWei: "500000000000000000", withdrawTxHash: mergedWdHash, blockNumber: 142000100, logIndex: 11, relayerFeeWei: "68885767899277962" },
            { address: "0x4444444444444444444444444444444444444444", amountWei: "500000000000000000", withdrawTxHash: mergedWdHash, blockNumber: 142000100, logIndex: 12, relayerFeeWei: "68885767899277962" },
          ],
          problems: [],
        },
        atIso: "2026-12-31T10:35:00Z",
      });
      // 1 deposit tx + 1 deduplicated merged withdraw tx + 1 proof fixture = 3 entries (NOT 5!)
      expect(added).toBe(3);
      const saved = JSON.parse(fs.readFileSync(evFile, "utf8")) as { ref: string; what: string }[];
      expect(saved).toHaveLength(3);
      const wdEntry = saved.find((e) => e.ref === mergedWdHash);
      expect(wdEntry?.what).toContain("3 recipient legs");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("WAL + --resume: persists depositTxHash & scheduleId before polling, recovers after poll timeout without re-depositing, handles single merged withdrawal tx, and rejects rerun when nonce advanced", async () => {
    const fxPath = path.resolve(__dirname, "../../audit/test/fixtures/private-routing-mainnet-2026-12-24.json");
    const fx = JSON.parse(fs.readFileSync(fxPath, "utf8"));
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "veilroll-wal-"));
    try {
      const freshA = "0x2222222222222222222222222222222222222222";
      const freshB = "0x3333333333333333333333333333333333333333";
      const specs = validateBatchRecipients([freshA, freshB], ["0.50", "0.50"]);
      const feeStructure = { feeToken: USDT_BSC, flatFee: 21_500_000_000_000_000n, variableRate: 25n };
      const quote = buildBatchQuote({
        mode: "execute",
        specs,
        feeStructure,
        gasPriceWei: 100_000_000n,
        delaySeconds: 300,
        maxNetFeeUsd: 1.5,
        bnbUsdEstimate: 650,
      });

      // Build a synthetic 2-commitment deposit + SINGLE merged withdrawal tx carrying BOTH recipients' ERC-20 Transfers!
      const depTx = structuredClone(fx.deposit.tx);
      const depRec = structuredClone(fx.deposit.receipt);
      const ncLog = depRec.logs.find((l: { topics: string[] }) => l.topics[0]?.toLowerCase() === "0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d");
      depRec.logs.push({ ...structuredClone(ncLog), logIndex: "0x17a" });

      const padAddr = (a: string) => "0x" + a.toLowerCase().replace(/^0x/, "").padStart(64, "0");
      const halfUsdtHex = "0x" + (500_000_000_000_000_000n).toString(16).padStart(64, "0");
      const mergedWdTx = structuredClone(fx.withdraw.tx);
      const mergedWdRec = structuredClone(fx.withdraw.receipt);
      mergedWdRec.logs = [
        mergedWdRec.logs[0], // relayer fee
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(freshA)],
          data: halfUsdtHex,
          blockNumber: mergedWdRec.blockNumber,
          logIndex: "0x11b",
          transactionHash: mergedWdTx.hash,
        },
        {
          address: USDT_BSC,
          topics: [TOPIC_TRANSFER, padAddr(HINKAL_BSC), padAddr(freshB)],
          data: halfUsdtHex,
          blockNumber: mergedWdRec.blockNumber,
          logIndex: "0x11c",
          transactionHash: mergedWdTx.hash,
        },
      ];

      const walPath = path.join(tmpDir, "run1.wal.json");
      let nonce = 0;
      const fixedNow = new Date("2027-01-01T12:00:00Z");
      const depositAndWithdraw = vi.fn(async (_amounts: bigint[], _recipients: string[], txCompletionTime: number) => {
        expect(txCompletionTime).toBe(Math.floor(fixedNow.getTime() / 1000) + 300);
        expect(txCompletionTime).toBeGreaterThanOrEqual(MIN_VALID_TX_COMPLETION_TIME_SEC);
        nonce = 1;
        return { depositTxHash: depTx.hash, scheduleId: "sched-wal-01" };
      });

      // 1. First run times out during polling -> WAL MUST contain depositTxHash & scheduleId!
      await expect(
        executeBatchPrWithWal({
          walPath,
          repoRoot: tmpDir,
          rpcUrl: "https://rpc.example",
          payerAddress: FRESH_PAYER,
          specs,
          quote,
          feeStructure,
          delaySeconds: 300,
          pollTimeoutSec: 0, // immediate timeout after 1 poll
          pollIntervalMs: 1,
          maxNetFeeUsd: 1.5,
          allowReusedPayer: false,
          allowReusedRecipients: false,
          updateEvidence: false,
          getNonceLatest: async () => nonce,
          getNoncePending: async () => nonce,
          checkBalances: async () => ({
            bnbBal: 10n ** 17n,
            usdtBal: 2n * 10n ** 18n,
            totalGrossWei: 1_050_000_000_000_000_000n,
            minBnbWei: 10n ** 15n,
          }),
          depositAndWithdraw,
          checkSendTransactionStatus: async () => ({ transactions: [{ status: "pending" }] }),
          waitForTransaction: async () => {},
          fetchRawTxBundle: async () => ({ tx: depTx, receipt: depRec, blockHeader: fx.deposit.blockHeader }),
          sleep: async () => {},
          now: () => fixedNow,
          log: () => {},
        }),
      ).rejects.toThrow(/--resume/);

      expect(depositAndWithdraw).toHaveBeenCalledTimes(1);
      const savedWal = readBatchWal(walPath);
      expect(savedWal.status).toBe("POLL_TIMEOUT");
      expect(savedWal.depositTxHash).toBe(depTx.hash);
      expect(savedWal.scheduleId).toBe("sched-wal-01");

      // 2. Attempting to re-run executeBatchPrWithWal with same payer (now nonce=1) MUST be rejected before touching SDK!
      await expect(
        executeBatchPrWithWal({
          walPath: path.join(tmpDir, "run2.wal.json"),
          repoRoot: tmpDir,
          rpcUrl: "https://rpc.example",
          payerAddress: FRESH_PAYER,
          specs,
          quote,
          feeStructure,
          delaySeconds: 300,
          pollTimeoutSec: 10,
          pollIntervalMs: 1,
          maxNetFeeUsd: 1.5,
          allowReusedPayer: false,
          allowReusedRecipients: false,
          updateEvidence: false,
          getNonceLatest: async () => nonce,
          getNoncePending: async () => nonce,
          checkBalances: async () => ({
            bnbBal: 10n ** 17n,
            usdtBal: 2n * 10n ** 18n,
            totalGrossWei: 1_050_000_000_000_000_000n,
            minBnbWei: 10n ** 15n,
          }),
          depositAndWithdraw,
          checkSendTransactionStatus: async () => ({ transactions: [] }),
          waitForTransaction: async () => {},
          fetchRawTxBundle: async () => ({ tx: depTx, receipt: depRec, blockHeader: fx.deposit.blockHeader }),
          sleep: async () => {},
          log: () => {},
        }),
      ).rejects.toThrow(/on-chain nonce is 1/);
      expect(depositAndWithdraw).toHaveBeenCalledTimes(1); // still 1!

      // 3. Resume from WAL: relayer returned SINGLE merged withdrawal txHash for BOTH recipients -> MUST PASS with 0 new deposits!
      const resumed = await resumeBatchPrFromWal({
        walPath,
        repoRoot: tmpDir,
        pollTimeoutSecOverride: 10,
        pollIntervalMs: 1,
        updateEvidence: false,
        checkSendTransactionStatus: async (id) => {
          expect(id).toBe("sched-wal-01");
          return {
            transactions: [
              { status: "completed", txHash: mergedWdTx.hash },
              { status: "completed", txHash: mergedWdTx.hash },
            ],
          };
        },
        waitForTransaction: async () => {},
        fetchRawTxBundle: async (h) =>
          h.toLowerCase() === depTx.hash.toLowerCase()
            ? { tx: depTx, receipt: depRec, blockHeader: fx.deposit.blockHeader }
            : { tx: mergedWdTx, receipt: mergedWdRec, blockHeader: fx.withdraw.blockHeader },
        sleep: async () => {},
        log: () => {},
      });
      expect(resumed.status).toBe("VERIFIED_COMPLETE");
      expect(resumed.withdrawTxHashes).toEqual([mergedWdTx.hash]);
      expect(resumed.verification.ok).toBe(true);
      expect(resumed.verification.matchedRecipients).toHaveLength(2);
      expect(readBatchWal(walPath).status).toBe("VERIFIED_COMPLETE");

      // 4. SDK throw after nonce advanced -> WAL marks SDK_ERROR_NONCE_ADVANCED & warns DO NOT RE-RUN
      const walErrPath = path.join(tmpDir, "run-err.wal.json");
      let errNonce = 0;
      await expect(
        executeBatchPrWithWal({
          walPath: walErrPath,
          repoRoot: tmpDir,
          rpcUrl: "https://rpc.example",
          payerAddress: FRESH_PAYER,
          specs,
          quote,
          feeStructure,
          delaySeconds: 300,
          pollTimeoutSec: 10,
          pollIntervalMs: 1,
          maxNetFeeUsd: 1.5,
          allowReusedPayer: false,
          allowReusedRecipients: false,
          updateEvidence: false,
          getNonceLatest: async () => errNonce,
          getNoncePending: async () => errNonce,
          checkBalances: async () => ({
            bnbBal: 10n ** 17n,
            usdtBal: 2n * 10n ** 18n,
            totalGrossWei: 1_050_000_000_000_000_000n,
            minBnbWei: 10n ** 15n,
          }),
          depositAndWithdraw: async () => {
            errNonce = 1;
            throw new Error("prover timed out after deposit broadcast");
          },
          checkSendTransactionStatus: async () => ({ transactions: [] }),
          waitForTransaction: async () => {},
          fetchRawTxBundle: async () => ({ tx: depTx, receipt: depRec, blockHeader: fx.deposit.blockHeader }),
          sleep: async () => {},
          log: () => {},
        }),
      ).rejects.toThrow(/DO NOT RE-RUN --execute/);
      const errWal = readBatchWal(walErrPath);
      expect(errWal.status).toBe("SDK_ERROR_NONCE_ADVANCED");
      expect(errWal.payerNonceAfterError).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("txCompletionTime guard strictly rejects relative delays (< 1_700_000_000) and converts window seconds to Unix timestamps", () => {
    expect(() => assertValidTxCompletionTime(300)).toThrow(/Unix timestamp in seconds/);
    expect(() => assertValidTxCompletionTime(900)).toThrow(/completion deadline, not a minimum wait time/);
    expect(() => assertValidTxCompletionTime(0)).toThrow(/1700000000/);
    expect(() => assertValidTxCompletionTime(1_699_999_999)).toThrow(/1700000000/);
    expect(assertValidTxCompletionTime(undefined)).toBeUndefined();
    const ts = computeTxCompletionTimestamp(300, 1_798_800_000);
    expect(ts).toBe(1_798_800_300);
    expect(assertValidTxCompletionTime(ts)).toBe(1_798_800_300);
  });
});
