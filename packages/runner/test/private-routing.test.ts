import { describe, expect, it, vi } from "vitest";
import { DEPOSIT_ON_CHAIN_UTXOS_BSC, HINKAL_BSC, USDT_BSC } from "@veilroll/core/src/txparse.js";
import { parseManifestCsv } from "@veilroll/audit/src/manifest.js";
import { LimitError, NeedsHumanError, plan, runLive } from "../src/runner.js";
import type { JournalLike } from "../src/journal.js";
import type { AccountView, ChainReader, JournalRecord, LiveAdapter, RunnerConfig } from "../src/types.js";

const PAYER = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";
const RECIPIENT = "0x020A191d34d12A676d0f911199887c9CBaB88491";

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

  it("executes private_routing lines via adapter.depositAndWithdraw with configured txCompletionTime", async () => {
    const lines = parseManifestCsv(prCsv, { [USDT_BSC]: 18 });
    const journal = memJournal();
    let shieldedBal = 0n;
    const depositAndWithdraw = vi.fn(async (amounts: bigint[], addrs: string[], delay?: number) => {
      expect(amounts).toEqual([1_000_000_000_000_000_000n]);
      expect(addrs).toEqual([RECIPIENT]);
      expect(delay).toBe(900);
      return {
        depositTxHash: "0x" + "d1".repeat(32),
        scheduleId: "sched-001",
        withdrawTxHash: "0x" + "e1".repeat(32),
      };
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
    };
    const view: AccountView = {
      unspentNotes: async () =>
        shieldedBal > 0n
          ? [{ commitment: 1n, nullifier: 2n, amount: shieldedBal }]
          : [],
      spentBy: async () => ({ txHash: "0x" + "44".repeat(32), block: 141250020 }),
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
    const prStep = report.steps.find((s) => s.step.kind === "line" && s.step.id === "PR-01");
    expect(prStep?.outcome).toBe("sent");
    expect(prStep?.txHash).toBe("0x" + "e1".repeat(32));
    expect(DEPOSIT_ON_CHAIN_UTXOS_BSC).toBe("0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0");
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
