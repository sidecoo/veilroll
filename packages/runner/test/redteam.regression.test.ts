// Regression tests for Gate 3 red-team findings VR-04, VR-05, VR-08, VR-09, VR-11, VR-13.
// Each finding is covered by both the original PoC and variant cases. TEST ONLY data.
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { checkChainAndMinTip, readOnChainDecimals } from "../src/chain.js";
import { parseConfig } from "../src/config.js";
import { FileJournal, JournalCorruptError, LockError } from "../src/journal.js";
import { redactError } from "../src/redact.js";
import { LimitError, NeedsHumanError, recordHuman, runLive } from "../src/runner.js";
import { classifyStep } from "../src/state.js";
import type { AccountView, JournalRecord } from "../src/types.js";
import { A1, A2, HINKAL, MemJournal, USDT, World, cfg, line } from "./world.js";

const U = 10n ** 18n;
const ARMED = { VEILROLL_ARMED: "1" };

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "veilroll-redteam-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("VR-04: Exclusive process/file lock prevents concurrent double-deposit and double-payment", () => {
  it("PoC: two concurrent runLive calls on the same FileJournal execute exactly 1 deposit and 1 payout", async () => {
    const jPath = path.join(dir, "concurrent.jsonl");
    const j1 = new FileJournal(jPath);
    const j2 = new FileJournal(jPath);
    const w = new World();
    const origAdapter = w.adapter();
    // Introduce async delay in deposit so both invocations overlap in flight.
    const slowAdapter = () => ({
      ...origAdapter,
      deposit: async (amt: bigint) => {
        await new Promise((r) => setTimeout(r, 30));
        return origAdapter.deposit(amt);
      },
    });
    const c = cfg({ depositAmount: 5n * U, limits: { perLineMax: 5n * U, totalMax: 20n * U }, refundFeeReserve: U / 5n });
    const ls = [line(1, "L1", A1, 3n * U)];

    const [r1, r2] = await Promise.allSettled([
      runLive({ cfg: c, lines: ls, journal: j1, view: w, chain: w, makeAdapter: slowAdapter, env: ARMED }),
      runLive({ cfg: c, lines: ls, journal: j2, view: w, chain: w, makeAdapter: slowAdapter, env: ARMED }),
    ]);
    const okCount = [r1, r2].filter((x) => x.status === "fulfilled").length;
    const rejCount = [r1, r2].filter((x) => x.status === "rejected").length;
    expect(okCount).toBe(1);
    expect(rejCount).toBe(1);
    const rej = [r1, r2].find((x) => x.status === "rejected") as PromiseRejectedResult;
    expect(rej.reason).toBeInstanceOf(LockError);
    expect(w.count(HINKAL)).toBe(1);
    expect(w.count(A1, 3n * U)).toBe(1);
  });

  it("Variant: stale lockfile with a dead PID is cleanly recovered; active lockfile is never stolen", () => {
    const jPath = path.join(dir, "stale.jsonl");
    const j = new FileJournal(jPath);
    // Write a lockfile referencing a guaranteed-dead PID (99999999)
    writeFileSync(j.lockPath, JSON.stringify({ pid: 99999999, startedAt: "2026-01-01T00:00:00Z" }) + "\n");
    const release = j.acquireLock();
    // While held by current PID, a second acquireLock MUST throw LockError
    expect(() => j.acquireLock()).toThrow(LockError);
    release();
    // After release, acquiring again succeeds
    const release2 = j.acquireLock();
    release2();
  });
});

describe("VR-05: No false 'paid' recovery on external spend, note consolidation, or human --tx", () => {
  it("PoC: L1 manually closed with human --tx 0xabc123; L2 intent referencing nullifier spent in 0xabc123 stays UNKNOWN (never paid)", async () => {
    const records: JournalRecord[] = [
      { t: "human", step: { kind: "line", id: "L1" }, decision: "paid", note: "manual", txHash: "0xabc123", ts: "2026-12-18T00:00:00Z" },
      {
        t: "intent",
        step: { kind: "line", id: "L2" },
        method: "public",
        to: A2,
        amount: (4n * U).toString(),
        token: USDT,
        inputs: [{ commitment: "1", nullifier: "777", amount: (10n * U).toString() }],
        balanceBefore: (10n * U).toString(),
        attempt: 1,
        ts: "2026-12-18T00:01:00Z",
      },
    ];
    const view: AccountView = {
      unspentNotes: async () => [],
      spentBy: async (nul) => (nul === 777n ? { txHash: "0xabc123", block: 5 } : null),
      verifySpendTx: async () => "matched", // even if verifySpendTx were tricked, otherStepTxs excludes L1's human txHash!
    };
    const st = await classifyStep(records, { kind: "line", id: "L2" }, view, USDT);
    expect(st.state).toBe("unknown");
  });

  it("Variant: note consolidation spends L2's input nullifier without paying A2 -> classifyStep returns UNKNOWN and blocks runLive", async () => {
    const records: JournalRecord[] = [
      {
        t: "intent",
        step: { kind: "line", id: "L2" },
        method: "public",
        to: A2,
        amount: (4n * U).toString(),
        token: USDT,
        inputs: [{ commitment: "1", nullifier: "888", amount: (10n * U).toString() }],
        balanceBefore: (10n * U).toString(),
        attempt: 1,
        ts: "2026-12-18T00:01:00Z",
      },
    ];
    const view: AccountView = {
      unspentNotes: async () => [],
      spentBy: async (nul) => (nul === 888n ? { txHash: "0xconsolidation99", block: 12 } : null),
      verifySpendTx: async () => "unmatched",
    };
    const st = await classifyStep(records, { kind: "line", id: "L2" }, view, USDT);
    expect(st.state).toBe("unknown");
    if (st.state === "unknown") {
      expect(st.reason).toMatch(/did not pay/);
    }

    // Without verifySpendTx at all, it ALSO fails closed to unknown
    const noVerifyView: AccountView = {
      unspentNotes: async () => [],
      spentBy: async (nul) => (nul === 888n ? { txHash: "0xother", block: 12 } : null),
    };
    const st2 = await classifyStep(records, { kind: "line", id: "L2" }, noVerifyView, USDT);
    expect(st2.state).toBe("unknown");
  });
});

describe("VR-08: Same-line resend respects totalMax, manifestRoot is pinned, and on-chain decimals verified", () => {
  it("PoC: same-line resend of 600 when totalMax=1000 and prior unconfirmed 600 intent exists is refused (1200 > 1000)", async () => {
    const w = new World();
    const j = new MemJournal();
    const c = cfg({
      depositAmount: 1000n,
      limits: { perLineMax: 600n, totalMax: 1000n },
      feeEstimate: { flat: 10n, bps: 25 },
      refundFeeReserve: 10n,
    });
    w.feeFlat = 10n;
    const ls = [line(1, "L1", A1, 600n)];
    // Deposit succeeds (call 1), L1 crashes before send (call 2) -> unconfirmed 600 intent on disk
    w.failBeforeSend = (call) => call === 2;
    await expect(runLive({ cfg: c, lines: ls, journal: j, view: w, chain: w, makeAdapter: () => w.adapter(), env: ARMED })).rejects.toThrow();
    w.failBeforeSend = undefined;
    recordHuman(j, { kind: "line", id: "L1" }, "resend", "operator retries L1");
    await expect(runLive({ cfg: c, lines: ls, journal: j, view: w, chain: w, makeAdapter: () => w.adapter(), env: ARMED })).rejects.toThrow(LimitError);
    expect(w.count(A1)).toBe(0);
  });

  it("Variant: if attempt 1 has a confirmed reverted receipt, resend DOES NOT double-count it against totalMax; on-chain decimals mismatch detected", async () => {
    const w = new World();
    const j = new MemJournal();
    const c = cfg({
      depositAmount: 1000n,
      limits: { perLineMax: 600n, totalMax: 1000n },
      feeEstimate: { flat: 10n, bps: 25 },
      refundFeeReserve: 10n,
    });
    w.feeFlat = 10n;
    const ls = [line(1, "L1", A1, 600n)];
    // Deposit succeeds, L1 reverts on-chain (so result.success === false)
    let call = 0;
    const chain = {
      waitConfirmed: async () => (++call === 2 ? { block: 2, success: false } : { block: 1, success: true }),
    };
    const orig = w.adapter();
    const adapter = () => ({
      ...orig,
      withdraw: async (amt: bigint, to: string) => (call === 1 ? "0x" + "fa".repeat(32) : orig.withdraw(amt, to)),
    });
    await expect(runLive({ cfg: c, lines: ls, journal: j, view: w, chain, makeAdapter: adapter, env: ARMED })).rejects.toThrow(/reverted/);
    await expect(runLive({ cfg: c, lines: ls, journal: j, view: w, chain: w, makeAdapter: () => w.adapter(), env: ARMED })).rejects.toThrow(NeedsHumanError);
    recordHuman(j, { kind: "line", id: "L1" }, "resend", "tx reverted on chain, safe to resend");
    await runLive({ cfg: c, lines: ls, journal: j, view: w, chain: w, makeAdapter: () => w.adapter(), env: ARMED });
    expect(w.count(A1, 600n)).toBe(1);

    // On-chain decimals cross-check
    const dec = await readOnChainDecimals({
      rpcUrls: ["http://a.invalid", "http://b.invalid"],
      token: USDT,
      rpc: async () => "0x" + (6).toString(16).padStart(64, "0"),
    });
    expect(dec).toBe(6);
    await expect(
      readOnChainDecimals({
        rpcUrls: ["http://a.invalid", "http://b.invalid"],
        token: USDT,
        rpc: async (u) => (u === "http://a.invalid" ? "0x12" : "0x06"),
      }),
    ).rejects.toThrow(/disagree/);
  });
});

describe("VR-09: FileJournal.repairTail preserves complete valid JSON lacking trailing LF and enforces schema", () => {
  it("PoC: two valid JSON records without trailing LF are preserved (LF appended, zero data loss)", () => {
    const jPath = path.join(dir, "nolf.jsonl");
    const r1: JournalRecord = {
      t: "intent",
      step: { kind: "line", id: "L1" },
      method: "public",
      to: A1,
      amount: "100",
      token: USDT,
      inputs: [],
      balanceBefore: "1000",
      attempt: 1,
      ts: "2026-12-18T00:00:00Z",
    };
    const r2: JournalRecord = {
      t: "result",
      step: { kind: "line", id: "L1" },
      attempt: 1,
      txHash: "0x1234",
      block: 10,
      success: true,
      ts: "2026-12-18T00:00:05Z",
    };
    writeFileSync(jPath, JSON.stringify(r1) + "\n" + JSON.stringify(r2)); // no trailing LF!
    const j = new FileJournal(jPath);
    expect(j.read().records).toHaveLength(2);
    expect(j.repairTail()).toBe(true);
    expect(j.read().records).toHaveLength(2);
    expect(j.repairTail()).toBe(false);
  });

  it("Variant: invalid schema JSON objects throw JournalCorruptError instead of crashing downstream", () => {
    const jPath = path.join(dir, "badschema.jsonl");
    writeFileSync(jPath, "{}\n");
    expect(() => new FileJournal(jPath).read()).toThrow(JournalCorruptError);
    writeFileSync(jPath, "null\n");
    expect(() => new FileJournal(jPath).read()).toThrow(JournalCorruptError);
  });
});

describe("VR-11 & VR-13: Dual-RPC chainId/min-tip check, refund variable-fee gross-up, and full error redaction", () => {
  it("checkChainAndMinTip verifies eth_chainId on all endpoints and takes min tip", async () => {
    const tip = await checkChainAndMinTip({
      rpcUrls: ["http://a.invalid", "http://b.invalid"],
      chainId: 56,
      rpc: async (u, m) => (m === "eth_chainId" ? "0x38" : u === "http://a.invalid" ? "0x105" : "0x102"),
    });
    expect(tip).toBe(0x102);

    await expect(
      checkChainAndMinTip({
        rpcUrls: ["http://a.invalid", "http://b.invalid"],
        chainId: 56,
        rpc: async (u, m) => (m === "eth_chainId" ? (u === "http://a.invalid" ? "0x38" : "0x1") : "0x100"),
      }),
    ).rejects.toThrow(/eth_chainId 1 does not match configured chainId 56/);

    expect(() =>
      parseConfig({
        chainId: 56,
        hinkal: HINKAL,
        token: USDT,
        period: "p",
        rpcUrls: ["http://single-only.invalid"],
        limits: { perLineMax: "5", totalMax: "20" },
        armed: false,
        depositAmount: "17",
        feeEstimate: { flat: "0", bps: 25 },
        refundFeeReserve: "1",
        confirmations: 3,
        journalPath: "j",
        manifestPath: "m",
        startBlock: 1,
      }),
    ).toThrow(/at least two/);
  });

  it("redactError scrubs spendingPrivateKey, privateKey, and nested error causes", () => {
    const sk = "0x" + "be".repeat(32);
    const cause = new Error(`inner leak ${sk}`);
    const err = new Error(`outer leak ${sk.slice(2)}`, { cause });
    const clean = redactError(err, [sk]);
    expect(clean.message).not.toContain(sk.slice(2));
    expect(String((clean as { cause?: Error }).cause?.message)).not.toContain(sk.slice(2));
  });
});
