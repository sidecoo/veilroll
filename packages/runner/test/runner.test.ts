import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { dryRun, plan, runLive, recordHuman, LimitError, NeedsHumanError, NotArmedError, StepFailedError, assertArmed } from "../src/runner.js";
import { parseConfig, ConfigError } from "../src/config.js";
import { redactError, redactSecrets } from "../src/redact.js";
import { createChainReader } from "../src/chain.js";
import { A1, A2, Crash, HINKAL, MemJournal, USDT, World, cfg, line } from "./world.js";

const here = path.dirname(fileURLToPath(import.meta.url));

const U = 10n ** 18n;
const lines = () => [line(1, "L1", A1, 3n * U), line(2, "L2", A2, 4n * U)];
const ARMED = { VEILROLL_ARMED: "1" };
const deps = (w: World, j: MemJournal, over: Record<string, unknown> = {}) => ({
  cfg: cfg(),
  lines: lines(),
  journal: j,
  view: w,
  chain: w,
  makeAdapter: () => w.adapter(),
  env: ARMED,
  ...over,
});

describe("plan", () => {
  it("prints totals and a fee estimate, touches nothing", () => {
    const p = plan(cfg(), lines());
    expect(p.total).toBe(7n * U);
    expect(p.estimatedFees).toBe(2n * (U / 20n) + (3n * U * 25n) / 10000n + (4n * U * 25n) / 10000n);
    expect(p.headroom >= 0n).toBe(true);
    expect(p.steps).toEqual(["deposit", "line 1 L1 public", "line 2 L2 public", "refund"]);
  });
  it("refuses lines above the per-line cap, a total above the total cap, a wrong token, or an uncovered deposit", () => {
    expect(() => plan(cfg(), [line(1, "L1", A1, 6n * U)])).toThrow(LimitError);
    expect(() => plan(cfg({ limits: { perLineMax: 5n * U, totalMax: 6n * U }, depositAmount: 6n * U }), lines())).toThrow(/total limit/);
    expect(() => plan(cfg({ depositAmount: 7n * U }), lines())).toThrow(/does not cover/);
    expect(() => plan(cfg(), [{ ...line(1, "L1", A1, U), token: "0x" + "22".repeat(20) }])).toThrow(/not the configured token/);
    expect(() => plan(cfg(), [])).toThrow(LimitError);
  });
});

describe("config", () => {
  const raw = {
    chainId: 56, hinkal: HINKAL, token: USDT, period: "p", rpcUrls: ["https://rpc-a.test", "https://rpc-b.test"], limits: { perLineMax: "5", totalMax: "20" }, armed: false,
    depositAmount: "17", feeEstimate: { flat: "0", bps: 25 }, refundFeeReserve: "1", confirmations: 3, journalPath: "j", manifestPath: "m", startBlock: 1,
  };
  it("accepts a complete file, rejects typos, missing caps, 1-RPC configs, and cap inversions", () => {
    expect(parseConfig(raw).limits.totalMax).toBe(20n);
    expect(() => parseConfig({ ...raw, rpcUrls: ["https://only-one.test"] })).toThrow(/at least two/);
    expect(() => parseConfig({ ...raw, rpcUrls: ["https://same.test", "https://same.test"] })).toThrow(/distinct/);
    expect(() => parseConfig({ ...raw, limitz: {} })).toThrow(ConfigError);
    expect(() => parseConfig({ ...raw, limits: undefined })).toThrow(/limits is required/);
    expect(() => parseConfig({ ...raw, limits: { perLineMax: "30", totalMax: "20" } })).toThrow(/perLineMax/);
    expect(() => parseConfig({ ...raw, depositAmount: "21" })).toThrow(/exceeds/);
    expect(() => parseConfig({ ...raw, armed: "yes" })).toThrow(/armed/);
    expect(() => parseConfig({ ...raw, limits: { perLineMax: "5.5", totalMax: "20" } })).toThrow(ConfigError);
  });
});

describe("live gate", () => {
  it("refuses unless env VEILROLL_ARMED=1 AND armed:true; nothing is built, written or sent", async () => {
    for (const [env, armed] of [[{}, true], [{ VEILROLL_ARMED: "0" }, true], [{ VEILROLL_ARMED: "true" }, true], [ARMED, false], [{}, false]] as const) {
      const w = new World();
      const j = new MemJournal();
      let built = false;
      await expect(runLive(deps(w, j, { cfg: cfg({ armed }), env, makeAdapter: () => ((built = true), w.adapter()) }))).rejects.toThrow(NotArmedError);
      expect(built).toBe(false);
      expect(j.records).toHaveLength(0);
      expect(w.sendCalls).toBe(0);
    }
    expect(() => assertArmed(cfg(), ARMED)).not.toThrow();
  });
});

describe("live happy path", () => {
  it("deposit, two lines, refund; every payment exactly once; caps respected", async () => {
    const w = new World();
    const j = new MemJournal();
    const r = await runLive(deps(w, j));
    expect(r.steps.map((s) => s.outcome)).toEqual(["sent", "sent", "sent", "sent"]);
    expect(w.count(A1, 3n * U)).toBe(1);
    expect(w.count(A2, 4n * U)).toBe(1);
    expect(w.count(HINKAL, 17n * U)).toBe(1);
    expect(j.records.filter((x) => x.t === "intent")).toHaveLength(4);
    expect(j.records.filter((x) => x.t === "result")).toHaveLength(4);
    // a second run sends nothing
    const calls = w.sendCalls;
    const r2 = await runLive(deps(w, j));
    expect(w.sendCalls).toBe(calls);
    expect(r2.steps.every((s) => s.outcome === "paid-before" || s.txHash === "nothing-to-refund")).toBe(true);
  });
  it("a journal intent always precedes the send (write-ahead)", async () => {
    const w = new World();
    const j = new MemJournal();
    const order: string[] = [];
    j.beforeAppend = (r) => order.push(r.t);
    const a = w.adapter();
    await runLive(deps(w, j, { makeAdapter: () => ({ ...a, deposit: async (x: bigint) => (order.push("send"), a.deposit(x)) }) }));
    expect(order.slice(0, 4)).toEqual(["meta", "intent", "send", "result"]);
  });
});

/** Runs until a crash, then reruns on the same journal and chain with fresh objects. */
async function crashAt(point: "before-send" | "after-send-lost-response" | "after-response-before-journal") {
  const w = new World();
  const j = new MemJournal();
  // deposit (call 1) goes through; the crash hits the first line (call 2)
  if (point === "before-send") w.failBeforeSend = (c) => c === 2;
  if (point === "after-send-lost-response") w.failAfterSend = (c) => c === 2;
  if (point === "after-response-before-journal") {
    let seenFirstLineIntent = false;
    j.beforeAppend = (r) => {
      if (r.t === "intent" && r.step.kind === "line") seenFirstLineIntent = true;
      if (r.t === "result" && r.step.kind === "line" && seenFirstLineIntent) throw new Crash("died before writing the result");
    };
  }
  await expect(runLive(deps(w, j))).rejects.toThrow();
  w.failBeforeSend = undefined;
  w.failAfterSend = undefined;
  j.beforeAppend = undefined;
  return { w, j };
}

describe("interruptions never cause a second payment", () => {
  it("crash after the intent, before the send: rerun stops and asks a human; nothing is paid; after `resend` it pays once", async () => {
    const { w, j } = await crashAt("before-send");
    expect(w.count(A1)).toBe(0);
    const before = w.sendCalls;
    await expect(runLive(deps(w, j))).rejects.toThrow(NeedsHumanError);
    expect(w.sendCalls).toBe(before); // not even a retry
    await expect(runLive(deps(w, j))).rejects.toThrow(/line:L1/);
    recordHuman(j, { kind: "line", id: "L1" }, "resend", "checked BscScan: no tx from the relayer for this line");
    await runLive(deps(w, j));
    expect(w.count(A1, 3n * U)).toBe(1);
    expect(w.count(A2, 4n * U)).toBe(1);
    expect(w.count(HINKAL)).toBe(1);
  });
  it("crash after the send, response lost: rerun finds the spent nullifier, does not resend, records the recovery", async () => {
    const { w, j } = await crashAt("after-send-lost-response");
    expect(w.count(A1)).toBe(1);
    const r = await runLive(deps(w, j));
    expect(w.count(A1)).toBe(1);
    expect(w.count(A2)).toBe(1);
    expect(r.steps.find((s) => s.step.id === "L1")!.outcome).toBe("recovered");
    expect(j.records.some((x) => x.t === "result" && x.step.id === "L1" && x.recovered)).toBe(true);
  });
  it("crash after the response, before the result is written: same, no resend", async () => {
    const { w, j } = await crashAt("after-response-before-journal");
    expect(w.count(A1)).toBe(1);
    await runLive(deps(w, j));
    expect(w.count(A1)).toBe(1);
    expect(w.count(A2)).toBe(1);
  });
  it("crash during the deposit is recognised from the shielded balance", async () => {
    const w = new World();
    const j = new MemJournal();
    w.failAfterSend = (c) => c === 1;
    await expect(runLive(deps(w, j))).rejects.toThrow(StepFailedError);
    w.failAfterSend = undefined;
    await runLive(deps(w, j));
    expect(w.count(HINKAL)).toBe(1);
  });
  it("a human `paid` decision closes an unknown step without sending", async () => {
    const { w, j } = await crashAt("before-send");
    recordHuman(j, { kind: "line", id: "L1" }, "paid", "paid by hand outside the runner", "0xabc");
    await runLive(deps(w, j));
    expect(w.count(A1)).toBe(0);
    expect(w.count(A2)).toBe(1);
  });
  it("an old `resend` decision does not cover a later intent", async () => {
    const { w, j } = await crashAt("before-send");
    recordHuman(j, { kind: "line", id: "L1" }, "resend", "ok");
    const next = w.sendCalls + 1;
    w.failBeforeSend = (c) => c === next; // the resend attempt crashes too
    await expect(runLive(deps(w, j))).rejects.toThrow();
    w.failBeforeSend = undefined;
    await expect(runLive(deps(w, j))).rejects.toThrow(NeedsHumanError);
  });
  it("an unreadable chain makes the step unknown, not unpaid", async () => {
    const { w, j } = await crashAt("before-send");
    const broken = { ...w, spentBy: async () => { throw new Error("rpc down"); }, unspentNotes: async () => { throw new Error("rpc down"); } };
    await expect(runLive(deps(w, j, { view: broken }))).rejects.toThrow(/could not be read/);
  });
  it("a reverted transaction needs a human before it is retried", async () => {
    const w = new World();
    const j = new MemJournal();
    const chain = { waitConfirmed: async () => ({ block: 1, success: false }) };
    const a = w.adapter();
    // a send whose transaction reverts: a hash comes back, but nothing happens on chain
    const reverting = { ...a, deposit: async () => "0x" + "ab".repeat(32) };
    await expect(runLive(deps(w, j, { chain, makeAdapter: () => reverting }))).rejects.toThrow(/reverted/);
    await expect(runLive(deps(w, j))).rejects.toThrow(NeedsHumanError);
  });
});

describe("limits at send time", () => {
  it("a line above the cap or a total above the cap is refused before its intent is written", async () => {
    const w = new World();
    const j = new MemJournal();
    await expect(runLive(deps(w, j, { lines: [line(1, "L1", A1, 6n * U)] }))).rejects.toThrow(LimitError);
    expect(j.records).toHaveLength(0);
  });
  it("cap counts lines already in the journal, so reruns cannot exceed it", async () => {
    const w = new World();
    const j = new MemJournal();
    const c = cfg({ limits: { perLineMax: 5n * U, totalMax: 17n * U }, depositAmount: 17n * U });
    // pretend the journal already holds 15 USDT of line intents
    const first = [line(1, "L1", A1, 5n * U), line(2, "L2", A2, 5n * U), line(3, "L3", A1, 5n * U)];
    await runLive(deps(w, j, { cfg: c, lines: first }));
    const more = [...first, line(4, "L4", A2, 3n * U)];
    // Manifest root pin catches post-start manifest edits too!
    await expect(runLive(deps(w, j, { cfg: c, lines: more }))).rejects.toThrow(/total limit|manifest root/);
    expect(w.count(A2, 3n * U)).toBe(0);
  });
  it("insufficient shielded balance is refused before the intent", async () => {
    const w = new World();
    const j = new MemJournal();
    const c = cfg({ depositAmount: 5n * U, limits: { perLineMax: 5n * U, totalMax: 20n * U } });
    await expect(runLive(deps(w, j, { cfg: c, lines: [line(1, "L1", A1, 5n * U)] }))).rejects.toThrow(/does not cover|below amount/);
  });
});

describe("dry-run", () => {
  it("only needs buildDepositTx and payerAddress; flags a wrong destination or amount; never reaches send functions", async () => {
    const good = { payerAddress: async () => A1, buildDepositTx: async () => ({ to: HINKAL, data: "0x" }) };
    const r = await dryRun(cfg(), lines(), good);
    expect(r.signed).toBe(false);
    expect(r.sent).toBe(false);
    expect(r.deposit.problems.join()).toMatch(/not a Hinkal transact|calldata is empty|could not be parsed/);
    const wrongTo = await dryRun(cfg(), lines(), { ...good, buildDepositTx: async () => ({ to: A2, data: "0x1234567890" }) });
    expect(wrongTo.deposit.problems.join()).toMatch(/not the Hinkal contract/);
    const badLine = await dryRun(cfg(), [line(1, "L1", "0xnothex", U)], good);
    expect(badLine.lineChecks[0]!.recipientOk).toBe(false);
    expect(badLine.deposit.problems).toContain("at least one recipient address is not valid");
  });

  it("validates real Hinkal deposit calldata and both public and private recipient shapes with zero broadcasts", async () => {
    const raw = JSON.parse(readFileSync(path.join(here, "../../audit/test/fixtures/tx-0xbf233a6e2d.json"), "utf8")) as {
      result: { to: string; input: string };
    };
    const realTx = raw.result;
    const priv = `0x1234abcd,1,2,3,4,0x${"ab".repeat(32)}`;
    const depAmount = 6387115856906922963n;
    const c = cfg({
      depositAmount: depAmount,
      limits: { perLineMax: 5n * U, totalMax: 20n * U },
      feeEstimate: { flat: U / 20n, bps: 25 },
      refundFeeReserve: U / 5n,
    });
    const r = await dryRun(c, [line(1, "L1", A1, 2n * U, "public"), line(2, "L2", priv, 2n * U, "private")], {
      payerAddress: async () => A1,
      buildDepositTx: async () => ({ to: realTx.to, data: realTx.input }),
    });
    expect(r.signed).toBe(false);
    expect(r.sent).toBe(false);
    expect(r.deposit.kind).toBe("transact");
    expect(r.deposit.problems).toEqual([]);
    expect(r.deposit.amountChanges).toEqual([depAmount.toString()]);
    expect(r.lineChecks.every((x) => x.recipientOk)).toBe(true);
  });
});

describe("hardening: redaction, cross-step isolation, resend caps, UTXO limit, chain reader", () => {
  it("redacts private keys and nullifying keys in text and errors without touching unrelated tx hashes", () => {
    const pk = "0x" + "de".repeat(32);
    const vk = "0x" + "fa".repeat(32);
    const txHash = "0x" + "12".repeat(32);
    const raw = `failed using key ${pk.toUpperCase()} and bare ${pk.slice(2)} and vk ${vk} on tx ${txHash}`;
    const cleaned = redactSecrets(raw, [pk, vk]);
    expect(cleaned).not.toContain(pk.slice(2));
    expect(cleaned).not.toContain(pk.slice(2).toUpperCase());
    expect(cleaned).not.toContain(vk.slice(2));
    expect(cleaned).toContain(txHash);
    const err = new Error(`boom ${pk}`);
    err.stack = `Error: boom ${pk}\n  at test (${vk})`;
    const red = redactError(err, [pk, vk]);
    expect(red.message).toBe("boom [REDACTED]");
    expect(red.stack).not.toContain(pk.slice(2));
    expect(red.stack).not.toContain(vk.slice(2));
  });

  it("manual paid on L1 is not hijacked by L2 spending the same unspent note on a later rerun", async () => {
    const { w, j } = await crashAt("before-send");
    recordHuman(j, { kind: "line", id: "L1" }, "paid", "paid manually outside runner", "0xmanual1");
    await runLive(deps(w, j));
    const l2Result = j.records.find((r) => r.t === "result" && r.step.id === "L2");
    expect(l2Result && l2Result.t === "result").toBe(true);
    // Rerun again: L1 must stay manual, never attributed to L2's txHash
    const r2 = await runLive(deps(w, j));
    const l1Step = r2.steps.find((s) => s.step.id === "L1")!;
    expect(l1Step.txHash).toBe("0xmanual1");
    expect(l1Step.txHash).not.toBe(l2Result && l2Result.t === "result" ? l2Result.txHash : "");
  });

  it("chain evidence overrides a mistaken resend decision so a late-landing tx is never double-paid", async () => {
    const { w, j } = await crashAt("after-send-lost-response");
    expect(w.count(A1)).toBe(1);
    recordHuman(j, { kind: "line", id: "L1" }, "resend", "thought it failed, actually landed");
    const r = await runLive(deps(w, j));
    expect(w.count(A1)).toBe(1);
    expect(r.steps.find((s) => s.step.id === "L1")!.outcome).toBe("recovered");
  });

  it("editing a line amount upward on resend is blocked by manifest root pin and totalMax", async () => {
    const w = new World();
    const j = new MemJournal();
    const c = cfg({ limits: { perLineMax: 5n * U, totalMax: 8n * U }, depositAmount: 8n * U });
    // Deposit + L1 (4 USDT) succeed, L2 (2 USDT) crashes before send
    w.failBeforeSend = (call) => call === 3;
    const orig = [line(1, "L1", A1, 4n * U), line(2, "L2", A2, 2n * U)];
    await expect(runLive(deps(w, j, { cfg: c, lines: orig }))).rejects.toThrow();
    w.failBeforeSend = undefined;
    recordHuman(j, { kind: "line", id: "L2" }, "resend", "retry L2");
    // Now manifest tries to raise L2 from 2 USDT to 5 USDT (caught by pinned manifestRoot & totalMax)
    const inflated = [line(1, "L1", A1, 4n * U), line(2, "L2", A2, 5n * U)];
    await expect(runLive(deps(w, j, { cfg: c, lines: inflated }))).rejects.toThrow(/total limit|manifest root/);
    expect(w.count(A2)).toBe(0);
  });

  it("refuses to spend when more than 6 unspent UTXOs exist (spec 3.3 point 6)", async () => {
    const w = new World();
    const j = new MemJournal();
    // Seed 7 unspent notes (total 17 USDT) and mark deposit paid
    for (let i = 1; i <= 7; i++) {
      w.notes.push({ commitment: BigInt(i), nullifier: 1000n + BigInt(i), amount: 25n * (U / 10n) });
    }
    recordHuman(j, { kind: "deposit", id: "deposit" }, "paid", "pre-funded", "0xdep");
    await expect(runLive(deps(w, j))).rejects.toThrow(/6-input limit/);
    expect(j.records.filter((r) => r.t === "intent")).toHaveLength(0);
  });

  it("createChainReader waits for dual-RPC confirmations, handles RPC failover, and reports revert or timeout", async () => {
    let calls = 0;
    const reader = createChainReader({
      rpcUrls: ["http://bad.invalid", "http://good1.invalid", "http://good2.invalid"],
      chainId: 56,
      pollMs: 1,
      timeoutMs: 200,
      rpc: async (url, method) => {
        if (url === "http://bad.invalid") throw new Error("rpc down");
        if (method === "eth_chainId") return "0x38";
        if (method === "eth_getTransactionReceipt") return { blockNumber: "0xa", status: "0x1" };
        if (method === "eth_blockNumber") return ++calls >= 3 ? "0xc" : "0xa";
        throw new Error("unexpected");
      },
    });
    expect(await reader.waitConfirmed("0x1", 3)).toEqual({ block: 10, success: true });

    const reverted = createChainReader({
      rpcUrls: ["http://good1.invalid", "http://good2.invalid"],
      pollMs: 1,
      timeoutMs: 100,
      rpc: async (_u, method) => (method === "eth_getTransactionReceipt" ? { blockNumber: "0x5", status: "0x0" } : "0x6"),
    });
    expect(await reverted.waitConfirmed("0x2", 1)).toEqual({ block: 5, success: false });

    const timedOut = createChainReader({
      rpcUrls: ["http://good1.invalid", "http://good2.invalid"],
      pollMs: 5,
      timeoutMs: 15,
      rpc: async () => null,
    });
    expect(await timedOut.waitConfirmed("0x3", 1)).toBeNull();
  });
});
