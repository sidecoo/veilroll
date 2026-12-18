// Scenario tests aimed at surviving mutants of reconcile.ts. TEST ONLY data: nothing here is funded or on chain.
import { beforeAll, describe, expect, it } from "vitest";
import { getAddress } from "ethers";
import { reconcile, type ReconcileInput, type ReconcileReport } from "../src/reconcile.js";
import { recomputeOutputCommitment } from "../src/commitment.js";
import type { AccountNote } from "../src/decrypt.js";
import type { ParsedHinkalTx } from "../src/txparse.js";
import { HINKAL_BSC } from "../src/txparse.js";
import { PAYER, RELAY, USDC, USDT, baseTx, circomStub, mkLine, ownNote, privateAddressFor, testKey } from "./helpers.js";

const key = testKey("payer-exact");
const STRANGER = getAddress("0x" + "99".repeat(20));
const A1 = getAddress("0x" + "a1".repeat(20));
const A2 = getAddress("0x" + "a2".repeat(20));
const T = 1797000000n;
const ZERO = "0x0000000000000000000000000000000000000000";
const tr = (to: string, amount: number | bigint, logIndex: number, token = USDT) => ({ token: getAddress(token), from: HINKAL_BSC, to: getAddress(to), amount: BigInt(amount), logIndex });

interface W {
  input: ReconcileInput;
  D: ParsedHinkalTx;
  S1: ParsedHinkalTx;
  S2: ParsedHinkalTx;
  N0: AccountNote;
  N1: AccountNote;
  C: string;
  privCommit: bigint;
}
async function world(): Promise<W> {
  const C = await privateAddressFor("contractor-exact");
  const privCommit = await recomputeOutputCommitment({ amount: 2000n, token: USDT, recipientPrivateAddress: C, timeStamp: T });
  const D = baseTx({ blockNumber: 10, depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 10_000n, logIndex: 1 }], circom: circomStub(T, [], RELAY, 10_000n) });
  const N0 = await ownNote(key, 10_000n, USDT, T, { createdTx: D.txHash });
  const N1 = await ownNote(key, 4_950n, USDT, T + 1n, { createdTx: "" });
  const S1 = baseTx({
    blockNumber: 11,
    circom: circomStub(T, [{ commitment: privCommit, emitted: true }, { commitment: N1.commitment, emitted: true }]),
    payouts: [tr(A1, 3000, 5)],
    relayerFees: [tr(RELAY, 50, 6)],
  });
  N1.createdTx = S1.txHash;
  N0.spentTx = S1.txHash;
  const S2 = baseTx({ blockNumber: 12, circom: circomStub(T + 5n, []), payouts: [tr(PAYER, 4900, 3)], relayerFees: [tr(RELAY, 50, 4)] });
  N1.spentTx = S2.txHash;
  const input: ReconcileInput = {
    lines: [mkLine({ seq: 1, address: A1, amount: 3000n }), mkLine({ seq: 2, method: "private", address: C, amount: 2000n })],
    notes: [N0, N1],
    txs: [D, S1, S2],
    completeness: { complete: true, problems: [] },
    payerAddress: PAYER,
    relayList: [RELAY],
    preconditions: { signatureOk: true, rootOk: true },
  };
  return { input, D, S1, S2, N0, N1, C, privCommit };
}
const run = async (mut?: (w: W) => void | ReconcileInput): Promise<ReconcileReport> => {
  const w = await world();
  const r = mut?.(w);
  return reconcile(r ?? w.input);
};
beforeAll(async () => {
  await world();
});

describe("completeness", () => {
  it("not complete with an empty problem list is still INCOMPLETE; messages are prefixed", async () => {
    const a = await run((w) => ({ ...w.input, completeness: { complete: false, problems: [] } }));
    expect(a.status).toBe("INCOMPLETE");
    expect(a.reasons).toEqual(["events: event data is not complete"]);
    const b = await run((w) => ({ ...w.input, completeness: { complete: false, problems: ["gap", "gap", "other"] } }));
    expect(b.reasons).toEqual(["events: gap", "events: other"]);
    expect(b.lines.map((l) => [l.seq, l.verdict, l.reasons])).toEqual([
      [1, "INCOMPLETE", ["data incomplete: no verdict can be given"]],
      [2, "INCOMPLETE", ["data incomplete: no verdict can be given"]],
    ]);
    expect(b.conservation).toEqual([]);
    expect(b.nonPayroll).toEqual([]);
    expect(b.txs).toEqual([]);
  });
  it("incomplete report lists lines by seq even when the input is reversed", async () => {
    const r = await run((w) => ({ ...w.input, lines: [...w.input.lines].reverse(), completeness: { complete: false, problems: ["x"] } }));
    expect(r.lines.map((l) => l.seq)).toEqual([1, 2]);
  });
  it("a missing creating or spending transaction is named", async () => {
    const r1 = await run((w) => ({ ...w.input, txs: w.input.txs.filter((t) => t !== w.D) }));
    expect(r1.reasons).toEqual([expect.stringMatching(/^transaction 0x[0-9a-f]+ that created a note is missing$/)]);
    const r2 = await run((w) => ({ ...w.input, txs: w.input.txs.filter((t) => t !== w.S2) }));
    expect(r2.reasons).toEqual([expect.stringMatching(/^transaction 0x[0-9a-f]+ that spent a note is missing$/)]);
  });
  it("tree root check: failed -> INCOMPLETE with prefix; absent -> warning; required + absent -> INCOMPLETE", async () => {
    const bad = await run((w) => ({ ...w.input, rootCheck: { ok: false, problems: ["rebuilt root differs"] } }));
    expect(bad.status).toBe("INCOMPLETE");
    expect(bad.reasons).toEqual(["tree root: rebuilt root differs"]);
    const bare = await run((w) => ({ ...w.input, rootCheck: { ok: false, problems: [] } }));
    expect(bare.reasons).toEqual(["tree root: root mismatch"]);
    const none = await run();
    expect(none.status).toBe("PASS");
    expect(none.warnings).toEqual(["commitment-tree root was not compared with the on-chain root"]);
    const ok = await run((w) => ({ ...w.input, rootCheck: { ok: true, problems: [] } }));
    expect(ok.warnings).toEqual([]);
    const req = await run((w) => ({ ...w.input, requireRootCheck: true }));
    expect(req.status).toBe("INCOMPLETE");
    expect(req.reasons).toEqual(["tree root: the commitment-tree root was not compared with the contract"]);
    const reqOk = await run((w) => ({ ...w.input, requireRootCheck: true, rootCheck: { ok: true, problems: [] } }));
    expect(reqOk.status).toBe("PASS");
  });
});

describe("preconditions and honest report shape", () => {
  it("honest report has exact tx list, line results and no problems", async () => {
    const w = await world();
    const r = await reconcile({ ...w.input, rootCheck: { ok: true, problems: [] } });
    expect(r.status).toBe("PASS");
    expect(r.reasons).toEqual([]);
    expect(r.warnings).toEqual([]);
    expect(r.nonPayroll).toEqual([]);
    expect(r.txs).toEqual([
      { txHash: w.D.txHash, url: `https://bscscan.com/tx/${w.D.txHash}`, role: "deposit", problems: [] },
      { txHash: w.S1.txHash, url: `https://bscscan.com/tx/${w.S1.txHash}`, role: "spend", problems: [] },
      { txHash: w.S2.txHash, url: `https://bscscan.com/tx/${w.S2.txHash}`, role: "spend", problems: [] },
    ]);
    expect(r.lines).toEqual([
      { seq: 1, lineId: "L1", verdict: "PASS", reasons: [], txHash: w.S1.txHash, event: { kind: "transfer", logIndex: 5 } },
      { seq: 2, lineId: "L2", verdict: "PASS", reasons: [], txHash: w.S1.txHash, event: { kind: "commitment", commitment: "0x" + w.privCommit.toString(16) } },
    ]);
    expect(r.conservation.map((c) => c.token)).toEqual([USDT.toLowerCase()]);
  });
  it("signature and root pre-checks give their own reasons", async () => {
    const a = await run((w) => ({ ...w.input, preconditions: { signatureOk: false, rootOk: true } }));
    expect(a.status).toBe("FAIL");
    expect(a.reasons).toEqual(["audit signature is not valid for the payer identity"]);
    const b = await run((w) => ({ ...w.input, preconditions: { signatureOk: true, rootOk: false } }));
    expect(b.reasons).toEqual(["manifest root does not match the signed root"]);
    const c = await run((w) => ({ ...w.input, preconditions: { signatureOk: true, rootOk: true } }));
    expect(c.status).toBe("PASS");
  });
  it("lines and transactions are processed in seq / chronological order whatever the input order", async () => {
    const w = await world();
    const fwd = await reconcile(w.input);
    const rev = await reconcile({ ...w.input, lines: [...w.input.lines].reverse(), txs: [...w.input.txs].reverse(), notes: [...w.input.notes].reverse() });
    expect(rev.lines.map((l) => l.seq)).toEqual([1, 2]);
    expect(rev.txs.map((t) => t.txHash)).toEqual(fwd.txs.map((t) => t.txHash));
    expect(rev.reportHash).toBe(fwd.reportHash);
  });
  it("two private lines that both fit are paired with the earlier / later transaction by time, ties broken by hash", async () => {
    const C = await privateAddressFor("twice");
    const mk = async (ts: bigint) => recomputeOutputCommitment({ amount: 100n, token: USDT, recipientPrivateAddress: C, timeStamp: ts });
    const c1 = await mk(T);
    const c2 = await mk(T + 1n);
    const D = baseTx({ blockNumber: 1, depositsIn: [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }], circom: circomStub(T, [], RELAY, 1000n) });
    const N0 = await ownNote(key, 1000n, USDT, T, { createdTx: D.txHash });
    const N1 = await ownNote(key, 800n, USDT, T + 2n, { createdTx: "" });
    const N2 = await ownNote(key, 600n, USDT, T + 3n, { createdTx: "" });
    const E1 = baseTx({ blockNumber: 5, circom: circomStub(T, [{ commitment: c1, emitted: true }, { commitment: N1.commitment, emitted: true }]) });
    const E2 = baseTx({ blockNumber: 6, circom: circomStub(T + 1n, [{ commitment: c2, emitted: true }, { commitment: N2.commitment, emitted: true }]) });
    N0.spentTx = E1.txHash;
    N1.createdTx = E1.txHash;
    N1.spentTx = E2.txHash;
    N2.createdTx = E2.txHash;
    const lines = [mkLine({ seq: 1, method: "private", address: C, amount: 100n }), mkLine({ seq: 2, lineId: "L2", method: "private", address: C, amount: 100n })];
    const base: ReconcileInput = {
      lines,
      notes: [N0, N1, N2],
      txs: [D, E1, E2],
      completeness: { complete: true, problems: [] },
      payerAddress: PAYER,
      relayList: [RELAY],
      preconditions: { signatureOk: true, rootOk: true },
    };
    const r = await reconcile({ ...base, txs: [E2, D, E1] });
    expect(r.lines.map((l) => [l.verdict, l.txHash])).toEqual([["PASS", E1.txHash], ["PASS", E2.txHash]]);
    // same block: order by hash
    const [hi, lo] = E1.txHash < E2.txHash ? [E2, E1] : [E1, E2];
    E1.blockNumber = 7;
    E2.blockNumber = 7;
    const r2 = await reconcile({ ...base, txs: [hi, D, lo] });
    expect(r2.txs.filter((t) => t.role === "spend").map((t) => t.txHash)).toEqual([lo.txHash, hi.txHash]);
    // no block numbers at all
    E1.blockNumber = undefined;
    E2.blockNumber = undefined;
    D.blockNumber = undefined;
    const r3 = await reconcile({ ...base, txs: [hi, D, lo] });
    expect(r3.txs.filter((t) => t.role === "spend").map((t) => t.txHash)).toEqual([lo.txHash, hi.txHash]);
  });
});

describe("transaction validity", () => {
  it("each fatal problem is named and attached to the tx entry", async () => {
    const r = await run((w) => {
      w.S1.success = false;
      w.S1.toHinkal = false;
    });
    const s1 = r.txs[1]!;
    expect(s1.problems).toEqual(["receipt is not a success", "not addressed to the Hinkal contract"]);
    expect(r.reasons).toContain(`${s1.txHash}: receipt is not a success; not addressed to the Hinkal contract`);
    expect(r.lines[0]!.reasons).toEqual(["TX_INVALID: receipt is not a success; not addressed to the Hinkal contract"]);
    expect(r.lines[1]!.reasons).toEqual(["TX_INVALID: receipt is not a success; not addressed to the Hinkal contract"]);
    // a line that matched an invalid tx still left the account there: conservation stays exact
    expect(r.conservation[0]!.difference).toBe(0n);
    expect(r.reasons.some((x) => x.startsWith("conservation"))).toBe(false);
  });
  it("parser problems of a supported shape are fatal; of an unsupported shape only a warning", async () => {
    const r = await run((w) => void (w.S1.problems = ["bad calldata"]));
    expect(r.txs[1]!.problems).toEqual(["bad calldata"]);
    expect(r.status).toBe("FAIL");
    const u = await run((w) => {
      w.S1.kind = "unsupported";
      w.S1.circom = undefined;
      w.S1.problems = ["weird shape", "second"];
      w.S1.relayerFees = [];
      w.S1.payouts = [tr(A1, 3000, 5)];
      w.N1.amount = 5000n;
      w.S2.payouts = [tr(PAYER, 4950, 3)];
    });
    expect(u.warnings).toContain(`${u.txs[1]!.txHash}: transaction shape not supported (weird shape; second)`);
    expect(u.txs[1]!.problems).toEqual([]);
    expect(u.reasons.join()).not.toMatch(/weird shape/);
  });
  it("relay list: zero relay needs no listing; a listed relay among several is accepted; an unlisted one fails", async () => {
    const zero = await run((w) => {
      w.S1.circom = { ...w.S1.circom!, relay: ZERO };
      w.S2.circom = { ...w.S2.circom!, relay: ZERO };
      w.D.circom = { ...w.D.circom!, relay: ZERO };
      return { ...w.input, relayList: [STRANGER] };
    });
    expect(zero.reasons.join()).not.toMatch(/relay list/);
    const several = await run((w) => ({ ...w.input, relayList: [STRANGER, RELAY.toLowerCase()] }));
    expect(several.status).toBe("PASS");
    const none = await run((w) => ({ ...w.input, relayList: [STRANGER, A2] }));
    expect(none.txs[1]!.problems).toEqual([`relayer ${RELAY} is not on the on-chain relay list`]);
    // a tx without circom data is not subject to the relay list
    const noCircom = await run((w) => {
      w.S2.circom = undefined;
      w.S2.kind = "unsupported";
      return { ...w.input, relayList: [RELAY] };
    });
    expect(noCircom.reasons.join()).not.toMatch(/relay list/);
  });
  it("warning for a relayed payout without a fee transfer, and only then", async () => {
    const warnOf = async (mut: (w: W) => void) => (await run(mut)).warnings.filter((x) => x.includes("carries no fee transfer"));
    let s1: ParsedHinkalTx | undefined;
    expect(await warnOf((w) => ((s1 = w.S1), void (w.S1.relayerFees = [])))).toEqual([`${s1!.txHash}: relayed transaction carries no fee transfer`]);
    expect(await warnOf(() => {})).toEqual([]); // fee present
    expect(await warnOf((w) => void ((w.S1.relayerFees = []), (w.S1.circom = { ...w.S1.circom!, relay: ZERO })))).toEqual([]); // not relayed
    expect(await warnOf((w) => void ((w.S1.relayerFees = []), (w.S1.payouts = [])))).toEqual([]); // nothing paid out publicly
    // a deposit by a relayer without fee is normal
    const d = await run((w) => void (w.D.circom = { ...w.D.circom!, relay: RELAY }));
    expect(d.warnings.filter((x) => x.includes("carries no fee"))).toEqual([]);
    expect(await warnOf((w) => void ((w.S2.relayerFees = []), (w.S1.relayerFees = [])))).toHaveLength(2);
  });
});

describe("inflows, deposits, opening balance", () => {
  it("deposit recognised by transfers or by positive amountChanges; non-deposit inflow fails with its reason", async () => {
    const viaCircomOnly = await run((w) => {
      w.D.from = PAYER;
      w.D.depositsIn = [];
      w.D.circom = { ...w.D.circom!, amountChanges: [0n, 10_000n] };
    });
    expect(viaCircomOnly.txs[0]!.role).toBe("deposit");
    expect(viaCircomOnly.status).toBe("PASS");
    const notDeposit = await run((w) => {
      w.D.depositsIn = [];
      w.D.circom = { ...w.D.circom!, amountChanges: [0n, -5n] };
    });
    expect(notDeposit.txs[0]!.role).toBe("inflow");
    expect(notDeposit.reasons).toContain(`${notDeposit.txs[0]!.txHash}: value entered the account outside a deposit (non-payroll inflow)`);
    expect(notDeposit.nonPayroll).toEqual([{ txHash: notDeposit.txs[0]!.txHash, token: USDT.toLowerCase(), amount: 10_000n, kind: "non_deposit_inflow" }]);
    const noCircom = await run((w) => {
      w.D.depositsIn = [];
      w.D.circom = undefined;
      w.D.kind = "unsupported";
    });
    expect(noCircom.txs[0]!.role).toBe("inflow");
    expect(noCircom.nonPayroll[0]!.kind).toBe("non_deposit_inflow");
  });
  it("deposit funded by others: each stranger deposit counts, no payer address means no check", async () => {
    const two = await run((w) => {
      w.D.depositsIn = [w.D.depositsIn[0]!, { ...w.D.depositsIn[0]!, from: STRANGER, amount: 0n, logIndex: 2 }];
    });
    expect(two.reasons).toContain(`${two.txs[0]!.txHash}: deposit was funded by an address other than the payer wallet`);
    expect(two.nonPayroll.map((n) => n.kind)).toEqual(["foreign_deposit"]);
    const none = await run((w) => {
      w.D.depositsIn = [{ ...w.D.depositsIn[0]!, from: STRANGER }];
      return { ...w.input, payerAddress: undefined };
    });
    expect(none.reasons.join()).not.toMatch(/funded by/);
    const foreign = await run((w) => void (w.D.depositsIn = [{ ...w.D.depositsIn[0]!, from: STRANGER }]));
    expect(foreign.reasons).toEqual([expect.stringMatching(/deposit was funded by an address other than the payer wallet$/)]);
  });
  it("note value above the deposited amount fails, per token; circom-only deposits are not compared", async () => {
    const over = await run((w) => void (w.D.depositsIn = [{ ...w.D.depositsIn[0]!, amount: 9_000n }]));
    expect(over.reasons).toContain(`${over.txs[0]!.txHash}: note value 10000 exceeds the deposited 9000`);
    const otherTokenOnly = await run((w) => void (w.D.depositsIn = [{ ...w.D.depositsIn[0]!, token: getAddress(USDC), amount: 50_000n }]));
    expect(otherTokenOnly.reasons.join()).toMatch(/exceeds the deposited 0/);
    const exact = await run();
    expect(exact.reasons.join()).not.toMatch(/exceeds the deposited/);
  });
  it("notes created before periodStartBlock are opening balance; at or after it, inflow", async () => {
    const before = await run((w) => ({ ...w.input, periodStartBlock: 11 }));
    expect(before.conservation[0]).toMatchObject({ opening: 10_000n, inflows: 0n, difference: 0n });
    const at = await run((w) => ({ ...w.input, periodStartBlock: 10 }));
    expect(at.conservation[0]).toMatchObject({ opening: 0n, inflows: 10_000n, difference: 0n });
    const none = await run();
    expect(none.conservation[0]).toMatchObject({ opening: 0n, inflows: 10_000n });
    const noBlock = await run((w) => {
      w.D.blockNumber = undefined;
      return { ...w.input, periodStartBlock: 1 };
    });
    expect(noBlock.conservation[0]).toMatchObject({ opening: 10_000n, inflows: 0n });
  });
  it("a deposit in a token that is not allowed fails with the token named", async () => {
    const r = await run((w) => ({ ...w.input, allowedTokens: [USDC] }));
    expect(r.reasons).toContain(`${r.txs[0]!.txHash}: token ${USDT.toLowerCase()} is not allowed for this period`);
  });
});

describe("spend transactions: balance of inputs and outputs", () => {
  it("outputs larger than inputs are reported with the exact excess", async () => {
    const r = await run((w) => void (w.S1.payouts = [tr(A1, 6000, 5)]));
    expect(r.reasons).toContain(`${r.txs[1]!.txHash}: outputs exceed inputs for ${USDT.toLowerCase()} by 1000 (inconsistent data)`);
  });
  it("a payout in a token the tx has no input of fails", async () => {
    const r = await run((w) => {
      w.S1.payouts = [tr(A1, 3000, 5), tr(A2, 70, 7, USDC)];
    });
    expect(r.reasons).toContain(`${r.txs[1]!.txHash}: 70 of ${USDC.toLowerCase()} left Hinkal without a matching note input`);
    const zero = await run((w) => void (w.S1.payouts = [tr(A1, 3000, 5), tr(A2, 0, 7, USDC)]));
    expect(zero.reasons.join()).not.toMatch(/without a matching note input/);
  });
  it("deposit money inside a spending transaction counts as an input", async () => {
    const r = await run((w) => {
      w.S2.depositsIn = [{ token: getAddress(USDT), from: PAYER, to: HINKAL_BSC, amount: 1000n, logIndex: 1 }];
      w.S2.payouts = [tr(PAYER, 5900, 3)];
    });
    // (the deposit inside a spend transaction is not booked as an inflow, so the books are reported off by that amount)
    expect(r.reasons.join()).not.toMatch(/outputs exceed inputs/);
  });
  it("unsupported shapes: relayer fee transfers are not separated from payouts", async () => {
    const r = await run((w) => {
      w.S2.kind = "unsupported";
      w.S2.circom = undefined;
      w.S2.payouts = [tr(PAYER, 4900, 3)];
      w.S2.relayerFees = [tr(RELAY, 50, 4)];
    });
    expect(r.reasons.join()).not.toMatch(/outputs exceed inputs/);
  });
  it("only emitted outputs that are not the account's own can match a private line", async () => {
    const notEmitted = await run((w) => void (w.S1.circom = circomStub(T, [{ commitment: w.privCommit, emitted: false }, { commitment: w.N1.commitment, emitted: true }])));
    expect(notEmitted.lines[1]!.verdict).toBe("FAIL");
    const own = await run((w) => {
      w.N1.commitment = w.privCommit;
      w.S1.circom = circomStub(T, [{ commitment: w.privCommit, emitted: true }]);
    });
    expect(own.lines[1]!.verdict).toBe("FAIL");
  });
});

describe("line matching", () => {
  it("token must be allowed, and public payouts must be in the line's token", async () => {
    const notAllowed = await run((w) => ({ ...w.input, allowedTokens: [USDC] }));
    expect(notAllowed.lines[0]).toMatchObject({ verdict: "FAIL", reasons: [`token ${USDT} is not allowed`] });
    const wrongToken = await run((w) => {
      w.S1.payouts = [tr(A1, 3000, 5, USDC)];
      return { ...w.input, allowedTokens: [USDT, USDC] };
    });
    expect(wrongToken.lines[0]!.verdict).toBe("FAIL");
    expect(wrongToken.lines[0]!.reasons[0]).toMatch(/^NOT_PAID/);
    expect(wrongToken.lines[0]!.txHash).toBeUndefined();
  });
  it("public mismatches: amount vs address vs not paid, with exact reasons", async () => {
    const amt = await run((w) => {
      w.S1.payouts = [tr(A1, 2999, 5)];
      w.N1.amount += 1n;
    });
    expect(amt.lines[0]!.reasons).toEqual([`AMOUNT_MISMATCH: 2999 was sent to ${A1}, manifest says 3000`]);
    const gone = await run((w) => void (w.S1.payouts = []));
    expect(gone.lines[0]!.reasons).toEqual(["NOT_PAID: no transfer from Hinkal to this address with this amount"]);
  });
  it("a line whose payout sits in an invalid tx fails with TX_INVALID and counts as left the account", async () => {
    const r = await run((w) => {
      w.S1.problems = ["first", "second"];
    });
    expect(r.lines[0]).toMatchObject({ verdict: "FAIL", reasons: ["TX_INVALID: first; second"], txHash: r.txs[1]!.txHash });
    expect(r.lines[1]).toMatchObject({ verdict: "FAIL", reasons: ["TX_INVALID: first; second"], txHash: r.txs[1]!.txHash });
    expect(r.reasons).toContain(`line 1 (L1): TX_INVALID: first; second`);
    expect(r.conservation[0]!.difference).toBe(0n);
    expect(r.conservation[0]!.linePaid).toBe(5000n);
  });
  it("a failed line without a transaction does not count as paid", async () => {
    const r = await run((w) => void (w.S1.payouts = []));
    expect(r.conservation[0]!.linePaid).toBe(2000n);
    expect(r.reasons).toContain("line 1 (L1): NOT_PAID: no transfer from Hinkal to this address with this amount");
  });
  it("private line with an unusable recipient address fails and the next line is still judged", async () => {
    const r = await run((w) => {
      w.input.lines = [{ ...w.input.lines[1]!, seq: 1, lineId: "bad", address: "nonsense" }, { ...w.input.lines[0]!, seq: 2, lineId: "ok" }];
    });
    expect(r.lines.map((l) => [l.seq, l.verdict])).toEqual([[1, "FAIL"], [2, "PASS"]]);
    expect(r.lines[0]!.reasons[0]).toMatch(/^recipient address unusable: /);
    expect(r.lines).toHaveLength(2);
  });
  it("a private payment is attributed to the transaction that holds the output", async () => {
    const r = await run((w) => {
      const early = baseTx({ blockNumber: 10, circom: circomStub(T, [{ commitment: 777n, emitted: true }]) });
      w.input.txs.push(early);
    });
    expect(r.lines[1]!.txHash).toBe(r.txs.find((t) => t.role === "spend")!.txHash);
  });
  it("a private line with no residual in its transaction fails the books but not as an unexplained output", async () => {
    const r = await run((w) => {
      w.N1.amount = 6_950n;
      w.S2.payouts = [tr(PAYER, 6900, 3)];
    });
    expect(r.nonPayroll.filter((n) => n.kind === "unexplained_private_output")).toEqual([]);
    expect(r.reasons.some((x) => x.startsWith("conservation for"))).toBe(true);
    expect(r.reasons.filter((x) => x.includes("left the account in private output")).length).toBe(0);
  });
  it("amount-only evidence from an unsupported transaction: UNVERIFIED with its reason; a different amount is a plain failure", async () => {
    const mut = (w: W, amount: bigint) => {
      w.S1.kind = "unsupported";
      w.S1.circom = undefined;
      w.S1.relayerFees = [];
      w.S1.payouts = [tr(A1, 3000, 5)];
      w.N1.amount = 7000n - amount;
      w.S2.payouts = [tr(PAYER, 7000n - amount, 3)];
      w.S2.relayerFees = [];
      w.input.lines[1] = { ...w.input.lines[1]!, amount };
    };
    const ok = await run((w) => mut(w, 2000n));
    expect(ok.lines[1]).toMatchObject({ verdict: "UNVERIFIED_RECIPIENT", reasons: ["amount matches an outflow of an unsupported transaction shape; recipient not verified"], txHash: ok.txs[1]!.txHash });
    expect(ok.conservation[0]!.lineUnverified).toBe(2000n);
    const other = await run((w) => {
      mut(w, 2000n);
      w.input.lines[1] = { ...w.input.lines[1]!, amount: 1234n };
    });
    expect(other.lines[1]!.verdict).toBe("FAIL");
    expect(other.lines[1]!.reasons[0]).toBe("NOT_PAID: no output of any account transaction hashes to this recipient and amount");
    const twice = await run((w) => {
      mut(w, 2000n);
      w.input.lines.push({ ...w.input.lines[1]!, seq: 3, lineId: "L3" });
    });
    expect(twice.lines.map((l) => l.verdict)).toEqual(["PASS", "UNVERIFIED_RECIPIENT", "FAIL"]);
  });
  it("RECIPIENT_MISMATCH needs an output of that size and token, otherwise NOT_PAID", async () => {
    const other = await privateAddressFor("elsewhere-exact");
    const sized = await run((w) => void (w.input.lines[1] = { ...w.input.lines[1]!, address: other }));
    expect(sized.lines[1]!.reasons).toEqual(["RECIPIENT_MISMATCH: an output of this size and token exists, but it is not addressed to the listed private address"]);
    const wrongAmount = await run((w) => void (w.input.lines[1] = { ...w.input.lines[1]!, address: other, amount: 999n }));
    expect(wrongAmount.lines[1]!.reasons).toEqual(["NOT_PAID: no output of any account transaction hashes to this recipient and amount"]);
    const otherToken = await run((w) => {
      w.input.lines[1] = { ...w.input.lines[1]!, address: other, token: getAddress(USDC) };
      return { ...w.input, allowedTokens: [USDT, USDC] };
    });
    expect(otherToken.lines[1]!.reasons[0]).toMatch(/^NOT_PAID/);
  });
});

describe("non-payroll items and conservation", () => {
  it("public payout to a stranger: exact reason; refund to payer is not non-payroll", async () => {
    const r = await run((w) => void (w.S2.payouts = [tr(PAYER, 4800, 3), tr(STRANGER, 100, 7)]));
    expect(r.reasons).toEqual([`${r.txs[2]!.txHash}: 100 of ${USDT.toLowerCase()} was sent to ${STRANGER}, which is not on the manifest`]);
    expect(r.nonPayroll).toEqual([{ txHash: r.txs[2]!.txHash, token: USDT.toLowerCase(), amount: 100n, kind: "public_payout", to: STRANGER }]);
    expect(r.conservation[0]).toMatchObject({ nonPayroll: 100n, refunds: 4800n, difference: 0n });
    const noPayer = await run((w) => ({ ...w.input, payerAddress: undefined }));
    expect(noPayer.nonPayroll.map((n) => n.kind)).toEqual(["public_payout"]);
  });
  it("unexplained private output is reported with exact reason and counted in conservation", async () => {
    const r = await run((w) => {
      w.S2.circom = circomStub(T + 5n, [{ commitment: 123456789n, emitted: true }]);
      w.S2.payouts = [tr(PAYER, 4000, 3)];
    });
    const s2 = r.txs[2]!.txHash;
    expect(r.nonPayroll).toEqual([{ txHash: s2, token: USDT.toLowerCase(), amount: 900n, kind: "unexplained_private_output" }]);
    expect(r.reasons).toEqual([`${s2.toLowerCase()}: 900 of ${USDT.toLowerCase()} left the account in private output(s) that match no manifest line`]);
    expect(r.conservation[0]).toMatchObject({ nonPayroll: 900n, difference: 0n });
  });
  it("conservation by token: two tokens, sorted, each with its own sums", async () => {
    const w = await world();
    const lineUsdc = mkLine({ seq: 3, lineId: "U", address: A2, amount: 40n, token: getAddress(USDC) });
    const noteC = await ownNote(key, 100n, USDC, T, { createdTx: w.D.txHash });
    const Dc = baseTx({ blockNumber: 9, depositsIn: [{ token: getAddress(USDC), from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 2 }], circom: circomStub(T, [], RELAY, 100n) });
    noteC.createdTx = Dc.txHash;
    const S3 = baseTx({ blockNumber: 13, circom: circomStub(T + 9n, []), payouts: [tr(A2, 40, 1, USDC), tr(PAYER, 60, 2, USDC)] });
    noteC.spentTx = S3.txHash;
    const r = await reconcile({
      ...w.input,
      lines: [...w.input.lines, lineUsdc],
      notes: [...w.input.notes, noteC],
      txs: [...w.input.txs, Dc, S3],
    });
    expect(r.reasons).toEqual([]);
    expect(r.conservation.map((c) => c.token)).toEqual([USDC.toLowerCase(), USDT.toLowerCase()].sort());
    const usdc = r.conservation.find((c) => c.token === USDC.toLowerCase())!;
    const usdt = r.conservation.find((c) => c.token === USDT.toLowerCase())!;
    expect(usdc).toMatchObject({ inflows: 100n, linePaid: 40n, refunds: 60n, fees: 0n, closing: 0n, difference: 0n });
    expect(usdt).toMatchObject({ inflows: 10_000n, linePaid: 5000n, fees: 100n, refunds: 4900n, closing: 0n, difference: 0n });
    expect(usdc.lineUnverified).toBe(0n);
  });
  it("closing balance is the unspent notes of that token only", async () => {
    const r = await run((w) => {
      w.N1.spentTx = undefined;
      w.input.txs = [w.D, w.S1];
    });
    expect(r.conservation[0]).toMatchObject({ closing: 4950n, refunds: 0n, difference: 0n });
  });
  it("the token list also contains tokens that appear only as notes", async () => {
    const w = await world();
    const extra = await ownNote(key, 5n, USDC, T, { createdTx: w.D.txHash });
    const r = await reconcile({ ...w.input, notes: [...w.input.notes, extra] });
    expect(r.conservation.map((c) => c.token)).toContain(USDC.toLowerCase());
  });
  it("a broken book is reported as conservation failure with the difference", async () => {
    const r = await run((w) => void (w.N1.amount = 4_000n));
    expect(r.reasons.some((x) => /^conservation for .* is off by -?\d+$/.test(x))).toBe(true);
  });
  it("every failed line adds its own reason, in seq order, with its id", async () => {
    const r = await run((w) => {
      w.S1.payouts = [];
      w.input.lines[1] = { ...w.input.lines[1]!, amount: 1n };
    });
    const lineReasons = r.reasons.filter((x) => x.startsWith("line "));
    expect(lineReasons[0]).toBe("line 1 (L1): NOT_PAID: no transfer from Hinkal to this address with this amount");
    expect(lineReasons[1]).toMatch(/^line 2 \(L2\): /);
  });
});
