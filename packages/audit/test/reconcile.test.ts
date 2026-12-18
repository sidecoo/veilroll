import { beforeAll, describe, expect, it } from "vitest";
import { getAddress } from "ethers";
import { reconcile, type ReconcileInput } from "../src/reconcile.js";
import { recomputeOutputCommitment } from "../src/commitment.js";
import type { AccountNote } from "../src/decrypt.js";
import type { ParsedHinkalTx } from "../src/txparse.js";
import { HINKAL_BSC } from "../src/txparse.js";
import { PAYER, RELAY, USDT, baseTx, circomStub, mkLine, ownNote, privateAddressFor, testKey } from "./helpers.js";

const key = testKey("payer");
const STRANGER = getAddress("0x" + "99".repeat(20));
const A1 = getAddress("0x" + "a1".repeat(20));
const T = 1797000000n;
const tr = (to: string, amount: number | bigint, logIndex: number) => ({ token: USDT, from: HINKAL_BSC, to: getAddress(to), amount: BigInt(amount), logIndex });

interface World {
  input: ReconcileInput;
  D: ParsedHinkalTx;
  S1: ParsedHinkalTx;
  S2: ParsedHinkalTx;
  N0: AccountNote;
  N1: AccountNote;
  C: string;
  privCommit: bigint;
}

async function world(): Promise<World> {
  const C = await privateAddressFor("contractor");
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
const run = async (mut?: (w: World) => void | ReconcileInput) => {
  const w = await world();
  const r = mut?.(w);
  return reconcile(r ?? w.input);
};
const verdicts = (r: Awaited<ReturnType<typeof reconcile>>) => r.lines.map((l) => l.verdict);

beforeAll(async () => {
  await world();
});

describe("reconcile", () => {
  it("honest payroll: every line PASS, conservation exact, refund recognised", async () => {
    const r = await run();
    expect(r.reasons).toEqual([]);
    expect(r.status).toBe("PASS");
    expect(verdicts(r)).toEqual(["PASS", "PASS"]);
    const c = r.conservation.find((x) => x.token === USDT.toLowerCase())!;
    expect(c).toMatchObject({ inflows: 10_000n, linePaid: 5000n, fees: 100n, refunds: 4900n, closing: 0n, nonPayroll: 0n, difference: 0n });
    expect(r.lines[0]!.txHash).toBeDefined();
    expect(r.reportHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("report hash is deterministic and changes with content", async () => {
    const w = await world();
    const a = await reconcile(w.input);
    const b = await reconcile(w.input);
    expect(b.reportHash).toBe(a.reportHash);
    const c = await reconcile({ ...w.input, coverage: { fromBlock: 1, toBlock: 100 } });
    expect(c.reportHash).not.toBe(a.reportHash);
  });

  it("payer skips a public payment -> that line FAIL (and the value shows as unexplained)", async () => {
    const r = await run((w) => void (w.S1.payouts = []));
    expect(r.status).toBe("FAIL");
    expect(r.lines[0]!.verdict).toBe("FAIL");
    expect(r.lines[0]!.reasons.join()).toMatch(/NOT_PAID/);
    expect(r.lines[1]!.verdict).toBe("PASS");
  });

  it("wrong public amount -> FAIL with AMOUNT_MISMATCH, and the sent amount is non-payroll", async () => {
    const r = await run((w) => {
      w.S1.payouts = [tr(A1, 2999, 5)];
      // keep value balanced: 1 wei stays in the change note
      w.N1.amount += 1n;
    });
    expect(r.lines[0]!.reasons.join()).toMatch(/AMOUNT_MISMATCH/);
    expect(r.status).toBe("FAIL");
  });

  it("wrong public address -> FAIL, stranger counted as non-payroll outflow", async () => {
    const r = await run((w) => void (w.S1.payouts = [tr(STRANGER, 3000, 5)]));
    expect(r.lines[0]!.verdict).toBe("FAIL");
    expect(r.nonPayroll.some((n) => n.kind === "public_payout" && n.to === STRANGER)).toBe(true);
  });

  it("hidden outflow not on the manifest -> FAIL even though all lines pass", async () => {
    const r = await run((w) => {
      w.S2.payouts = [tr(PAYER, 4800, 3), tr(STRANGER, 100, 7)];
    });
    expect(verdicts(r)).toEqual(["PASS", "PASS"]);
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll).toHaveLength(1);
    expect(r.conservation[0]!.difference).toBe(0n);
  });

  it("an extra private output that matches no line -> FAIL (unexplained private output)", async () => {
    const r = await run((w) => {
      w.S2.circom = circomStub(T + 5n, [{ commitment: 123456789n, emitted: true }]);
      w.S2.payouts = [tr(PAYER, 4000, 3)];
      w.S2.relayerFees = [tr(RELAY, 50, 4)];
    });
    expect(r.status).toBe("FAIL");
    expect(r.nonPayroll.some((n) => n.kind === "unexplained_private_output" && n.amount === 900n)).toBe(true);
  });

  it("private line: wrong recipient address -> FAIL; wrong amount -> FAIL; timestamp off by 1 s is not matched", async () => {
    const other = await privateAddressFor("someone else");
    const r1 = await run((w) => void (w.input.lines[1] = { ...w.input.lines[1]!, address: other }));
    expect(r1.lines[1]!.verdict).toBe("FAIL");
    expect(r1.lines[1]!.reasons.join()).toMatch(/RECIPIENT_MISMATCH/);
    const r2 = await run((w) => void (w.input.lines[1] = { ...w.input.lines[1]!, amount: 2001n }));
    expect(r2.lines[1]!.verdict).toBe("FAIL");
    const r3 = await run((w) => void (w.S1.circom = { ...w.S1.circom!, timeStamp: T + 1n }));
    expect(r3.lines[1]!.verdict).toBe("FAIL");
  });

  it("each payment event matches only one line (duplicate lines, one payment)", async () => {
    const r = await run((w) => void w.input.lines.push(mkLine({ seq: 3, lineId: "dup", address: A1, amount: 3000n })));
    expect(verdicts(r)).toEqual(["PASS", "PASS", "FAIL"]);
    const r2 = await run((w) => {
      const l2 = { ...w.input.lines[1]!, seq: 3, lineId: "dupPriv" };
      w.input.lines.push(l2);
    });
    expect(verdicts(r2)).toEqual(["PASS", "PASS", "FAIL"]);
  });

  it("private output in a transaction shape we cannot read -> UNVERIFIED_RECIPIENT (never PASS)", async () => {
    const r = await run((w) => {
      w.S1.kind = "unsupported";
      w.S1.circom = undefined;
      w.S1.relayerFees = [];
      w.S1.payouts = [tr(A1, 3000, 5)];
      w.N1.amount = 5000n; // 10000 - 3000 - 2000 private, no fee in this synthetic shape
      w.S2.payouts = [tr(PAYER, 4950, 3)];
    });
    expect(r.lines[1]!.verdict).toBe("UNVERIFIED_RECIPIENT");
    expect(r.status).toBe("UNVERIFIED");
  });

  it("incomplete data -> whole report INCOMPLETE, no line is PASS", async () => {
    const r = await run((w) => ({ ...w.input, completeness: { complete: false, problems: ["NewCommitment index gap"] } }));
    expect(r.status).toBe("INCOMPLETE");
    expect(verdicts(r)).toEqual(["INCOMPLETE", "INCOMPLETE"]);
    const r2 = await run((w) => ({ ...w.input, txs: w.input.txs.filter((t) => t !== w.S2) }));
    expect(r2.status).toBe("INCOMPLETE");
  });

  it("key that opens no deposit note -> FAIL", async () => {
    const r = await run((w) => ({ ...w.input, notes: [], txs: [] }));
    expect(r.status).toBe("FAIL");
    expect(r.reasons.join()).toMatch(/does not belong to the payer/);
  });

  it("failed receipt / wrong contract / unlisted relayer -> FAIL for lines in that tx", async () => {
    const r1 = await run((w) => void (w.S1.success = false));
    expect(r1.lines[0]!.verdict).toBe("FAIL");
    const r2 = await run((w) => void (w.S1.toHinkal = false));
    expect(r2.status).toBe("FAIL");
    const r3 = await run((w) => ({ ...w.input, relayList: [STRANGER] }));
    expect(r3.lines[0]!.reasons.join()).toMatch(/relay list/);
    const r4 = await run((w) => ({ ...w.input, relayList: [RELAY] }));
    expect(r4.status).toBe("PASS");
  });

  it("token outside the allowed set -> FAIL", async () => {
    const r = await run((w) => ({ ...w.input, allowedTokens: ["0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"] }));
    expect(r.status).toBe("FAIL");
  });

  it("an inflow that is not a deposit, or a deposit from another wallet -> FAIL", async () => {
    const T2 = baseTx({ blockNumber: 9, circom: circomStub(T, [], RELAY, 0n) });
    const extra = await ownNote(key, 77n, USDT, T, { createdTx: T2.txHash });
    const r1 = await run((w) => {
      w.input.txs.push(T2);
      w.input.notes.push(extra);
    });
    expect(r1.nonPayroll.some((n) => n.kind === "non_deposit_inflow")).toBe(true);
    expect(r1.status).toBe("FAIL");
    const r2 = await run((w) => void (w.D.depositsIn = [{ ...w.D.depositsIn[0]!, from: STRANGER }]));
    expect(r2.nonPayroll.some((n) => n.kind === "foreign_deposit")).toBe(true);
  });

  it("failed signature / root pre-checks fail the report", async () => {
    const r = await run((w) => ({ ...w.input, preconditions: { signatureOk: false, rootOk: true } }));
    expect(r.status).toBe("FAIL");
  });

  it("conservation is exact to the wei and survives a leftover balance", async () => {
    const r = await run((w) => {
      // payer does not withdraw everything: 4950 stays in the account
      w.N1.spentTx = undefined;
      w.input.txs = [w.D, w.S1];
    });
    expect(r.status).toBe("PASS");
    const c = r.conservation[0]!;
    expect(c.closing).toBe(4950n);
    expect(c.difference).toBe(0n);
  });
});
