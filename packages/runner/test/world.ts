// TEST ONLY: an in-memory stand-in for Hinkal + the chain. No network, no keys.
import { getAddress } from "ethers";
import type { ManifestLine } from "@veilroll/audit/src/manifest.js";
import { LockError, type JournalLike } from "../src/journal.js";
import type { AccountView, ChainReader, JournalRecord, LiveAdapter, NoteRef, RunnerConfig } from "../src/types.js";

export const USDT = "0x55d398326f99059fF775485246999027B3197955";
export const HINKAL = "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4";
export const PAYER = getAddress("0x" + "11".repeat(20));
export const A1 = getAddress("0x" + "a1".repeat(20));
export const A2 = getAddress("0x" + "a2".repeat(20));
const U = 10n ** 18n;

export const cfg = (over: Partial<RunnerConfig> = {}): RunnerConfig => ({
  chainId: 56,
  hinkal: HINKAL,
  token: USDT,
  period: "test-period",
  rpcUrls: ["https://rpc-a.test", "https://rpc-b.test"],
  limits: { perLineMax: 5n * U, totalMax: 20n * U },
  armed: true,
  depositAmount: 17n * U,
  feeEstimate: { flat: U / 20n, bps: 25 },
  refundFeeReserve: U / 5n,
  confirmations: 1,
  journalPath: "unused",
  manifestPath: "unused",
  startBlock: 0,
  ...over,
});

export const line = (seq: number, lineId: string, address: string, amount: bigint, method: "public" | "private" = "public"): ManifestLine => ({
  seq,
  lineId,
  payee: lineId,
  method,
  address,
  token: getAddress(USDT.toLowerCase()),
  amount,
  memo: "",
  salt: "0x" + "00".repeat(32),
});

export class MemJournal implements JournalLike {
  records: JournalRecord[] = [];
  private locked = false;
  /** called before each append; throw to simulate a crash at that point. */
  beforeAppend?: (r: JournalRecord) => void;
  acquireLock(): () => void {
    if (this.locked) throw new LockError("memory journal lock is already held");
    this.locked = true;
    return () => {
      this.locked = false;
    };
  }
  append(r: JournalRecord): void {
    this.beforeAppend?.(r);
    this.records.push(structuredClone(r));
  }
  read() {
    return { records: structuredClone(this.records), tornTail: false };
  }
  repairTail() {
    return false;
  }
}

export class Crash extends Error {}

/** One shielded account, one chain. Payments really "happen" here, so double payment is observable. */
export class World implements AccountView, ChainReader {
  notes: (NoteRef & { spentTx?: string })[] = [];
  paid: { to: string; amount: bigint; method: string; tx: string }[] = [];
  sendCalls = 0;
  private n = 0;
  private uid = 1n;
  /** fault hooks */
  failBeforeSend?: (call: number) => boolean; // throws before the chain sees the payment
  failAfterSend?: (call: number) => boolean; // payment happens, then the response is lost
  feeFlat = U / 20n;

  private tx(): string {
    this.n += 1;
    return "0x" + this.n.toString(16).padStart(64, "0");
  }
  private balance(): bigint {
    return this.notes.filter((x) => !x.spentTx).reduce((a, x) => a + x.amount, 0n);
  }
  private spendAndChange(amount: bigint, tx: string): void {
    const unspent = this.notes.filter((x) => !x.spentTx);
    const need = amount + this.feeFlat;
    if (this.balance() < need) throw new Error("insufficient shielded balance");
    let got = 0n;
    for (const x of unspent) {
      x.spentTx = tx;
      got += x.amount;
      if (got >= need) break;
    }
    const change = got - need;
    if (change > 0n) this.notes.push({ commitment: this.uid++, nullifier: 1000n + this.uid, amount: change });
  }
  adapter(): LiveAdapter {
    const send = async (method: string, to: string, amount: bigint, apply: (tx: string) => void): Promise<string> => {
      this.sendCalls += 1;
      const call = this.sendCalls;
      if (this.failBeforeSend?.(call)) throw new Crash("crash before send");
      const tx = this.tx();
      apply(tx);
      this.paid.push({ to, amount, method, tx });
      if (this.failAfterSend?.(call)) throw new Crash("response lost");
      return tx;
    };
    return {
      payerAddress: async () => PAYER,
      buildDepositTx: async () => ({ to: HINKAL, data: "0x" }),
      deposit: (amount) =>
        send("deposit", HINKAL, amount, () => {
          this.notes.push({ commitment: this.uid++, nullifier: 1000n + this.uid, amount });
        }),
      transfer: (amount, to) => send("private", to, amount, (tx) => this.spendAndChange(amount, tx)),
      withdraw: (amount, to) => send("public", to, amount, (tx) => this.spendAndChange(amount, tx)),
    };
  }
  async unspentNotes(): Promise<NoteRef[]> {
    return this.notes.filter((x) => !x.spentTx).map(({ commitment, nullifier, amount }) => ({ commitment, nullifier, amount }));
  }
  async spentBy(nullifier: bigint) {
    const n = this.notes.find((x) => x.nullifier === nullifier);
    return n?.spentTx ? { txHash: n.spentTx, block: 1 } : null;
  }
  async verifySpendTx(
    txHash: string,
    intent: { method: "private" | "public"; to: string; token: string; amount: bigint },
  ): Promise<"matched" | "unmatched" | "unknown"> {
    const hit = this.paid.find(
      (p) =>
        p.tx.toLowerCase() === txHash.toLowerCase() &&
        p.method === intent.method &&
        p.to.toLowerCase() === intent.to.toLowerCase() &&
        p.amount === intent.amount,
    );
    return hit ? "matched" : "unmatched";
  }
  async waitConfirmed() {
    return { block: 1, success: true };
  }
  count(to: string, amount?: bigint): number {
    return this.paid.filter((p) => p.to === to && (amount === undefined || p.amount === amount)).length;
  }
}
