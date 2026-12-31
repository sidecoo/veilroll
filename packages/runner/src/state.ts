import type { AccountView, JournalRecord, StepId, StepState } from "./types.js";

const same = (a: StepId, b: StepId): boolean => a.kind === b.kind && a.id === b.id;
export const stepKey = (s: StepId): string => `${s.kind}:${s.id}`;

/**
 * Decides, from the journal plus the chain, whether a step was paid, not paid, or cannot be told.
 * An intent without a recorded result is never re-sent on its own, AND is only recovered as "paid"
 * when chain evidence proves the spending tx actually paid this step's target recipient and amount (VR-05).
 */
export async function classifyStep(
  records: JournalRecord[],
  step: StepId,
  view: AccountView,
  token: string,
): Promise<StepState> {
  let lastIntent = -1;
  records.forEach((r, i) => {
    if (r.t === "intent" && same(r.step, step)) lastIntent = i;
  });
  if (lastIntent < 0) {
    // A human "paid" without any intent is still honoured (manual bookkeeping).
    const h = records.filter((r) => r.t === "human" && same(r.step, step) && r.decision === "paid").pop();
    return h && h.t === "human" ? { state: "paid", txHash: h.txHash ?? "manual", recovered: true } : { state: "unpaid" };
  }
  const intent = records[lastIntent] as Extract<JournalRecord, { t: "intent" }>;
  const after = records.slice(lastIntent + 1).filter((r) => "step" in r && same(r.step, step));
  const result = after.find((r): r is Extract<JournalRecord, { t: "result" }> => r.t === "result" && r.attempt === intent.attempt);
  if (result?.success) return { state: "paid", txHash: result.txHash, recovered: !!result.recovered };

  // A manual "paid" recorded after this intent closes the step without letting a later step's spend hijack it.
  const human = after.filter((r): r is Extract<JournalRecord, { t: "human" }> => r.t === "human").pop();
  if (human?.decision === "paid") return { state: "paid", txHash: human.txHash ?? "manual", recovered: true };

  // Tx hashes already claimed by a different step (both confirmed results AND human-confirmed paid txs) cannot match this step.
  const otherStepTxs = new Set<string>();
  for (const r of records) {
    if (r.t === "result" && r.success && !same(r.step, step) && r.txHash) otherStepTxs.add(r.txHash.toLowerCase());
    if (r.t === "human" && r.decision === "paid" && !same(r.step, step) && r.txHash) otherStepTxs.add(r.txHash.toLowerCase());
  }

  // Chain evidence (checked before `resend` so a late-landing tx is never paid twice).
  try {
    if (intent.method === "deposit") {
      const bal = (await view.unspentNotes(token)).reduce((s, n) => s + n.amount, 0n);
      if (bal >= BigInt(intent.balanceBefore) + BigInt(intent.amount)) return { state: "paid", txHash: "recovered-from-balance", recovered: true };
    } else if (intent.method === "private_routing") {
      // Private routing creates & schedules an independent blocked UTXO via depositAndWithdraw; never auto-resend on crash.
      if (human?.decision === "resend") return { state: "resend_approved" };
      const scheduled = after.find(
        (r): r is Extract<JournalRecord, { t: "scheduled" }> => r.t === "scheduled" && r.attempt === intent.attempt,
      );
      const refDetail = scheduled
        ? ` (depositTxHash=${scheduled.depositTxHash}, scheduleId=${scheduled.scheduleId})`
        : "";
      return {
        state: "unknown",
        reason: `private_routing intent #${intent.attempt} has no recorded result${refDetail}; check depositTxHash / scheduleId on chain and run confirm`,
      };
    } else {
      for (const i of intent.inputs) {
        const sp = await view.spentBy(BigInt(i.nullifier));
        if (!sp) continue;
        if (otherStepTxs.has(sp.txHash.toLowerCase())) continue;
        // VR-05: never mark "paid" solely from a spent nullifier; verify that the tx actually paid (to, token, amount).
        if (!view.verifySpendTx) {
          return {
            state: "unknown",
            reason: `intent #${intent.attempt} input nullifier was spent by ${sp.txHash}, but transaction recipient/amount verification is unavailable; reconcile manually`,
          };
        }
        const match = await view.verifySpendTx(sp.txHash, {
          method: intent.method,
          to: intent.to,
          token: intent.token,
          amount: BigInt(intent.amount),
        });
        if (match === "matched") return { state: "paid", txHash: sp.txHash, recovered: true };
        return {
          state: "unknown",
          reason: `intent #${intent.attempt} input nullifier was spent by ${sp.txHash} which did not pay ${intent.amount} to ${intent.to} (status: ${match}); reconcile manually`,
        };
      }
    }
  } catch (e) {
    return { state: "unknown", reason: `intent #${intent.attempt} has no result and the chain could not be read (${(e as Error).message})` };
  }
  if (human?.decision === "resend") return { state: "resend_approved" };
  if (result && !result.success) {
    return { state: "unknown", reason: `attempt #${intent.attempt} was recorded as failed (tx ${result.txHash}); confirm before sending again` };
  }
  return { state: "unknown", reason: `intent #${intent.attempt} was written but no result is recorded and the chain shows no effect: the send may or may not have happened` };
}
