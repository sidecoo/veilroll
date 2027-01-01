import { getAddress, isAddress } from "ethers";
import { evaluatePrivacyFirewall, type PrivacyFirewallReport } from "@veilroll/core/src/firewall.js";
import {
  compileDenominationSplitAndSchedule,
  type DenominationScheduleResult,
} from "@veilroll/core/src/scheduler.js";
import { computeTxCompletionTimestamp } from "@veilroll/core/src/util.js";
import { buildTree, canonicalPrivateAddress, type ManifestLine } from "@veilroll/audit/src/manifest.js";
import { parseHinkalTx } from "@veilroll/audit/src/txparse.js";
import type { JournalLike } from "./journal.js";
import { classifyStep, stepKey } from "./state.js";
import type { AccountView, ChainReader, DryRunAdapter, LiveAdapter, RunnerConfig, StepId, StepState } from "./types.js";

export class LimitError extends Error {}
export class NotArmedError extends Error {}
export class NeedsHumanError extends Error {
  constructor(readonly items: { step: StepId; reason: string }[]) {
    super("manual confirmation required before anything is sent:\n" + items.map((i) => `  ${stepKey(i.step)}: ${i.reason}`).join("\n"));
  }
}
export class StepFailedError extends Error {
  constructor(readonly step: StepId, msg: string) {
    super(`${stepKey(step)}: ${msg}. Nothing was re-sent; rerun to classify it from the journal and the chain.`);
  }
}

export interface Plan {
  mode: "plan";
  period: string;
  lineCount: number;
  privateLines: number;
  publicLines: number;
  privateRoutingLines: number;
  total: bigint;
  depositAmount: bigint;
  estimatedFees: bigint;
  refundFeeReserve: bigint;
  /** depositAmount - total - estimatedFees - refundFeeReserve. Must be >= 0. */
  headroom: bigint;
  limits: RunnerConfig["limits"];
  steps: string[];
  spreadMinutes: number;
  spreadEnforcementNote: string;
  privacyFirewall: PrivacyFirewallReport;
  denominationSchedule: DenominationScheduleResult;
}

const ZERO = "0x0000000000000000000000000000000000000000";
const sameAddr = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/** Pre-flight checks shared by every mode. Throws LimitError before anything else can happen. */
export function checkLimits(cfg: RunnerConfig, lines: ManifestLine[]): { total: bigint; shieldedTotal: bigint; fees: bigint; shieldedFees: bigint } {
  if (lines.length === 0) throw new LimitError("manifest has no lines");
  let total = 0n;
  let shieldedTotal = 0n;
  let fees = 0n;
  let shieldedFees = 0n;
  for (const l of lines) {
    if (!sameAddr(l.token, cfg.token)) throw new LimitError(`line ${l.lineId}: token ${l.token} is not the configured token ${cfg.token}`);
    if (l.amount > cfg.limits.perLineMax) throw new LimitError(`line ${l.lineId}: amount ${l.amount} exceeds the per-line limit ${cfg.limits.perLineMax}`);
    const lineFee = cfg.feeEstimate.flat + (l.amount * BigInt(cfg.feeEstimate.bps)) / 10_000n;
    total += l.amount;
    fees += lineFee;
    if (l.method !== "private_routing") {
      shieldedTotal += l.amount;
      shieldedFees += lineFee;
    }
  }
  if (total > cfg.limits.totalMax) throw new LimitError(`lines total ${total} exceeds the total limit ${cfg.limits.totalMax}`);
  if (cfg.depositAmount > cfg.limits.totalMax) throw new LimitError(`deposit ${cfg.depositAmount} exceeds the total limit ${cfg.limits.totalMax}`);
  if (shieldedTotal > 0n && shieldedTotal + shieldedFees + cfg.refundFeeReserve > cfg.depositAmount) {
    throw new LimitError(`deposit ${cfg.depositAmount} does not cover lines ${shieldedTotal} + estimated fees ${shieldedFees} + refund reserve ${cfg.refundFeeReserve}`);
  }
  return { total, shieldedTotal, fees, shieldedFees };
}

export function sortedLines(lines: ManifestLine[]): ManifestLine[] {
  return [...lines].sort((a, b) => a.seq - b.seq);
}

/** Mode `plan`: prints what would happen. Touches no SDK, no chain, no journal. */
export function plan(cfg: RunnerConfig, lines: ManifestLine[]): Plan {
  const { total, shieldedTotal, fees, shieldedFees } = checkLimits(cfg, lines);
  const ls = sortedLines(lines);
  const purePrivateRouting = ls.length > 0 && ls.every((l) => l.method === "private_routing");
  return {
    mode: "plan",
    period: cfg.period,
    lineCount: ls.length,
    privateLines: ls.filter((l) => l.method === "private").length,
    publicLines: ls.filter((l) => l.method === "public").length,
    privateRoutingLines: ls.filter((l) => l.method === "private_routing").length,
    total,
    depositAmount: purePrivateRouting ? 0n : cfg.depositAmount,
    estimatedFees: fees,
    refundFeeReserve: purePrivateRouting ? 0n : cfg.refundFeeReserve,
    headroom: purePrivateRouting
      ? 0n
      : cfg.depositAmount - shieldedTotal - shieldedFees - (shieldedTotal > 0n ? cfg.refundFeeReserve : 0n),
    limits: cfg.limits,
    steps: purePrivateRouting
      ? ls.map((l) => `line ${l.seq} ${l.lineId} ${l.method}`)
      : ["deposit", ...ls.map((l) => `line ${l.seq} ${l.lineId} ${l.method}`), "refund"],
    spreadMinutes: cfg.spreadMinutes ?? 0,
    spreadEnforcementNote:
      "Advisory planning schedule only: live runner executes sequentially on operator invocation and does not sleep or run a background scheduler.",
    privacyFirewall: evaluatePrivacyFirewall({
      lines: ls,
      depositAmount: purePrivateRouting ? total + fees : cfg.depositAmount,
      estimatedFees: fees,
      feeBps: cfg.feeEstimate.bps,
      publicRefundToPayer: !purePrivateRouting,
      publicTreasuryFunding: true,
      depositToFirstSpendMinutes: cfg.depositToFirstSpendMinutes ?? 0,
      spreadMinutes: cfg.spreadMinutes ?? 0,
      reusedPayerAddress: false,
      unspentUtxoCount: 1,
      decimals: cfg.tokenDecimals ?? 18,
    }),
    denominationSchedule: compileDenominationSplitAndSchedule({
      lines: ls,
      windowPreset:
        cfg.spreadMinutes === undefined || cfg.spreadMinutes === 0
          ? "24h"
          : cfg.spreadMinutes <= 15
            ? "15m"
            : cfg.spreadMinutes <= 30
              ? "30m"
              : cfg.spreadMinutes <= 60
                ? "1h"
                : "24h",
      decimals: cfg.tokenDecimals ?? 18,
      feeBps: cfg.feeEstimate.bps,
      baseFlatFeeWei: cfg.feeEstimate.flat,
    }),
  };
}

export interface DryRunReport {
  mode: "dry-run";
  payer: string;
  deposit: { to: string; calldataBytes: number; kind: string; amountChanges: string[]; outputs: number; problems: string[] };
  lineChecks: { lineId: string; method: string; recipientOk: boolean; note: string }[];
  signed: false;
  sent: false;
}

/**
 * Mode `dry-run`: builds the unsigned deposit through the SDK (`returnTxData: true`) and validates it.
 * The adapter type only exposes `buildDepositTx`, so no signing or sending path is reachable from here.
 * The SDK has no `returnTxData` for transfer / withdraw (they go to the relayer), so lines are checked only for shape.
 */
export async function dryRun(cfg: RunnerConfig, lines: ManifestLine[], adapter: DryRunAdapter): Promise<DryRunReport> {
  checkLimits(cfg, lines);
  const payer = await adapter.payerAddress();
  const tx = await adapter.buildDepositTx(cfg.depositAmount);
  const problems: string[] = [];
  if (!sameAddr(tx.to, cfg.hinkal)) problems.push(`transaction goes to ${tx.to}, not the Hinkal contract ${cfg.hinkal}`);
  if (!/^0x[0-9a-fA-F]+$/.test(tx.data) || tx.data.length < 10) problems.push("calldata is empty");
  let kind = "unparsed";
  let amountChanges: string[] = [];
  let outputs = 0;
  try {
    const p = parseHinkalTx({ from: payer, to: tx.to, input: tx.data }, { status: "0x1", logs: [] });
    kind = p.kind;
    problems.push(...p.problems);
    amountChanges = (p.circom?.amountChanges ?? []).map(String);
    outputs = p.circom?.outputs.length ?? 0;
    if (!p.circom) problems.push("calldata is not a Hinkal transact()");
    else {
      if (amountChanges.length !== 1 || p.circom.amountChanges[0] !== cfg.depositAmount) problems.push(`calldata deposits ${amountChanges.join(",")}, expected ${cfg.depositAmount}`);
      if (!p.circom.tokens.some((t) => sameAddr(t, cfg.token))) problems.push("calldata does not name the configured token");
    }
  } catch (e) {
    problems.push(`calldata could not be parsed: ${(e as Error).message}`);
  }
  const lineChecks = sortedLines(lines).map((l) => {
    let ok = true;
    let note = "shape ok; the SDK cannot build this transaction without sending it, so it is not exercised in dry-run";
    try {
      if (l.method === "public" || l.method === "private_routing") {
        ok = isAddress(l.address) && getAddress(l.address.toLowerCase()) === l.address && !sameAddr(l.address, ZERO);
      } else {
        canonicalPrivateAddress(l.address);
      }
    } catch (e) {
      ok = false;
      note = (e as Error).message;
    }
    if (!ok && note.startsWith("shape")) note = "recipient address is not valid";
    return { lineId: l.lineId, method: l.method, recipientOk: ok, note };
  });
  if (lineChecks.some((c) => !c.recipientOk)) problems.push("at least one recipient address is not valid");
  return {
    mode: "dry-run",
    payer,
    deposit: { to: tx.to, calldataBytes: (tx.data.length - 2) / 2, kind, amountChanges, outputs, problems },
    lineChecks,
    signed: false,
    sent: false,
  };
}

export interface LiveDeps {
  cfg: RunnerConfig;
  lines: ManifestLine[];
  journal: JournalLike;
  view: AccountView;
  chain: ChainReader;
  /** Built only after the armed gate, lock acquisition, and classification have passed. */
  makeAdapter: () => Promise<LiveAdapter> | LiveAdapter;
  env?: Record<string, string | undefined>;
  now?: () => Date;
}

export interface LiveReport {
  mode: "live";
  steps: { step: StepId; outcome: "paid-before" | "recovered" | "sent"; txHash: string }[];
}

export function assertArmed(cfg: RunnerConfig, env: Record<string, string | undefined> = process.env): void {
  if (env.VEILROLL_ARMED !== "1") throw new NotArmedError("live mode needs the environment variable VEILROLL_ARMED=1");
  if (cfg.armed !== true) throw new NotArmedError("live mode needs `armed: true` in the settings file");
}

export function stepsFor(lines: ManifestLine[]): StepId[] {
  const sorted = sortedLines(lines);
  const lineSteps = sorted.map((l) => ({ kind: "line" as const, id: l.lineId }));
  // Pure Private Routing batches route directly via DepositOnChainUtxos; skip redundant pool deposit & public refund.
  if (sorted.length > 0 && sorted.every((l) => l.method === "private_routing")) {
    return lineSteps;
  }
  return [{ kind: "deposit", id: "deposit" }, ...lineSteps, { kind: "refund", id: "refund" }];
}

export async function runLive(d: LiveDeps): Promise<LiveReport> {
  const { cfg, journal, view, chain } = d;
  const now = d.now ?? (() => new Date());
  // Gate first: no lock, no signer, no SDK, no journal write before both switches are on.
  assertArmed(cfg, d.env);
  checkLimits(cfg, d.lines);
  const lines = sortedLines(d.lines);
  const manifestRoot = buildTree(lines).root.toLowerCase();

  // Exclusive process/journal lock acquired before any read, repair, classification, or send (VR-04).
  const releaseLock = journal.acquireLock ? journal.acquireLock() : () => {};
  try {
    journal.repairTail();
    const steps = stepsFor(lines);

    // Pin manifestRoot in the journal across restarts so post-start CSV edits are caught (VR-08).
    const records0 = journal.read().records;
    const pinnedMeta = records0.find((r): r is Extract<typeof r, { t: "meta" }> => r.t === "meta");
    if (pinnedMeta && pinnedMeta.manifestRoot.toLowerCase() !== manifestRoot) {
      throw new LimitError(`manifest root ${manifestRoot} does not match journal-pinned root ${pinnedMeta.manifestRoot}`);
    }

    // Classify everything before sending anything: one unknown step stops the run.
    const states = new Map<string, StepState>();
    const unknown: { step: StepId; reason: string }[] = [];
    for (const s of steps) {
      const st = await classifyStep(records0, s, view, cfg.token);
      states.set(stepKey(s), st);
      if (st.state === "unknown") unknown.push({ step: s, reason: st.reason });
    }
    if (unknown.length > 0) throw new NeedsHumanError(unknown);

    if (!pinnedMeta) {
      journal.append({ t: "meta", manifestRoot, period: cfg.period, ts: now().toISOString() });
    }

    const adapter = await d.makeAdapter();
    const payer = await adapter.payerAddress();
    const report: LiveReport = { mode: "live", steps: [] };
    const lineById = new Map(lines.map((l) => [l.lineId, l]));

    // Cumulative cap bookkeeping across ALL non-reverted line intents (including same-lineId prior unconfirmed intents, VR-08).
    const committedLineIntents = (): bigint => {
      const recs = journal.read().records;
      const reverted = new Set<string>();
      for (const r of recs) {
        if (r.t === "result" && !r.success && r.step.kind === "line") {
          reverted.add(`${r.step.id}#${r.attempt}`);
        }
      }
      let sum = 0n;
      for (const r of recs) {
        if (r.t !== "intent" || r.step.kind !== "line") continue;
        if (reverted.has(`${r.step.id}#${r.attempt}`)) continue;
        sum += BigInt(r.amount);
      }
      return sum;
    };

    for (const s of steps) {
      const st = states.get(stepKey(s))!;
      if (st.state === "paid") {
        report.steps.push({ step: s, outcome: st.recovered ? "recovered" : "paid-before", txHash: st.txHash });
        if (st.recovered && st.txHash !== "manual") recordRecovery(journal, s, st.txHash, now);
        continue;
      }
      const records = journal.read().records;
      const attempt = records.filter((r) => r.t === "intent" && r.step.kind === s.kind && r.step.id === s.id).length + 1;

      const notes = await view.unspentNotes(cfg.token);
      const isLinePrivateRouting = s.kind === "line" && lineById.get(s.id)?.method === "private_routing";
      if (s.kind !== "deposit" && !isLinePrivateRouting && notes.length > 6) {
        throw new LimitError(`${stepKey(s)}: ${notes.length} unspent UTXOs exceed the 6-input limit; consolidate notes before paying`);
      }
      const balance = notes.reduce((a, n) => a + n.amount, 0n);
      let method: "deposit" | "private" | "public" | "private_routing";
      let to: string;
      let amount: bigint;
      if (s.kind === "deposit") {
        method = "deposit";
        to = cfg.hinkal;
        amount = cfg.depositAmount;
        if (amount > cfg.limits.totalMax) throw new LimitError("deposit exceeds the total limit");
      } else if (s.kind === "line") {
        const l = lineById.get(s.id)!;
        method = l.method;
        to = l.address;
        amount = l.amount;
        if (amount > cfg.limits.perLineMax) throw new LimitError(`line ${l.lineId} exceeds the per-line limit`);
        if (committedLineIntents() + amount > cfg.limits.totalMax) throw new LimitError(`sending line ${l.lineId} would exceed the total limit`);
        if (method !== "private_routing") {
          const needed = amount + cfg.feeEstimate.flat + (amount * BigInt(cfg.feeEstimate.bps)) / 10_000n;
          if (balance < needed) throw new LimitError(`line ${l.lineId}: shielded balance ${balance} is below amount plus estimated fee ${needed}`);
        }
      } else {
        method = "public";
        to = payer;
        // VR-13.4: factor in variable-fee gross-up (bps) alongside refundFeeReserve so the refund does not revert on large balances.
        const avail = balance - cfg.refundFeeReserve;
        const bps = BigInt(cfg.feeEstimate.bps);
        amount = avail > 0n ? (avail * 10_000n) / (10_000n + bps) : 0n;
        if (amount <= 0n) {
          report.steps.push({ step: s, outcome: "paid-before", txHash: "nothing-to-refund" });
          continue;
        }
        if (amount > cfg.limits.totalMax) throw new LimitError("refund exceeds the total limit");
      }

      // Write-ahead: the intent is on disk before anything is sent.
      journal.append({
        t: "intent",
        step: s,
        method,
        to,
        amount: amount.toString(),
        token: cfg.token,
        inputs: notes.map((n) => ({ commitment: n.commitment.toString(), nullifier: n.nullifier.toString(), amount: n.amount.toString() })),
        balanceBefore: balance.toString(),
        attempt,
        ts: now().toISOString(),
      });

      let txHash: string;
      let prDepositTxHash: string | undefined;
      let prScheduleId: string | undefined;
      try {
        if (method === "deposit") {
          txHash = await adapter.deposit(amount);
        } else if (method === "private") {
          txHash = await adapter.transfer(amount, to);
        } else if (method === "private_routing") {
          if (!adapter.depositAndWithdraw) {
            throw new Error("adapter does not support Hinkal Private Routing (depositAndWithdraw)");
          }
          // Hinkal depositAndWithdraw expects a Unix timestamp in seconds (completion deadline, NOT a relative delay or minimum wait time).
          const txCompletionTime =
            cfg.privateRoutingDelaySeconds !== undefined
              ? computeTxCompletionTimestamp(cfg.privateRoutingDelaySeconds, Math.floor(now().getTime() / 1000))
              : undefined;
          const pr = await adapter.depositAndWithdraw([amount], [to], txCompletionTime);
          prDepositTxHash = pr.depositTxHash;
          prScheduleId = pr.scheduleId;

          // Persist depositTxHash & scheduleId immediately before waiting/polling so operators never lose recovery handles.
          journal.append({
            t: "scheduled",
            step: s,
            attempt,
            depositTxHash: pr.depositTxHash,
            scheduleId: pr.scheduleId,
            ts: now().toISOString(),
          });

          // Step 1: Confirm the opening DepositOnChainUtxos transaction first.
          const depConf = await chain.waitConfirmed(pr.depositTxHash, cfg.confirmations);
          if (!depConf) {
            throw new Error(`private_routing deposit ${pr.depositTxHash} (scheduleId ${pr.scheduleId}) was not confirmed`);
          }
          if (!depConf.success) {
            journal.append({
              t: "result",
              step: s,
              attempt,
              txHash: pr.depositTxHash,
              depositTxHash: pr.depositTxHash,
              scheduleId: pr.scheduleId,
              block: depConf.block,
              success: false,
              ts: now().toISOString(),
            });
            throw new Error(`private_routing deposit ${pr.depositTxHash} reverted`);
          }

          // Step 2: NEVER mark private_routing as paid from depositTxHash alone.
          // Poll checkScheduledStatus until the relayed withdrawal txHash is produced.
          let withdrawTxHash = pr.withdrawTxHash;
          if (!withdrawTxHash) {
            if (!adapter.checkScheduledStatus) {
              throw new Error(
                `private_routing deposit ${pr.depositTxHash} confirmed (scheduleId ${pr.scheduleId}), but adapter.checkScheduledStatus is unavailable to confirm withdrawal completion`,
              );
            }
            const pollMs = cfg.privateRoutingPollMs ?? 4_000;
            const defaultTimeoutMs = Math.max(180_000, ((cfg.privateRoutingDelaySeconds ?? 0) + 300) * 1000);
            const timeoutMs = cfg.privateRoutingTimeoutMs ?? defaultTimeoutMs;
            const deadline = Date.now() + timeoutMs;
            let lastStatus = "pending";
            while (Date.now() <= deadline) {
              const polled = await adapter.checkScheduledStatus(pr.scheduleId);
              lastStatus = polled.status;
              if (/fail|revert|error/i.test(polled.status)) {
                throw new Error(
                  `private_routing schedule ${pr.scheduleId} failed before withdrawal completion (status: ${polled.status})`,
                );
              }
              const candidate = polled.txHashes.find((h) => h.toLowerCase() !== pr.depositTxHash.toLowerCase());
              if (candidate) {
                withdrawTxHash = candidate;
                break;
              }
              if (Date.now() + pollMs > deadline) break;
              await new Promise((r) => setTimeout(r, pollMs));
            }
            if (!withdrawTxHash) {
              throw new Error(
                `private_routing schedule ${pr.scheduleId} withdrawal not completed before timeout (last status: ${lastStatus}); deposit ${pr.depositTxHash} confirmed but payout not yet verified`,
              );
            }
          }
          if (withdrawTxHash.toLowerCase() === pr.depositTxHash.toLowerCase()) {
            throw new Error(`private_routing withdrawTxHash cannot equal depositTxHash (${pr.depositTxHash})`);
          }
          txHash = withdrawTxHash;
        } else {
          txHash = await adapter.withdraw(amount, to);
        }
      } catch (e) {
        throw new StepFailedError(s, `send did not complete (${(e as Error).message}); the payment may or may not have happened`);
      }
      const conf = await chain.waitConfirmed(txHash, cfg.confirmations);
      if (!conf) throw new StepFailedError(s, `transaction ${txHash} was not confirmed`);
      if (!conf.success) {
        journal.append({
          t: "result",
          step: s,
          attempt,
          txHash,
          ...(prDepositTxHash ? { depositTxHash: prDepositTxHash } : {}),
          ...(prScheduleId ? { scheduleId: prScheduleId } : {}),
          block: conf.block,
          success: false,
          ts: now().toISOString(),
        });
        throw new StepFailedError(s, `transaction ${txHash} reverted`);
      }
      // Effect check against the chain before writing "paid".
      let effect = false;
      if (method === "deposit") {
        effect = (await view.unspentNotes(cfg.token)).reduce((a, n) => a + n.amount, 0n) >= balance + amount;
      } else if (method === "private_routing") {
        // Must cryptographically verify the ERC-20 Transfer(Hinkal -> to, amount) inside the confirmed withdrawal receipt.
        if (!view.verifySpendTx) {
          throw new StepFailedError(
            s,
            `private_routing withdrawal ${txHash} confirmed, but AccountView.verifySpendTx is unavailable to verify ERC-20 Transfer receipt`,
          );
        }
        const match = await view.verifySpendTx(txHash, { method: "private_routing", to, token: cfg.token, amount });
        effect = match === "matched";
      } else {
        for (const n of notes) if ((await view.spentBy(n.nullifier))?.txHash.toLowerCase() === txHash.toLowerCase()) effect = true;
      }
      if (!effect) throw new StepFailedError(s, `transaction ${txHash} is confirmed but its payout/account effect is not verified on-chain yet`);
      journal.append({
        t: "result",
        step: s,
        attempt,
        txHash,
        ...(prDepositTxHash ? { depositTxHash: prDepositTxHash } : {}),
        ...(prScheduleId ? { scheduleId: prScheduleId } : {}),
        block: conf.block,
        success: true,
        ts: now().toISOString(),
      });
      report.steps.push({ step: s, outcome: "sent", txHash });
    }
    return report;
  } finally {
    releaseLock();
  }
}

function recordRecovery(journal: JournalLike, step: StepId, txHash: string, now: () => Date): void {
  const recs = journal.read().records;
  const intents = recs.filter((r) => r.t === "intent" && r.step.kind === step.kind && r.step.id === step.id);
  const last = intents[intents.length - 1];
  if (!last || last.t !== "intent") return;
  const has = recs.some((r) => r.t === "result" && r.step.kind === step.kind && r.step.id === step.id && r.attempt === last.attempt && r.success);
  if (!has) journal.append({ t: "result", step, attempt: last.attempt, txHash, block: 0, success: true, recovered: true, ts: now().toISOString() });
}

/** Records a human decision for an unknown step (see README: `confirm`). */
export function recordHuman(journal: JournalLike, step: StepId, decision: "resend" | "paid", note: string, txHash?: string, now: () => Date = () => new Date()): void {
  if (!note.trim()) throw new Error("a note is required for a manual confirmation");
  journal.append({ t: "human", step, decision, note, ...(txHash ? { txHash } : {}), ts: now().toISOString() });
}
