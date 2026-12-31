import { auditDoubleSpendInvariants } from "@veilroll/core/src/legacy-note.js";
import { recomputeOutputCommitment } from "./commitment.js";
import { verifyStealthAddress, type AccountNote, type SpendingPublicKey } from "./decrypt.js";
import type { ManifestLine } from "./manifest.js";
import { initCrypto } from "./sdk.js";
import type { ParsedHinkalTx } from "./txparse.js";
import { canonicalJson, sameAddr, sha256Hex } from "./util.js";

export type LineVerdict = "PASS" | "FAIL" | "UNVERIFIED_RECIPIENT" | "INCOMPLETE";
export type ReportStatus = "PASS" | "FAIL" | "UNVERIFIED" | "INCOMPLETE";

export interface LineResult {
  seq: number;
  lineId: string;
  parentLineId?: string;
  verdict: LineVerdict;
  reasons: string[];
  txHash?: string;
  /** Matched payment event: ERC-20 logIndex (public) or output commitment (private). */
  event?: { kind: "transfer"; logIndex: number } | { kind: "commitment"; commitment: string };
}

export interface ParentLineReconciliation {
  parentLineId: string;
  payee: string;
  token: string;
  childLineIds: string[];
  expectedTotalWei: bigint;
  paidTotalWei: bigint;
  verdict: LineVerdict;
  reasons: string[];
}

export interface TokenConservation {
  token: string;
  opening: bigint;
  /** Deposits (value that entered the shielded account from the payer wallet). */
  inflows: bigint;
  /** Lines verified PASS. */
  linePaid: bigint;
  /** Lines whose amount left the account but whose recipient could not be verified. */
  lineUnverified: bigint;
  fees: bigint;
  /** Public withdrawals back to the payer wallet. */
  refunds: bigint;
  /** Value that left the account and is not on the manifest (public payouts to other addresses + unexplained private outputs). */
  nonPayroll: bigint;
  closing: bigint;
  /** opening + inflows - (linePaid + lineUnverified + fees + refunds + nonPayroll + closing). Must be 0. */
  difference: bigint;
}

export interface NonPayrollItem {
  txHash: string;
  token: string;
  amount: bigint;
  kind: "public_payout" | "unexplained_private_output" | "non_deposit_inflow" | "foreign_deposit" | "excess_relayer_fee";
  to?: string;
}

export interface MaxFeePolicy {
  /** Maximum permitted variableRate in basis points (default 500 = 5%). */
  maxVariableRateBps?: bigint;
  /** Optional ceiling on flatFee in token smallest units. */
  maxFlatFee?: bigint;
}

export interface ReconcileInput {
  lines: ManifestLine[];
  /** The account's notes (see buildAccountNotes). */
  notes: AccountNote[];
  /** Every transaction that created or spent one of the notes. */
  txs: ParsedHinkalTx[];
  /** Result of the event fetch: anything but complete makes the whole report INCOMPLETE. */
  completeness: { complete: boolean; problems: string[] };
  /** The payer's public wallet: deposits must come from it, withdrawals to it are refunds. */
  payerAddress?: string;
  /** Tokens the period may use (default: tokens on the manifest). */
  allowedTokens?: string[];
  /** Expected Hinkal contract address; if set, every tx.to must match it. */
  hinkal?: string;
  /** On-chain relay allowlist; required whenever any relayed transaction is present. */
  relayList?: string[];
  /** Optional policy caps on relayer feeStructure (default maxVariableRateBps = 500n). */
  maxFeePolicy?: MaxFeePolicy;
  /** Optional signed manifest depositPlan (token -> planned deposit amount) to cross-check inflows. */
  depositPlan?: Record<string, bigint>;
  /** Notes created before this block count as opening balance; spends before this block are rejected as cross-period. */
  periodStartBlock?: number;
  /**
   * Result of the commitment-tree root check (see merkle.ts `checkRootOnChain`): the root rebuilt from the
   * events must equal the contract's `getRootHash()`. `ok: false` or stale `blockNumber` makes the report INCOMPLETE.
   */
  rootCheck?: { ok: boolean; problems: string[]; blockNumber?: number };
  /** When true, a missing `rootCheck` also makes the report INCOMPLETE (default: only a warning). */
  requireRootCheck?: boolean;
  /** Results of manifest checks done elsewhere (signature, root). Fail-closed: both must be explicitly `true` for PASS. */
  preconditions?: { signatureOk?: boolean; rootOk?: boolean };
  coverage?: { fromBlock: number; toBlock: number; confirmedHeight?: number };
  /** Injectable for tests; defaults to the SDK-based recompute. */
  recompute?: typeof recomputeOutputCommitment;
  /**
   * Optional payer viewing key + BN254 spending public key (`[x, y]`). When both are supplied,
   * `reconcile()` re-verifies every note's `stealthAddress === UserKeys.getStealthAddress(H0, nk, spk)`
   * and excludes any mismatched note from `own`/`closing` so its value surfaces as `unexplained_private_output`.
   * Otherwise, every note in `input.notes` MUST already carry `stealthVerified: true` (from `buildAccountNotes`
   * with `spendingPublicKey`) or `reconcile()` fails closed (G5-01).
   */
  nullifyingKey?: string;
  spendingPublicKey?: SpendingPublicKey;
  /** Escape hatch to allow notes without verified stealthAddress ownership (default: false — fail-closed). */
  allowUnverifiedStealth?: boolean;
  /**
   * Optional expected unsplit totals keyed by `parentLineId` (from `exportSplitManifestCsv`).
   * When present (or when any manifest line carries `parentLineId`), `reconcile()` aggregates split
   * legs per parent and fails closed if any parent's verified paid total diverges from expectedTotalWei.
   */
  expectedParentTotals?: Record<string, bigint>;
}

export interface ReconcileReport {
  status: ReportStatus;
  reasons: string[];
  warnings: string[];
  lines: LineResult[];
  /** Aggregated parent-line reconciliation when denomination-split child legs (`parentLineId`) are present. */
  parentLineSummary?: ParentLineReconciliation[];
  conservation: TokenConservation[];
  nonPayroll: NonPayrollItem[];
  txs: { txHash: string; url: string; role: "deposit" | "spend" | "inflow"; problems: string[] }[];
  coverage?: ReconcileInput["coverage"];
  /** sha256 over the canonical JSON of the report without this field. */
  reportHash: string;
}

const k = (a: string): string => a.toLowerCase();
const add = (m: Map<string, bigint>, key: string, v: bigint): void => void m.set(key, (m.get(key) ?? 0n) + v);

interface Payout {
  tx: ParsedHinkalTx;
  to: string;
  token: string;
  amount: bigint;
  logIndex: number;
  used: boolean;
}
interface PrivOut {
  tx: ParsedHinkalTx;
  commitment: bigint;
  used: boolean;
}

export async function reconcile(input: ReconcileInput): Promise<ReconcileReport> {
  const recompute = input.recompute ?? recomputeOutputCommitment;
  const reasons: string[] = [];
  const warnings: string[] = [];
  const fatalTx = new Map<string, string[]>();
  const nonPayroll: NonPayrollItem[] = [];
  const txList: ReconcileReport["txs"] = [];

  const finish = (
    status: ReportStatus,
    lines: LineResult[],
    conservation: TokenConservation[],
    parentLineSummary?: ParentLineReconciliation[],
  ): ReconcileReport => {
    const body = {
      status,
      reasons,
      warnings,
      lines,
      ...(parentLineSummary && parentLineSummary.length > 0 ? { parentLineSummary } : {}),
      conservation,
      nonPayroll,
      txs: txList,
      coverage: input.coverage,
    };
    const reportHash = sha256Hex(canonicalJson(body));
    return { ...body, reportHash };
  };
  const allLines = (v: LineVerdict, why: string[]): LineResult[] =>
    [...input.lines].sort((a, b) => a.seq - b.seq).map((l) => ({ seq: l.seq, lineId: l.lineId, verdict: v, reasons: why }));

  // ---- 1. data completeness
  const txByHash = new Map(input.txs.map((t) => [t.txHash.toLowerCase(), t]));
  const incomplete: string[] = [];
  if (!input.completeness.complete) {
    const why = input.completeness.problems.length > 0 ? input.completeness.problems : ["event data is not complete"];
    incomplete.push(...why.map((p) => `events: ${p}`));
  }
  for (const n of input.notes) {
    if (!txByHash.has(n.createdTx.toLowerCase())) incomplete.push(`transaction ${n.createdTx} that created a note is missing`);
    if (n.spentTx && !txByHash.has(n.spentTx.toLowerCase())) incomplete.push(`transaction ${n.spentTx} that spent a note is missing`);
  }
  if (input.rootCheck && !input.rootCheck.ok) {
    incomplete.push(...(input.rootCheck.problems.length ? input.rootCheck.problems : ["root mismatch"]).map((p) => `tree root: ${p}`));
  } else if (input.rootCheck && input.rootCheck.ok && input.rootCheck.blockNumber !== undefined) {
    let maxTxBlock = -1;
    for (const t of txByHash.values()) {
      if (t.blockNumber !== undefined && t.blockNumber > maxTxBlock) maxTxBlock = t.blockNumber;
    }
    if (maxTxBlock >= 0 && input.rootCheck.blockNumber < maxTxBlock) {
      incomplete.push(`tree root: rootCheck block ${input.rootCheck.blockNumber} predates transaction at block ${maxTxBlock}`);
    }
    if (input.coverage && input.rootCheck.blockNumber < input.coverage.toBlock) {
      incomplete.push(`tree root: rootCheck block ${input.rootCheck.blockNumber} is below coverage.toBlock ${input.coverage.toBlock}`);
    }
  } else if (!input.rootCheck) {
    if (input.requireRootCheck) incomplete.push("tree root: the commitment-tree root was not compared with the contract");
    else warnings.push("commitment-tree root was not compared with the on-chain root");
  }
  if (incomplete.length > 0) {
    reasons.push(...[...new Set(incomplete)]);
    return finish("INCOMPLETE", allLines("INCOMPLETE", ["data incomplete: no verdict can be given"]), []);
  }

  const fail = (why: string): void => void reasons.push(why);

  if (input.preconditions?.signatureOk === false) fail("audit signature is not valid for the payer identity");
  else if (input.preconditions?.signatureOk !== true) fail("audit signature was not verified (preconditions.signatureOk must be true)");
  if (input.preconditions?.rootOk === false) fail("manifest root does not match the signed root");
  else if (input.preconditions?.rootOk !== true) fail("manifest root was not verified (preconditions.rootOk must be true)");

  // ---- 2. notes belong to a payer account that was funded by a deposit (and stealthAddress belongs to payer, G5-01)
  let notes: AccountNote[];
  if (input.nullifyingKey && input.spendingPublicKey) {
    await initCrypto();
    notes = [];
    for (const n of input.notes) {
      if (!verifyStealthAddress(n.H0, n.stealthAddress, input.nullifyingKey, input.spendingPublicKey)) {
        fail(`${n.createdTx}: output stealthAddress does not match payer spendingPublicKey (rejected from own balance)`);
        continue;
      }
      notes.push(n);
    }
  } else {
    notes = input.notes;
    if (!input.allowUnverifiedStealth && notes.some((n) => n.stealthVerified !== true)) {
      fail("own output stealthAddress was not verified against payer spendingPublicKey (supply spendingPublicKey to buildAccountNotes or reconcile)");
    }
  }
  const created = new Map<string, AccountNote[]>();
  const spent = new Map<string, AccountNote[]>();
  for (const n of notes) {
    (created.get(k(n.createdTx)) ?? created.set(k(n.createdTx), []).get(k(n.createdTx))!).push(n);
    if (n.spentTx) (spent.get(k(n.spentTx)) ?? spent.set(k(n.spentTx), []).get(k(n.spentTx))!).push(n);
  }
  const isDepositTx = (t: ParsedHinkalTx): boolean =>
    t.depositsIn.length > 0 || (t.circom?.amountChanges.some((a) => a > 0n) ?? false) || Boolean(t.depositOnChainUtxos);
  if (!notes.some((n) => isDepositTx(txByHash.get(k(n.createdTx))!))) {
    fail("no deposit note opens with the supplied viewing key: it does not belong to the payer account");
  }
  const own = new Set(notes.map((n) => n.commitment));

  const allowed = new Set((input.allowedTokens ?? input.lines.map((l) => l.token)).map(k));
  const tokenOf = (a: string): string => k(a);

  // ---- 3. classify transactions
  const txs = [...txByHash.values()].sort((a, b) => (a.blockNumber ?? 0) - (b.blockNumber ?? 0) || (a.txHash < b.txHash ? -1 : 1));

  // Post-July-2026 legacy-note double-spend & nullifier replay invariant check across all audited txs
  const dsAudit = auditDoubleSpendInvariants({ txs });
  for (const p of dsAudit.problems) fail(p);
  const spendTxs: ParsedHinkalTx[] = [];
  const inflow = new Map<string, bigint>();
  const opening = new Map<string, bigint>();
  const residual = new Map<string, bigint>(); // `${tx}|${token}` -> leftover private output value
  const payouts: Payout[] = [];
  const privOuts: PrivOut[] = [];
  const fees = new Map<string, bigint>();
  const refundMap = new Map<string, bigint>();

  const ZERO_ADDR = "0x0000000000000000000000000000000000000000";
  const maxVariableRateBps = input.maxFeePolicy?.maxVariableRateBps ?? 500n;
  const maxFlatFee = input.maxFeePolicy?.maxFlatFee;

  /**
   * Validates relayer fee transfers against circom.feeToken, circom.flatFee, circom.variableRate, and maxFeePolicy.
   * Any amount above the formula ceiling or in the wrong token is booked as nonPayroll ("excess_relayer_fee") and fails.
   */
  const accountRelayerFees = (
    t: ParsedHinkalTx,
    txInputs: Map<string, bigint>,
    txOwnOut: Map<string, bigint>,
  ): void => {
    if (t.relayerFees.length === 0) return;
    if (!t.circom) {
      for (const f of t.relayerFees) add(fees, tokenOf(f.token), f.amount);
      return;
    }
    const declaredFeeTok = tokenOf(t.circom.feeToken);
    const byTok = new Map<string, bigint>();
    for (const f of t.relayerFees) add(byTok, tokenOf(f.token), f.amount);
    for (const [tok, paidFee] of byTok) {
      if (tok !== declaredFeeTok) {
        nonPayroll.push({ txHash: t.txHash, token: tok, amount: paidFee, kind: "excess_relayer_fee", to: t.circom.relay });
        fail(`${t.txHash}: relayer fee transfer in ${tok} does not match declared feeToken ${declaredFeeTok}`);
        continue;
      }
      if (t.circom.variableRate > maxVariableRateBps) {
        fail(`${t.txHash}: relayer variableRate ${t.circom.variableRate} bps exceeds policy cap ${maxVariableRateBps} bps`);
      }
      if (maxFlatFee !== undefined && t.circom.flatFee > maxFlatFee) {
        fail(`${t.txHash}: relayer flatFee ${t.circom.flatFee} exceeds policy cap ${maxFlatFee}`);
      }
      const effVarBps = t.circom.variableRate > maxVariableRateBps ? maxVariableRateBps : t.circom.variableRate;
      const effFlat = maxFlatFee !== undefined && t.circom.flatFee > maxFlatFee ? maxFlatFee : t.circom.flatFee;
      const netSpend = (txInputs.get(tok) ?? 0n) - (txOwnOut.get(tok) ?? 0n);
      const spendBase = netSpend > 0n ? netSpend : 0n;
      const maxAllowed = effFlat + (spendBase * effVarBps + 9_999n) / 10_000n + 10n;
      if (paidFee > maxAllowed) {
        const excess = paidFee - maxAllowed;
        add(fees, tok, maxAllowed);
        nonPayroll.push({ txHash: t.txHash, token: tok, amount: excess, kind: "excess_relayer_fee", to: t.circom.relay });
        fail(`${t.txHash}: relayer fee ${paidFee} of ${tok} exceeds formula ceiling ${maxAllowed} (excess ${excess})`);
      } else {
        add(fees, tok, paidFee);
      }
    }
  };

  for (const t of txs) {
    const problems: string[] = [];
    const fatal: string[] = [];
    if (!t.success) fatal.push("receipt is not a success");
    if (!t.toHinkal) fatal.push("not addressed to the Hinkal contract");
    if (input.hinkal && (t.to === null || !sameAddr(t.to, input.hinkal))) {
      fatal.push(`transaction destination ${t.to ?? "null"} does not match configured Hinkal contract ${input.hinkal}`);
    }
    if (t.circom && t.circom.relay !== ZERO_ADDR) {
      if (!input.relayList) {
        fatal.push(`relayer ${t.circom.relay} cannot be verified because relayList was not provided`);
      } else if (!input.relayList.some((r) => sameAddr(r, t.circom!.relay))) {
        fatal.push(`relayer ${t.circom.relay} is not on the on-chain relay list`);
      }
    }
    if (t.kind === "unsupported") warnings.push(`${t.txHash}: transaction shape not supported (${t.problems.join("; ")})`);
    else for (const p of t.problems) fatal.push(p);
    if (t.circom && t.circom.relay !== ZERO_ADDR && t.relayerFees.length === 0 && t.payouts.length + t.depositsIn.length > 0 && !isDepositTx(t)) {
      warnings.push(`${t.txHash}: relayed transaction carries no fee transfer`);
    }

    const sp = spent.get(k(t.txHash)) ?? [];
    const cr = created.get(k(t.txHash)) ?? [];
    const inputs = new Map<string, bigint>();
    const ownOut = new Map<string, bigint>();
    for (const n of sp) add(inputs, tokenOf(n.token), n.amount);
    for (const n of cr) add(ownOut, tokenOf(n.token), n.amount);
    for (const d of t.depositsIn) add(inputs, tokenOf(d.token), d.amount);

    if (sp.length === 0) {
      problems.push(...fatal);
      if (fatal.length > 0) {
        fatalTx.set(k(t.txHash), fatal);
        fail(`${t.txHash}: ${fatal.join("; ")}`);
      }
      // value enters the account (deposit or non-deposit inflow)
      const deposit = isDepositTx(t);
      const isDepositLegFromPayer = (d: (typeof t.depositsIn)[number], payer: string): boolean => {
        if (sameAddr(d.from, payer)) return true;
        // Hinkal Private Routing (depositAndWithdraw) routes payer -> DepositOnChainUtxos -> Hinkal within one tx.
        if (
          t.depositOnChainUtxos &&
          sameAddr(d.from, t.depositOnChainUtxos.actionContract) &&
          sameAddr(t.depositOnChainUtxos.originalSender, payer) &&
          t.transfers.some(
            (tr) =>
              sameAddr(tr.token, d.token) &&
              sameAddr(tr.from, payer) &&
              sameAddr(tr.to, t.depositOnChainUtxos!.actionContract) &&
              tr.amount >= d.amount,
          )
        ) {
          return true;
        }
        return false;
      };
      const fromPayer = input.payerAddress
        ? t.depositsIn.length > 0
          ? t.depositsIn.every((d) => isDepositLegFromPayer(d, input.payerAddress!))
          : sameAddr(t.from, input.payerAddress)
        : true;
      const depTokens = new Set<string>([
        ...ownOut.keys(),
        ...t.depositsIn.map((d) => tokenOf(d.token)),
        ...t.payouts.map((p) => tokenOf(p.token)),
        ...t.relayerFees.map((f) => tokenOf(f.token)),
      ]);
      accountRelayerFees(t, inputs, ownOut);
      let hadShortfall = false;
      for (const tok of depTokens) {
        const dep = t.depositsIn.filter((d) => tokenOf(d.token) === tok).reduce((s, d) => s + d.amount, 0n);
        const ownAmt = ownOut.get(tok) ?? 0n;
        const depPayouts = t.payouts.filter((p) => tokenOf(p.token) === tok);
        const depPayoutSum = depPayouts.reduce((s, p) => s + p.amount, 0n);
        const depFeeSum = t.relayerFees.filter((f) => tokenOf(f.token) === tok).reduce((s, f) => s + f.amount, 0n);
        const inflowAmt = dep > ownAmt ? dep : ownAmt;

        if (deposit && ownAmt > dep && t.depositsIn.length > 0) {
          fail(`${t.txHash}: note value ${ownAmt} exceeds the deposited ${dep}`);
        }
        if (input.periodStartBlock !== undefined && (t.blockNumber ?? 0) < input.periodStartBlock) add(opening, tok, inflowAmt);
        else add(inflow, tok, inflowAmt);

        if (!deposit) {
          nonPayroll.push({ txHash: t.txHash, token: tok, amount: inflowAmt, kind: "non_deposit_inflow" });
          fail(`${t.txHash}: value entered the account outside a deposit (non-payroll inflow)`);
        } else if (!fromPayer) {
          nonPayroll.push({ txHash: t.txHash, token: tok, amount: inflowAmt, kind: "foreign_deposit" });
          fail(`${t.txHash}: deposit was funded by an address other than the payer wallet`);
        }
        if (!allowed.has(tok)) fail(`${t.txHash}: token ${tok} is not allowed for this period`);

        for (const p of depPayouts) {
          nonPayroll.push({ txHash: t.txHash, token: tok, amount: p.amount, kind: "public_payout", to: p.to });
          fail(`${t.txHash}: deposit transaction paid out ${p.amount} of ${tok} to ${p.to}`);
        }
        const shortfall = inflowAmt - ownAmt - depPayoutSum - depFeeSum;
        if (shortfall > 0n) {
          hadShortfall = true;
          nonPayroll.push({ txHash: t.txHash, token: tok, amount: shortfall, kind: "unexplained_private_output" });
          fail(`${t.txHash}: deposit shortfall of ${shortfall} ${tok} went to unlisted output(s)`);
        } else if (shortfall < 0n) {
          fail(`${t.txHash}: outputs exceed deposited ${tok} by ${-shortfall} (inconsistent data)`);
        }
      }
      if (t.circom && !hadShortfall && t.circom.outputs.some((o) => o.emitted && !own.has(o.commitment))) {
        fail(`${t.txHash}: deposit transaction emitted an unlisted private commitment`);
      }
      txList.push({ txHash: t.txHash, url: `https://bscscan.com/tx/${t.txHash}`, role: deposit ? "deposit" : "inflow", problems });
      continue;
    }

    // Spend transaction period & coverage boundary enforcement (VR-03)
    let outOfPeriod = false;
    if (input.periodStartBlock !== undefined && (t.blockNumber === undefined || t.blockNumber < input.periodStartBlock)) {
      fatal.push(`spend transaction block ${t.blockNumber ?? "unknown"} predates periodStartBlock ${input.periodStartBlock}`);
      outOfPeriod = true;
    }
    if (input.coverage && (t.blockNumber === undefined || t.blockNumber < input.coverage.fromBlock || t.blockNumber > input.coverage.toBlock)) {
      fatal.push(`spend transaction block ${t.blockNumber ?? "unknown"} is outside coverage [${input.coverage.fromBlock}, ${input.coverage.toBlock}]`);
      outOfPeriod = true;
    }

    problems.push(...fatal);
    if (fatal.length > 0) {
      fatalTx.set(k(t.txHash), fatal);
      fail(`${t.txHash}: ${fatal.join("; ")}`);
    }

    txList.push({ txHash: t.txHash, url: `https://bscscan.com/tx/${t.txHash}`, role: "spend", problems });
    accountRelayerFees(t, inputs, ownOut);
    const outflow = new Map<string, bigint>();
    for (const p of t.payouts) {
      if (!outOfPeriod) {
        payouts.push({ tx: t, to: p.to, token: tokenOf(p.token), amount: p.amount, logIndex: p.logIndex, used: false });
      } else {
        nonPayroll.push({ txHash: t.txHash, token: tokenOf(p.token), amount: p.amount, kind: "public_payout", to: p.to });
      }
      add(outflow, tokenOf(p.token), p.amount);
    }
    // Only a transact() call lets us tell the relayer fee from a payout; other shapes count every transfer out as outflow.
    if (t.kind === "transact") {
      for (const f of t.relayerFees) add(outflow, tokenOf(f.token), f.amount);
    }
    for (const [tok, inp] of inputs) {
      const r = inp - (ownOut.get(tok) ?? 0n) - (outflow.get(tok) ?? 0n);
      if (r < 0n) fail(`${t.txHash}: outputs exceed inputs for ${tok} by ${-r} (inconsistent data)`);
      if (r !== 0n) residual.set(`${k(t.txHash)}|${tok}`, r);
    }
    for (const [tok, o] of outflow) if (!inputs.has(tok) && o > 0n) fail(`${t.txHash}: ${o} of ${tok} left Hinkal without a matching note input`);
    if (!outOfPeriod) {
      spendTxs.push(t);
      if (t.circom) {
        for (const o of t.circom.outputs) {
          if (o.emitted && !own.has(o.commitment)) privOuts.push({ tx: t, commitment: o.commitment, used: false });
        }
      }
    }
  }

  // ---- 4/5. line matching, in manifest order
  const results: LineResult[] = [];
  const sortedLines = [...input.lines].sort((a, b) => a.seq - b.seq);
  const timeline = spendTxs; // chronological
  const line_fail = (l: ManifestLine, why: string, extra: Partial<LineResult> = {}): LineResult => ({
    seq: l.seq,
    lineId: l.lineId,
    verdict: "FAIL",
    reasons: [why],
    ...extra,
  });

  for (const l of sortedLines) {
    const tok = tokenOf(l.token);
    if (!allowed.has(tok)) {
      results.push(line_fail(l, `token ${l.token} is not allowed`));
      continue;
    }
    if (l.method === "public" || l.method === "private_routing") {
      const hit = payouts.find((p) => !p.used && sameAddr(p.to, l.address) && p.token === tok && p.amount === l.amount);
      if (!hit) {
        const near = payouts.find((p) => !p.used && sameAddr(p.to, l.address) && p.token === tok);
        results.push(
          line_fail(
            l,
            near
              ? `AMOUNT_MISMATCH: ${near.amount} was sent to ${l.address}, manifest says ${l.amount}`
              : "NOT_PAID: no transfer from Hinkal to this address with this amount",
          ),
        );
        continue;
      }
      hit.used = true;
      const bad = fatalTx.get(k(hit.tx.txHash));
      results.push(
        bad
          ? line_fail(l, `TX_INVALID: ${bad.join("; ")}`, { txHash: hit.tx.txHash })
          : { seq: l.seq, lineId: l.lineId, verdict: "PASS", reasons: [], txHash: hit.tx.txHash, event: { kind: "transfer", logIndex: hit.logIndex } },
      );
      continue;
    }
    // private line
    let matched: LineResult | undefined;
    for (const t of timeline) {
      if (!t.circom) continue;
      let c: bigint;
      try {
        c = await recompute({ amount: l.amount, token: l.token, recipientPrivateAddress: l.address, timeStamp: t.circom.timeStamp });
      } catch (e) {
        matched = line_fail(l, `recipient address unusable: ${(e as Error).message}`);
        break;
      }
      const o = privOuts.find((x) => !x.used && x.tx === t && x.commitment === c);
      if (o) {
        o.used = true;
        const key = `${k(t.txHash)}|${tok}`;
        residual.set(key, (residual.get(key) ?? 0n) - l.amount);
        const bad = fatalTx.get(k(t.txHash));
        matched = bad
          ? line_fail(l, `TX_INVALID: ${bad.join("; ")}`, { txHash: t.txHash })
          : { seq: l.seq, lineId: l.lineId, verdict: "PASS", reasons: [], txHash: t.txHash, event: { kind: "commitment", commitment: "0x" + c.toString(16) } };
        break;
      }
    }
    if (matched) {
      results.push(matched);
      continue;
    }
    // Could not be confirmed by recomputation. Amount-only evidence from a transaction whose shape we cannot read?
    const unsupported = timeline.find((t) => !t.circom && (residual.get(`${k(t.txHash)}|${tok}`) ?? 0n) === l.amount);
    if (unsupported) {
      residual.set(`${k(unsupported.txHash)}|${tok}`, 0n);
      results.push({
        seq: l.seq,
        lineId: l.lineId,
        verdict: "UNVERIFIED_RECIPIENT",
        reasons: ["amount matches an outflow of an unsupported transaction shape; recipient not verified"],
        txHash: unsupported.txHash,
      });
      continue;
    }
    const sized = [...residual.entries()].find(([key, v]) => key.endsWith(`|${tok}`) && v === l.amount);
    results.push(
      line_fail(
        l,
        sized
          ? "RECIPIENT_MISMATCH: an output of this size and token exists, but it is not addressed to the listed private address"
          : "NOT_PAID: no output of any account transaction hashes to this recipient and amount",
      ),
    );
  }

  // ---- non-payroll outflows
  for (const p of payouts) {
    if (p.used) continue;
    if (input.payerAddress && sameAddr(p.to, input.payerAddress) && allowed.has(p.token)) {
      add(refundMap, p.token, p.amount);
      continue;
    }
    nonPayroll.push({ txHash: p.tx.txHash, token: p.token, amount: p.amount, kind: "public_payout", to: p.to });
    fail(`${p.tx.txHash}: ${p.amount} of ${p.token} was sent to ${p.to}, which is not on the manifest`);
  }
  for (const [key, v] of residual) {
    if (v === 0n) continue;
    const [txh, tok] = key.split("|") as [string, string];
    if (v > 0n) {
      nonPayroll.push({ txHash: txh, token: tok, amount: v, kind: "unexplained_private_output" });
      fail(`${txh}: ${v} of ${tok} left the account in private output(s) that match no manifest line`);
    }
  }

  // ---- 7. conservation per token
  const tokens = new Set<string>([...inflow.keys(), ...opening.keys(), ...fees.keys(), ...allowed]);
  for (const n of notes) tokens.add(tokenOf(n.token));
  const conservation: TokenConservation[] = [];
  for (const tok of [...tokens].sort()) {
    // A line that matched an on-chain payment (PASS, or FAIL through an invalid tx) left the account there.
    const linePaid = results
      .filter((r) => r.verdict === "PASS" || (r.verdict === "FAIL" && r.txHash))
      .reduce((s, r) => s + (input.lines.find((l) => l.seq === r.seq && tokenOf(l.token) === tok)?.amount ?? 0n), 0n);
    const lineUnverified = results
      .filter((r) => r.verdict === "UNVERIFIED_RECIPIENT")
      .reduce((s, r) => s + (input.lines.find((l) => l.seq === r.seq && tokenOf(l.token) === tok)?.amount ?? 0n), 0n);
    const closing = notes.filter((n) => !n.spentTx && tokenOf(n.token) === tok).reduce((s, n) => s + n.amount, 0n);
    const np = nonPayroll
      .filter((x) => x.token === tok && (x.kind === "public_payout" || x.kind === "unexplained_private_output" || x.kind === "excess_relayer_fee"))
      .reduce((s, x) => s + x.amount, 0n);
    const c: TokenConservation = {
      token: tok,
      opening: opening.get(tok) ?? 0n,
      inflows: inflow.get(tok) ?? 0n,
      linePaid,
      lineUnverified,
      fees: fees.get(tok) ?? 0n,
      refunds: refundMap.get(tok) ?? 0n,
      nonPayroll: np,
      closing,
      difference: 0n,
    };
    c.difference = c.opening + c.inflows - (c.linePaid + c.lineUnverified + c.fees + c.refunds + c.nonPayroll + c.closing);
    if (c.difference !== 0n) fail(`conservation for ${tok} is off by ${c.difference}`);
    if (input.depositPlan) {
      const planned = Object.entries(input.depositPlan).find(([a]) => k(a) === tok)?.[1];
      if (planned !== undefined && c.inflows !== planned) {
        fail(`inflows for ${tok} (${c.inflows}) do not match signed depositPlan (${planned})`);
      }
    }
    conservation.push(c);
  }

  // ---- 8. parentLineId aggregation for denomination-split manifests
  const lineBySeq = new Map(sortedLines.map((l) => [l.seq, l]));
  for (const r of results) {
    const src = lineBySeq.get(r.seq);
    if (src?.parentLineId) r.parentLineId = src.parentLineId;
  }
  const hasSplitParents = sortedLines.some((l) => Boolean(l.parentLineId)) || Boolean(input.expectedParentTotals && Object.keys(input.expectedParentTotals).length > 0);
  let parentLineSummary: ParentLineReconciliation[] | undefined;
  if (hasSplitParents) {
    const groups = new Map<string, { payee: string; token: string; childLines: ManifestLine[]; childResults: LineResult[] }>();
    for (const l of sortedLines) {
      if (!l.parentLineId) continue;
      const g = groups.get(l.parentLineId) ?? { payee: l.payee, token: l.token, childLines: [], childResults: [] };
      g.childLines.push(l);
      const res = results.find((r) => r.seq === l.seq);
      if (res) g.childResults.push(res);
      groups.set(l.parentLineId, g);
    }
    const allParentIds = new Set<string>([...groups.keys(), ...Object.keys(input.expectedParentTotals ?? {})]);
    parentLineSummary = [];
    for (const pid of [...allParentIds].sort()) {
      const g = groups.get(pid);
      const hasExplicitExpected = input.expectedParentTotals !== undefined && Object.prototype.hasOwnProperty.call(input.expectedParentTotals, pid);
      if (!hasExplicitExpected && g) {
        warnings.push(
          `parentLineId ${pid}: expectedParentTotals not provided; expected total inferred from manifest child legs (pass --original-manifest / expectedParentTotals to verify against pre-split salaries)`,
        );
      }
      const expectedTotalWei = hasExplicitExpected ? input.expectedParentTotals![pid]! : g ? g.childLines.reduce((s, l) => s + l.amount, 0n) : 0n;
      if (!g) {
        const why = `parentLineId ${pid}: expected ${expectedTotalWei} wei but no split legs were present in manifest`;
        fail(why);
        parentLineSummary.push({
          parentLineId: pid,
          payee: "",
          token: "",
          childLineIds: [],
          expectedTotalWei,
          paidTotalWei: 0n,
          verdict: "FAIL",
          reasons: [why],
        });
        continue;
      }
      const paidTotalWei = g.childResults
        .filter((r) => r.verdict === "PASS")
        .reduce((s, r) => s + (g.childLines.find((l) => l.seq === r.seq)?.amount ?? 0n), 0n);
      const pReasons: string[] = [];
      for (const r of g.childResults) {
        if (r.verdict !== "PASS") pReasons.push(`child ${r.lineId}: ${r.verdict} (${r.reasons.join("; ")})`);
      }
      if (paidTotalWei !== expectedTotalWei) {
        const msg = `parentLineId ${pid}: verified split legs sum to ${paidTotalWei} wei, expected ${expectedTotalWei} wei`;
        pReasons.push(msg);
        fail(msg);
      }
      const verdict: LineVerdict =
        pReasons.length === 0
          ? "PASS"
          : g.childResults.some((r) => r.verdict === "INCOMPLETE")
            ? "INCOMPLETE"
            : "FAIL";
      parentLineSummary.push({
        parentLineId: pid,
        payee: g.payee,
        token: g.token,
        childLineIds: g.childLines.map((l) => l.lineId),
        expectedTotalWei,
        paidTotalWei,
        verdict,
        reasons: pReasons,
      });
    }
  }

  for (const r of results) if (r.verdict === "FAIL") fail(`line ${r.seq} (${r.lineId}): ${r.reasons.join("; ")}`);
  const status: ReportStatus = reasons.length > 0 ? "FAIL" : results.some((r) => r.verdict === "UNVERIFIED_RECIPIENT") ? "UNVERIFIED" : "PASS";
  return finish(status, results, conservation, parentLineSummary);
}
