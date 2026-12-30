import type { ManifestLine } from "./manifest.js";
import { formatExactWeiDecimal } from "./manifest.js";

export type FirewallSeverity = "HIGH" | "MEDIUM" | "LOW";

export interface FirewallFinding {
  code:
    | "FEE_REVEALS_AMOUNT"
    | "PUBLIC_REFUND_LINKS_DEPOSIT"
    | "PUBLIC_FUNDING_LINK"
    | "DEPOSIT_TO_FIRST_SPEND_DELAY"
    | "PUBLIC_PAYOUT_LINKABILITY"
    | "MISSING_TIMING_SPREAD"
    | "EXACT_DEPOSIT_FINGERPRINT"
    | "IDENTICAL_PUBLIC_AMOUNTS"
    | "PAYER_IDENTITY_REUSE"
    | "UTXO_FRAGMENTATION";
  severity: FirewallSeverity;
  title: string;
  leaks: string;
  visibleTo: string;
  evidence: string;
  mitigation: string;
}

/**
 * Empirical BSC Mainnet Hinkal Shallow-Pool Linkability Study (measured from local BSC mainnet fixtures).
 * Dataset 1: 400k-block Hinkal event log slice (blocks 139,690,231..139,968,221, ~34.7h active span): 44 txs (12 deposits, 32 spends).
 * Dataset 2: Complete leaf-0..1,336 NewCommitment archive (blocks 112,880,948..139,968,208): ~9.5 leaves/day average, 0..33/day in final 7 days.
 */
export const BSC_SHALLOW_POOL_EMPIRICAL = {
  blockRange: "139,690,231 – 139,968,221",
  spanHours: 34.7,
  totalTxs: 44,
  deposits: 12,
  spends: 32,
  fullArchiveLeaves: 1337,
  avgLeavesPerDay: 9.5,
  recent7DayLeavesRange: "0 – 33 / day",
  nearestDepositToSpendMedianBlocks: 3697,
  nearestDepositToSpendMinBlocks: 13,
  spendsWithin15mOfDepositPct: 50.0,
  spendsWithin1hOfDepositPct: 84.4,
  windows: [
    { label: "15 min", blocks: 2_000, pctLe3Candidates: 100.0, medianCandidates: 1, p90Candidates: 2, zeroCandidateSpends: 16 },
    { label: "1 hour", blocks: 8_000, pctLe3Candidates: 100.0, medianCandidates: 2, p90Candidates: 2, zeroCandidateSpends: 5 },
    { label: "6 hours", blocks: 48_000, pctLe3Candidates: 65.6, medianCandidates: 2, p90Candidates: 5, zeroCandidateSpends: 2 },
    { label: "24 hours", blocks: 192_000, pctLe3Candidates: 18.8, medianCandidates: 4, p90Candidates: 7, zeroCandidateSpends: 0 },
  ],
  sampleMethodologyNote:
    "n = 32 spends across 44 txs (12 deposits, 32 spends). In the 15 min window, 16/32 spends had 0 candidate deposits in-window (meaning their source deposit occurred earlier). Reproduce via scripts/analyze-shallow-pool.mjs.",
} as const;

export interface PrivacyFirewallInput {
  lines: ManifestLine[];
  depositAmount: bigint;
  estimatedFees: bigint;
  /** Relayer variable fee bps (Hinkal default: 25 bps). */
  feeBps: number;
  /** Whether leftover shielded balance is withdrawn publicly back to the deposit address at period close. */
  publicRefundToPayer: boolean;
  /** Whether the single-period wallet was funded via a public transfer from a treasury wallet. */
  publicTreasuryFunding: boolean;
  /** Planned delay in minutes between shielding deposit and first spend (0 = immediate). */
  depositToFirstSpendMinutes: number;
  /** Planned randomized spread window in minutes across public withdrawals (0 = none; advisory only unless enforced). */
  spreadMinutes: number;
  /** Whether the payer wallet address was used in any prior payroll period. */
  reusedPayerAddress: boolean;
  /** Number of unspent UTXOs in the shielded account. */
  unspentUtxoCount: number;
  /** Optional: true when private payouts have been split into standard denomination buckets via Veilroll's denomination splitter. */
  denominationSplitApplied?: boolean;
  decimals?: number;
}

export interface PrivacyFirewallReport {
  highCount: number;
  mediumCount: number;
  lowCount: number;
  findings: FirewallFinding[];
  empiricalBaseline: typeof BSC_SHALLOW_POOL_EMPIRICAL;
  /** Explicit disclosure: no synthetic 0-100 score is computed because composite scores hide concrete leakage surfaces. */
  noCompositeScoreNote: string;
}

/**
 * Evaluates a payroll plan against data-backed Hinkal BSC shallow-pool privacy rules.
 * Intentionally emits concrete leakage findings (no fake 0-100 composite score).
 */
export function evaluatePrivacyFirewall(input: PrivacyFirewallInput): PrivacyFirewallReport {
  const decimals = input.decimals ?? 18;
  const findings: FirewallFinding[] = [];
  const privateLines = input.lines.filter((l) => l.method === "private");
  const publicLines = input.lines.filter((l) => l.method === "public" || l.method === "private_routing");
  const totalLines = input.lines.reduce((s, l) => s + l.amount, 0n);

  // 1. Relayer variable fee leaks private transfer amounts (HIGH; partially mitigated to MEDIUM only when >=2 private payees are split into standard buckets)
  if (privateLines.length > 0 && input.feeBps > 0) {
    if (input.denominationSplitApplied && privateLines.length >= 2) {
      findings.push({
        code: "FEE_REVEALS_AMOUNT",
        severity: "MEDIUM",
        title: "Relayer fee reveals standard bucket size per leg (partially mitigated via multi-payee denomination splitting)",
        leaks: "Individual standard bucket denomination per leg; leg-summation remains feasible if runner executes unsplit or within a narrow window",
        visibleTo: "Public BSC observers (ERC-20 Transfer from Hinkal to relayer)",
        evidence: `Advisory denomination splitting breaks 1:1 single-tx inversion of BSC's ${input.feeBps} bps flatFee surcharge across ${privateLines.length} private payees. Because @veilroll/runner live executes the signed manifest lines sequentially, operators must sign and schedule the expanded split legs over 24h using a private CSPRNG seed to realize this mitigation on-chain.`,
        mitigation:
          "Sign the split-leg manifest, interleave >=2 private payees with a CSPRNG shuffle over a 24h window, and keep unused surplus shielded.",
      });
    } else {
      findings.push({
        code: "FEE_REVEALS_AMOUNT",
        severity: "HIGH",
        title: "Public relayer fee reveals exact private transfer amount via same-period gas baseline",
        leaks: "Exact or near-exact USD value of every relayed private-to-private transfer",
        visibleTo: "Public BSC observers (ERC-20 Transfer from Hinkal to relayer)",
        evidence: `BSC mainnet calldata audit (variableRate = 0): Hinkal embeds a ${input.feeBps} bps (${(input.feeBps / 100).toFixed(2)}%) surcharge inside the public flatFee. On our own live mainnet proof, L001 private transfer (0xad37…ce3d) paid 0.022208 USDT vs simultaneous L002 public baseline 0.020208 USDT — subtracting the baseline yields 0.0020 / 0.0025 = 0.800 USDT exact.`,
        mitigation:
          "Split >=2 private payees into fixed standard denomination buckets (sign split legs into the manifest) and execute over a CSPRNG-shuffled 24h schedule; single-payee batches remain vulnerable to leg summation in shallow pools.",
      });
    }
  }

  // 2. Public refund back to the deposit address links deposit and end-of-period outflow (HIGH)
  const expectedSurplus = input.depositAmount - totalLines - input.estimatedFees;
  if (input.publicRefundToPayer && expectedSurplus > 0n) {
    findings.push({
      code: "PUBLIC_REFUND_LINKS_DEPOSIT",
      severity: "HIGH",
      title: "Public refund back to payer address exposes exact net payroll spend",
      leaks: `Net period spend (~${formatExactWeiDecimal(totalLines + input.estimatedFees, decimals)} USDT) and period close timestamp`,
      visibleTo: "Public BSC observers",
      evidence: `Public deposit (${formatExactWeiDecimal(input.depositAmount, decimals)}) minus public refund (~${formatExactWeiDecimal(expectedSurplus, decimals)}) to the same address equals total payroll + fees, bracketing every intermediate spend in a ~9.5 leaves/day pool.`,
      mitigation:
        "Keep surplus shielded as a change note and privately transfer it to the next period's fresh shielded identity instead of publicly withdrawing back to the deposit wallet.",
    });
  }

  // 3. Public treasury -> single-period wallet -> public deposit link (HIGH)
  if (input.publicTreasuryFunding) {
    findings.push({
      code: "PUBLIC_FUNDING_LINK",
      severity: "HIGH",
      title: "Public treasury funding links the fresh single-period wallet to the company",
      leaks: "Corporate treasury identity behind the single-period Hinkal deposit",
      visibleTo: "Public BSC observers",
      evidence:
        "Funding chain Treasury -> fresh single-period EOA -> Hinkal deposit is 100% public on BSC. Single-period wallets scope the auditor's viewing key, but do not hide the employer from public chain observers.",
      mitigation:
        "Next milestone: shield treasury funds once into a corporate Hinkal balance and fund each period identity via private-to-private transfer (requires signed private-inflow reconciliation support).",
    });
  }

  // 4. Deposit-to-first-spend short delay (HIGH if <= 15m, MEDIUM if <= 6h)
  if (input.depositToFirstSpendMinutes <= 15) {
    findings.push({
      code: "DEPOSIT_TO_FIRST_SPEND_DELAY",
      severity: "HIGH",
      title: "Immediate spend after deposit creates an almost-unique timing match",
      leaks: "Direct timing link between shielding deposit and first payout",
      visibleTo: "Public BSC observers",
      evidence: `BSC mainnet 400k-block study: within 15 min (2,000 blocks), 100% of spends had <=3 candidate deposits (median 1). Wait >=6h–24h (24h reduces <=3 candidates to 18.8%, median 4).`,
      mitigation: "Wait at least 6 to 24 hours between funding deposit and first payroll spend so new pool deposits accumulate.",
    });
  } else if (input.depositToFirstSpendMinutes < 360) {
    findings.push({
      code: "DEPOSIT_TO_FIRST_SPEND_DELAY",
      severity: "MEDIUM",
      title: "Short delay (< 6 hours) between deposit and first spend in shallow pool",
      leaks: "Narrow candidate deposit anonymity set (median 2 deposits within 1h–6h)",
      visibleTo: "Public BSC observers",
      evidence: `BSC mainnet 400k-block study: at 1h, 100% of spends still had <=3 candidate deposits; at 6h, 65.6% still had <=3.`,
      mitigation: "Fund the single-period shielded wallet 24 hours before running payroll payouts.",
    });
  }

  // 5. Public-address payouts expose recipient & exact amount on BscScan
  if (publicLines.length > 0) {
    const publicRatioPct = Math.round((publicLines.length / Math.max(1, input.lines.length)) * 100);
    findings.push({
      code: "PUBLIC_PAYOUT_LINKABILITY",
      severity: publicRatioPct >= 50 ? "HIGH" : "MEDIUM",
      title: `${publicLines.length}/${input.lines.length} lines (${publicRatioPct}%) pay public addresses directly`,
      leaks: "Exact recipient address and exact USDT amount for every public withdrawal",
      visibleTo: "Public BSC observers & Hinkal relayer",
      evidence: `Private-to-public withdrawals emit public ERC-20 Transfer(Hinkal -> payee) logs. In a ~9.5 leaves/day pool, public withdrawals within 1h match <=3 candidate deposits 100% of the time.`,
      mitigation: "Switch contractors to Hinkal private stealth addresses (Private->Private) so they withdraw on their own schedule.",
    });

    // 6. Missing timing spread across public withdrawals
    if (publicLines.length >= 2 && input.spreadMinutes < 360) {
      findings.push({
        code: "MISSING_TIMING_SPREAD",
        severity: "MEDIUM",
        title: `Public withdrawal spread window (${input.spreadMinutes} min) is below 6h shallow-pool threshold`,
        leaks: "Batch clustering of multiple public payouts belonging to the same payroll run",
        visibleTo: "Public BSC observers",
        evidence:
          "Multiple public withdrawals landing minutes apart reveal headcount and batch structure. Note: spreadMinutes is a planning/scheduling recommendation; the runner CLI does not enforce automated delayed execution unless scheduled externally.",
        mitigation: "Spread public withdrawals over 6–24 hours (360–1,440 min) or convert recipients to private stealth transfers.",
      });
    }

    // 7. Identical round public amounts
    const amountCounts = new Map<string, number>();
    for (const l of publicLines) {
      const k = l.amount.toString();
      amountCounts.set(k, (amountCounts.get(k) ?? 0) + 1);
    }
    const repeated = [...amountCounts.values()].filter((c) => c >= 2).length;
    if (repeated > 0) {
      findings.push({
        code: "IDENTICAL_PUBLIC_AMOUNTS",
        severity: "LOW",
        title: "Repeated identical amounts across public withdrawals create a batch fingerprint",
        leaks: "Likely shared employer across equal-amount public withdrawals",
        visibleTo: "Public BSC observers",
        evidence: `${repeated} distinct amount value(s) appear multiple times across public payout lines.`,
        mitigation: "Use private stealth transfers for uniform contractor retainers.",
      });
    }
  }

  // 8. Exact deposit amount matches payroll total
  if (totalLines > 0n && input.depositAmount > 0n) {
    const required = totalLines + input.estimatedFees;
    if (input.depositAmount >= required) {
      const headroomBps = ((input.depositAmount - required) * 10_000n) / totalLines;
      if (headroomBps < 500n) {
        findings.push({
          code: "EXACT_DEPOSIT_FINGERPRINT",
          severity: "MEDIUM",
          title: "Deposit amount closely matches payroll total (< 5% buffer)",
          leaks: "Total payroll budget directly from the public deposit Transfer",
          visibleTo: "Public BSC observers",
          evidence: `Deposit headroom above lines + fees is ${(Number(headroomBps) / 100).toFixed(2)}% (< 5% threshold).`,
          mitigation: "Deposit a round surplus buffer AND keep the unused remainder shielded (do not publicly refund it to the same wallet).",
        });
      }
    }
  }

  // 9. Payer identity reuse across periods
  if (input.reusedPayerAddress) {
    findings.push({
      code: "PAYER_IDENTITY_REUSE",
      severity: "HIGH",
      title: "Payer wallet reused across multiple payroll periods",
      leaks: "Full multi-period payment history to any single-period auditor",
      visibleTo: "All prior and current auditors holding nullifyingKey",
      evidence: "Hinkal's getNullifyingKey() has no time-range scope; reusing an address exposes every past and future period to any auditor.",
      mitigation: "Generate a fresh single-period EVM wallet for every payroll cycle and retire it permanently at close.",
    });
  }

  // 10. UTXO fragmentation approaching 6-input circuit cap
  if (input.unspentUtxoCount > 4) {
    findings.push({
      code: "UTXO_FRAGMENTATION",
      severity: "MEDIUM",
      title: `Shielded account has ${input.unspentUtxoCount} unspent UTXOs (Hinkal hard cap: 6 inputs/tx)`,
      leaks: "Extra consolidation transactions increase timing footprint and relayer fee cost",
      visibleTo: "Operational reliability & relayer observers",
      evidence: "Hinkal circuits cap inputs at 6 UTXOs per transaction (UTXO_LIMITATIONS).",
      mitigation: "Fund each period with a single clean deposit note instead of multiple partial top-ups.",
    });
  }

  return {
    highCount: findings.filter((f) => f.severity === "HIGH").length,
    mediumCount: findings.filter((f) => f.severity === "MEDIUM").length,
    lowCount: findings.filter((f) => f.severity === "LOW").length,
    findings,
    empiricalBaseline: BSC_SHALLOW_POOL_EMPIRICAL,
    noCompositeScoreNote:
      "Veilroll intentionally omits synthetic 0–100 privacy scores. Each concrete leakage surface is reported individually with its observer and BSC mainnet empirical basis.",
  };
}
