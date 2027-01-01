import {
  USDT_BSC,
  buildManifestRoot,
  compileDenominationSplitAndSchedule,
  evaluatePrivacyFirewall,
  formatTokenAmount,
  parseAmount,
  parseManifestCsv,
  type DelayWindowPreset,
  type DenominationScheduleResult,
  type ManifestLine,
  type PrivacyFirewallReport,
} from "@veilroll/core/src/index.js";

export interface PlannerSettings {
  period: string;
  perLineMaxUsdt: string;
  totalMaxUsdt: string;
  depositUsdt: string;
  flatFeeUsdt: string;
  feeBps: number;
  refundReserveUsdt: string;
  unspentUtxoCount: number;
  priorJournalCommittedUsdt: string;
  publicRefundToPayer: boolean;
  publicTreasuryFunding: boolean;
  depositToFirstSpendMinutes: number;
  spreadMinutes: number;
  reusedPayerAddress: boolean;
  denominationSplitEnabled: boolean;
  windowPreset: DelayWindowPreset;
}

export type CrashScenario =
  | "clean"
  | "crash_before_send"
  | "crash_after_send_landed"
  | "crash_after_send_uncertain";

export interface PlannerEvaluation {
  ok: boolean;
  errors: string[];
  manifestRoot?: string;
  lines: ManifestLine[];
  totalLines: bigint;
  estimatedFees: bigint;
  depositAmount: bigint;
  refundReserve: bigint;
  headroom: bigint;
  utxoGuardTriggered: boolean;
  journalCapTriggered: boolean;
  journalPreview: string[];
  firewall: PrivacyFirewallReport;
  denominationSchedule: DenominationScheduleResult;
  recoveryState: {
    stepId: string;
    state: "paid" | "recovered" | "unknown";
    autoResendAllowed: false;
    actionRequired: string;
    cliCommand?: string;
  };
}

export const DEFAULT_PLANNER_SETTINGS: PlannerSettings = {
  period: "2026-12",
  perLineMaxUsdt: "3000",
  totalMaxUsdt: "7000",
  depositUsdt: "6500",
  flatFeeUsdt: "0.0205",
  feeBps: 25,
  refundReserveUsdt: "1",
  unspentUtxoCount: 3,
  priorJournalCommittedUsdt: "0",
  publicRefundToPayer: true,
  publicTreasuryFunding: true,
  depositToFirstSpendMinutes: 1,
  spreadMinutes: 0,
  reusedPayerAddress: false,
  denominationSplitEnabled: false,
  windowPreset: "24h",
};

/** Exact settings of our own 2026-12-18 BSC mainnet proof — lets the Firewall honestly self-flag our own demo! */
export const MAINNET_DEMO_PLANNER_SETTINGS: PlannerSettings = {
  period: "2026-12-18-mainnet-proof",
  perLineMaxUsdt: "1",
  totalMaxUsdt: "2.5",
  depositUsdt: "2",
  flatFeeUsdt: "0.0205",
  feeBps: 25,
  refundReserveUsdt: "0.05",
  unspentUtxoCount: 1,
  priorJournalCommittedUsdt: "0",
  publicRefundToPayer: true,
  publicTreasuryFunding: true,
  depositToFirstSpendMinutes: 1, // 125 BSC blocks (~56s) between deposit 140,090,452 and spend 140,090,577
  spreadMinutes: 0,
  reusedPayerAddress: false,
  denominationSplitEnabled: false,
  windowPreset: "24h",
};

export function evaluatePayrollPlan(
  csvText: string,
  settings: PlannerSettings,
  crash: CrashScenario,
): PlannerEvaluation {
  const errors: string[] = [];
  let lines: ManifestLine[] = [];
  let manifestRoot: string | undefined;

  try {
    lines = parseManifestCsv(csvText, { [USDT_BSC]: 18 });
    manifestRoot = buildManifestRoot(lines);
  } catch (e) {
    errors.push(`Manifest CSV error: ${(e as Error).message}`);
  }

  const safeParse = (label: string, v: string, allowZero = false): bigint => {
    const trimmed = v.trim();
    if (allowZero && (trimmed === "0" || trimmed === "0.0" || trimmed === "0.00")) return 0n;
    try {
      return parseAmount(trimmed, 18);
    } catch {
      errors.push(`Invalid ${label}: "${v}"`);
      return 0n;
    }
  };

  const perLineMax = safeParse("perLineMax", settings.perLineMaxUsdt);
  const totalMax = safeParse("totalMax", settings.totalMaxUsdt);
  const depositAmount = safeParse("depositAmount", settings.depositUsdt);
  const flatFee = safeParse("flatFee", settings.flatFeeUsdt, true);
  const refundReserve = safeParse("refundFeeReserve", settings.refundReserveUsdt, true);
  const priorCommitted = safeParse("priorJournalCommitted", settings.priorJournalCommittedUsdt, true);

  let totalLines = 0n;
  let estimatedFees = 0n;
  for (const l of lines) {
    if (perLineMax > 0n && l.amount > perLineMax) {
      errors.push(
        `LimitError: line ${l.lineId} (${formatTokenAmount(l.amount)} USDT) exceeds perLineMax (${formatTokenAmount(perLineMax)} USDT)`,
      );
    }
    totalLines += l.amount;
    estimatedFees += flatFee + (l.amount * BigInt(settings.feeBps)) / 10_000n;
  }

  if (totalMax > 0n && totalLines > totalMax) {
    errors.push(
      `LimitError: lines total (${formatTokenAmount(totalLines)} USDT) exceeds totalMax (${formatTokenAmount(totalMax)} USDT)`,
    );
  }
  if (totalMax > 0n && depositAmount > totalMax) {
    errors.push(
      `LimitError: deposit (${formatTokenAmount(depositAmount)} USDT) exceeds totalMax (${formatTokenAmount(totalMax)} USDT)`,
    );
  }

  const journalCapTriggered = totalMax > 0n && priorCommitted + totalLines > totalMax;
  if (journalCapTriggered) {
    errors.push(
      `JournalCapError: prior journal intents (${formatTokenAmount(priorCommitted)} USDT) + pending lines (${formatTokenAmount(totalLines)} USDT) exceed totalMax (${formatTokenAmount(totalMax)} USDT); rerun bypass blocked`,
    );
  }

  const effectiveRefundReserve = settings.publicRefundToPayer ? refundReserve : 0n;
  const requiredDeposit = totalLines + estimatedFees + effectiveRefundReserve;
  if (depositAmount > 0n && requiredDeposit > depositAmount) {
    errors.push(
      `LimitError: deposit (${formatTokenAmount(depositAmount)} USDT) does not cover lines + estimated fees${settings.publicRefundToPayer ? " + refund reserve" : ""} (${formatTokenAmount(requiredDeposit)} USDT)`,
    );
  }

  const utxoGuardTriggered = settings.unspentUtxoCount > 6;
  if (utxoGuardTriggered) {
    errors.push(
      `UtxoLimitError: ${settings.unspentUtxoCount} unspent UTXOs exceed Hinkal's 6-input limit; run note consolidation before spending`,
    );
  }

  const denominationSchedule = compileDenominationSplitAndSchedule({
    lines,
    windowPreset: settings.windowPreset,
    decimals: 18,
    feeBps: settings.feeBps,
    baseFlatFeeWei: flatFee > 0n ? flatFee : 20_208_000_000_000_000n,
    seed: `preview-only-${settings.period}-${settings.windowPreset}`,
  });

  const firewall = evaluatePrivacyFirewall({
    lines,
    depositAmount,
    estimatedFees,
    feeBps: settings.feeBps,
    publicRefundToPayer: settings.publicRefundToPayer,
    publicTreasuryFunding: settings.publicTreasuryFunding,
    depositToFirstSpendMinutes: settings.depositToFirstSpendMinutes,
    spreadMinutes: settings.spreadMinutes,
    reusedPayerAddress: settings.reusedPayerAddress,
    unspentUtxoCount: settings.unspentUtxoCount,
    denominationSplitApplied:
      settings.denominationSplitEnabled && denominationSchedule.metrics.multiPayeeMixingAchieved,
    decimals: 18,
  });

  const targetLine = lines[1] ?? lines[0];
  const stepLabel = targetLine ? `line:${targetLine.lineId}` : "line:PAY-02";
  const amountStr = targetLine ? targetLine.amount.toString() : "1850000000000000000000";

  const intentRecord = JSON.stringify({
    t: "intent",
    step: { kind: "line", id: targetLine?.lineId ?? "PAY-02" },
    method: targetLine?.method ?? "private",
    amount: amountStr,
    inputsCount: Math.min(settings.unspentUtxoCount, 6),
    attempt: 1,
    fsync: true,
    ts: "2026-12-18T15:39:28.000Z",
  });

  const journalPreview: string[] = [intentRecord];
  let recoveryState: PlannerEvaluation["recoveryState"];

  if (crash === "clean") {
    journalPreview.push(
      JSON.stringify({
        t: "result",
        step: { kind: "line", id: targetLine?.lineId ?? "PAY-02" },
        attempt: 1,
        txHash: "0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d",
        block: 140090577,
        success: true,
        effectVerified: true,
        ts: "2026-12-18T15:39:52.000Z",
      }),
    );
    recoveryState = {
      stepId: stepLabel,
      state: "paid",
      autoResendAllowed: false,
      actionRequired: "Confirmed on-chain with spent nullifier visible in local account view. Step closed.",
    };
  } else if (crash === "crash_before_send") {
    recoveryState = {
      stepId: stepLabel,
      state: "unknown",
      autoResendAllowed: false,
      actionRequired:
        "Process terminated after fsync(intent) before relay broadcast. Runner refuses to auto-resend (NeedsHumanError) until operator verifies nullifiers on-chain and records an explicit decision.",
      cliCommand: `veilroll confirm --config settings.json --step ${stepLabel} --decision resend --note "verified unspent on dual BSC RPC"`,
    };
  } else if (crash === "crash_after_send_landed") {
    journalPreview.push(
      JSON.stringify({
        t: "result",
        step: { kind: "line", id: targetLine?.lineId ?? "PAY-02" },
        attempt: 1,
        txHash: "0xad37a5943957863fbc88f1625c0f44b82c4ab6a7259b33127f014f8e5506ce3d",
        block: 140090577,
        success: true,
        recovered: true,
        ts: "2026-12-18T15:40:11.000Z",
      }),
    );
    recoveryState = {
      stepId: stepLabel,
      state: "recovered",
      autoResendAllowed: false,
      actionRequired:
        "Process died before writing result, but restart scanned BSC Nullified logs locally and found the input nullifier spent. Automatically reconciled as recovered:true — zero double-payment possible.",
    };
  } else {
    recoveryState = {
      stepId: stepLabel,
      state: "unknown",
      autoResendAllowed: false,
      actionRequired:
        "Relayer timed out and no spent nullifier is visible yet. Runner halts the entire batch (NeedsHumanError) before touching subsequent lines so a delayed tx can never cause double pay.",
      cliCommand: `veilroll confirm --config settings.json --step ${stepLabel} --decision paid --tx 0x... --note "confirmed late landing on BscScan"`,
    };
  }

  return {
    ok: errors.length === 0,
    errors,
    manifestRoot,
    lines,
    totalLines,
    estimatedFees,
    depositAmount,
    refundReserve,
    headroom: depositAmount - requiredDeposit,
    utxoGuardTriggered,
    journalCapTriggered,
    journalPreview,
    firewall,
    denominationSchedule,
    recoveryState,
  };
}
