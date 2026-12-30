import { BSC_SHALLOW_POOL_EMPIRICAL } from "./firewall.js";
import type { ManifestLine } from "./manifest.js";
import { formatExactWeiDecimal } from "./manifest.js";
import { sha256Hex } from "./util.js";

/**
 * Anti-25 bps `flatFee` Denomination-Splitting & Exponential/Poisson Randomized Delay Compiler.
 *
 * Addresses the BSC mainnet side-channel Veilroll v2 self-demonstrated on L001 (0xad37…ce3d):
 * Hinkal sets `variableRate = 0` on BSC and embeds a 25 bps surcharge inside public `flatFee`.
 *
 * Honest scope & limitations:
 * - Splitting breaks 1:1 SINGLE-TRANSACTION exact salary inversion into shared standard buckets.
 * - It does NOT make total payroll invisible when only 1 private payee exists (summing all legs
 *   within a shallow-pool window still recovers that payee's total) or when `runLive` executes an
 *   unsplit manifest. Operators must generate/sign the split manifest and execute legs over an
 *   interleaved multi-payee 24h schedule using a private CSPRNG seed (never a public period name).
 */

export type DelayWindowPreset = "15m" | "30m" | "1h" | "24h";

export const DELAY_WINDOW_MINUTES: Record<DelayWindowPreset, number> = {
  "15m": 15,
  "30m": 30,
  "1h": 60,
  "24h": 1440,
};

export const STANDARD_USDT_BUCKETS: readonly number[] = [1000, 500, 200, 100, 50, 20, 10, 5, 1];
export const MICRO_USDT_BUCKETS: readonly number[] = [1, 0.5, 0.2, 0.1];

export interface DenominationLeg {
  legIndex: number;
  legId: string;
  /** Parent payroll lineId this split leg belongs to (for closed-loop execution & parentLineId reconciliation). */
  parentLineId: string;
  sourceLineId: string;
  sourcePayee: string;
  method: "private" | "public" | "private_routing";
  amountWei: bigint;
  isStandardBucket: boolean;
  bucketLabel: string;
  /** Scheduled delay in minutes after deposit confirmation (exponential inter-arrival scaled to window). */
  offsetMinutes: number;
  /** Incremental inter-arrival wait since previous leg (minutes). */
  interArrivalMinutes: number;
  /** Public relayer fee (flat gas baseline + 25 bps surcharge) visible on BSC. */
  estimatedPublicFlatFeeWei: bigint;
}

export interface LineSplitBreakdown {
  sourceLineId: string;
  sourcePayee: string;
  method: "private" | "public" | "private_routing";
  originalAmountWei: bigint;
  originalAmountDecimal: string;
  bucketAmountsWei: bigint[];
  unsplitRemainderWei: bigint;
  legCount: number;
  /** True iff before splitting, a single tx's 25 bps flatFee delta uniquely inverted this exact salary. */
  singleTxExactSalaryExposedBefore: boolean;
  /** True iff after splitting, a single tx still exposes this exact total salary (1 leg or unique dust). */
  singleTxExactSalaryExposedAfter: boolean;
}

export interface DenominationScheduleResult {
  windowPreset: DelayWindowPreset;
  windowMinutes: number;
  /** True when seed came from CSPRNG (production-safe); false when caller passed a deterministic preview/test seed. */
  usedPrivateRandomSeed: boolean;
  decimals: number;
  bucketsUsedLabels: string[];
  originalLineCount: number;
  originalPrivateLineCount: number;
  compiledLegCount: number;
  legs: DenominationLeg[];
  lineBreakdowns: LineSplitBreakdown[];
  metrics: {
    beforeUniquePrivateAmounts: number;
    afterUniqueBucketSizes: number;
    /** Percentage of private lines whose exact total salary is exposed in a SINGLE tx before splitting. */
    singleTxExactSalaryExposedBeforePct: number;
    /** Percentage of private lines whose exact total salary is still exposed in a SINGLE tx after splitting. */
    singleTxExactSalaryExposedAfterPct: number;
    singleTxInversionReductionPct: number;
    /** True ONLY when >=2 distinct private payees are interleaved across a >=60m window (otherwise leg-summation remains feasible). */
    multiPayeeMixingAchieved: boolean;
    bucketReuseRatio: number;
    extraFlatFeeOverheadWei: bigint;
    feesBeforeWei: bigint;
    feesAfterWei: bigint;
    empiricalBeforeMedianCandidates: number;
    empiricalAfterMedianCandidates: number;
    empiricalAfterPctLe3Candidates: number;
    timingCandidateGainMultiplier: number;
  };
  keepSurplusShieldedRecommendation: string;
  warnings: string[];
}

export interface CompileScheduleInput {
  lines: ManifestLine[];
  windowPreset?: DelayWindowPreset;
  decimals?: number;
  feeBps?: number;
  baseFlatFeeWei?: bigint;
  /**
   * Optional explicit seed for reproducible unit tests / deterministic UI previews.
   * When omitted, generates 16 bytes of CSPRNG entropy so observers cannot reconstruct leg-to-payee shuffling!
   */
  seed?: string;
  bucketsWei?: bigint[];
  /** Strict maximum number of emitted legs per line (including any remainder leg). Default 10. */
  maxLegsPerLine?: number;
  initialWaitMinutes?: number;
}

function generatePrivateRandomSeed(): string {
  const g = globalThis as unknown as { crypto?: { getRandomValues?: (arr: Uint8Array) => Uint8Array } };
  if (g.crypto?.getRandomValues) {
    const buf = new Uint8Array(16);
    g.crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return sha256Hex(`fallback:${Date.now()}:${Math.random()}`);
}

/** Uniform float in [0.05, 0.95] derived from SHA-256(seed:label). */
function seededUniform(seed: string, label: string): number {
  const h = sha256Hex(`${seed}:${label}`);
  const int32 = parseInt(h.slice(0, 8), 16) >>> 0;
  return 0.05 + (int32 / 0xffffffff) * 0.9;
}

function toWeiFromNumber(val: number, decimals: number): bigint {
  const s = val.toString();
  const [whole, frac = ""] = s.split(".");
  if (frac.length > decimals) throw new Error(`bucket ${val} exceeds decimals ${decimals}`);
  return BigInt(`${whole}${frac.padEnd(decimals, "0")}`);
}

function empiricalWindowStats(preset: DelayWindowPreset): { median: number; pctLe3: number } {
  const w15 = BSC_SHALLOW_POOL_EMPIRICAL.windows[0];
  const w1h = BSC_SHALLOW_POOL_EMPIRICAL.windows[1];
  const w24 = BSC_SHALLOW_POOL_EMPIRICAL.windows[3];
  if (preset === "15m") return { median: w15.medianCandidates, pctLe3: w15.pctLe3Candidates };
  if (preset === "30m") return { median: Math.round((w15.medianCandidates + w1h.medianCandidates) / 2), pctLe3: 100.0 };
  if (preset === "1h") return { median: w1h.medianCandidates, pctLe3: w1h.pctLe3Candidates };
  return { median: w24.medianCandidates, pctLe3: w24.pctLe3Candidates };
}

/**
 * Compiles arbitrary payroll lines into standard denomination buckets and a shuffled
 * exponential-inter-arrival schedule across `15m / 30m / 1h / 24h`.
 */
export function compileDenominationSplitAndSchedule(input: CompileScheduleInput): DenominationScheduleResult {
  const windowPreset: DelayWindowPreset = input.windowPreset ?? "24h";
  const windowMinutes = DELAY_WINDOW_MINUTES[windowPreset];
  const decimals = input.decimals ?? 18;
  const feeBps = input.feeBps ?? 25;
  const baseFlatFeeWei = input.baseFlatFeeWei ?? 20_208_000_000_000_000n;
  const usedPrivateRandomSeed = input.seed === undefined;
  const seed = input.seed ?? generatePrivateRandomSeed();
  const maxLegsPerLine = Math.max(2, Math.min(24, input.maxLegsPerLine ?? 10));

  const privateLines = input.lines.filter((l) => l.method === "private");
  const maxPrivateWei = privateLines.reduce((m, l) => (l.amount > m ? l.amount : m), 0n);
  const fiveUnits = 5n * 10n ** BigInt(decimals);

  let bucketsWei: bigint[];
  if (input.bucketsWei && input.bucketsWei.length > 0) {
    bucketsWei = [...input.bucketsWei].filter((b) => b > 0n).sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
  } else if (maxPrivateWei > 0n && maxPrivateWei < fiveUnits) {
    bucketsWei = MICRO_USDT_BUCKETS.map((v) => toWeiFromNumber(v, decimals));
  } else {
    bucketsWei = STANDARD_USDT_BUCKETS.map((v) => toWeiFromNumber(v, decimals));
  }
  const bucketSet = new Set(bucketsWei.map((b) => b.toString()));
  const smallestBucket = bucketsWei[bucketsWei.length - 1] ?? 1n;

  const warnings: string[] = [];
  if (privateLines.length === 1) {
    warnings.push(
      "Single private payee in batch: splitting prevents 1-tx salary inversion, but summing all split legs within a shallow-pool window still recovers this contractor's total. Add >=2 private payees interleaved across a 24h window for multi-payee mixing.",
    );
  }
  if (!usedPrivateRandomSeed) {
    warnings.push(
      "Deterministic seed supplied (preview/test mode). In production execution, omit `seed` so CSPRNG entropy prevents observers from predicting leg-to-payee shuffle order.",
    );
  }

  const lineBreakdowns: LineSplitBreakdown[] = [];
  const rawLegs: Omit<DenominationLeg, "legIndex" | "offsetMinutes" | "interArrivalMinutes">[] = [];
  let feesBeforeWei = 0n;
  let feesAfterWei = 0n;

  for (const line of input.lines) {
    const origFee = baseFlatFeeWei + (line.amount * BigInt(feeBps)) / 10_000n;
    feesBeforeWei += origFee;

    if (line.method === "public" || line.method === "private_routing") {
      feesAfterWei += origFee;
      rawLegs.push({
        legId: line.method === "private_routing" ? `${line.lineId}-PR` : `${line.lineId}-PUB`,
        parentLineId: line.lineId,
        sourceLineId: line.lineId,
        sourcePayee: line.payee,
        method: line.method,
        amountWei: line.amount,
        isStandardBucket: bucketSet.has(line.amount.toString()),
        bucketLabel:
          line.method === "private_routing"
            ? `${formatExactWeiDecimal(line.amount, decimals)} (private routing)`
            : `${formatExactWeiDecimal(line.amount, decimals)} (public)`,
        estimatedPublicFlatFeeWei: origFee,
      });
      lineBreakdowns.push({
        sourceLineId: line.lineId,
        sourcePayee: line.payee,
        method: line.method,
        originalAmountWei: line.amount,
        originalAmountDecimal: formatExactWeiDecimal(line.amount, decimals),
        bucketAmountsWei: [line.amount],
        unsplitRemainderWei: 0n,
        legCount: 1,
        singleTxExactSalaryExposedBefore: true,
        singleTxExactSalaryExposedAfter: true,
      });
      continue;
    }

    // Private line: strictly enforce total emitted chunks <= maxLegsPerLine (L1 fix)
    let remaining = line.amount;
    const chunks: bigint[] = [];

    for (const b of bucketsWei) {
      // Avoid 1-leg exact match when smaller buckets can split it cleanly into >=2 chunks
      if (chunks.length === 0 && remaining === b && b > smallestBucket) continue;
      // Reserve 1 slot whenever remaining after taking b would still be > 0 so total never exceeds maxLegsPerLine
      while (remaining >= b) {
        const afterTake = remaining - b;
        if (afterTake === 0n && chunks.length < maxLegsPerLine) {
          chunks.push(b);
          remaining = 0n;
          break;
        }
        if (chunks.length < maxLegsPerLine - 1) {
          chunks.push(b);
          remaining = afterTake;
        } else {
          break;
        }
      }
      if (remaining === 0n) break;
    }

    let unsplitRemainderWei = 0n;
    if (remaining > 0n) {
      // Fits strictly within the reserved final slot so chunks.length <= maxLegsPerLine always holds!
      if (!bucketSet.has(remaining.toString())) {
        unsplitRemainderWei = remaining;
        warnings.push(
          `Line ${line.lineId} has a non-standard remainder of ${formatExactWeiDecimal(remaining, decimals)} USDT (exceeds maxLegsPerLine=${maxLegsPerLine} or below smallest bucket ${formatExactWeiDecimal(smallestBucket, decimals)}). Increase maxLegsPerLine or add larger buckets / round invoice.`,
        );
      }
      chunks.push(remaining);
    }

    chunks.forEach((amt, idx) => {
      const legFee = baseFlatFeeWei + (amt * BigInt(feeBps)) / 10_000n;
      feesAfterWei += legFee;
      const isStd = bucketSet.has(amt.toString());
      rawLegs.push({
        legId: `${line.lineId}-S${idx + 1}`,
        parentLineId: line.lineId,
        sourceLineId: line.lineId,
        sourcePayee: line.payee,
        method: "private",
        amountWei: amt,
        isStandardBucket: isStd,
        bucketLabel: isStd
          ? `${formatExactWeiDecimal(amt, decimals)} STD`
          : `${formatExactWeiDecimal(amt, decimals)} REMAINDER`,
        estimatedPublicFlatFeeWei: legFee,
      });
    });

    const exactBefore = feeBps > 0;
    const exactAfter = feeBps > 0 && (chunks.length < 2 || unsplitRemainderWei > 0n);

    lineBreakdowns.push({
      sourceLineId: line.lineId,
      sourcePayee: line.payee,
      method: "private",
      originalAmountWei: line.amount,
      originalAmountDecimal: formatExactWeiDecimal(line.amount, decimals),
      bucketAmountsWei: chunks,
      unsplitRemainderWei,
      legCount: chunks.length,
      singleTxExactSalaryExposedBefore: exactBefore,
      singleTxExactSalaryExposedAfter: exactAfter,
    });
  }

  // Fisher-Yates shuffle across payees using the private/CSPRNG seed
  const shuffled = [...rawLegs];
  for (let i = shuffled.length - 1; i > 0; i--) {
    const u = seededUniform(seed, `shuffle:${i}`);
    const j = Math.floor(u * (i + 1));
    [shuffled[i], shuffled[j]] = [shuffled[j]!, shuffled[i]!];
  }

  // Normalized exponential inter-arrival weights mapped cleanly over [initialWait, windowMinutes] without end-bunching (L1 fix)
  const rawExp: number[] = shuffled.map((_, idx) => -Math.log(1 - seededUniform(seed, `exp:${idx}`)));
  const expSum = rawExp.reduce((a, b) => a + b, 0) || 1;
  const initialWait =
    input.initialWaitMinutes ??
    (windowPreset === "24h" ? 360 : Math.max(1, Math.round(windowMinutes * 0.1)));
  const activeSpan = Math.max(1, windowMinutes - initialWait);

  let runningWeight = 0;
  let prevOffset = 0;
  const legs: DenominationLeg[] = shuffled.map((leg, idx) => {
    runningWeight += rawExp[idx]!;
    const offset =
      idx === 0
        ? initialWait
        : Number((initialWait + (runningWeight / expSum) * activeSpan).toFixed(1));
    const boundedOffset = Math.min(windowMinutes, Math.max(prevOffset, offset));
    const interArrival = Number((idx === 0 ? boundedOffset : Math.max(0, boundedOffset - prevOffset)).toFixed(1));
    prevOffset = boundedOffset;
    return {
      ...leg,
      legIndex: idx + 1,
      offsetMinutes: boundedOffset,
      interArrivalMinutes: interArrival,
    };
  });

  const privBreakdowns = lineBreakdowns.filter((b) => b.method === "private");
  const beforeUniquePrivateAmounts = new Set(privateLines.map((l) => l.amount.toString())).size;
  const privLegs = legs.filter((l) => l.method === "private");
  const afterUniqueBucketSizes = new Set(privLegs.map((l) => l.amountWei.toString())).size;

  const beforeExposedCount = privBreakdowns.filter((b) => b.singleTxExactSalaryExposedBefore).length;
  const afterExposedCount = privBreakdowns.filter((b) => b.singleTxExactSalaryExposedAfter).length;
  const singleTxExactSalaryExposedBeforePct =
    privBreakdowns.length > 0 ? Math.round((beforeExposedCount / privBreakdowns.length) * 100) : 0;
  const singleTxExactSalaryExposedAfterPct =
    privBreakdowns.length > 0 ? Math.round((afterExposedCount / privBreakdowns.length) * 100) : 0;
  const singleTxInversionReductionPct = Math.max(
    0,
    singleTxExactSalaryExposedBeforePct - singleTxExactSalaryExposedAfterPct,
  );
  const multiPayeeMixingAchieved =
    privateLines.length >= 2 && singleTxExactSalaryExposedAfterPct === 0 && windowMinutes >= 60;

  const bucketReuseRatio =
    afterUniqueBucketSizes > 0 ? Number((privLegs.length / afterUniqueBucketSizes).toFixed(2)) : 0;

  const empAfter = empiricalWindowStats(windowPreset);
  const empBeforeMedian = BSC_SHALLOW_POOL_EMPIRICAL.windows[0].medianCandidates;
  const timingCandidateGainMultiplier = Number((empAfter.median / Math.max(1, empBeforeMedian)).toFixed(2));

  return {
    windowPreset,
    windowMinutes,
    usedPrivateRandomSeed,
    decimals,
    bucketsUsedLabels: bucketsWei.map((b) => formatExactWeiDecimal(b, decimals)),
    originalLineCount: input.lines.length,
    originalPrivateLineCount: privateLines.length,
    compiledLegCount: legs.length,
    legs,
    lineBreakdowns,
    metrics: {
      beforeUniquePrivateAmounts,
      afterUniqueBucketSizes,
      singleTxExactSalaryExposedBeforePct,
      singleTxExactSalaryExposedAfterPct,
      singleTxInversionReductionPct,
      multiPayeeMixingAchieved,
      bucketReuseRatio,
      extraFlatFeeOverheadWei: feesAfterWei - feesBeforeWei,
      feesBeforeWei,
      feesAfterWei,
      empiricalBeforeMedianCandidates: empBeforeMedian,
      empiricalAfterMedianCandidates: empAfter.median,
      empiricalAfterPctLe3Candidates: empAfter.pctLe3,
      timingCandidateGainMultiplier,
    },
    keepSurplusShieldedRecommendation:
      "Keep leftover shielded surplus in the pool and roll it via private-to-private transfer to next period's fresh payer identity — never publicly refund back to the deposit EOA (eliminates deposit-minus-refund net spend bracketing).",
    warnings,
  };
}

export interface SplitManifestExport {
  csv: string;
  lines: ManifestLine[];
  parentTotals: Record<string, bigint>;
}

function escapeCsvCell(raw: string): string {
  if (raw.includes(",") || raw.includes('"') || raw.includes("\n")) {
    return `"${raw.replace(/"/g, '""')}"`;
  }
  return raw;
}

/**
 * Compiles a DenominationScheduleResult into an executable, RFC 4180 9-column manifest CSV
 * ready for EIP-191 signing, @veilroll/runner execution, and parentLineId reconciliation.
 * Each leg embeds `[parent:<parentLineId>]` in `memo` so `parseManifestCsv` and `reconcile()`
 * preserve exact conservation against the original unsplit contractor salaries.
 */
export function exportSplitManifestCsv(
  schedule: DenominationScheduleResult,
  originalLines: ManifestLine[],
  opts?: { saltSeed?: string },
): SplitManifestExport {
  const byId = new Map(originalLines.map((l) => [l.lineId, l]));
  const parentTotals: Record<string, bigint> = {};
  for (const l of originalLines) {
    parentTotals[l.lineId] = l.amount;
  }
  const saltBase = opts?.saltSeed ?? generatePrivateRandomSeed();
  const rows: string[] = ["seq,lineId,payee,method,address,token,amount,memo,salt"];
  const lines: ManifestLine[] = [];

  schedule.legs.forEach((leg, idx) => {
    const src = byId.get(leg.parentLineId);
    if (!src) throw new Error(`exportSplitManifestCsv: missing source line ${leg.parentLineId}`);
    const seq = idx + 1;
    const baseMemo = src.memo.replace(/\[parent:[^\]]+\]\s*/g, "").trim();
    const memo = baseMemo ? `[parent:${leg.parentLineId}] ${baseMemo}` : `[parent:${leg.parentLineId}]`;
    const salt = `0x${sha256Hex(`${saltBase}:${src.salt}:${leg.legId}:${seq}`)}`;
    const amountDecimal = formatExactWeiDecimal(leg.amountWei, schedule.decimals);

    lines.push({
      seq,
      lineId: leg.legId,
      payee: src.payee,
      method: leg.method,
      address: src.address,
      token: src.token,
      amount: leg.amountWei,
      memo,
      salt,
      parentLineId: leg.parentLineId,
    });

    rows.push(
      [
        String(seq),
        escapeCsvCell(leg.legId),
        escapeCsvCell(src.payee),
        leg.method,
        escapeCsvCell(src.address),
        src.token,
        amountDecimal,
        escapeCsvCell(memo),
        salt,
      ].join(","),
    );
  });

  return {
    csv: rows.join("\n") + "\n",
    lines,
    parentTotals,
  };
}
