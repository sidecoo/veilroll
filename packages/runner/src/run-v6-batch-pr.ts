#!/usr/bin/env node
/**
 * Veilroll v6 Fresh-Payer Multi-Recipient Batch Private Routing (1 -> 2..5 contractors)
 *
 * Uses Hinkal's native `depositAndWithdraw(chainId, token, recipientAmounts[], recipientAddresses[], txCompletionTime)`
 * over `DepositOnChainUtxos` (`0x5c678009c53b154dE1baE9a0b6daE5eB9cE902B0`) on BNB Smart Chain Mainnet (chainId 56).
 *
 * Default mode is strictly READ-ONLY `--quote` (fetches live Hinkal feeStructure, verifies batch recipient cap,
 * and computes per-recipient gross deposits + gas overhead).
 *
 * Live mainnet execution requires ALL of:
 *   - `--execute`
 *   - `VEILROLL_ARMED=1`
 *   - `VEILROLL_KEY_FILE=<path to fresh single-period payer 32-byte hex key>`
 *   - `--recipients <0xAddr1,0xAddr2[,0xAddr3...]>` (REQUIRED for --execute; 2 to 5 distinct fresh BSC addresses)
 *   - `--amounts <0.50,0.50[,0.50...]>` (standard denomination USDT amounts matching recipient count)
 *   - Optional `--delay-seconds <sec>` (recommended 900 for 15m or 300 for fast live verification; default 300)
 *   - Optional `--poll-timeout-seconds <sec>` (default max(600, delaySeconds + 600))
 *   - Optional `--max-net-fee-usd <usd>` (default 1.50)
 *   - Optional `--wal-file <path>` (default gitignored secrets/wal/v6-batch-pr-<timestamp>-<rand>.wal.json)
 *   - Optional `--update-evidence` (appends verified txs & fixture ref to root evidence.json ONLY after all ERC-20 transfers are verified)
 *
 * Crash/timeout recovery without re-depositing:
 *   - `--resume <wal-file>` (strictly read-only polling & receipt verification using saved depositTxHash + scheduleId;
 *     never calls depositAndWithdraw and never requires VEILROLL_KEY_FILE)
 *
 * Enforces Veilroll's one-fresh-payer-per-period invariant by refusing:
 *   - the retired 2026-12-18/24 payer `0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8`
 *   - any payer wallet whose on-chain nonce !== 0 (unless `--allow-reused-payer` is explicitly passed)
 *   - prior demo/treasury addresses (`0x020A...8491`, `0xb892...2939`), placeholder addresses, or self-pay recipients.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  AbiCoder,
  Contract,
  JsonRpcProvider,
  Wallet,
  formatEther,
  formatUnits,
  getAddress,
  isAddress,
  parseUnits,
} from "ethers";
import { poseidon4 } from "poseidon-lite";
import {
  DEPOSIT_ON_CHAIN_UTXOS_BSC,
  HINKAL_BSC,
  USDT_BSC,
  parseHinkalTx,
  type RpcReceipt,
  type RpcTx,
} from "@veilroll/core/src/txparse.js";
import { assertValidTxCompletionTime, computeTxCompletionTimestamp } from "@veilroll/core/src/util.js";

const req = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

/** Retired 2026-12-18/24 integration-test payer wallet; blocked by default to enforce fresh-payer-per-period hygiene. */
export const RETIRED_PRIOR_PAYER = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";
/** Prior demo recipient & master#0 treasury addresses; blocked as default or live --execute recipients to prevent cross-track linkage. */
export const BLOCKED_HISTORICAL_RECIPIENTS: readonly string[] = [
  "0x020A191d34d12A676d0f911199887c9CBaB88491",
  "0xb892BaBCccf960df10f84830060B5287416e2939",
  RETIRED_PRIOR_PAYER,
];
/** Stateless placeholder addresses used ONLY in read-only `--quote` dry-runs when `--recipients` is omitted; strictly rejected on `--execute`. */
export const QUOTE_PLACEHOLDER_RECIPIENTS: readonly string[] = [
  getAddress("0x000000000000000000000000000000000000dea1"),
  getAddress("0x000000000000000000000000000000000000dea2"),
  getAddress("0x000000000000000000000000000000000000dea3"),
  getAddress("0x000000000000000000000000000000000000dea4"),
  getAddress("0x000000000000000000000000000000000000dea5"),
];

/** Conservative single-tx recipient cap for DepositOnChainUtxos batches. */
export const MAX_BATCH_PR_RECIPIENTS = 5;
export const MIN_BATCH_PR_RECIPIENTS = 2;

export interface FeeStructureLike {
  feeToken: string;
  flatFee: bigint;
  variableRate: bigint;
}

export interface BatchRecipientSpec {
  address: string;
  amountDecimal: string;
  amountWei: bigint;
}

export interface BatchQuoteReport {
  mode: "quote" | "execute";
  chainId: 56;
  hinkalContract: string;
  depositOnChainUtxosContract: string;
  token: string;
  maxBatchRecipients: number;
  recipientCount: number;
  usingPlaceholderRecipients?: boolean;
  standardDenominationsOnly: boolean;
  equalDenominationBatch: boolean;
  delaySeconds: number;
  perRecipient: {
    index: number;
    address: string;
    netPayoutUsdt: string;
    grossUtxoUsdt: string;
    hinkalFeeUsdt: string;
  }[];
  totalNetPayoutUsdt: string;
  totalGrossDepositUsdt: string;
  totalHinkalFeeUsdt: string;
  flatFeePerLegUsdt: string;
  variableRateBps: number;
  gasPriceGwei: string;
  estimatedGasUnits: string;
  estimatedGasBnb: string;
  estimatedGasUsd: number;
  totalNetFeeUsd: number;
  maxNetFeeUsd: number;
  withinMaxNetFeeUsd: boolean;
}

export interface ParsedBatchCliOptions {
  mode: "quote" | "execute" | "resume";
  resumeWalPath?: string;
  walFilePath?: string;
  updateEvidence: boolean;
  allowReusedPayer: boolean;
  allowReusedRecipients: boolean;
  rpcUrl: string;
  maxNetFeeUsd: number;
  delaySeconds: number;
  bnbUsdEstimate: number;
  pollTimeoutSec: number;
  pollIntervalMs: number;
  recipientsRaw?: string[];
  amountsRaw?: string[];
  usingPlaceholderRecipients: boolean;
}

export type BatchWalStatus =
  | "INTENT_WRITTEN"
  | "SDK_ERROR"
  | "SDK_ERROR_NONCE_ADVANCED"
  | "DEPOSIT_SUBMITTED"
  | "DEPOSIT_CONFIRMED"
  | "SCHEDULE_FAILED"
  | "POLL_TIMEOUT"
  | "VERIFICATION_FAILED"
  | "VERIFIED_COMPLETE";

export interface BatchPrWalRecord {
  schema: "veilroll/v6/batch-pr-wal";
  status: BatchWalStatus;
  createdAtUtc: string;
  updatedAtUtc: string;
  submittedAtUtc?: string;
  completedAtUtc?: string;
  chainId: 56;
  rpcUrl: string;
  payerAddress: string;
  payerNonceBefore: number;
  payerNonceAfterError?: number;
  delaySeconds: number;
  pollTimeoutSec: number;
  maxNetFeeUsd: number;
  recipients: { address: string; amountDecimal: string; amountWei: string }[];
  feeStructure: { feeToken: string; flatFee: string; variableRate: string };
  quote: BatchQuoteReport;
  depositTxHash?: string;
  depositBlock?: number;
  scheduleId?: string;
  lastScheduleStatuses?: string[];
  withdrawTxHashes?: string[];
  fixtureRelPath?: string;
  evidenceAppended?: number;
  lastError?: string;
}

export interface RawTxBundle {
  tx: RpcTx;
  receipt: RpcReceipt;
  blockHeader: Record<string, unknown>;
}

export interface ScheduleTxItem {
  status?: string;
  txHash?: string | null;
  transactionHash?: string | null;
}

export interface BatchPrExecutionDeps {
  walPath: string;
  repoRoot: string;
  rpcUrl: string;
  payerAddress: string;
  specs: BatchRecipientSpec[];
  quote: BatchQuoteReport;
  feeStructure: FeeStructureLike;
  delaySeconds: number;
  pollTimeoutSec: number;
  pollIntervalMs: number;
  maxNetFeeUsd: number;
  allowReusedPayer: boolean;
  allowReusedRecipients: boolean;
  updateEvidence: boolean;
  getNonceLatest: () => Promise<number>;
  getNoncePending: () => Promise<number>;
  checkBalances: () => Promise<{ bnbBal: bigint; usdtBal: bigint; totalGrossWei: bigint; minBnbWei: bigint }>;
  depositAndWithdraw: (
    amounts: bigint[],
    recipients: string[],
    txCompletionTime: number,
    feeStructure: FeeStructureLike,
  ) => Promise<{ depositTxHash: string; scheduleId: string }>;
  checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: ScheduleTxItem[] }>;
  waitForTransaction: (txHash: string, confirmations: number, timeoutMs: number) => Promise<void>;
  fetchRawTxBundle: (txHash: string) => Promise<RawTxBundle>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  log?: (msg: string) => void;
}

export interface BatchPrResumeDeps {
  walPath: string;
  repoRoot: string;
  rpcUrlOverride?: string;
  pollTimeoutSecOverride?: number;
  pollIntervalMs: number;
  updateEvidence: boolean;
  checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: ScheduleTxItem[] }>;
  waitForTransaction: (txHash: string, confirmations: number, timeoutMs: number) => Promise<void>;
  fetchRawTxBundle: (txHash: string) => Promise<RawTxBundle>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  log?: (msg: string) => void;
}

export interface BatchPrSettlementOutput {
  status: "VERIFIED_COMPLETE";
  walPath: string;
  payer: string;
  scheduleId: string;
  depositTxHash: string;
  withdrawTxHashes: string[];
  fixtureRelPath: string;
  evidenceAppended: number;
  verification: VerifiedBatchReceiptResult;
}

const ceilDiv = (a: bigint, b: bigint): bigint => (a % b === 0n ? a / b : a / b + 1n);

function parseStrictNonNegativeInt(raw: string, flagName: string, max: number): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} "${raw}": must be an integer between 0 and ${max}`);
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 0 || n > max) {
    throw new Error(`Invalid --${flagName} "${raw}": must be an integer between 0 and ${max}`);
  }
  return n;
}

function parseStrictPositiveInt(raw: string, flagName: string, max: number): number {
  const n = parseStrictNonNegativeInt(raw, flagName, max);
  if (n <= 0) {
    throw new Error(`Invalid --${flagName} "${raw}": must be an integer >= 1`);
  }
  return n;
}

function parseStrictPositiveFinite(raw: string, flagName: string): number {
  const trimmed = raw.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) {
    throw new Error(`Invalid --${flagName} "${raw}": must be a positive finite number`);
  }
  const n = Number(trimmed);
  if (!Number.isFinite(n) || n <= 0) {
    throw new Error(`Invalid --${flagName} "${raw}": must be a positive finite number`);
  }
  return n;
}

export function validateBatchRecipients(
  rawAddresses: string[],
  rawAmounts: string[],
  opts?: { allowSingleForProbe?: boolean },
): BatchRecipientSpec[] {
  const minCount = opts?.allowSingleForProbe ? 1 : MIN_BATCH_PR_RECIPIENTS;
  if (rawAddresses.length < minCount || rawAddresses.length > MAX_BATCH_PR_RECIPIENTS) {
    throw new Error(
      `Batch Private Routing requires between ${minCount} and ${MAX_BATCH_PR_RECIPIENTS} recipients (got ${rawAddresses.length})`,
    );
  }
  if (rawAddresses.length !== rawAmounts.length) {
    throw new Error(`Recipient count (${rawAddresses.length}) must match amount count (${rawAmounts.length})`);
  }
  const seen = new Set<string>();
  const specs: BatchRecipientSpec[] = [];
  for (let i = 0; i < rawAddresses.length; i++) {
    const rawAddr = rawAddresses[i]!.trim();
    if (!isAddress(rawAddr)) throw new Error(`Invalid recipient address at index ${i}: "${rawAddr}"`);
    const checksummed = getAddress(rawAddr.toLowerCase());
    if (checksummed === "0x0000000000000000000000000000000000000000") {
      throw new Error(`Zero address is not allowed at index ${i}`);
    }
    const low = checksummed.toLowerCase();
    if (seen.has(low)) {
      throw new Error(`Duplicate recipient address in batch (${checksummed}); supply distinct contractor wallets`);
    }
    seen.add(low);
    const amtStr = rawAmounts[i]!.trim();
    if (!/^\d+(\.\d{1,18})?$/.test(amtStr)) {
      throw new Error(`Invalid USDT amount at index ${i}: "${amtStr}"`);
    }
    const amountWei = parseUnits(amtStr, 18);
    if (amountWei <= 0n) throw new Error(`Amount at index ${i} must be > 0`);
    specs.push({ address: checksummed, amountDecimal: amtStr, amountWei });
  }
  return specs;
}

export function assertFreshPayerAddress(payerAddress: string, allowReused = false): void {
  if (!allowReused && payerAddress.toLowerCase() === RETIRED_PRIOR_PAYER.toLowerCase()) {
    throw new Error(
      `Refusing retired payer ${RETIRED_PRIOR_PAYER}: Veilroll requires a fresh single-period payer wallet per payroll run (pass --allow-reused-payer only if intentionally overriding).`,
    );
  }
}

export function assertFreshPayerNonce(payerAddress: string, onChainNonce: number, allowReused = false): void {
  if (!Number.isInteger(onChainNonce) || onChainNonce < 0) {
    throw new Error(`Invalid on-chain nonce (${onChainNonce}) for payer ${payerAddress}`);
  }
  if (!allowReused && onChainNonce !== 0) {
    throw new Error(
      `Refusing reused payer ${payerAddress}: on-chain nonce is ${onChainNonce} (expected 0 for a fresh single-period payer wallet; pass --allow-reused-payer only if intentionally overriding).`,
    );
  }
}

export function assertExecuteRecipientsSafe(
  specs: BatchRecipientSpec[],
  payerAddress: string,
  opts?: { allowReusedRecipients?: boolean },
): void {
  const placeholderSet = new Set(QUOTE_PLACEHOLDER_RECIPIENTS.map((a) => a.toLowerCase()));
  const blockedHistoricalSet = new Set(BLOCKED_HISTORICAL_RECIPIENTS.map((a) => a.toLowerCase()));
  const payerLow = payerAddress.toLowerCase();

  for (const sp of specs) {
    const low = sp.address.toLowerCase();
    if (placeholderSet.has(low)) {
      throw new Error(
        `Refusing live broadcast to quote placeholder address ${sp.address}: pass real contractor addresses via --recipients`,
      );
    }
    if (low === payerLow) {
      throw new Error(
        `Refusing self-payment: recipient ${sp.address} equals the payer wallet ${payerAddress}`,
      );
    }
    if (!opts?.allowReusedRecipients && blockedHistoricalSet.has(low)) {
      throw new Error(
        `Refusing prior demo / treasury recipient ${sp.address}: supply fresh distinct contractor addresses via --recipients (or pass --allow-reused-recipients only if intentionally overriding)`,
      );
    }
  }
}

export function parseBatchCliArgs(args: string[]): ParsedBatchCliOptions {
  const resumeWalPath = parseCliOpt(args, "resume");
  const execute = args.includes("--execute");
  const explicitQuote = args.includes("--quote");
  if (execute && explicitQuote) {
    throw new Error("Conflicting flags: cannot combine --quote and --execute");
  }
  const updateEvidence = args.includes("--update-evidence");
  const allowReusedPayer = args.includes("--allow-reused-payer");
  const allowReusedRecipients = args.includes("--allow-reused-recipients");
  const walFilePath = parseCliOpt(args, "wal-file");
  const rpcUrl = parseCliOpt(args, "rpc") ?? "https://bsc-rpc.publicnode.com";

  const maxNetFeeUsd = parseStrictPositiveFinite(parseCliOpt(args, "max-net-fee-usd") ?? "1.50", "max-net-fee-usd");
  const delaySeconds = parseStrictNonNegativeInt(parseCliOpt(args, "delay-seconds") ?? "300", "delay-seconds", 86_400);
  const bnbUsdEstimate = parseStrictPositiveFinite(parseCliOpt(args, "bnb-usd") ?? "650", "bnb-usd");
  const defaultPollTimeout = Math.max(600, delaySeconds + 600);
  const pollTimeoutSec = parseStrictPositiveInt(
    parseCliOpt(args, "poll-timeout-seconds") ?? String(defaultPollTimeout),
    "poll-timeout-seconds",
    86_400 * 2,
  );
  const pollIntervalMs = parseStrictPositiveInt(
    parseCliOpt(args, "poll-interval-ms") ?? "5000",
    "poll-interval-ms",
    60_000,
  );

  if (resumeWalPath) {
    return {
      mode: "resume",
      resumeWalPath,
      walFilePath: resumeWalPath,
      updateEvidence,
      allowReusedPayer,
      allowReusedRecipients,
      rpcUrl,
      maxNetFeeUsd,
      delaySeconds,
      bnbUsdEstimate,
      pollTimeoutSec,
      pollIntervalMs,
      usingPlaceholderRecipients: false,
    };
  }

  const recipientsArg = parseCliOpt(args, "recipients");
  const amountsArg = parseCliOpt(args, "amounts");

  if (execute && !recipientsArg) {
    throw new Error(
      "Missing required --recipients for --execute: explicitly supply 2 to 5 fresh distinct contractor addresses (comma-separated). Refusing to fall back to default recipients.",
    );
  }

  let recipientsRaw: string[];
  let amountsRaw: string[];
  let usingPlaceholderRecipients = false;

  if (recipientsArg) {
    recipientsRaw = recipientsArg.split(",");
    amountsRaw = (amountsArg ?? recipientsRaw.map(() => "0.50").join(",")).split(",");
  } else {
    // Strictly read-only --quote dry-run: derive placeholder count from --amounts (default 2)
    amountsRaw = (amountsArg ?? "0.50,0.50").split(",");
    const count = amountsRaw.length;
    if (count < MIN_BATCH_PR_RECIPIENTS || count > MAX_BATCH_PR_RECIPIENTS) {
      throw new Error(
        `Batch Private Routing requires between ${MIN_BATCH_PR_RECIPIENTS} and ${MAX_BATCH_PR_RECIPIENTS} amounts (got ${count})`,
      );
    }
    recipientsRaw = QUOTE_PLACEHOLDER_RECIPIENTS.slice(0, count);
    usingPlaceholderRecipients = true;
  }

  return {
    mode: execute ? "execute" : "quote",
    walFilePath,
    updateEvidence,
    allowReusedPayer,
    allowReusedRecipients,
    rpcUrl,
    maxNetFeeUsd,
    delaySeconds,
    bnbUsdEstimate,
    pollTimeoutSec,
    pollIntervalMs,
    recipientsRaw,
    amountsRaw,
    usingPlaceholderRecipients,
  };
}

export function buildBatchQuote(args: {
  mode: "quote" | "execute";
  specs: BatchRecipientSpec[];
  feeStructure: FeeStructureLike;
  gasPriceWei: bigint;
  delaySeconds: number;
  maxNetFeeUsd: number;
  bnbUsdEstimate: number;
  usingPlaceholderRecipients?: boolean;
}): BatchQuoteReport {
  const stdSet = new Set(["0.1", "0.2", "0.5", "0.50", "1", "1.0", "1.00", "5", "10", "20", "50", "100", "200", "500", "1000"]);
  let totalNetWei = 0n;
  let totalGrossWei = 0n;
  let totalFeeWei = 0n;
  const perRecipient = args.specs.map((sp, idx) => {
    const varFee =
      args.feeStructure.variableRate > 0n
        ? ceilDiv(sp.amountWei * args.feeStructure.variableRate, 10_000n - args.feeStructure.variableRate)
        : 0n;
    const gross = sp.amountWei + varFee + args.feeStructure.flatFee;
    const fee = gross - sp.amountWei;
    totalNetWei += sp.amountWei;
    totalGrossWei += gross;
    totalFeeWei += fee;
    return {
      index: idx + 1,
      address: sp.address,
      netPayoutUsdt: formatUnits(sp.amountWei, 18),
      grossUtxoUsdt: formatUnits(gross, 18),
      hinkalFeeUsdt: formatUnits(fee, 18),
    };
  });

  // Base ERC-20 approve + DepositOnChainUtxos + ~420k gas per on-chain UTXO leaf
  const estimatedGasUnits = 300_000n + BigInt(args.specs.length) * 420_000n;
  const estimatedGasBnbWei = estimatedGasUnits * args.gasPriceWei;
  const totalHinkalFeeUsd = Number(formatUnits(totalFeeWei, 18));
  const estimatedGasUsd = Number(formatEther(estimatedGasBnbWei)) * args.bnbUsdEstimate;
  const totalNetFeeUsd = Number((totalHinkalFeeUsd + estimatedGasUsd).toFixed(6));

  return {
    mode: args.mode,
    chainId: 56,
    hinkalContract: HINKAL_BSC,
    depositOnChainUtxosContract: DEPOSIT_ON_CHAIN_UTXOS_BSC,
    token: USDT_BSC,
    maxBatchRecipients: MAX_BATCH_PR_RECIPIENTS,
    recipientCount: args.specs.length,
    ...(args.usingPlaceholderRecipients ? { usingPlaceholderRecipients: true } : {}),
    standardDenominationsOnly: args.specs.every((s) => stdSet.has(s.amountDecimal)),
    equalDenominationBatch:
      args.specs.length > 0 && args.specs.every((s) => s.amountWei === args.specs[0]!.amountWei),
    delaySeconds: args.delaySeconds,
    perRecipient,
    totalNetPayoutUsdt: formatUnits(totalNetWei, 18),
    totalGrossDepositUsdt: formatUnits(totalGrossWei, 18),
    totalHinkalFeeUsdt: formatUnits(totalFeeWei, 18),
    flatFeePerLegUsdt: formatUnits(args.feeStructure.flatFee, 18),
    variableRateBps: Number(args.feeStructure.variableRate),
    gasPriceGwei: formatUnits(args.gasPriceWei, "gwei"),
    estimatedGasUnits: estimatedGasUnits.toString(),
    estimatedGasBnb: formatEther(estimatedGasBnbWei),
    estimatedGasUsd: Number(estimatedGasUsd.toFixed(6)),
    totalNetFeeUsd,
    maxNetFeeUsd: args.maxNetFeeUsd,
    withinMaxNetFeeUsd: totalNetFeeUsd <= args.maxNetFeeUsd,
  };
}

// ---------------------------------------------------------------- Write-Ahead Log (WAL) Helpers

export function defaultWalPath(repoRoot = REPO_ROOT, now = new Date()): string {
  const tsTag = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
  const rand = crypto.randomBytes(3).toString("hex");
  return path.join(repoRoot, "secrets", "wal", `v6-batch-pr-${tsTag}-${rand}.wal.json`);
}

function writeFileFsyncExclusive(targetPath: string, content: string): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const fd = fs.openSync(targetPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
  try {
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const n = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) throw new Error(`Short write while creating WAL ${targetPath}`);
      offset += n;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function writeFileFsyncAtomic(targetPath: string, content: string): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmpPath = `${targetPath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  const fd = fs.openSync(tmpPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o600);
  try {
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      const n = fs.writeSync(fd, buf, offset, buf.length - offset);
      if (n <= 0) throw new Error(`Short write while updating WAL ${targetPath}`);
      offset += n;
    }
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, targetPath);
}

export function createBatchWal(walPath: string, record: BatchPrWalRecord): void {
  writeFileFsyncExclusive(walPath, JSON.stringify(record, null, 2) + "\n");
}

export function readBatchWal(walPath: string): BatchPrWalRecord {
  const raw = JSON.parse(fs.readFileSync(walPath, "utf8")) as Partial<BatchPrWalRecord>;
  if (!raw || raw.schema !== "veilroll/v6/batch-pr-wal" || !Array.isArray(raw.recipients)) {
    throw new Error(`Invalid WAL file ${walPath}: missing veilroll/v6/batch-pr-wal schema`);
  }
  return raw as BatchPrWalRecord;
}

export function updateBatchWal(
  walPath: string,
  patch: Partial<BatchPrWalRecord>,
  now = new Date(),
): BatchPrWalRecord {
  const current = readBatchWal(walPath);
  const next: BatchPrWalRecord = {
    ...current,
    ...patch,
    updatedAtUtc: now.toISOString(),
  };
  writeFileFsyncAtomic(walPath, JSON.stringify(next, null, 2) + "\n");
  return next;
}

// ---------------------------------------------------------------- Receipt Verification & Evidence Appending

export interface VerifiedBatchReceiptResult {
  ok: boolean;
  depositCommitmentsMatched: number;
  depositCommitmentsTotal: number;
  matchedRecipients: {
    address: string;
    amountWei: string;
    withdrawTxHash: string;
    blockNumber: number;
    logIndex: number;
    relayerFeeWei: string;
  }[];
  problems: string[];
}

/**
 * Cryptographically verifies a completed batch Private Routing execution strictly from raw BSC receipts:
 * 1. Recomputes every on-chain UTXO BN254 Poseidon4 commitment emitted by DepositOnChainUtxos.
 * 2. Verifies each recipient received an exact ERC-20 Transfer(Hinkal -> recipient, amountWei) inside a confirmed withdrawal receipt.
 * Supports both 1-tx-per-recipient withdrawals AND relayer-batched withdrawals carrying multiple recipients in one transaction.
 */
export function verifyBatchWithdrawalReceipts(args: {
  specs: BatchRecipientSpec[];
  depositTx: RpcTx;
  depositReceipt: RpcReceipt;
  withdrawalPayloads: { tx: RpcTx; receipt: RpcReceipt }[];
}): VerifiedBatchReceiptResult {
  const problems: string[] = [];
  const depParsed = parseHinkalTx(args.depositTx, args.depositReceipt, HINKAL_BSC);
  if (!depParsed.success || !depParsed.toHinkal) {
    problems.push(`Deposit tx ${depParsed.txHash} failed or did not target Hinkal`);
  }
  if (!depParsed.depositOnChainUtxos) {
    problems.push(`Deposit tx ${depParsed.txHash} is not a DepositOnChainUtxos Private Routing call`);
  }
  const coder = AbiCoder.defaultAbiCoder();
  let matchedCommitments = 0;
  for (const nc of depParsed.newCommitments) {
    try {
      const [tuple] = coder.decode(
        ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
        nc.encryptedOutput,
      ) as unknown as [[bigint, string, [bigint, bigint, bigint, bigint, bigint], bigint]];
      const [amt, tok, stealthTuple, ts] = tuple;
      const recomputed = poseidon4([amt, BigInt(tok), stealthTuple[4], ts]);
      if (recomputed === nc.commitment) matchedCommitments++;
      else problems.push(`Deposit commitment mismatch at logIndex ${nc.logIndex}`);
    } catch (e) {
      problems.push(`Unable to decode on-chain UTXO commitment at logIndex ${nc.logIndex}: ${(e as Error).message}`);
    }
  }
  if (matchedCommitments < args.specs.length) {
    problems.push(
      `Expected at least ${args.specs.length} verified DepositOnChainUtxos commitments, got ${matchedCommitments}`,
    );
  }

  const parsedWithdrawals = args.withdrawalPayloads.map((w) => parseHinkalTx(w.tx, w.receipt, HINKAL_BSC));
  const usedLegs = new Set<string>();
  const matchedRecipients: VerifiedBatchReceiptResult["matchedRecipients"] = [];

  for (const spec of args.specs) {
    let found = false;
    for (const wd of parsedWithdrawals) {
      if (!wd.success || !wd.toHinkal) continue;
      for (const p of wd.payouts) {
        const legKey = `${wd.txHash.toLowerCase()}:${p.logIndex}`;
        if (usedLegs.has(legKey)) continue;
        if (
          p.to.toLowerCase() === spec.address.toLowerCase() &&
          p.token.toLowerCase() === USDT_BSC.toLowerCase() &&
          p.amount === spec.amountWei
        ) {
          usedLegs.add(legKey);
          const feeSum = wd.relayerFees.reduce((s, f) => s + f.amount, 0n);
          matchedRecipients.push({
            address: spec.address,
            amountWei: spec.amountWei.toString(),
            withdrawTxHash: wd.txHash,
            blockNumber: wd.blockNumber ?? 0,
            logIndex: p.logIndex,
            relayerFeeWei: feeSum.toString(),
          });
          found = true;
          break;
        }
      }
      if (found) break;
    }
    if (!found) {
      problems.push(
        `Missing verified ERC-20 Transfer(Hinkal -> ${spec.address}) for ${spec.amountDecimal} USDT across ${parsedWithdrawals.length} withdrawal receipts`,
      );
    }
  }

  return {
    ok: problems.length === 0 && matchedRecipients.length === args.specs.length,
    depositCommitmentsMatched: matchedCommitments,
    depositCommitmentsTotal: depParsed.newCommitments.length,
    matchedRecipients,
    problems,
  };
}

export interface EvidenceRecord {
  kind: string;
  chain: string;
  ref: string;
  what: string;
  at: string;
}

export function appendBatchEvidence(args: {
  evidencePath: string;
  payerAddress: string;
  scheduleId: string;
  depositTxHash: string;
  depositBlock: number;
  totalGrossUsdt: string;
  fixtureRelPath: string;
  verification: VerifiedBatchReceiptResult;
  atIso: string;
}): number {
  const existing = JSON.parse(fs.readFileSync(args.evidencePath, "utf8")) as EvidenceRecord[];
  const existingRefs = new Set(existing.map((e) => e.ref.toLowerCase()));
  const additions: EvidenceRecord[] = [];

  if (!existingRefs.has(args.depositTxHash.toLowerCase())) {
    additions.push({
      kind: "tx",
      chain: "bsc",
      ref: args.depositTxHash,
      what: `Live Veilroll v6 fresh-payer (${args.payerAddress.slice(0, 6)}...${args.payerAddress.slice(-4)}) multi-recipient Hinkal Private Routing batch deposit (${args.verification.matchedRecipients.length} recipients, ${args.totalGrossUsdt} USDT gross, scheduleId ${args.scheduleId}, block ${args.depositBlock.toLocaleString()}, ${args.verification.depositCommitmentsMatched}/${args.verification.depositCommitmentsTotal} BN254 Poseidon4 on-chain UTXO commitments verified)`,
      at: args.atIso,
    });
  }

  // Group withdrawal legs by txHash so relayer-merged multi-recipient transactions produce one deduplicated evidence entry
  const byWithdrawHash = new Map<string, typeof args.verification.matchedRecipients>();
  for (const r of args.verification.matchedRecipients) {
    const low = r.withdrawTxHash.toLowerCase();
    const bucket = byWithdrawHash.get(low);
    if (bucket) bucket.push(r);
    else byWithdrawHash.set(low, [r]);
  }

  for (const [lowHash, group] of byWithdrawHash.entries()) {
    if (!existingRefs.has(lowHash)) {
      existingRefs.add(lowHash);
      const first = group[0]!;
      const summaryLegs = group
        .map(
          (r) =>
            `${formatUnits(BigInt(r.amountWei), 18)} USDT to ${r.address} (logIndex ${r.logIndex})`,
        )
        .join("; ");
      additions.push({
        kind: "tx",
        chain: "bsc",
        ref: first.withdrawTxHash,
        what: `Live Veilroll v6 batch Private Routing relayed withdrawal (scheduleId ${args.scheduleId}, block ${first.blockNumber.toLocaleString()}, ${group.length} recipient leg${group.length > 1 ? "s" : ""}): ${summaryLegs} + ${formatUnits(BigInt(first.relayerFeeWei), 18)} USDT relayer fee`,
        at: args.atIso,
      });
    }
  }

  if (!existingRefs.has(args.fixtureRelPath.toLowerCase())) {
    additions.push({
      kind: "proof",
      chain: "bsc",
      ref: args.fixtureRelPath,
      what: `Raw BSC mainnet RPC receipts & blocks for live Veilroll v6 fresh-payer ${args.verification.matchedRecipients.length}-recipient batch Private Routing (${args.depositTxHash.slice(0, 10)}... -> ${args.verification.matchedRecipients.length} verified ERC-20 withdrawal transfers, 100% Poseidon4 UTXO match)`,
      at: args.atIso,
    });
  }

  if (additions.length > 0) {
    fs.writeFileSync(args.evidencePath, JSON.stringify([...existing, ...additions], null, 2) + "\n", "utf8");
  }
  return additions.length;
}

// ---------------------------------------------------------------- WAL-Backed Execution & Resume State Machine

const isTerminalSuccessStatus = (s: string): boolean => /^(completed|success|confirmed)$/i.test(s.trim());
const isTerminalFailureStatus = (s: string): boolean => /fail|revert|error/i.test(s);

async function settleAndVerifyFromWal(args: {
  walPath: string;
  repoRoot: string;
  pollTimeoutSec: number;
  pollIntervalMs: number;
  updateEvidence: boolean;
  checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: ScheduleTxItem[] }>;
  waitForTransaction: (txHash: string, confirmations: number, timeoutMs: number) => Promise<void>;
  fetchRawTxBundle: (txHash: string) => Promise<RawTxBundle>;
  sleep: (ms: number) => Promise<void>;
  now: () => Date;
  log: (msg: string) => void;
}): Promise<BatchPrSettlementOutput> {
  const wal = readBatchWal(args.walPath);
  if (!wal.depositTxHash || !wal.scheduleId) {
    throw new Error(
      `WAL ${args.walPath} has status=${wal.status} without depositTxHash/scheduleId; inspect payer ${wal.payerAddress} on BscScan manually before taking action.`,
    );
  }
  const depositTxHash = wal.depositTxHash;
  const scheduleId = wal.scheduleId;
  const specs: BatchRecipientSpec[] = wal.recipients.map((r) => ({
    address: r.address,
    amountDecimal: r.amountDecimal,
    amountWei: BigInt(r.amountWei),
  }));

  // 1. Confirm opening deposit transaction
  await args.waitForTransaction(depositTxHash, 2, 120_000);
  const depositRaw = await args.fetchRawTxBundle(depositTxHash);
  const depositBlock = Number(BigInt(depositRaw.receipt.blockNumber ?? "0x0"));
  updateBatchWal(args.walPath, { status: "DEPOSIT_CONFIRMED", depositBlock }, args.now());

  // 2. Poll checkSendTransactionStatus until ALL recipient ERC-20 Transfers are verified on-chain.
  //    Handles BOTH 1-tx-per-recipient AND relayer-merged multi-recipient single-tx withdrawals!
  const deadline = Date.now() + args.pollTimeoutSec * 1000;
  let lastStatuses: string[] = [];
  let latestUniqueHashes: string[] = [];
  let verifiedWithdrawals: RawTxBundle[] | null = null;
  let verification: VerifiedBatchReceiptResult | null = null;
  const confirmedHashes = new Set<string>();

  while (Date.now() <= deadline) {
    const st = await args.checkSendTransactionStatus(scheduleId);
    const txs = Array.isArray(st?.transactions) ? st.transactions : [];
    lastStatuses = txs.map((t) => String(t?.status ?? "pending"));

    if (lastStatuses.some((s) => isTerminalFailureStatus(s))) {
      const msg = `Scheduled batch ${scheduleId} failed (statuses: ${lastStatuses.join(", ")}; depositTxHash=${depositTxHash}; wal=${args.walPath})`;
      updateBatchWal(args.walPath, { status: "SCHEDULE_FAILED", lastScheduleStatuses: lastStatuses, lastError: msg }, args.now());
      throw new Error(msg);
    }

    const rawHashes = txs
      .map((t) => t?.txHash ?? t?.transactionHash)
      .filter((h): h is string => typeof h === "string" && h.length > 0 && h.toLowerCase() !== depositTxHash.toLowerCase());
    latestUniqueHashes = [...new Set(rawHashes.map((h) => h.toLowerCase()))].map(
      (low) => rawHashes.find((orig) => orig.toLowerCase() === low)!,
    );

    if (latestUniqueHashes.length > 0) {
      updateBatchWal(
        args.walPath,
        { lastScheduleStatuses: lastStatuses, withdrawTxHashes: latestUniqueHashes },
        args.now(),
      );
    }

    const allTxsSucceeded = txs.length > 0 && lastStatuses.every((s) => isTerminalSuccessStatus(s));
    const readyToVerify =
      latestUniqueHashes.length > 0 && (rawHashes.length >= specs.length || allTxsSucceeded);

    if (readyToVerify) {
      for (const h of latestUniqueHashes) {
        if (!confirmedHashes.has(h.toLowerCase())) {
          await args.waitForTransaction(h, 2, 120_000);
          confirmedHashes.add(h.toLowerCase());
        }
      }
      const withdrawalRaws = await Promise.all(latestUniqueHashes.map((h) => args.fetchRawTxBundle(h)));
      const candidateVer = verifyBatchWithdrawalReceipts({
        specs,
        depositTx: depositRaw.tx,
        depositReceipt: depositRaw.receipt,
        withdrawalPayloads: withdrawalRaws.map((w) => ({ tx: w.tx, receipt: w.receipt })),
      });
      if (candidateVer.ok) {
        verifiedWithdrawals = withdrawalRaws;
        verification = candidateVer;
        break;
      }
      // If all schedule entries report terminal success yet receipts failed verification, fail immediately with details
      if (allTxsSucceeded && rawHashes.length >= specs.length) {
        const msg = `On-chain receipt verification FAILED (depositTxHash=${depositTxHash}, scheduleId=${scheduleId}, wal=${args.walPath}): ${candidateVer.problems.join("; ")}`;
        updateBatchWal(args.walPath, { status: "VERIFICATION_FAILED", lastError: msg }, args.now());
        throw new Error(msg);
      }
    }

    if (Date.now() + args.pollIntervalMs > deadline) break;
    await args.sleep(args.pollIntervalMs);
  }

  if (!verification || !verifiedWithdrawals) {
    const msg = `Timed out waiting for all ${specs.length} verified withdrawals (scheduleId=${scheduleId}, depositTxHash=${depositTxHash}, observedTxHashes=${latestUniqueHashes.length}, statuses=${lastStatuses.join(",") || "none"}). Resume without re-depositing: --resume ${args.walPath}`;
    updateBatchWal(
      args.walPath,
      {
        status: "POLL_TIMEOUT",
        lastScheduleStatuses: lastStatuses,
        withdrawTxHashes: latestUniqueHashes,
        lastError: msg,
      },
      args.now(),
    );
    throw new Error(msg);
  }

  const nowDate = args.now();
  const dateTag = nowDate.toISOString().slice(0, 10);
  const fixtureRelPath = `packages/audit/test/fixtures/private-routing-batch-${dateTag}.json`;
  const fixtureFullPath = path.join(args.repoRoot, fixtureRelPath);
  fs.mkdirSync(path.dirname(fixtureFullPath), { recursive: true });
  const fixtureBody = {
    schema: "veilroll/v6/private-routing-batch-fixture",
    capturedAtUtc: nowDate.toISOString(),
    chainId: 56,
    payer: wal.payerAddress,
    scheduleId,
    delaySeconds: wal.delaySeconds,
    quote: wal.quote,
    deposit: depositRaw,
    withdrawals: verifiedWithdrawals,
    verification,
  };
  fs.writeFileSync(fixtureFullPath, JSON.stringify(fixtureBody, null, 2) + "\n", "utf8");

  let evidenceAppended = 0;
  if (args.updateEvidence) {
    evidenceAppended = appendBatchEvidence({
      evidencePath: path.join(args.repoRoot, "evidence.json"),
      payerAddress: wal.payerAddress,
      scheduleId,
      depositTxHash,
      depositBlock,
      totalGrossUsdt: wal.quote.totalGrossDepositUsdt,
      fixtureRelPath,
      verification,
      atIso: nowDate.toISOString(),
    });
  }

  updateBatchWal(
    args.walPath,
    {
      status: "VERIFIED_COMPLETE",
      completedAtUtc: nowDate.toISOString(),
      withdrawTxHashes: latestUniqueHashes,
      fixtureRelPath,
      evidenceAppended,
      lastError: undefined,
    },
    nowDate,
  );
  args.log(`[WAL] Verified complete: ${args.walPath}`);

  return {
    status: "VERIFIED_COMPLETE",
    walPath: args.walPath,
    payer: wal.payerAddress,
    scheduleId,
    depositTxHash,
    withdrawTxHashes: latestUniqueHashes,
    fixtureRelPath,
    evidenceAppended,
    verification,
  };
}

export async function executeBatchPrWithWal(deps: BatchPrExecutionDeps): Promise<BatchPrSettlementOutput> {
  const now = deps.now ?? (() => new Date());
  const sleep = deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const log = deps.log ?? ((msg: string) => console.error(msg));

  assertFreshPayerAddress(deps.payerAddress, deps.allowReusedPayer);
  assertExecuteRecipientsSafe(deps.specs, deps.payerAddress, {
    allowReusedRecipients: deps.allowReusedRecipients,
  });

  if (!deps.quote.withinMaxNetFeeUsd) {
    throw new Error(
      `Refusing live broadcast: quoted total net fee $${deps.quote.totalNetFeeUsd} exceeds cap $${deps.maxNetFeeUsd}`,
    );
  }

  const [nonceLatest, noncePending] = await Promise.all([deps.getNonceLatest(), deps.getNoncePending()]);
  const payerNonceBefore = Math.max(nonceLatest, noncePending);
  assertFreshPayerNonce(deps.payerAddress, payerNonceBefore, deps.allowReusedPayer);

  const bal = await deps.checkBalances();
  if (bal.usdtBal < bal.totalGrossWei) {
    throw new Error(
      `Insufficient USDT on fresh payer ${deps.payerAddress}: have ${formatUnits(bal.usdtBal, 18)} USDT, need ${deps.quote.totalGrossDepositUsdt} USDT`,
    );
  }
  if (bal.bnbBal < bal.minBnbWei) {
    throw new Error(
      `Insufficient BNB gas on fresh payer ${deps.payerAddress}: have ${formatEther(bal.bnbBal)} BNB, need >= ${formatEther(bal.minBnbWei)} BNB`,
    );
  }

  // Write-Ahead Log BEFORE invoking depositAndWithdraw (O_CREAT | O_EXCL, fsync)
  const createdAtUtc = now().toISOString();
  createBatchWal(deps.walPath, {
    schema: "veilroll/v6/batch-pr-wal",
    status: "INTENT_WRITTEN",
    createdAtUtc,
    updatedAtUtc: createdAtUtc,
    chainId: 56,
    rpcUrl: deps.rpcUrl,
    payerAddress: deps.payerAddress,
    payerNonceBefore,
    delaySeconds: deps.delaySeconds,
    pollTimeoutSec: deps.pollTimeoutSec,
    maxNetFeeUsd: deps.maxNetFeeUsd,
    recipients: deps.specs.map((s) => ({
      address: s.address,
      amountDecimal: s.amountDecimal,
      amountWei: s.amountWei.toString(),
    })),
    feeStructure: {
      feeToken: deps.feeStructure.feeToken,
      flatFee: deps.feeStructure.flatFee.toString(),
      variableRate: deps.feeStructure.variableRate.toString(),
    },
    quote: deps.quote,
  });
  log(`[WAL] Intent persisted before broadcast: ${deps.walPath}`);

  let pr: { depositTxHash: string; scheduleId: string };
  try {
    // Hinkal SDK depositAndWithdraw expects a Unix timestamp in seconds (completion deadline, NOT a relative delay or minimum wait time).
    const txCompletionTime = computeTxCompletionTimestamp(deps.delaySeconds, Math.floor(now().getTime() / 1000));
    pr = await deps.depositAndWithdraw(
      deps.specs.map((s) => s.amountWei),
      deps.specs.map((s) => s.address),
      txCompletionTime,
      deps.feeStructure,
    );
  } catch (err) {
    const errMsg = (err as Error).message ?? String(err);
    let nonceAfter = payerNonceBefore;
    try {
      nonceAfter = Math.max(await deps.getNonceLatest(), await deps.getNoncePending());
    } catch {
      /* keep best-known nonce */
    }
    if (nonceAfter > payerNonceBefore) {
      const warn = `SDK depositAndWithdraw threw after payer nonce advanced (${payerNonceBefore} -> ${nonceAfter}): DO NOT RE-RUN --execute! Deposit tx may already be on-chain (funds could be in a Hinkal blocked UTXO). Inspect ${deps.payerAddress} on BscScan. WAL: ${deps.walPath}. Original error: ${errMsg}`;
      updateBatchWal(
        deps.walPath,
        { status: "SDK_ERROR_NONCE_ADVANCED", payerNonceAfterError: nonceAfter, lastError: warn },
        now(),
      );
      throw new Error(warn);
    }
    updateBatchWal(deps.walPath, { status: "SDK_ERROR", payerNonceAfterError: nonceAfter, lastError: errMsg }, now());
    throw new Error(`SDK depositAndWithdraw failed before nonce advanced (WAL: ${deps.walPath}): ${errMsg}`);
  }

  if (!pr?.depositTxHash || !pr?.scheduleId) {
    const msg = `SDK depositAndWithdraw returned incomplete payload (depositTxHash=${pr?.depositTxHash}, scheduleId=${pr?.scheduleId}); DO NOT RE-RUN --execute before checking ${deps.payerAddress} on BscScan. WAL: ${deps.walPath}`;
    updateBatchWal(deps.walPath, { status: "SDK_ERROR", lastError: msg }, now());
    throw new Error(msg);
  }

  // Persist depositTxHash & scheduleId IMMEDIATELY before waiting or polling!
  updateBatchWal(
    deps.walPath,
    {
      status: "DEPOSIT_SUBMITTED",
      submittedAtUtc: now().toISOString(),
      depositTxHash: pr.depositTxHash,
      scheduleId: pr.scheduleId,
    },
    now(),
  );
  log(`[WAL] Deposit & schedule persisted: wal=${deps.walPath} depositTxHash=${pr.depositTxHash} scheduleId=${pr.scheduleId}`);

  return settleAndVerifyFromWal({
    walPath: deps.walPath,
    repoRoot: deps.repoRoot,
    pollTimeoutSec: deps.pollTimeoutSec,
    pollIntervalMs: deps.pollIntervalMs,
    updateEvidence: deps.updateEvidence,
    checkSendTransactionStatus: deps.checkSendTransactionStatus,
    waitForTransaction: deps.waitForTransaction,
    fetchRawTxBundle: deps.fetchRawTxBundle,
    sleep,
    now,
    log,
  });
}

export async function resumeBatchPrFromWal(deps: BatchPrResumeDeps): Promise<BatchPrSettlementOutput> {
  const now = deps.now ?? (() => new Date());
  const sleep = deps.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const log = deps.log ?? ((msg: string) => console.error(msg));
  const wal = readBatchWal(deps.walPath);

  if (wal.status === "VERIFIED_COMPLETE" && wal.depositTxHash && wal.scheduleId && wal.fixtureRelPath) {
    log(`[WAL] Already VERIFIED_COMPLETE (${deps.walPath}); nothing to do.`);
    const fixtureFull = path.join(deps.repoRoot, wal.fixtureRelPath);
    const fx = fs.existsSync(fixtureFull)
      ? (JSON.parse(fs.readFileSync(fixtureFull, "utf8")) as { verification?: VerifiedBatchReceiptResult })
      : null;
    if (fx?.verification) {
      return {
        status: "VERIFIED_COMPLETE",
        walPath: deps.walPath,
        payer: wal.payerAddress,
        scheduleId: wal.scheduleId,
        depositTxHash: wal.depositTxHash,
        withdrawTxHashes: wal.withdrawTxHashes ?? [],
        fixtureRelPath: wal.fixtureRelPath,
        evidenceAppended: wal.evidenceAppended ?? 0,
        verification: fx.verification,
      };
    }
  }

  log(`[WAL] Resuming read-only settlement verification (ZERO new deposits): wal=${deps.walPath} scheduleId=${wal.scheduleId ?? "missing"}`);
  return settleAndVerifyFromWal({
    walPath: deps.walPath,
    repoRoot: deps.repoRoot,
    pollTimeoutSec: deps.pollTimeoutSecOverride ?? wal.pollTimeoutSec,
    pollIntervalMs: deps.pollIntervalMs,
    updateEvidence: deps.updateEvidence,
    checkSendTransactionStatus: deps.checkSendTransactionStatus,
    waitForTransaction: deps.waitForTransaction,
    fetchRawTxBundle: deps.fetchRawTxBundle,
    sleep,
    now,
    log,
  });
}

// ---------------------------------------------------------------- CLI Wiring

function parseCliOpt(args: string[], name: string): string | undefined {
  const flag = `--${name}`;
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  if (val === undefined || val.startsWith("--")) throw new Error(`flag ${flag} requires a value`);
  return val;
}

async function fetchRawTxBundleFromRpc(rpcUrl: string, txHash: string): Promise<RawTxBundle> {
  const rpc = async (method: string, params: unknown[]) => {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(15_000),
    });
    const j = (await res.json()) as { result?: unknown; error?: { message?: string } };
    if (j.error) throw new Error(`${method} failed: ${j.error.message ?? "unknown RPC error"}`);
    return j.result;
  };
  const tx = (await rpc("eth_getTransactionByHash", [txHash])) as RpcTx | null;
  const receipt = (await rpc("eth_getTransactionReceipt", [txHash])) as RpcReceipt | null;
  if (!tx || !receipt || !receipt.blockNumber) {
    throw new Error(`RPC ${rpcUrl} could not locate confirmed tx & receipt for ${txHash}`);
  }
  const block = (await rpc("eth_getBlockByNumber", [receipt.blockNumber, false])) as Record<string, unknown> | null;
  if (!block) throw new Error(`RPC ${rpcUrl} could not fetch block header ${receipt.blockNumber}`);
  return {
    tx,
    receipt,
    blockHeader: {
      number: block.number,
      hash: block.hash,
      parentHash: block.parentHash,
      receiptsRoot: block.receiptsRoot,
      timestamp: block.timestamp,
      transactionCount: Array.isArray(block.transactions) ? block.transactions.length : 0,
    },
  };
}

async function runCli(): Promise<void> {
  const cli = parseBatchCliArgs(process.argv.slice(2));

  const { Hinkal, ExternalActionId } = req("@hinkal/common") as {
    Hinkal: new () => {
      getFeeStructure: (
        chainId: number,
        feeToken: string,
        erc20Addresses: string[],
        externalActionId: string,
        inputUtxos?: unknown[],
        variableRateBps?: bigint,
      ) => Promise<FeeStructureLike>;
      checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: ScheduleTxItem[] }>;
    };
    ExternalActionId: { Transact: string };
  };

  // Mode 1: --resume <wal-file> (read-only status poll + ERC-20 Transfer verification; NEVER re-deposits)
  if (cli.mode === "resume" && cli.resumeWalPath) {
    const walPath = path.resolve(cli.resumeWalPath);
    const wal = readBatchWal(walPath);
    const rpcUrl = process.argv.includes("--rpc") ? cli.rpcUrl : wal.rpcUrl || cli.rpcUrl;
    const provider = new JsonRpcProvider(rpcUrl, 56);
    const hinkalClient = new Hinkal();
    const out = await resumeBatchPrFromWal({
      walPath,
      repoRoot: REPO_ROOT,
      rpcUrlOverride: rpcUrl,
      pollTimeoutSecOverride: process.argv.includes("--poll-timeout-seconds") ? cli.pollTimeoutSec : undefined,
      pollIntervalMs: cli.pollIntervalMs,
      updateEvidence: cli.updateEvidence,
      checkSendTransactionStatus: (id) => hinkalClient.checkSendTransactionStatus(id),
      waitForTransaction: async (hash, confs, timeoutMs) => {
        await provider.waitForTransaction(hash, confs, timeoutMs);
      },
      fetchRawTxBundle: (hash) => fetchRawTxBundleFromRpc(rpcUrl, hash),
    });
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  const specs = validateBatchRecipients(cli.recipientsRaw!, cli.amountsRaw!);
  const hinkalClient = new Hinkal();
  const provider = new JsonRpcProvider(cli.rpcUrl, 56);
  const [feeStructure, feeData] = await Promise.all([
    hinkalClient.getFeeStructure(56, USDT_BSC, [USDT_BSC], ExternalActionId.Transact, [], 25n),
    provider.getFeeData(),
  ]);
  const gasPriceWei = feeData.gasPrice ?? 100_000_000n;
  const quote = buildBatchQuote({
    mode: cli.mode === "execute" ? "execute" : "quote",
    specs,
    feeStructure,
    gasPriceWei,
    delaySeconds: cli.delaySeconds,
    maxNetFeeUsd: cli.maxNetFeeUsd,
    bnbUsdEstimate: cli.bnbUsdEstimate,
    usingPlaceholderRecipients: cli.usingPlaceholderRecipients,
  });

  if (cli.mode === "quote") {
    console.log(JSON.stringify(quote, null, 2));
    return;
  }

  // Mode 2: --execute (strictly armed, fresh payer address + nonce === 0, WAL persisted before & after deposit)
  if (process.env.VEILROLL_ARMED !== "1") {
    throw new Error("Refusing live broadcast: set VEILROLL_ARMED=1 alongside --execute");
  }
  const keyFile = process.env.VEILROLL_KEY_FILE;
  if (!keyFile) throw new Error("VEILROLL_KEY_FILE is required for --execute");
  const rawKey = fs.readFileSync(keyFile, "utf8").trim();
  const wallet = new Wallet(rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`, provider);

  const totalGrossWei = parseUnits(quote.totalGrossDepositUsdt, 18);
  const estimatedGasBnbWei = BigInt(quote.estimatedGasUnits) * gasPriceWei;
  const usdt = new Contract(USDT_BSC, ["function balanceOf(address) view returns (uint256)"], provider);
  const walPath = cli.walFilePath ? path.resolve(cli.walFilePath) : defaultWalPath(REPO_ROOT);

  const { prepareEthersHinkal } = req("@hinkal/common/providers/prepareEthersHinkal") as {
    prepareEthersHinkal: (
      signer: Wallet,
      cfg: { generateProofRemotely: boolean; useFileCache: boolean },
    ) => Promise<{
      depositAndWithdraw: (
        chainId: number,
        erc20Address: string,
        recipientAmounts: bigint[],
        recipientAddresses: string[],
        txCompletionTime?: number,
        feeStructureOverride?: FeeStructureLike,
      ) => Promise<{ depositTxHash: string; scheduleId: string }>;
      checkSendTransactionStatus: (scheduleId: string) => Promise<{ transactions?: ScheduleTxItem[] }>;
    }>;
  };

  let preparedSdk: Awaited<ReturnType<typeof prepareEthersHinkal>> | null = null;
  const ensureSdk = async () => {
    if (!preparedSdk) {
      preparedSdk = await prepareEthersHinkal(wallet, { generateProofRemotely: false, useFileCache: false });
    }
    return preparedSdk;
  };

  const out = await executeBatchPrWithWal({
    walPath,
    repoRoot: REPO_ROOT,
    rpcUrl: cli.rpcUrl,
    payerAddress: wallet.address,
    specs,
    quote,
    feeStructure,
    delaySeconds: cli.delaySeconds,
    pollTimeoutSec: cli.pollTimeoutSec,
    pollIntervalMs: cli.pollIntervalMs,
    maxNetFeeUsd: cli.maxNetFeeUsd,
    allowReusedPayer: cli.allowReusedPayer,
    allowReusedRecipients: cli.allowReusedRecipients,
    updateEvidence: cli.updateEvidence,
    getNonceLatest: () => provider.getTransactionCount(wallet.address, "latest"),
    getNoncePending: () => provider.getTransactionCount(wallet.address, "pending"),
    checkBalances: async () => {
      const [bnbBal, usdtBal] = await Promise.all([
        provider.getBalance(wallet.address),
        usdt.getFunction("balanceOf")(wallet.address) as Promise<bigint>,
      ]);
      return { bnbBal, usdtBal, totalGrossWei, minBnbWei: estimatedGasBnbWei * 2n };
    },
    depositAndWithdraw: async (amounts, recipients, txCompletionTime, fsOverride) => {
      const validatedCompletionTime = assertValidTxCompletionTime(txCompletionTime);
      const sdk = await ensureSdk();
      return sdk.depositAndWithdraw(56, USDT_BSC, amounts, recipients, validatedCompletionTime, fsOverride);
    },
    checkSendTransactionStatus: async (id) => {
      if (preparedSdk) return preparedSdk.checkSendTransactionStatus(id);
      return hinkalClient.checkSendTransactionStatus(id);
    },
    waitForTransaction: async (hash, confs, timeoutMs) => {
      await provider.waitForTransaction(hash, confs, timeoutMs);
    },
    fetchRawTxBundle: (hash) => fetchRawTxBundleFromRpc(cli.rpcUrl, hash),
  });

  console.log(JSON.stringify(out, null, 2));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  runCli()
    .then(() => {
      process.exit(0);
    })
    .catch((err) => {
      console.error((err as Error).message);
      process.exit(1);
    });
}
