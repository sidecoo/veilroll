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
 *   - `--recipients <0xAddr1,0xAddr2[,0xAddr3...]>` (2 to 5 distinct BSC addresses)
 *   - `--amounts <0.50,0.50[,0.50...]>` (standard denomination USDT amounts matching recipient count)
 *   - Optional `--delay-seconds <sec>` (recommended 900 for 15m or 300 for fast live verification; default 300)
 *   - Optional `--max-net-fee-usd <usd>` (default 1.50)
 *   - Optional `--update-evidence` (appends verified txs & fixture ref to root evidence.json ONLY after all ERC-20 transfers are verified)
 *
 * Enforces Veilroll's one-fresh-payer-per-period invariant by refusing the retired 2026-12-18/24 payer
 * `0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8` unless `--allow-reused-payer` is explicitly passed.
 */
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

const req = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");

/** Retired 2026-12-18/24 integration-test payer wallet; blocked by default to enforce fresh-payer-per-period hygiene. */
export const RETIRED_PRIOR_PAYER = "0x46110Ab71FB615A2a618fFA78e3CA0A105bc5Fd8";
/** Conservative EVM DepositOnChainUtxos single-tx recipient cap validated for BSC gas limits. */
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
  standardDenominationsOnly: boolean;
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

const ceilDiv = (a: bigint, b: bigint): bigint => (a % b === 0n ? a / b : a / b + 1n);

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

export function buildBatchQuote(args: {
  mode: "quote" | "execute";
  specs: BatchRecipientSpec[];
  feeStructure: FeeStructureLike;
  gasPriceWei: bigint;
  delaySeconds: number;
  maxNetFeeUsd: number;
  bnbUsdEstimate: number;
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

  // Base ERC-20 approve + DepositOnChainUtxos + ~380k gas per on-chain UTXO leaf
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
    standardDenominationsOnly: args.specs.every((s) => stdSet.has(s.amountDecimal)),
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
      what: `Live Veilroll v6 fresh-payer (${args.payerAddress.slice(0, 6)}...${args.payerAddress.slice(-4)}) multi-recipient Hinkal Private Routing batch deposit (${args.verification.matchedRecipients.length} recipients, ${args.totalGrossUsdt} USDT gross, scheduleId ${args.scheduleId}, block ${args.depositBlock.toLocaleString()}, ${args.verification.depositCommitmentsMatched}/${args.verification.depositCommitmentsTotal} BN254 Poseidon4 on-chain UTXO commitments matched 1/1)`,
      at: args.atIso,
    });
  }

  for (const r of args.verification.matchedRecipients) {
    if (!existingRefs.has(r.withdrawTxHash.toLowerCase())) {
      additions.push({
        kind: "tx",
        chain: "bsc",
        ref: r.withdrawTxHash,
        what: `Live Veilroll v6 batch Private Routing relayed withdrawal leg (scheduleId ${args.scheduleId}, block ${r.blockNumber.toLocaleString()}): ${formatUnits(BigInt(r.amountWei), 18)} USDT net payout to ${r.address} (ERC-20 Transfer logIndex ${r.logIndex}) + ${formatUnits(BigInt(r.relayerFeeWei), 18)} USDT relayer fee`,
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

function parseCliOpt(args: string[], name: string): string | undefined {
  const flag = `--${name}`;
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  if (val === undefined || val.startsWith("--")) throw new Error(`flag ${flag} requires a value`);
  return val;
}

async function fetchRawTxBundle(rpcUrl: string, txHash: string): Promise<{ tx: RpcTx; receipt: RpcReceipt; blockHeader: Record<string, unknown> }> {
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
  const args = process.argv.slice(2);
  const execute = args.includes("--execute");
  const updateEvidence = args.includes("--update-evidence");
  const allowReusedPayer = args.includes("--allow-reused-payer");
  const rpcUrl = parseCliOpt(args, "rpc") ?? "https://bsc-rpc.publicnode.com";
  const maxNetFeeUsd = Number(parseCliOpt(args, "max-net-fee-usd") ?? "1.50");
  const delaySeconds = Number(parseCliOpt(args, "delay-seconds") ?? "300");
  const bnbUsdEstimate = Number(parseCliOpt(args, "bnb-usd") ?? "650");
  const pollTimeoutSec = Number(parseCliOpt(args, "poll-timeout-seconds") ?? String(Math.max(300, delaySeconds + 300)));

  const defaultRecipients = [
    "0x020A191d34d12A676d0f911199887c9CBaB88491",
    "0xb892BaBCccf960df10f84830060B5287416e2939",
  ];
  const recipientsRaw = (parseCliOpt(args, "recipients") ?? defaultRecipients.join(",")).split(",");
  const amountsRaw = (parseCliOpt(args, "amounts") ?? recipientsRaw.map(() => "0.50").join(",")).split(",");
  const specs = validateBatchRecipients(recipientsRaw, amountsRaw);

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
    };
    ExternalActionId: { Transact: string };
  };

  const hinkalClient = new Hinkal();
  const provider = new JsonRpcProvider(rpcUrl, 56);
  const [feeStructure, feeData] = await Promise.all([
    hinkalClient.getFeeStructure(56, USDT_BSC, [USDT_BSC], ExternalActionId.Transact, [], 25n),
    provider.getFeeData(),
  ]);
  const gasPriceWei = feeData.gasPrice ?? 100_000_000n;
  const quote = buildBatchQuote({
    mode: execute ? "execute" : "quote",
    specs,
    feeStructure,
    gasPriceWei,
    delaySeconds,
    maxNetFeeUsd,
    bnbUsdEstimate,
  });

  if (!execute) {
    console.log(JSON.stringify(quote, null, 2));
    return;
  }

  if (process.env.VEILROLL_ARMED !== "1") {
    throw new Error("Refusing live broadcast: set VEILROLL_ARMED=1 alongside --execute");
  }
  if (!quote.withinMaxNetFeeUsd) {
    throw new Error(`Refusing live broadcast: quoted total net fee $${quote.totalNetFeeUsd} exceeds cap $${maxNetFeeUsd}`);
  }
  const keyFile = process.env.VEILROLL_KEY_FILE;
  if (!keyFile) throw new Error("VEILROLL_KEY_FILE is required for --execute");
  const rawKey = fs.readFileSync(keyFile, "utf8").trim();
  const wallet = new Wallet(rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`, provider);
  assertFreshPayerAddress(wallet.address, allowReusedPayer);

  const totalGrossWei = parseUnits(quote.totalGrossDepositUsdt, 18);
  const estimatedGasBnbWei = BigInt(quote.estimatedGasUnits) * gasPriceWei;
  const usdt = new Contract(USDT_BSC, ["function balanceOf(address) view returns (uint256)"], provider);
  const [bnbBal, usdtBal] = await Promise.all([
    provider.getBalance(wallet.address),
    usdt.getFunction("balanceOf")(wallet.address) as Promise<bigint>,
  ]);
  if (usdtBal < totalGrossWei) {
    throw new Error(
      `Insufficient USDT on fresh payer ${wallet.address}: have ${formatUnits(usdtBal, 18)} USDT, need ${quote.totalGrossDepositUsdt} USDT`,
    );
  }
  if (bnbBal < estimatedGasBnbWei * 2n) {
    throw new Error(
      `Insufficient BNB gas on fresh payer ${wallet.address}: have ${formatEther(bnbBal)} BNB, need >= ${formatEther(estimatedGasBnbWei * 2n)} BNB`,
    );
  }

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
      checkSendTransactionStatus: (scheduleId: string) => Promise<{
        transactions?: { status?: string; txHash?: string; transactionHash?: string }[];
      }>;
    }>;
  };

  const hinkal = await prepareEthersHinkal(wallet, { generateProofRemotely: false, useFileCache: false });
  const pr = await hinkal.depositAndWithdraw(
    56,
    USDT_BSC,
    specs.map((s) => s.amountWei),
    specs.map((s) => s.address),
    delaySeconds,
    feeStructure,
  );

  // Wait for deposit receipt confirmation first
  await provider.waitForTransaction(pr.depositTxHash, 2, 120_000);

  // Poll checkSendTransactionStatus until ALL recipient withdrawal txHashes land and confirm
  const deadline = Date.now() + pollTimeoutSec * 1000;
  let withdrawHashes: string[] = [];
  let lastStatuses: string[] = [];
  while (Date.now() < deadline) {
    const st = await hinkal.checkSendTransactionStatus(pr.scheduleId);
    const txs = Array.isArray(st?.transactions) ? st.transactions : [];
    lastStatuses = txs.map((t) => String(t?.status ?? "pending"));
    if (lastStatuses.some((s) => /fail|revert|error/i.test(s))) {
      throw new Error(`Scheduled batch ${pr.scheduleId} failed: ${lastStatuses.join(", ")}`);
    }
    const hashes = txs
      .map((t) => t?.txHash ?? t?.transactionHash)
      .filter((h): h is string => typeof h === "string" && h.length > 0 && h.toLowerCase() !== pr.depositTxHash.toLowerCase());
    if (hashes.length >= specs.length) {
      withdrawHashes = [...new Set(hashes)];
      break;
    }
    await new Promise((r) => setTimeout(r, 5_000));
  }
  if (withdrawHashes.length < specs.length) {
    throw new Error(
      `Timed out waiting for all ${specs.length} scheduled withdrawals (scheduleId ${pr.scheduleId}; received ${withdrawHashes.length}, statuses: ${lastStatuses.join(", ")})`,
    );
  }

  for (const h of withdrawHashes) {
    await provider.waitForTransaction(h, 2, 120_000);
  }

  const depositRaw = await fetchRawTxBundle(rpcUrl, pr.depositTxHash);
  const withdrawalRaws = await Promise.all(withdrawHashes.map((h) => fetchRawTxBundle(rpcUrl, h)));
  const verification = verifyBatchWithdrawalReceipts({
    specs,
    depositTx: depositRaw.tx,
    depositReceipt: depositRaw.receipt,
    withdrawalPayloads: withdrawalRaws.map((w) => ({ tx: w.tx, receipt: w.receipt })),
  });
  if (!verification.ok) {
    throw new Error(`On-chain receipt verification FAILED: ${verification.problems.join("; ")}`);
  }

  const dateTag = new Date().toISOString().slice(0, 10);
  const fixtureRelPath = `packages/audit/test/fixtures/private-routing-batch-${dateTag}.json`;
  const fixtureFullPath = path.join(REPO_ROOT, fixtureRelPath);
  const fixtureBody = {
    schema: "veilroll/v6/private-routing-batch-fixture",
    capturedAtUtc: new Date().toISOString(),
    chainId: 56,
    payer: wallet.address,
    scheduleId: pr.scheduleId,
    delaySeconds,
    quote,
    deposit: depositRaw,
    withdrawals: withdrawalRaws,
    verification,
  };
  fs.writeFileSync(fixtureFullPath, JSON.stringify(fixtureBody, null, 2) + "\n", "utf8");

  let evidenceAppended = 0;
  if (updateEvidence) {
    evidenceAppended = appendBatchEvidence({
      evidencePath: path.join(REPO_ROOT, "evidence.json"),
      payerAddress: wallet.address,
      scheduleId: pr.scheduleId,
      depositTxHash: pr.depositTxHash,
      depositBlock: Number(BigInt(depositRaw.receipt.blockNumber ?? "0x0")),
      totalGrossUsdt: quote.totalGrossDepositUsdt,
      fixtureRelPath,
      verification,
      atIso: new Date().toISOString(),
    });
  }

  console.log(
    JSON.stringify(
      {
        status: "VERIFIED_COMPLETE",
        payer: wallet.address,
        scheduleId: pr.scheduleId,
        depositTxHash: pr.depositTxHash,
        withdrawTxHashes: withdrawHashes,
        fixtureRelPath,
        evidenceAppended,
        verification,
      },
      null,
      2,
    ),
  );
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
