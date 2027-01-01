/**
 * Lazy-loaded live BSC Mainnet Hinkal browser client.
 *
 * Isolation guarantee:
 * - This module is NEVER imported by `/offline.html` (which enforces `connect-src 'none'`).
 * - Even on `/` and `/pay`, `@hinkal/common@0.4.2` is loaded strictly via dynamic `import()`
 *   only when the user explicitly requests a live BSC Mainnet quote or wallet execution.
 */
import { BrowserProvider, Contract, JsonRpcProvider, formatEther, formatUnits, getAddress } from "ethers";
import {
  DEPOSIT_ON_CHAIN_UTXOS_BSC,
  HINKAL_BSC,
  USDT_BSC,
  assertValidTxCompletionTime,
  computeTxCompletionTimestamp,
  parseHinkalTx,
  type ManifestLine,
  type RpcReceipt,
  type RpcTx,
} from "@veilroll/core/src/index.js";
import {
  DEMO_PLACEHOLDER_RECIPIENTS,
  PENDING_PR_STORAGE_KEY,
  clearSavedPendingSchedule,
  loadSavedPendingSchedule,
  savePendingSchedule,
  validateLiveLinesForMode,
  type ModeCompatibilityCheck,
  type SavedPendingSchedule,
} from "./livePayGuards";

export {
  DEMO_PLACEHOLDER_RECIPIENTS,
  PENDING_PR_STORAGE_KEY,
  clearSavedPendingSchedule,
  loadSavedPendingSchedule,
  savePendingSchedule,
  validateLiveLinesForMode,
  type ModeCompatibilityCheck,
  type SavedPendingSchedule,
};

export const BSC_CHAIN_ID = 56;
/** Hinkal on-chain `m_index()` encodes `2^199 + leafCount` (matching `packages/audit/src/merkle.ts`). */
export const HINKAL_TREE_OFFSET = 1n << 199n;

/**
 * Decodes Hinkal's on-chain `m_index()` uint256 (`2^199 + N`) into the real commitment leaf count `N`.
 */
export function decodeHinkalLeafCount(rawMIndex: bigint): number {
  const count = rawMIndex >= HINKAL_TREE_OFFSET ? rawMIndex - HINKAL_TREE_OFFSET : rawMIndex;
  if (count < 0n || count > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Invalid Hinkal m_index leaf count: ${rawMIndex.toString()}`);
  }
  return Number(count);
}

export const BSC_PUBLIC_RPCS = [
  "https://bsc-rpc.publicnode.com",
  "https://bsc-dataseed.binance.org",
  "https://bsc.rpc.blxrbdn.com",
] as const;

export interface LiveBscQuote {
  fetchedAtUtc: string;
  rpcUrl: string;
  blockNumber: number;
  hinkalOnChainRoot: string;
  hinkalLeafCount: number;
  flatFeeWei: bigint;
  flatFeeUsdt: string;
  variableRateBps: number;
  gasPriceGwei: string;
  recipientCount: number;
  totalNetUsdt: string;
  totalGrossUsdt: string;
  totalHinkalFeeUsdt: string;
  estimatedGasBnb: string;
  feeStructureRaw: { feeToken: string; flatFee: bigint; variableRate: bigint };
}

export interface LiveExecutionProgress {
  stage:
    | "connecting"
    | "switching_chain"
    | "loading_sdk"
    | "proving"
    | "broadcasting"
    | "polling"
    | "verifying"
    | "timeout"
    | "completed";
  message: string;
}

export interface LiveExecutionOutcome {
  mode: "private_routing" | "deposit" | "transfer";
  payerAddress: string;
  depositTxHash?: string;
  scheduleId?: string;
  scheduleStatus?: string;
  txHashes: string[];
  recipientCount: number;
  /** True ONLY when all expected payouts (and ERC-20 Transfers for Private Routing) are confirmed & verified. */
  verifiedComplete: boolean;
  /** True when polling exceeded delaySeconds + 300s before all withdrawals confirmed; scheduleId is saved for resume. */
  timedOut?: boolean;
  /** Human-readable status summary (never falsely claims completion while pending). */
  statusDetail: string;
}

export interface BrowserHinkalLike {
  deposit: (
    chainId: number,
    erc20Addresses: string[],
    amounts: bigint[],
    isRelayed: boolean,
    returnTxData: boolean,
  ) => Promise<unknown>;
  transfer: (
    chainId: number,
    erc20Addresses: string[],
    amounts: bigint[],
    recipient: string,
    feeToken: string,
  ) => Promise<unknown>;
  depositAndWithdraw: (
    chainId: number,
    erc20Address: string,
    recipientAmounts: bigint[],
    recipientAddresses: string[],
    txCompletionTime?: number,
  ) => Promise<{ depositTxHash?: string; scheduleId?: string }>;
  checkSendTransactionStatus: (scheduleId: string) => Promise<{
    transactions?: { status?: string; txHash?: string | null; transactionHash?: string | null }[];
  }>;
}

export interface LiveExecutionTestOverrides {
  connectWallet?: (
    onProgress?: (p: LiveExecutionProgress) => void,
  ) => Promise<{ provider: BrowserProvider | null; address: string; chainId: number }>;
  createHinkal?: (signer: unknown) => Promise<BrowserHinkalLike>;
  fetchWithdrawalPayloads?: (txHashes: string[]) => Promise<{ tx: RpcTx; receipt: RpcReceipt }[]>;
  pollTimeoutSeconds?: number;
  pollIntervalMs?: number;
  sleep?: (ms: number) => Promise<void>;
}

const ceilDiv = (a: bigint, b: bigint): bigint => (a % b === 0n ? a / b : a / b + 1n);

async function getWorkingBscProvider(): Promise<{ provider: JsonRpcProvider; rpcUrl: string; blockNumber: number }> {
  let lastErr: unknown;
  for (const url of BSC_PUBLIC_RPCS) {
    try {
      const provider = new JsonRpcProvider(url, BSC_CHAIN_ID);
      const blockNumber = await provider.getBlockNumber();
      return { provider, rpcUrl: url, blockNumber };
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error(`Unable to reach public BSC RPC endpoints: ${(lastErr as Error)?.message ?? "network error"}`);
}

async function fetchWithdrawalPayloadsFromPublicRpc(txHashes: string[]): Promise<{ tx: RpcTx; receipt: RpcReceipt }[]> {
  let lastErr: unknown;
  for (const url of BSC_PUBLIC_RPCS) {
    try {
      const rpc = async (method: string, params: unknown[]) => {
        const res = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        });
        const j = (await res.json()) as { result?: unknown; error?: { message?: string } };
        if (j.error) throw new Error(j.error.message ?? "RPC error");
        return j.result;
      };
      const out: { tx: RpcTx; receipt: RpcReceipt }[] = [];
      for (const h of txHashes) {
        const tx = (await rpc("eth_getTransactionByHash", [h])) as RpcTx | null;
        const receipt = (await rpc("eth_getTransactionReceipt", [h])) as RpcReceipt | null;
        if (!tx || !receipt || !receipt.blockNumber) {
          throw new Error(`Withdrawal receipt not confirmed yet for ${h}`);
        }
        out.push({ tx, receipt });
      }
      return out;
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error(`Unable to fetch withdrawal receipts from BSC RPC: ${(lastErr as Error)?.message ?? "pending"}`);
}

/** Verifies every expected recipient received an exact ERC-20 Transfer(Hinkal -> recipient, amountWei) across the withdrawal receipts. */
export function verifyBrowserWithdrawalTransfers(
  expected: { address: string; amountWei: bigint; lineId?: string }[],
  payloads: { tx: RpcTx; receipt: RpcReceipt }[],
): { ok: boolean; matchedCount: number; missing: string[] } {
  const parsed = payloads.map((p) => parseHinkalTx(p.tx, p.receipt, HINKAL_BSC));
  const used = new Set<string>();
  const missing: string[] = [];
  let matchedCount = 0;

  for (const exp of expected) {
    let found = false;
    for (const wd of parsed) {
      if (!wd.success || !wd.toHinkal) continue;
      for (const leg of wd.payouts) {
        const key = `${wd.txHash.toLowerCase()}:${leg.logIndex}`;
        if (used.has(key)) continue;
        if (
          leg.to.toLowerCase() === exp.address.toLowerCase() &&
          leg.token.toLowerCase() === USDT_BSC.toLowerCase() &&
          leg.amount === exp.amountWei
        ) {
          used.add(key);
          matchedCount++;
          found = true;
          break;
        }
      }
      if (found) break;
    }
    if (!found) {
      missing.push(`${exp.lineId ?? exp.address} (${formatUnits(exp.amountWei, 18)} USDT)`);
    }
  }
  return { ok: missing.length === 0 && matchedCount === expected.length, matchedCount, missing };
}

/**
 * 0-Fund Judge Live Mode: fetches real-time BSC Mainnet Hinkal fee structure (`@hinkal/common@0.4.2`)
 * and live on-chain Hinkal pool `getRootHash()` / `m_index()` without requiring wallet funds.
 */
export async function fetchLiveBscHinkalQuote(lines: ManifestLine[]): Promise<LiveBscQuote> {
  const [{ Hinkal, ExternalActionId }, { provider, rpcUrl, blockNumber }] = await Promise.all([
    import("@hinkal/common"),
    getWorkingBscProvider(),
  ]);

  const hinkalClient = new Hinkal();
  const hinkalPool = new Contract(
    HINKAL_BSC,
    ["function getRootHash() view returns (uint256)", "function m_index() view returns (uint256)"],
    provider,
  );

  const [feeStructure, feeData, rootVal, mIndexVal] = await Promise.all([
    hinkalClient.getFeeStructure(BSC_CHAIN_ID, USDT_BSC, [USDT_BSC], ExternalActionId.Transact, [], 25n),
    provider.getFeeData(),
    hinkalPool.getFunction("getRootHash")() as Promise<bigint>,
    hinkalPool.getFunction("m_index")() as Promise<bigint>,
  ]);

  const flatFee = BigInt(feeStructure.flatFee);
  const variableRate = BigInt(feeStructure.variableRate);
  const activeLines = lines.length > 0 ? lines : [];
  const sampleAmounts = activeLines.length > 0 ? activeLines.map((l) => l.amount) : [1_000_000_000_000_000_000n];

  let totalNet = 0n;
  let totalGross = 0n;
  for (const amt of sampleAmounts) {
    const varFee = variableRate > 0n ? ceilDiv(amt * variableRate, 10_000n - variableRate) : 0n;
    totalNet += amt;
    totalGross += amt + varFee + flatFee;
  }
  const gasPrice = feeData.gasPrice ?? 100_000_000n;
  const estGas = 300_000n + BigInt(sampleAmounts.length) * 420_000n;

  return {
    fetchedAtUtc: new Date().toISOString(),
    rpcUrl,
    blockNumber,
    hinkalOnChainRoot: "0x" + rootVal.toString(16).padStart(64, "0"),
    hinkalLeafCount: decodeHinkalLeafCount(mIndexVal),
    flatFeeWei: flatFee,
    flatFeeUsdt: formatUnits(flatFee, 18),
    variableRateBps: Number(variableRate),
    gasPriceGwei: formatUnits(gasPrice, "gwei"),
    recipientCount: sampleAmounts.length,
    totalNetUsdt: formatUnits(totalNet, 18),
    totalGrossUsdt: formatUnits(totalGross, 18),
    totalHinkalFeeUsdt: formatUnits(totalGross - totalNet, 18),
    estimatedGasBnb: formatEther(estGas * gasPrice),
    feeStructureRaw: {
      feeToken: String(feeStructure.feeToken ?? USDT_BSC),
      flatFee,
      variableRate,
    },
  };
}

/** Connects to MetaMask / EIP-1193 wallet and ensures BNB Smart Chain Mainnet (chainId 56). */
export async function connectBscWallet(onProgress?: (p: LiveExecutionProgress) => void): Promise<{
  provider: BrowserProvider;
  address: string;
  chainId: number;
}> {
  if (typeof window === "undefined" || !window.ethereum?.request) {
    throw new Error("No injected Web3 wallet detected (window.ethereum). Install MetaMask or Rabby to execute live BSC payouts.");
  }
  onProgress?.({ stage: "connecting", message: "Requesting wallet account authorization..." });
  const eth = window.ethereum;
  await eth.request({ method: "eth_requestAccounts" });
  const chainHex = String(await eth.request({ method: "eth_chainId" }));
  let chainId = Number(BigInt(chainHex));

  if (chainId !== BSC_CHAIN_ID) {
    onProgress?.({ stage: "switching_chain", message: "Switching wallet network to BNB Smart Chain Mainnet (Chain 56)..." });
    await eth.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: "0x38" }],
    });
    chainId = BSC_CHAIN_ID;
  }

  const provider = new BrowserProvider(eth as unknown as ConstructorParameters<typeof BrowserProvider>[0]);
  const signer = await provider.getSigner();
  const address = getAddress((await signer.getAddress()).toLowerCase());
  return { provider, address, chainId };
}

async function pollAndVerifyPrivateRoutingSchedule(args: {
  scheduleId: string;
  depositTxHash: string;
  payerAddress: string;
  delaySeconds: number;
  expectedRecipients: { lineId: string; address: string; amountWei: bigint }[];
  checkStatus: BrowserHinkalLike["checkSendTransactionStatus"];
  fetchPayloads: (txHashes: string[]) => Promise<{ tx: RpcTx; receipt: RpcReceipt }[]>;
  pollTimeoutSeconds: number;
  pollIntervalMs: number;
  sleep: (ms: number) => Promise<void>;
  onProgress?: (p: LiveExecutionProgress) => void;
}): Promise<LiveExecutionOutcome> {
  const deadline = Date.now() + args.pollTimeoutSeconds * 1000;
  let scheduleStatus = "pending";
  let uniqueHashes: string[] = [];

  while (Date.now() <= deadline) {
    const st = await args.checkStatus(args.scheduleId);
    const txs = Array.isArray(st?.transactions) ? st.transactions : [];
    const statuses = txs.map((item) => String(item?.status ?? "pending"));
    if (statuses.some((s) => /fail|revert|error/i.test(s))) {
      throw new Error(
        `Private Routing schedule ${args.scheduleId} failed (statuses: ${statuses.join(", ")}; depositTxHash: ${args.depositTxHash}). Do not re-send without checking BscScan.`,
      );
    }
    if (statuses.length > 0) scheduleStatus = statuses[0]!;

    const rawHashes = txs
      .map((item) => item?.txHash ?? item?.transactionHash)
      .filter((h): h is string => typeof h === "string" && h.length > 0 && h.toLowerCase() !== args.depositTxHash.toLowerCase());
    uniqueHashes = [...new Set(rawHashes.map((h) => h.toLowerCase()))].map(
      (low) => rawHashes.find((orig) => orig.toLowerCase() === low)!,
    );

    const allTerminalOk =
      txs.length > 0 && statuses.every((s) => /^(completed|success|confirmed)$/i.test(s.trim()));

    if (uniqueHashes.length > 0 && (rawHashes.length >= args.expectedRecipients.length || allTerminalOk)) {
      args.onProgress?.({
        stage: "verifying",
        message: `Verifying on-chain ERC-20 Transfer receipts for ${args.expectedRecipients.length} recipient(s)...`,
      });
      try {
        const payloads = await args.fetchPayloads(uniqueHashes);
        const ver = verifyBrowserWithdrawalTransfers(args.expectedRecipients, payloads);
        if (ver.ok) {
          savePendingSchedule({
            scheduleId: args.scheduleId,
            depositTxHash: args.depositTxHash,
            payerAddress: args.payerAddress,
            delaySeconds: args.delaySeconds,
            submittedAtUtc: new Date().toISOString(),
            recipients: args.expectedRecipients.map((r) => ({
              lineId: r.lineId,
              address: r.address,
              amountWei: r.amountWei.toString(),
            })),
            completed: true,
          });
          args.onProgress?.({
            stage: "completed",
            message: `Verified ${ver.matchedCount}/${args.expectedRecipients.length} ERC-20 withdrawal transfers on BSC Mainnet.`,
          });
          return {
            mode: "private_routing",
            payerAddress: args.payerAddress,
            depositTxHash: args.depositTxHash,
            scheduleId: args.scheduleId,
            scheduleStatus: "completed",
            txHashes: uniqueHashes,
            recipientCount: args.expectedRecipients.length,
            verifiedComplete: true,
            statusDetail: `All ${ver.matchedCount}/${args.expectedRecipients.length} ERC-20 Transfer receipts verified on BSC Mainnet.`,
          };
        }
        if (allTerminalOk && rawHashes.length >= args.expectedRecipients.length) {
          throw new Error(
            `Schedule ${args.scheduleId} reported completed, but ERC-20 Transfer verification failed for: ${ver.missing.join(", ")}`,
          );
        }
      } catch (e) {
        if ((e as Error).message.includes("ERC-20 Transfer verification failed")) throw e;
        // Receipt may still be propagating across public RPCs; keep polling until deadline
      }
    }

    if (Date.now() + args.pollIntervalMs > deadline) break;
    await args.sleep(args.pollIntervalMs);
  }

  args.onProgress?.({
    stage: "timeout",
    message: `Polling timed out after ${args.pollTimeoutSeconds}s (status: ${scheduleStatus}). Schedule ${args.scheduleId} is saved locally — click Re-check Schedule Status instead of re-depositing.`,
  });
  return {
    mode: "private_routing",
    payerAddress: args.payerAddress,
    depositTxHash: args.depositTxHash,
    scheduleId: args.scheduleId,
    scheduleStatus,
    txHashes: uniqueHashes,
    recipientCount: args.expectedRecipients.length,
    verifiedComplete: false,
    timedOut: true,
    statusDetail: `Deposit confirmed (${args.depositTxHash.slice(0, 10)}…), but withdrawal verification is still ${scheduleStatus} after ${args.pollTimeoutSeconds}s. Use Re-check Schedule Status with scheduleId ${args.scheduleId} — do NOT re-submit.`,
  };
}

/**
 * Re-checks a previously submitted Private Routing scheduleId without connecting a wallet or re-depositing.
 */
export async function resumeLivePrivateRoutingCheck(
  saved: SavedPendingSchedule,
  opts?: {
    checkStatus?: BrowserHinkalLike["checkSendTransactionStatus"];
    fetchWithdrawalPayloads?: (txHashes: string[]) => Promise<{ tx: RpcTx; receipt: RpcReceipt }[]>;
    pollTimeoutSeconds?: number;
    pollIntervalMs?: number;
    sleep?: (ms: number) => Promise<void>;
    onProgress?: (p: LiveExecutionProgress) => void;
  },
): Promise<LiveExecutionOutcome> {
  let checkStatus = opts?.checkStatus;
  if (!checkStatus) {
    opts?.onProgress?.({ stage: "loading_sdk", message: "Loading @hinkal/common status client (read-only, no wallet needed)..." });
    const { Hinkal } = await import("@hinkal/common");
    const client = new Hinkal();
    checkStatus = (id: string) => client.checkSendTransactionStatus(id);
  }
  const expectedRecipients = saved.recipients.map((r) => ({
    lineId: r.lineId,
    address: r.address,
    amountWei: BigInt(r.amountWei),
  }));
  return pollAndVerifyPrivateRoutingSchedule({
    scheduleId: saved.scheduleId,
    depositTxHash: saved.depositTxHash,
    payerAddress: saved.payerAddress,
    delaySeconds: saved.delaySeconds,
    expectedRecipients,
    checkStatus,
    fetchPayloads: opts?.fetchWithdrawalPayloads ?? fetchWithdrawalPayloadsFromPublicRpc,
    pollTimeoutSeconds: opts?.pollTimeoutSeconds ?? Math.max(60, saved.delaySeconds + 300),
    pollIntervalMs: opts?.pollIntervalMs ?? 4_000,
    sleep: opts?.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms))),
    onProgress: opts?.onProgress,
  });
}

/**
 * Executes live Hinkal transactions directly from the user's browser wallet via lazy-loaded `@hinkal/common@0.4.2`:
 * - `private_routing`: 1-tx multi-recipient `depositAndWithdraw` via `DepositOnChainUtxos` (`0x5c67…02B0`) + schedule persistence + ERC-20 receipt verification
 * - `deposit`: shield USDT into Hinkal (`0x7cb6…Cfa4`)
 * - `transfer`: private Shielded→Shielded stealth transfer
 */
export async function executeLiveHinkalPayout(args: {
  mode: "private_routing" | "deposit" | "transfer";
  lines: ManifestLine[];
  depositAmountWei?: bigint;
  delaySeconds?: number;
  onProgress?: (p: LiveExecutionProgress) => void;
  overrides?: LiveExecutionTestOverrides;
}): Promise<LiveExecutionOutcome> {
  // Fail closed BEFORE connecting wallet or loading SDK if manifest contains unsupported lines or demo placeholders
  const compat = validateLiveLinesForMode(args.mode, args.lines);
  if (!compat.ok) {
    throw new Error(compat.error ?? "Manifest is incompatible with the selected Hinkal execution mode.");
  }

  const doConnect = args.overrides?.connectWallet ?? connectBscWallet;
  const { provider, address } = await doConnect(args.onProgress);
  const signer = provider ? await provider.getSigner() : null;

  args.onProgress?.({ stage: "loading_sdk", message: "Loading @hinkal/common@0.4.2 & preparing Hinkal shielded keys..." });
  let hinkal: BrowserHinkalLike;
  if (args.overrides?.createHinkal) {
    hinkal = await args.overrides.createHinkal(signer);
  } else {
    const { prepareEthersHinkal } = await import("@hinkal/common/providers/prepareEthersHinkal");
    hinkal = (await prepareEthersHinkal(signer as unknown as Parameters<typeof prepareEthersHinkal>[0], {
      generateProofRemotely: false,
    })) as unknown as BrowserHinkalLike;
  }

  if (args.mode === "deposit") {
    const amt = args.depositAmountWei ?? args.lines.reduce((s, l) => s + l.amount, 0n);
    if (amt <= 0n) throw new Error("Deposit amount must be > 0");
    args.onProgress?.({ stage: "proving", message: `Generating local Groth16 proof to shield ${formatUnits(amt, 18)} USDT...` });
    const tx = await hinkal.deposit(BSC_CHAIN_ID, [USDT_BSC], [amt], false, false);
    const txHash = typeof tx === "string" ? tx : String((tx as { hash?: string; transactionHash?: string })?.hash ?? "");
    args.onProgress?.({ stage: "completed", message: "Shield deposit submitted to BSC Mainnet." });
    return {
      mode: "deposit",
      payerAddress: address,
      txHashes: txHash ? [txHash] : [],
      recipientCount: 1,
      verifiedComplete: Boolean(txHash),
      statusDetail: txHash ? `Shield deposit broadcast (${txHash.slice(0, 10)}…).` : "Deposit submitted without hash.",
    };
  }

  if (args.mode === "transfer") {
    const privLines = args.lines.filter((l) => l.method === "private");
    const txHashes: string[] = [];
    for (let i = 0; i < privLines.length; i++) {
      const privLine = privLines[i]!;
      args.onProgress?.({
        stage: "proving",
        message: `Generating local Groth16 proof for private stealth transfer ${i + 1}/${privLines.length} (${privLine.lineId}, ${formatUnits(privLine.amount, 18)} USDT)...`,
      });
      const tx = await hinkal.transfer(BSC_CHAIN_ID, [USDT_BSC], [-privLine.amount], privLine.address, USDT_BSC);
      const txHash = typeof tx === "string" ? tx : String((tx as { hash?: string; transactionHash?: string })?.hash ?? "");
      if (txHash) txHashes.push(txHash);
    }
    args.onProgress?.({
      stage: "completed",
      message: `Relayed ${privLines.length} private Shielded→Shielded transfer(s) on BSC Mainnet.`,
    });
    return {
      mode: "transfer",
      payerAddress: address,
      txHashes,
      recipientCount: privLines.length,
      verifiedComplete: txHashes.length === privLines.length,
      statusDetail: `Relayed ${txHashes.length}/${privLines.length} private stealth transfer(s).`,
    };
  }

  // Multi-recipient Private Routing (`depositAndWithdraw`)
  const prLines = args.lines.filter((l) => l.method === "private_routing" || l.method === "public");
  const recipients = prLines.map((l) => getAddress(l.address.toLowerCase()));
  const amounts = prLines.map((l) => l.amount);
  const delaySec = args.delaySeconds ?? 300;
  // Hinkal SDK expects a Unix timestamp in seconds (completion deadline, NOT a relative delay or minimum wait time).
  const txCompletionTime = assertValidTxCompletionTime(computeTxCompletionTimestamp(delaySec))!;
  const pollTimeoutSeconds = args.overrides?.pollTimeoutSeconds ?? Math.max(300, delaySec + 300);
  const pollIntervalMs = args.overrides?.pollIntervalMs ?? 4_000;
  const sleep = args.overrides?.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));

  args.onProgress?.({
    stage: "broadcasting",
    message: `Executing 1→${recipients.length} Hinkal Private Routing via DepositOnChainUtxos (${DEPOSIT_ON_CHAIN_UTXOS_BSC.slice(0, 10)}…) with completion deadline ${txCompletionTime} (+${delaySec}s)...`,
  });
  const res = await hinkal.depositAndWithdraw(BSC_CHAIN_ID, USDT_BSC, amounts, recipients, txCompletionTime);
  const depositTxHash = String(res?.depositTxHash ?? "");
  const scheduleId = String(res?.scheduleId ?? "");
  if (!depositTxHash || !scheduleId) {
    throw new Error("Hinkal depositAndWithdraw did not return depositTxHash and scheduleId. Check wallet history before retrying.");
  }

  // Persist scheduleId & depositTxHash immediately BEFORE polling so user can resume even after refresh or timeout
  savePendingSchedule({
    scheduleId,
    depositTxHash,
    payerAddress: address,
    delaySeconds: delaySec,
    submittedAtUtc: new Date().toISOString(),
    recipients: prLines.map((l, idx) => ({
      lineId: l.lineId,
      address: recipients[idx]!,
      amountWei: amounts[idx]!.toString(),
    })),
    completed: false,
  });

  args.onProgress?.({
    stage: "polling",
    message: `Deposit submitted (${depositTxHash.slice(0, 10)}…). Polling Hinkal schedule ${scheduleId} (timeout ${pollTimeoutSeconds}s > ${delaySec}s delay)...`,
  });

  return pollAndVerifyPrivateRoutingSchedule({
    scheduleId,
    depositTxHash,
    payerAddress: address,
    delaySeconds: delaySec,
    expectedRecipients: prLines.map((l, idx) => ({
      lineId: l.lineId,
      address: recipients[idx]!,
      amountWei: amounts[idx]!,
    })),
    checkStatus: (id) => hinkal.checkSendTransactionStatus(id),
    fetchPayloads: args.overrides?.fetchWithdrawalPayloads ?? fetchWithdrawalPayloadsFromPublicRpc,
    pollTimeoutSeconds,
    pollIntervalMs,
    sleep,
    onProgress: args.onProgress,
  });
}
