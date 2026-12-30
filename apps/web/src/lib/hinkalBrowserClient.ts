/**
 * Lazy-loaded live BSC Mainnet Hinkal browser client.
 *
 * Isolation guarantee:
 * - This module is NEVER imported by `/offline.html` (which enforces `connect-src 'none'`).
 * - Even on `/` and `/pay`, `@hinkal/common@0.4.2` is loaded strictly via dynamic `import()`
 *   only when the user explicitly requests a live BSC Mainnet quote or wallet execution.
 */
import { BrowserProvider, Contract, JsonRpcProvider, formatEther, formatUnits, getAddress, isAddress } from "ethers";
import {
  DEPOSIT_ON_CHAIN_UTXOS_BSC,
  HINKAL_BSC,
  USDT_BSC,
  type ManifestLine,
} from "@veilroll/core/src/index.js";

export const BSC_CHAIN_ID = 56;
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
  stage: "connecting" | "switching_chain" | "loading_sdk" | "proving" | "broadcasting" | "polling" | "completed";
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
    hinkalLeafCount: Number(mIndexVal),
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

/**
 * Executes live Hinkal transactions directly from the user's browser wallet via lazy-loaded `@hinkal/common@0.4.2`:
 * - `private_routing`: 1-tx multi-recipient `depositAndWithdraw` via `DepositOnChainUtxos` (`0x5c67…02B0`) + status polling
 * - `deposit`: shield USDT into Hinkal (`0x7cb6…Cfa4`)
 * - `transfer`: private Shielded→Shielded stealth transfer
 */
export async function executeLiveHinkalPayout(args: {
  mode: "private_routing" | "deposit" | "transfer";
  lines: ManifestLine[];
  depositAmountWei?: bigint;
  delaySeconds?: number;
  onProgress?: (p: LiveExecutionProgress) => void;
}): Promise<LiveExecutionOutcome> {
  const { provider, address } = await connectBscWallet(args.onProgress);
  const signer = await provider.getSigner();

  args.onProgress?.({ stage: "loading_sdk", message: "Loading @hinkal/common@0.4.2 & preparing Hinkal shielded keys..." });
  const { prepareEthersHinkal } = await import("@hinkal/common/providers/prepareEthersHinkal");
  const hinkal = await prepareEthersHinkal(signer as unknown as Parameters<typeof prepareEthersHinkal>[0], {
    generateProofRemotely: false,
  });

  if (args.mode === "deposit") {
    const amt = args.depositAmountWei ?? args.lines.reduce((s, l) => s + l.amount, 0n);
    if (amt <= 0n) throw new Error("Deposit amount must be > 0");
    args.onProgress?.({ stage: "proving", message: `Generating local Groth16 proof to shield ${formatUnits(amt, 18)} USDT...` });
    const tx = await hinkal.deposit(BSC_CHAIN_ID, [USDT_BSC], [amt], false, false);
    const txHash = typeof tx === "string" ? tx : String((tx as { hash?: string; transactionHash?: string })?.hash ?? "");
    args.onProgress?.({ stage: "completed", message: "Shield deposit submitted to BSC Mainnet." });
    return { mode: "deposit", payerAddress: address, txHashes: txHash ? [txHash] : [], recipientCount: 1 };
  }

  if (args.mode === "transfer") {
    const privLine = args.lines.find((l) => l.method === "private");
    if (!privLine) throw new Error("Add at least one 'private' contractor line with a Hinkal stealth address for Shielded→Shielded transfer.");
    args.onProgress?.({
      stage: "proving",
      message: `Generating local Groth16 proof for private stealth transfer (${formatUnits(privLine.amount, 18)} USDT)...`,
    });
    const tx = await hinkal.transfer(BSC_CHAIN_ID, [USDT_BSC], [-privLine.amount], privLine.address, USDT_BSC);
    const txHash = typeof tx === "string" ? tx : String((tx as { hash?: string; transactionHash?: string })?.hash ?? "");
    args.onProgress?.({ stage: "completed", message: "Private Shielded→Shielded transfer relayed on BSC Mainnet." });
    return { mode: "transfer", payerAddress: address, txHashes: txHash ? [txHash] : [], recipientCount: 1 };
  }

  // Default: Multi-recipient Private Routing (`depositAndWithdraw`)
  const prLines = args.lines.filter((l) => l.method === "private_routing" || l.method === "public");
  if (prLines.length === 0) {
    throw new Error("Add at least one EVM recipient line (method: private_routing or public) for Private Routing.");
  }
  const recipients = prLines.map((l) => {
    if (!isAddress(l.address)) throw new Error(`Invalid EVM recipient address on line ${l.lineId}`);
    return getAddress(l.address.toLowerCase());
  });
  const amounts = prLines.map((l) => l.amount);

  args.onProgress?.({
    stage: "broadcasting",
    message: `Executing 1→${recipients.length} Hinkal Private Routing via DepositOnChainUtxos (${DEPOSIT_ON_CHAIN_UTXOS_BSC.slice(0, 10)}…)...`,
  });
  const res = await hinkal.depositAndWithdraw(BSC_CHAIN_ID, USDT_BSC, amounts, recipients, args.delaySeconds);
  const depositTxHash = String(res?.depositTxHash ?? "");
  const scheduleId = String(res?.scheduleId ?? "");

  args.onProgress?.({
    stage: "polling",
    message: `Deposit confirmed (${depositTxHash.slice(0, 10)}…). Polling Hinkal schedule ${scheduleId} for relayed withdrawals...`,
  });

  let scheduleStatus = "pending";
  const txHashes: string[] = [];
  for (let i = 0; i < 30; i++) {
    const st = await hinkal.checkSendTransactionStatus(scheduleId);
    const txs = Array.isArray(st?.transactions) ? st.transactions : [];
    const found = txs
      .map((item: { txHash?: string | null; transactionHash?: string | null }) => item?.txHash ?? item?.transactionHash)
      .filter((h: unknown): h is string => typeof h === "string" && h.length > 0);
    if (txs.length > 0 && txs[0]?.status) scheduleStatus = String(txs[0].status);
    if (found.length >= recipients.length) {
      txHashes.push(...new Set(found));
      break;
    }
    await new Promise((r) => setTimeout(r, 4000));
  }

  args.onProgress?.({ stage: "completed", message: `Private Routing schedule ${scheduleId} status: ${scheduleStatus}.` });
  return {
    mode: "private_routing",
    payerAddress: address,
    depositTxHash,
    scheduleId,
    scheduleStatus,
    txHashes,
    recipientCount: recipients.length,
  };
}
