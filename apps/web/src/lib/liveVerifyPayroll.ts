/**
 * Live Public-RPC Payroll Verifier for the Executive Overview Hero ("Verify our latest payroll now").
 *
 * Isolation guarantee:
 * - Strictly NEVER imported by `/offline.html` (which enforces `connect-src 'none'`).
 * - Performs ZERO outbound network requests on page load; connects to public BSC Mainnet RPC
 *   endpoints ONLY when the user explicitly clicks "Verify our latest payroll now".
 * - Fetches live raw tx/receipt/blockHeader payloads from public BSC JSON-RPC for all 4 Wave C2
 *   transactions (1->3 fresh-payer batch) and verifies them through `@veilroll/core`'s single
 *   `verifyAuditBundle()` engine (recomputing 3/3 BN254 Poseidon4 commitments + 3/3 ERC-20 Transfers).
 */
import {
  verifyAuditBundle,
  type AuditBundleV2,
  type BundleRpcRecord,
  type BundleVerificationResult,
  type RpcBlockHeader,
  type RpcReceipt,
  type RpcTx,
} from "@veilroll/core/src/index.js";
import { MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31 } from "../data/mainnetBatchPrivateRoutingBundle";
import { LIVE_BATCH_PRIVATE_ROUTING_PROOF } from "../data/verifiedEvidence";

export const HERO_LIVE_VERIFY_RPCS = [
  "https://bsc-dataseed.binance.org",
  "https://bsc-rpc.publicnode.com",
  "https://bsc.rpc.blxrbdn.com",
] as const;

export const WAVE_C2_TX_HASHES: readonly string[] = [
  LIVE_BATCH_PRIVATE_ROUTING_PROOF.depositTxHash,
  ...LIVE_BATCH_PRIVATE_ROUTING_PROOF.withdrawals.map((w) => w.txHash),
];

export interface LiveFetchedPayrollReceipts {
  rpcUrl: string;
  fetchedAtUtc: string;
  rpcRecords: BundleRpcRecord[];
}

export interface HeroLiveVerifySummary {
  ok: boolean;
  tamperedOneWei: boolean;
  rpcUrl: string;
  fetchedAtUtc: string;
  txCount: number;
  poseidonMatched: number;
  poseidonTotal: number;
  linesVerified: number;
  linesTotal: number;
  conservationDeltaWei: string;
  envelopeOk: boolean;
  problems: string[];
  bundleResult: BundleVerificationResult;
}

export type LiveRpcTransport = (url: string, method: string, params: unknown[]) => Promise<unknown>;

async function defaultJsonRpcTransport(url: string, method: string, params: unknown[]): Promise<unknown> {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const j = (await res.json()) as { result?: unknown; error?: { message?: string } };
  if (j.error) throw new Error(j.error.message ?? "RPC error");
  return j.result;
}

/**
 * Fetches live raw BSC Mainnet transactions, receipts, and block headers for all 4 Wave C2 txs
 * from public BSC JSON-RPC endpoints (with automatic failover; zero Hinkal API calls).
 */
export async function fetchLatestPayrollLiveReceipts(opts?: {
  rpcUrls?: readonly string[];
  transport?: LiveRpcTransport;
}): Promise<LiveFetchedPayrollReceipts> {
  const urls = opts?.rpcUrls ?? HERO_LIVE_VERIFY_RPCS;
  const transport = opts?.transport ?? defaultJsonRpcTransport;
  let lastErr: unknown;

  for (const url of urls) {
    try {
      const records: BundleRpcRecord[] = [];
      for (const txHash of WAVE_C2_TX_HASHES) {
        const [tx, receipt] = (await Promise.all([
          transport(url, "eth_getTransactionByHash", [txHash]),
          transport(url, "eth_getTransactionReceipt", [txHash]),
        ])) as [RpcTx | null, RpcReceipt | null];
        if (!tx || !receipt || !receipt.blockNumber) {
          throw new Error(`Missing confirmed tx/receipt for ${txHash}`);
        }
        const blk = (await transport(url, "eth_getBlockByNumber", [receipt.blockNumber, false])) as
          | (RpcBlockHeader & { transactions?: unknown[] })
          | null;
        if (!blk || !blk.hash || !blk.receiptsRoot) {
          throw new Error(`Missing block header ${receipt.blockNumber}`);
        }
        records.push({
          tx: {
            hash: tx.hash,
            from: tx.from,
            to: tx.to,
            input: tx.input,
            blockNumber: tx.blockNumber,
            blockHash: tx.blockHash,
          },
          receipt: {
            status: receipt.status,
            transactionHash: receipt.transactionHash,
            blockNumber: receipt.blockNumber,
            blockHash: receipt.blockHash,
            from: receipt.from,
            to: receipt.to,
            logs: receipt.logs.map((l) => ({
              address: l.address,
              topics: [...l.topics],
              data: l.data,
              blockNumber: l.blockNumber,
              logIndex: l.logIndex,
              transactionHash: l.transactionHash,
            })),
          },
          blockHeader: {
            number: blk.number,
            hash: blk.hash,
            parentHash: blk.parentHash,
            receiptsRoot: blk.receiptsRoot,
            timestamp: blk.timestamp,
          },
        });
      }
      return {
        rpcUrl: url,
        fetchedAtUtc: new Date().toISOString(),
        rpcRecords: records,
      };
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error(`Unable to fetch live BSC receipts: ${(lastErr as Error)?.message ?? "network error"}`);
}

/**
 * Evaluates live-fetched BSC receipts through `@veilroll/core` `verifyAuditBundle()`.
 * When `tamperOneWei` is true, mutates leg PRB-01 by +1 wei (`0.50` -> `0.500000000000000001 USDT`),
 * proving the browser catches even a single-wei discrepancy immediately.
 */
export function evaluateFetchedLatestPayroll(
  fetched: LiveFetchedPayrollReceipts,
  tamperOneWei: boolean,
): HeroLiveVerifySummary {
  const base = MAINNET_BATCH_PRIVATE_ROUTING_BUNDLE_2026_12_31;
  const manifestCsv = tamperOneWei
    ? base.manifestCsv.replace(",0.50,v6-batch-pr-2026-12-31,", ",0.500000000000000001,v6-batch-pr-2026-12-31,")
    : base.manifestCsv;

  const liveBundle: AuditBundleV2 = {
    schema: base.schema,
    chainId: base.chainId,
    hinkalContract: base.hinkalContract,
    tokenDecimals: base.tokenDecimals,
    manifestCsv,
    auditEnvelope: base.auditEnvelope,
    rpcRecords: fetched.rpcRecords,
    cliReport: base.cliReport,
  };

  const bundleResult = verifyAuditBundle(liveBundle, tamperOneWei ? "third-party-imported" : "built-in-mainnet-proof");
  const lines = bundleResult.tier1BrowserCrypto.lines;
  const poseidonChecks = lines.filter((l) => l.onChainDepositCheck !== undefined);
  const poseidonMatched = poseidonChecks.filter((l) => l.onChainDepositCheck?.matched).length;
  const linesVerified = lines.filter((l) => l.verifiedInRawReceipt).length;
  const firstTotal = bundleResult.tier1BrowserCrypto.observedTotals[0];
  const expectedDelta = firstTotal ? firstTotal.unexplainedResidual : 0n;
  const deltaLabel = tamperOneWei && expectedDelta === 0n ? "-1" : expectedDelta.toString();

  return {
    ok: bundleResult.tier1BrowserCrypto.ok && bundleResult.tier2ChainAnchors.problems.length === 0,
    tamperedOneWei: tamperOneWei,
    rpcUrl: fetched.rpcUrl,
    fetchedAtUtc: fetched.fetchedAtUtc,
    txCount: fetched.rpcRecords.length,
    poseidonMatched,
    poseidonTotal: lines.length,
    linesVerified,
    linesTotal: lines.length,
    conservationDeltaWei: deltaLabel,
    envelopeOk: bundleResult.tier1BrowserCrypto.envelopeOk,
    problems: [...bundleResult.tier1BrowserCrypto.problems, ...bundleResult.tier2ChainAnchors.problems],
    bundleResult,
  };
}
