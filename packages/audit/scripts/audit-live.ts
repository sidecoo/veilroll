#!/usr/bin/env node
/**
 * Zero-private-key, zero-Hinkal-API offline auditor CLI for live BSC mainnet payroll periods (G5-02).
 *
 * Reads ONLY public BSC JSON-RPC endpoints (>= 2 endpoints cross-checked) and exported read-only
 * viewing key material (`VEILROLL_NULLIFYING_KEY` + `VEILROLL_SPENDING_PUBKEY`). Never loads a payer
 * private key and never imports Hinkal provider, enclave, relayer, or /monitor modules.
 *
 * Optional network privacy: set `NODE_USE_ENV_PROXY=1` + `HTTPS_PROXY=http://...` to route RPC traffic
 * through an HTTP/HTTPS proxy (e.g. local Tor / privoxy / corporate proxy).
 */
import { readFileSync, writeFileSync } from "node:fs";
import { AbiCoder, id } from "ethers";
import {
  AUDIT_BUNDLE_SCHEMA,
  computeBundleSha256,
  hex64,
  type AuditBundleV2,
  type BundleRpcRecord,
  type RpcBlockHeader,
} from "@veilroll/core/src/index.js";
import { buildAccountNotes, parseSpendingPublicKey } from "../src/decrypt.js";
import { defaultRpc, fetchHinkalEvents } from "../src/events.js";
import { parseManifestCsv, verifyAuditEnvelope, type AuditFields } from "../src/manifest.js";
import { checkRootOnChain, decodeNewCommitmentLogs, type RootCheck } from "../src/merkle.js";
import { reconcile } from "../src/reconcile.js";
import { HINKAL_BSC, parseHinkalTx, type ParsedHinkalTx, type RpcLog, type RpcReceipt, type RpcTx } from "../src/txparse.js";

const DEFAULT_RPCS = ["https://bsc.rpc.blxrbdn.com", "https://bsc-dataseed.binance.org"];
const DEFAULT_USDT = "0x55d398326f99059fF775485246999027B3197955";
const HINKAL_HELPER_BSC = "0x22EC8949E47795E01A8e42D60f7681075071fD95";
const SEL_GET_RELAYS = id("getRelayAddresses()").slice(0, 10);

const args = process.argv.slice(2);
const loadedSecrets: string[] = [];

function registerSecretVariants(raw: string | undefined): void {
  if (!raw) return;
  const trimmed = raw.trim();
  if (!trimmed) return;
  loadedSecrets.push(trimmed);
  for (const part of trimmed.split(",").map((s) => s.trim()).filter(Boolean)) {
    if (part.length >= 8) loadedSecrets.push(part);
    if (/^(0x)?[0-9a-fA-F]{16,}$/.test(part)) {
      const bare = part.replace(/^0x/i, "").toLowerCase();
      loadedSecrets.push(bare, "0x" + bare);
      try {
        loadedSecrets.push(BigInt("0x" + bare).toString(10));
      } catch {
        /* ignore */
      }
    } else if (/^\d{16,}$/.test(part)) {
      try {
        const hx = BigInt(part).toString(16);
        loadedSecrets.push(hx, "0x" + hx, "0x" + hx.padStart(64, "0"));
      } catch {
        /* ignore */
      }
    }
  }
}

export function redactText(text: string, secrets: string[]): string {
  let out = text;
  const uniq = [...new Set(secrets.filter((s) => s.length >= 6))].sort((a, b) => b.length - a.length);
  for (const s of uniq) {
    out = out.split(s).join("[REDACTED]");
    out = out.split(s.toLowerCase()).join("[REDACTED]");
    out = out.split(s.toUpperCase()).join("[REDACTED]");
  }
  return out;
}

function opt(name: string): string | undefined {
  const flag = `--${name}`;
  const i = args.indexOf(flag);
  if (i < 0) return undefined;
  const val = args[i + 1];
  if (val === undefined || val.startsWith("--")) {
    throw new Error(`flag ${flag} requires a value`);
  }
  return val;
}

function parseBigMap(m: Record<string, string>): Record<string, bigint> {
  return Object.fromEntries(Object.entries(m).map(([k, v]) => [k, BigInt(v)]));
}

function parseDecimals(raw: string | undefined): Record<string, number> {
  if (!raw) return { [DEFAULT_USDT]: 18 };
  const out: Record<string, number> = {};
  for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
    const [addr, dec] = part.split("=");
    if (!addr || !dec || !/^\d+$/.test(dec)) throw new Error(`invalid --token-decimals entry: ${part}`);
    out[addr] = Number(dec);
  }
  return out;
}

async function fetchRelayList(rpcUrls: string[], helperAddress: string): Promise<string[] | undefined> {
  const coder = AbiCoder.defaultAbiCoder();
  const sets: string[][] = [];
  for (const url of rpcUrls) {
    try {
      const res = (await defaultRpc(url, "eth_call", [{ to: helperAddress, data: SEL_GET_RELAYS }, "latest"])) as string;
      const [relays] = coder.decode(["address[]"], res) as unknown as [string[]];
      sets.push([...relays].map((a) => a.toLowerCase()).sort());
    } catch {
      /* ignore unreachable helper endpoint; cross-check below */
    }
  }
  if (sets.length === 0) return undefined;
  const base = JSON.stringify(sets[0]);
  if (sets.some((s) => JSON.stringify(s) !== base)) {
    throw new Error("RPC endpoints disagree on on-chain getRelayAddresses()");
  }
  return sets[0];
}

async function fetchTxReceiptAndHeader(
  rpcUrls: string[],
  txHash: string,
): Promise<{ tx: RpcTx; receipt: RpcReceipt; blockHeader: RpcBlockHeader } | null> {
  for (const url of rpcUrls) {
    try {
      const tx = (await defaultRpc(url, "eth_getTransactionByHash", [txHash])) as RpcTx | null;
      const receipt = (await defaultRpc(url, "eth_getTransactionReceipt", [txHash])) as RpcReceipt | null;
      if (tx && receipt) {
        const blockHex = receipt.blockNumber ?? tx.blockNumber ?? "latest";
        const blk = (await defaultRpc(url, "eth_getBlockByNumber", [blockHex, false])) as
          | (RpcBlockHeader & { transactions?: unknown[] })
          | null;
        if (!blk) continue;
        const blockHeader: RpcBlockHeader = {
          number: blk.number,
          hash: blk.hash,
          parentHash: blk.parentHash,
          receiptsRoot: blk.receiptsRoot,
          timestamp: blk.timestamp,
          transactionCount: Array.isArray(blk.transactions) ? blk.transactions.length : undefined,
        };
        return { tx, receipt, blockHeader };
      }
    } catch {
      /* try next endpoint */
    }
  }
  return null;
}

function usage(): string {
  return [
    "Veilroll Offline Live Auditor (zero payer private keys, zero Hinkal API calls)",
    "",
    "Required environment variables:",
    "  VEILROLL_NULLIFYING_KEY   Read-only Hinkal viewing/nullifying key (0x...)",
    "  VEILROLL_SPENDING_PUBKEY  Payer BN254 spending public key as x,y (decimal or 0x-hex)",
    "",
    "Optional environment variables:",
    `  VEILROLL_RPC_URLS         Comma-separated >= 2 BSC RPC URLs (default: ${DEFAULT_RPCS.join(",")})`,
    "  NODE_USE_ENV_PROXY=1      Enable HTTPS_PROXY / HTTP_PROXY routing for RPC privacy (optional)",
    "",
    "Required CLI flags:",
    "  --manifest <path>         Payroll manifest CSV",
    "  --envelope <path>         Signed EIP-191 audit envelope JSON",
    "  --from-block <n>          Start BSC block for event scan",
    "  --to-block <n>            End BSC block for event scan",
    "",
    "Optional CLI flags:",
    "  --history-jsonl <path>    Historical leaf-0 NewCommitment JSONL for full Merkle root check",
    "  --original-manifest <p>   Pre-split manifest CSV to enforce parentLineId expectedParentTotals",
    "  --root-check-block <n>    Block height for on-chain getRootHash() check (defaults to --to-block)",
    "  --require-root-check      Fail closed (INCOMPLETE) unless leaf-0 root matches on-chain getRootHash()",
    "  --export-bundle <path>    Export whitelisted AuditBundleV2 JSON (raw receipts only, zero secrets)",
    "  --relay-list <a,b,...>    Explicit relay allowlist (defaults to on-chain Hinkal Helper query)",
    `  --hinkal <address>        Hinkal contract address (default: ${HINKAL_BSC})`,
    `  --token-decimals <a=d>    Token decimals map (default: ${DEFAULT_USDT}=18)`,
    "  --chunk <n>               eth_getLogs block chunk size (default: 5000)",
    "  --help                    Show this help message",
  ].join("\n");
}

async function main(): Promise<void> {
  if (args.includes("--help") || args.includes("-h")) {
    console.log(usage());
    process.exit(0);
  }

  const nullifyingKey = process.env.VEILROLL_NULLIFYING_KEY?.trim();
  const spendingPubKeyRaw = process.env.VEILROLL_SPENDING_PUBKEY?.trim();
  registerSecretVariants(nullifyingKey);
  registerSecretVariants(spendingPubKeyRaw);

  if (!nullifyingKey) throw new Error("VEILROLL_NULLIFYING_KEY environment variable is required");
  if (!spendingPubKeyRaw) {
    throw new Error("VEILROLL_SPENDING_PUBKEY environment variable (x,y) is required to verify own-output stealthAddress ownership");
  }
  const spendingPublicKey = parseSpendingPublicKey(spendingPubKeyRaw);

  const manifestPath = opt("manifest");
  const envelopePath = opt("envelope");
  const fromBlockRaw = opt("from-block");
  const toBlockRaw = opt("to-block");
  if (!manifestPath || !envelopePath || !fromBlockRaw || !toBlockRaw) {
    throw new Error("--manifest, --envelope, --from-block, and --to-block are required (pass --help for usage)");
  }

  const fromBlock = Number(fromBlockRaw);
  const toBlock = Number(toBlockRaw);
  const rootCheckBlock = opt("root-check-block") ? Number(opt("root-check-block")) : toBlock;
  const chunk = Number(opt("chunk") ?? "5000");
  if (!Number.isInteger(fromBlock) || !Number.isInteger(toBlock) || toBlock < fromBlock) {
    throw new Error("invalid --from-block / --to-block range");
  }

  const rpcUrls = (process.env.VEILROLL_RPC_URLS ?? DEFAULT_RPCS.join(","))
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const hinkal = opt("hinkal") ?? HINKAL_BSC;
  const requireRootCheck = args.includes("--require-root-check");
  const historyPath = opt("history-jsonl");
  const originalManifestPath = opt("original-manifest");
  const exportBundlePath = opt("export-bundle");
  const tokenDecimals = parseDecimals(opt("token-decimals"));

  const manifestCsv = readFileSync(manifestPath, "utf8");
  const lines = parseManifestCsv(manifestCsv, tokenDecimals);
  let expectedParentTotals: Record<string, bigint> | undefined;
  if (originalManifestPath) {
    const origLines = parseManifestCsv(readFileSync(originalManifestPath, "utf8"), tokenDecimals);
    expectedParentTotals = {};
    for (const ol of origLines) {
      expectedParentTotals[ol.lineId] = (expectedParentTotals[ol.lineId] ?? 0n) + ol.amount;
    }
  }
  const rawEnv = JSON.parse(readFileSync(envelopePath, "utf8")) as {
    fields: Omit<AuditFields, "total" | "depositPlan"> & { total: Record<string, string>; depositPlan: Record<string, string> };
    signature: string;
  };
  const fields: AuditFields = {
    ...rawEnv.fields,
    total: parseBigMap(rawEnv.fields.total),
    depositPlan: parseBigMap(rawEnv.fields.depositPlan),
  };
  const envCheck = verifyAuditEnvelope({ lines, fields, signature: rawEnv.signature });
  const rootOk = !envCheck.problems.some((p) => p.includes("root does not match"));
  const signatureOk =
    envCheck.signer !== null &&
    !envCheck.problems.some((p) => p.includes("signature") || p.includes("payerAddress"));

  const ev = await fetchHinkalEvents({
    rpcUrls,
    fromBlock,
    toBlock,
    chunk,
    address: hinkal,
  });

  const rebuilt = await buildAccountNotes(nullifyingKey, ev.newCommitments, ev.nullified, {
    spendingPublicKey,
  });

  const txHashes = new Set<string>();
  for (const n of rebuilt.notes) {
    txHashes.add(n.createdTx.toLowerCase());
    if (n.spentTx) txHashes.add(n.spentTx.toLowerCase());
  }

  const parsedTxs: ParsedHinkalTx[] = [];
  const rawRpcRecords: BundleRpcRecord[] = [];
  for (const h of [...txHashes].sort()) {
    const raw = await fetchTxReceiptAndHeader(rpcUrls, h);
    if (raw) {
      parsedTxs.push(parseHinkalTx(raw.tx, raw.receipt, hinkal));
      rawRpcRecords.push({
        tx: {
          hash: raw.tx.hash,
          from: raw.tx.from,
          to: raw.tx.to,
          input: raw.tx.input,
          blockNumber: raw.tx.blockNumber,
          blockHash: raw.tx.blockHash,
        },
        receipt: {
          status: raw.receipt.status,
          transactionHash: raw.receipt.transactionHash,
          blockNumber: raw.receipt.blockNumber,
          blockHash: raw.receipt.blockHash,
          from: raw.receipt.from,
          to: raw.receipt.to,
          logs: raw.receipt.logs.map((l) => ({
            address: l.address,
            topics: [...l.topics],
            data: l.data,
            blockNumber: l.blockNumber,
            logIndex: l.logIndex,
            transactionHash: l.transactionHash,
          })),
        },
        blockHeader: { ...raw.blockHeader },
      });
    }
  }

  const explicitRelays = opt("relay-list")
    ?.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const relayList = explicitRelays ?? (await fetchRelayList(rpcUrls, HINKAL_HELPER_BSC));

  let rootCheck: RootCheck | undefined;
  if (historyPath) {
    const histLogs = readFileSync(historyPath, "utf8")
      .trim()
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as RpcLog);
    const histEvents = decodeNewCommitmentLogs(histLogs);
    const merged = [...histEvents, ...ev.newCommitments];
    rootCheck = await checkRootOnChain({
      events: merged,
      rpcUrls,
      blockNumber: rootCheckBlock,
      address: hinkal,
    });
  }

  const report = await reconcile({
    lines,
    notes: rebuilt.notes,
    txs: parsedTxs,
    completeness: { complete: ev.status === "complete", problems: ev.problems },
    payerAddress: fields.payerAddress,
    hinkal,
    relayList,
    depositPlan: fields.depositPlan,
    periodStartBlock: fromBlock,
    coverage: { fromBlock, toBlock },
    rootCheck,
    requireRootCheck,
    preconditions: { signatureOk, rootOk },
    ...(expectedParentTotals ? { expectedParentTotals } : {}),
    nullifyingKey,
    spendingPublicKey,
  });

  const serializedReport = JSON.parse(JSON.stringify(report, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));

  let exportedBundleSha256: string | null = null;
  if (exportBundlePath) {
    // Strictly whitelisted public fields only — rebuilt notes & viewing keys are NEVER serialized.
    const bundle: AuditBundleV2 = {
      schema: AUDIT_BUNDLE_SCHEMA,
      chainId: fields.chainId,
      hinkalContract: hinkal,
      tokenDecimals,
      manifestCsv,
      auditEnvelope: {
        fields: {
          chainId: rawEnv.fields.chainId,
          hinkalContract: rawEnv.fields.hinkalContract,
          period: rawEnv.fields.period,
          payerAddress: rawEnv.fields.payerAddress,
          root: rawEnv.fields.root,
          total: { ...rawEnv.fields.total },
          lineCount: rawEnv.fields.lineCount,
          depositPlan: { ...rawEnv.fields.depositPlan },
        },
        signature: rawEnv.signature,
      },
      rpcRecords: rawRpcRecords,
      cliReport: serializedReport,
    };
    exportedBundleSha256 = computeBundleSha256(bundle);
    const serializedBundle = redactText(JSON.stringify(bundle, null, 2), loadedSecrets);
    writeFileSync(exportBundlePath, serializedBundle + "\n", "utf8");
  }

  const out = {
    hinkalApiCalls: 0,
    rpcUrls,
    envelopeOk: envCheck.ok,
    envelopeProblems: envCheck.problems,
    rejectedOutputsCount: rebuilt.rejected.length,
    exportedBundleSha256,
    rootCheck: rootCheck
      ? {
          ok: rootCheck.ok,
          blockNumber: rootCheck.blockNumber,
          leafCount: rootCheck.leafCount,
          computedRoot: rootCheck.computedRoot !== undefined ? hex64(rootCheck.computedRoot) : null,
          onChainRoots: rootCheck.onChainRoots.map((r) => (r !== null ? hex64(r) : null)),
          problems: rootCheck.problems,
        }
      : null,
    report: serializedReport,
  };
  console.log(redactText(JSON.stringify(out, null, 2), loadedSecrets));
  process.exit(report.status === "PASS" ? 0 : report.status === "INCOMPLETE" ? 2 : 1);
}

main().catch((e) => {
  console.error(redactText((e as Error).message ?? String(e), loadedSecrets));
  process.exit(1);
});
