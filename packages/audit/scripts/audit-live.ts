#!/usr/bin/env node
/**
 * Zero-private-key, zero-Hinkal-API offline auditor CLI for live BSC mainnet payroll periods (G5-02).
 *
 * Reads ONLY public BSC JSON-RPC endpoints (>= 2 endpoints cross-checked) and exported read-only
 * viewing key material (`VEILROLL_NULLIFYING_KEY` + `VEILROLL_SPENDING_PUBKEY`). Never loads a wallet
 * private key and never imports Hinkal provider, enclave, relayer, or /monitor modules.
 *
 * Usage:
 *   VEILROLL_NULLIFYING_KEY=0x... VEILROLL_SPENDING_PUBKEY=x,y \
 *   npm run audit:live -w packages/audit -- \
 *     --manifest payroll.csv \
 *     --envelope audit-envelope.json \
 *     --from-block 140090440 --to-block 140091110 \
 *     [--history-jsonl packages/audit/test/fixtures/hinkal-newcommitments-all-1337.jsonl] \
 *     [--require-root-check] \
 *     [--relay-list 0x...,0x...] \
 *     [--hinkal 0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4] \
 *     [--token-decimals 0x55d398326f99059fF775485246999027B3197955=18] \
 *     [--chunk 5000]
 */
import { readFileSync } from "node:fs";
import { AbiCoder, id } from "ethers";
import { buildAccountNotes, parseSpendingPublicKey } from "../src/decrypt.js";
import { defaultRpc, fetchHinkalEvents } from "../src/events.js";
import { parseManifestCsv, verifyAuditEnvelope, type AuditFields } from "../src/manifest.js";
import { checkRootOnChain, decodeNewCommitmentLogs, type RootCheck } from "../src/merkle.js";
import { reconcile } from "../src/reconcile.js";
import { HINKAL_BSC, parseHinkalTx, type ParsedHinkalTx, type RpcLog, type RpcReceipt, type RpcTx } from "../src/txparse.js";

const DEFAULT_RPCS = ["https://bsc-rpc.publicnode.com", "https://bsc.rpc.blxrbdn.com"];
const DEFAULT_USDT = "0x55d398326f99059fF775485246999027B3197955";
const HINKAL_HELPER_BSC = "0x22EC8949E47795E01A8e42D60f7681075071fD95";
const SEL_GET_RELAYS = id("getRelayAddresses()").slice(0, 10);

const args = process.argv.slice(2);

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

async function fetchTxAndReceipt(rpcUrls: string[], txHash: string): Promise<{ tx: RpcTx; receipt: RpcReceipt } | null> {
  for (const url of rpcUrls) {
    try {
      const tx = (await defaultRpc(url, "eth_getTransactionByHash", [txHash])) as RpcTx | null;
      const receipt = (await defaultRpc(url, "eth_getTransactionReceipt", [txHash])) as RpcReceipt | null;
      if (tx && receipt) return { tx, receipt };
    } catch {
      /* try next endpoint */
    }
  }
  return null;
}

function usage(): string {
  return [
    "Veilroll Offline Live Auditor (zero private keys, zero Hinkal API calls)",
    "",
    "Required environment variables:",
    "  VEILROLL_NULLIFYING_KEY   Read-only Hinkal viewing/nullifying key (0x...)",
    "  VEILROLL_SPENDING_PUBKEY  Payer BN254 spending public key as x,y (decimal or 0x-hex)",
    "",
    "Optional environment variables:",
    `  VEILROLL_RPC_URLS         Comma-separated >= 2 BSC RPC URLs (default: ${DEFAULT_RPCS.join(",")})`,
    "",
    "Required CLI flags:",
    "  --manifest <path>         Payroll manifest CSV",
    "  --envelope <path>         Signed EIP-191 audit envelope JSON",
    "  --from-block <n>          Start BSC block for event scan",
    "  --to-block <n>            End BSC block for event scan",
    "",
    "Optional CLI flags:",
    "  --history-jsonl <path>    Historical leaf-0 NewCommitment JSONL for full Merkle root check",
    "  --require-root-check      Fail closed (INCOMPLETE) unless leaf-0 root matches on-chain getRootHash()",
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
  const tokenDecimals = parseDecimals(opt("token-decimals"));

  const lines = parseManifestCsv(readFileSync(manifestPath, "utf8"), tokenDecimals);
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
  for (const h of txHashes) {
    const raw = await fetchTxAndReceipt(rpcUrls, h);
    if (raw) parsedTxs.push(parseHinkalTx(raw.tx, raw.receipt, hinkal));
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
      blockNumber: toBlock,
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
    nullifyingKey,
    spendingPublicKey,
  });

  const out = {
    hinkalApiCalls: 0,
    rpcUrls,
    envelopeOk: envCheck.ok,
    envelopeProblems: envCheck.problems,
    rejectedOutputs: rebuilt.rejected,
    rootCheck: rootCheck
      ? {
          ok: rootCheck.ok,
          blockNumber: rootCheck.blockNumber,
          leafCount: rootCheck.leafCount,
          computedRoot: rootCheck.computedRoot ? "0x" + rootCheck.computedRoot.toString(16) : null,
          problems: rootCheck.problems,
        }
      : null,
    report,
  };
  console.log(JSON.stringify(out, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2));
  process.exit(report.status === "PASS" ? 0 : report.status === "INCOMPLETE" ? 2 : 1);
}

main().catch((e) => {
  console.error((e as Error).message);
  process.exit(1);
});
