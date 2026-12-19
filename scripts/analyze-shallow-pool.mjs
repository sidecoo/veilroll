#!/usr/bin/env node
/**
 * Reproduces the BSC Mainnet Hinkal shallow-pool linkability metrics directly from
 * packages/audit/test/fixtures/hinkal-logs-400k-blocks.jsonl (B3 / M7).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const FIXTURE = path.join(ROOT, "packages", "audit", "test", "fixtures", "hinkal-logs-400k-blocks.jsonl");

const TOPIC_NEW_COMMITMENT = "0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d";
const TOPIC_NULLIFIED = "0xda5c236f484b8df30f1352feea0a68beb5b0981b991061fdc8cdf3ce135c08fe";

const rawLines = fs.readFileSync(FIXTURE, "utf8").trim().split("\n").filter(Boolean);
const byTx = new Map();

for (const line of rawLines) {
  const log = JSON.parse(line);
  const tx = log.transactionHash.toLowerCase();
  const blk = Number(BigInt(log.blockNumber));
  const topic = (log.topics?.[0] || "").toLowerCase();
  let rec = byTx.get(tx);
  if (!rec) {
    rec = { tx, block: blk, newCommitments: 0, nullified: 0 };
    byTx.set(tx, rec);
  }
  if (topic === TOPIC_NEW_COMMITMENT) rec.newCommitments++;
  if (topic === TOPIC_NULLIFIED) rec.nullified++;
}

const txs = [...byTx.values()].sort((a, b) => a.block - b.block);
const deposits = txs.filter((t) => t.nullified === 0 && t.newCommitments > 0);
const spends = txs.filter((t) => t.nullified > 0);

const minBlock = txs[0]?.block ?? 0;
const maxBlock = txs[txs.length - 1]?.block ?? 0;

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

const nearestDelays = [];
for (const sp of spends) {
  const prevDeps = deposits.filter((d) => d.block < sp.block);
  if (prevDeps.length > 0) {
    nearestDelays.push(sp.block - prevDeps[prevDeps.length - 1].block);
  }
}
nearestDelays.sort((a, b) => a - b);

const WINDOWS = [
  { label: "15 min", blocks: 2_000 },
  { label: "1 hour", blocks: 8_000 },
  { label: "6 hours", blocks: 48_000 },
  { label: "24 hours", blocks: 192_000 },
];

const windowStats = WINDOWS.map((w) => {
  const counts = spends.map((sp) => deposits.filter((d) => d.block < sp.block && sp.block - d.block <= w.blocks).length);
  const sorted = [...counts].sort((a, b) => a - b);
  const le3 = counts.filter((c) => c <= 3).length;
  const zeroCount = counts.filter((c) => c === 0).length;
  return {
    label: w.label,
    blocks: w.blocks,
    spendsN: spends.length,
    pctLe3Candidates: Number(((le3 / spends.length) * 100).toFixed(1)),
    medianCandidates: percentile(sorted, 50),
    p90Candidates: percentile(sorted, 90),
    zeroCandidateSpends: zeroCount,
  };
});

const within15m = nearestDelays.filter((d) => d <= 2_000).length;
const within1h = nearestDelays.filter((d) => d <= 8_000).length;

console.log(
  JSON.stringify(
    {
      fixture: path.relative(ROOT, FIXTURE).replace(/\\/g, "/"),
      blockRange: `${minBlock.toLocaleString()} – ${maxBlock.toLocaleString()}`,
      totalTxs: txs.length,
      deposits: deposits.length,
      spends: spends.length,
      nearestDepositToSpendMinBlocks: nearestDelays[0] ?? null,
      nearestDepositToSpendMedianBlocks: percentile(nearestDelays, 50),
      spendsWithin15mOfDepositPct: Number(((within15m / spends.length) * 100).toFixed(1)),
      spendsWithin1hOfDepositPct: Number(((within1h / spends.length) * 100).toFixed(1)),
      windows: windowStats,
    },
    null,
    2,
  ),
);
