// Real-chain check of the commitment-tree root (spec 3.4 point 1).
// usage: tsx scripts/verify-root.ts <logs.jsonl> [blocksBeforeTip]
// <logs.jsonl>: every NewCommitment log of the Hinkal contract from its first leaf (one eth_getLogs-style JSON object per line).
// The script reads the missing tail (blocks after the file's last event up to the check block) from a public RPC,
// then compares the rebuilt root with eth_call getRootHash() / m_index() at that block on two public endpoints. Read-only.
import { readFileSync } from "node:fs";
import { hex64 } from "@veilroll/core/src/util.js";
import { checkRootOnChain, decodeNewCommitmentLogs } from "../src/merkle.js";
import { defaultRpc } from "../src/events.js";
import { HINKAL_BSC, TOPIC_NEW_COMMITMENT, type RpcLog } from "../src/txparse.js";

const file = process.argv[2];
if (!file) throw new Error("usage: verify-root.ts <logs.jsonl> [blocksBeforeTip]");
const back = Number(process.argv[3] ?? 15);
const A = "https://bsc-rpc.publicnode.com";
const B = "https://bsc-dataseed.binance.org";

const logs = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l) as RpcLog);
const events = decodeNewCommitmentLogs(logs);
const lastFileBlock = Math.max(...events.map((e) => e.blockNumber));
const tip = Number(BigInt((await defaultRpc(A, "eth_blockNumber", [])) as string));
const checkBlock = tip - back;
let tail = 0;
let tailNote = "";
const tailEvents: ReturnType<typeof decodeNewCommitmentLogs> = [];
for (let t = checkBlock; t > lastFileBlock; t -= 5000) {
  const f = Math.max(lastFileBlock + 1, t - 4999);
  try {
    const r = (await defaultRpc(A, "eth_getLogs", [{ address: HINKAL_BSC, fromBlock: "0x" + f.toString(16), toBlock: "0x" + t.toString(16), topics: [TOPIC_NEW_COMMITMENT] }])) as RpcLog[];
    const more = decodeNewCommitmentLogs(r);
    tail += more.length;
    tailEvents.push(...more);
  } catch (e) {
    // Public endpoints prune older log ranges; stop walking backward once pruned.
    // rebuildRoot + checkRootOnChain still enforce contiguous leaf indexes 0..N-1 and exact m_index / getRootHash match.
    tailNote = `tail scan stopped at block ${t} (${(e as Error).message}); leaf continuity and on-chain m_index cover the gap`;
    break;
  }
}
events.push(...tailEvents.reverse());
const res = await checkRootOnChain({ events, rpcUrls: [A, B], blockNumber: checkBlock });
console.log(
  JSON.stringify(
    {
      ok: res.ok,
      problems: res.problems,
      checkBlock,
      tip,
      eventsFromFile: events.length - tail,
      eventsFromTail: tail,
      tailNote,
      leavesUsed: res.leafCount,
      firstEventBlock: Math.min(...events.map((e) => e.blockNumber)),
      computedRoot: res.computedRoot !== undefined ? hex64(res.computedRoot) : null,
      onChainRoots: res.onChainRoots.map((r) => (r === null ? null : hex64(r))),
      onChainLeafCounts: res.onChainLeafCounts.map(String),
      endpoints: [A, B],
    },
    null,
    2,
  ),
);
