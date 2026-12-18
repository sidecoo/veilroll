import { AbiCoder, id } from "ethers";
import { HINKAL_BSC, TOPIC_NEW_COMMITMENT, type RpcLog } from "./txparse.js";
import { splitIndex, TREE_OFFSET, type NewCommitmentEvent } from "./decrypt.js";
import { defaultRpc, type RpcCall } from "./events.js";
import { initCrypto, poseidonFunction } from "./sdk.js";

/**
 * Hinkal's commitment tree (SDK `MerkleTree`, `MERKLE_LEVELS = 200`, Poseidon, empty node = 0 at every level).
 * The tree is "dynamic height": with N leaves the root sits `r = ceil(log2 N)` levels above the leaves
 * (N = 1: the leaf itself), missing children count as 0n (not as a hash of zeros).
 * The contract's `getRootHash()` returns this same value; `m_index()` = 2^199 + N.
 */
export function ceilLog2(n: bigint): number {
  let r = 0;
  while (1n << BigInt(r) < n) r++;
  return r;
}

export async function computeRoot(leaves: bigint[]): Promise<bigint> {
  await initCrypto();
  if (leaves.length === 0) return 0n;
  let level = leaves;
  const r = ceilLog2(BigInt(leaves.length));
  for (let h = 0; h < r; h++) {
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(poseidonFunction(level[i]!, level[i + 1] ?? 0n));
    level = next;
  }
  return level[0]!;
}

export interface TreeRebuild {
  ok: boolean;
  problems: string[];
  leafCount: number;
  root?: bigint;
}

/** Leaves 0..N-1 in index order from NewCommitment events with block <= `atBlock` (all, when omitted). */
export async function rebuildRoot(events: NewCommitmentEvent[], atBlock?: number): Promise<TreeRebuild> {
  const problems: string[] = [];
  const byLeaf = new Map<bigint, bigint>();
  for (const e of events) {
    if (atBlock !== undefined && e.blockNumber > atBlock) continue;
    const { leaf } = splitIndex(e.index);
    if (leaf < 0n) {
      problems.push(`leaf index ${leaf} is negative`);
      continue;
    }
    const prev = byLeaf.get(leaf);
    if (prev !== undefined && prev !== e.commitment) problems.push(`leaf ${leaf} has two different commitments`);
    byLeaf.set(leaf, e.commitment);
  }
  const n = byLeaf.size;
  const leaves: bigint[] = [];
  for (let i = 0; i < n; i++) {
    const c = byLeaf.get(BigInt(i));
    if (c === undefined) {
      problems.push(`leaf ${i} is missing (the tree can only be rebuilt from leaf 0 without gaps)`);
      break;
    }
    leaves.push(c);
  }
  if (problems.length > 0) return { ok: false, problems, leafCount: n };
  return { ok: true, problems, leafCount: n, root: await computeRoot(leaves) };
}

const SEL_ROOT = id("getRootHash()").slice(0, 10);
const SEL_INDEX = id("m_index()").slice(0, 10);
const coder = AbiCoder.defaultAbiCoder();

export interface RootCheck {
  /** true only when the rebuilt root equals the on-chain root at `blockNumber` on every endpoint. */
  ok: boolean;
  problems: string[];
  blockNumber: number;
  leafCount: number;
  computedRoot?: bigint;
  onChainRoots: (bigint | null)[];
  onChainLeafCounts: (bigint | null)[];
}

/**
 * Compares the root rebuilt from `events` (leaf 0 .. last leaf at block <= blockNumber) with
 * `getRootHash()` and `m_index()` read with `eth_call` at that block on each endpoint. Read-only.
 */
export async function checkRootOnChain(opts: {
  events: NewCommitmentEvent[];
  rpcUrls: string[];
  blockNumber: number;
  address?: string;
  rpc?: RpcCall;
}): Promise<RootCheck> {
  const rpc = opts.rpc ?? defaultRpc;
  const address = opts.address ?? HINKAL_BSC;
  const tag = "0x" + opts.blockNumber.toString(16);
  const problems: string[] = [];
  const rebuilt = await rebuildRoot(opts.events, opts.blockNumber);
  problems.push(...rebuilt.problems);
  const roots: (bigint | null)[] = [];
  const counts: (bigint | null)[] = [];
  for (const url of opts.rpcUrls) {
    try {
      const r = (await rpc(url, "eth_call", [{ to: address, data: SEL_ROOT }, tag])) as string;
      const m = (await rpc(url, "eth_call", [{ to: address, data: SEL_INDEX }, tag])) as string;
      roots.push(coder.decode(["uint256"], r)[0] as bigint);
      counts.push((coder.decode(["uint256"], m)[0] as bigint) - TREE_OFFSET);
    } catch (e) {
      roots.push(null);
      counts.push(null);
      problems.push(`${url}: could not read the on-chain root at block ${opts.blockNumber} (${(e as Error).message})`);
    }
  }
  if (opts.rpcUrls.length === 0) problems.push("no RPC endpoint given for the root check");
  const answered = roots.filter((x): x is bigint => x !== null);
  const answeredCounts = counts.filter((x): x is bigint => x !== null);
  if (answered.length > 0 && new Set(answered.map(String)).size > 1) problems.push("endpoints disagree on the on-chain root");
  if (answeredCounts.length > 0 && new Set(answeredCounts.map(String)).size > 1) problems.push("endpoints disagree on the on-chain leaf count");
  if (answered.length === 0 && opts.rpcUrls.length > 0) problems.push("no endpoint returned the on-chain root");
  for (const c of counts) {
    if (c !== null && rebuilt.ok && c !== BigInt(rebuilt.leafCount)) {
      problems.push(`on-chain leaf count ${c} differs from the ${rebuilt.leafCount} leaves read from events`);
      break;
    }
  }
  if (rebuilt.ok && rebuilt.root !== undefined) {
    for (const r of answered) {
      if (r !== rebuilt.root) {
        problems.push(`rebuilt root 0x${rebuilt.root.toString(16)} != on-chain root 0x${r.toString(16)} at block ${opts.blockNumber}`);
        break;
      }
    }
  }
  return {
    ok: problems.length === 0,
    problems,
    blockNumber: opts.blockNumber,
    leafCount: rebuilt.leafCount,
    computedRoot: rebuilt.root,
    onChainRoots: roots,
    onChainLeafCounts: counts,
  };
}

/** Decodes raw `NewCommitment` logs (other topics are ignored) into events. */
export function decodeNewCommitmentLogs(logs: RpcLog[]): NewCommitmentEvent[] {
  const out: NewCommitmentEvent[] = [];
  for (const l of logs) {
    if (l.topics[0] !== TOPIC_NEW_COMMITMENT) continue;
    const [commitment, index, encryptedOutput] = coder.decode(["uint256", "int256", "bytes"], l.data) as unknown as [bigint, bigint, string];
    out.push({
      commitment,
      index,
      encryptedOutput,
      blockNumber: Number(BigInt(l.blockNumber ?? "0x0")),
      txHash: (l.transactionHash ?? "").toLowerCase(),
      logIndex: Number(BigInt(l.logIndex ?? "0x0")),
    });
  }
  return out;
}
