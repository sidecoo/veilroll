import { AbiCoder } from "ethers";
import { TOPIC_NEW_COMMITMENT, TOPIC_NULLIFIED, HINKAL_BSC, type RpcLog } from "./txparse.js";
import { splitIndex, type NewCommitmentEvent, type NullifiedEvent } from "./decrypt.js";

/** One JSON-RPC call. Injectable so tests never touch the network. */
export type RpcCall = (url: string, method: string, params: unknown[]) => Promise<unknown>;

export const DEFAULT_RPC_TIMEOUT_MS = 15_000;

export const defaultRpc: RpcCall = async (url, method, params) => {
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    signal: AbortSignal.timeout(DEFAULT_RPC_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  const j = (await res.json()) as { result?: unknown; error?: { message: string } };
  if (j.error) throw new Error(j.error.message);
  return j.result;
};

export interface FetchEventsOptions {
  rpcUrls: string[];
  fromBlock: number;
  toBlock: number;
  /** Blocks per eth_getLogs request (halved automatically when an endpoint rejects a range). */
  chunk: number;
  rpc?: RpcCall;
  address?: string;
  /** If set, the first leaf index seen must equal this. */
  expectFirstLeaf?: bigint;
}

export interface FetchEventsResult {
  /** "complete" only when every check passed. Anything else must be reported as an incomplete audit. */
  status: "complete" | "incomplete";
  problems: string[];
  newCommitments: NewCommitmentEvent[];
  nullified: NullifiedEvent[];
  fromBlock: number;
  toBlock: number;
  rpcUrls: string[];
  /** Number of logs each endpoint returned. */
  logCounts: number[];
}

const coder = AbiCoder.defaultAbiCoder();
const hexNum = (h: string): number => Number(BigInt(h));
const logKey = (l: RpcLog): string => `${l.transactionHash?.toLowerCase()}:${hexNum(l.logIndex ?? "0x0")}`;
const logSig = (l: RpcLog): string =>
  [l.topics.join(","), l.data.toLowerCase(), hexNum(l.blockNumber ?? "0x0"), l.address.toLowerCase()].join("|");

async function readRange(
  rpc: RpcCall,
  url: string,
  address: string,
  from: number,
  to: number,
  problems: string[],
  label: string,
  depth = 0,
): Promise<RpcLog[] | null> {
  try {
    const r = (await rpc(url, "eth_getLogs", [
      {
        address,
        fromBlock: "0x" + from.toString(16),
        toBlock: "0x" + to.toString(16),
        topics: [[TOPIC_NEW_COMMITMENT, TOPIC_NULLIFIED]],
      },
    ])) as RpcLog[] | null;
    if (!Array.isArray(r)) {
      problems.push(`${label}: eth_getLogs ${from}-${to} returned a non-array`);
      return null;
    }
    return r;
  } catch (e) {
    if (to > from && depth < 6) {
      // Typical cause: the endpoint caps the range or the result size. Retry on halves (bounded depth).
      const mid = from + Math.floor((to - from) / 2);
      const a = await readRange(rpc, url, address, from, mid, problems, label, depth + 1);
      if (!a) return null;
      const b = await readRange(rpc, url, address, mid + 1, to, problems, label, depth + 1);
      return b ? [...a, ...b] : null;
    }
    problems.push(`${label}: blocks ${from}-${to} could not be read (${(e as Error).message})`);
    return null;
  }
}

/**
 * Reads every `NewCommitment` and `Nullified` log of the Hinkal contract in [fromBlock, toBlock] from
 * at least two RPC endpoints, and refuses to call the result complete unless: every range answered,
 * all endpoints returned identical logs, and the NewCommitment leaf indexes have no gap and no conflict.
 */
export async function fetchHinkalEvents(opts: FetchEventsOptions): Promise<FetchEventsResult> {
  const rpc = opts.rpc ?? defaultRpc;
  const address = opts.address ?? HINKAL_BSC;
  const problems: string[] = [];
  if (opts.rpcUrls.length < 2) problems.push("at least two RPC endpoints are required to cross-check the logs");
  if (!(opts.chunk >= 1)) throw new Error("chunk must be >= 1");
  if (opts.toBlock < opts.fromBlock) throw new Error("toBlock < fromBlock");

  const perRpc: (RpcLog[] | null)[] = [];
  for (const url of opts.rpcUrls) {
    const all: RpcLog[] = [];
    let ok = true;
    for (let f = opts.fromBlock; f <= opts.toBlock; f += opts.chunk) {
      const t = Math.min(f + opts.chunk - 1, opts.toBlock);
      const part = await readRange(rpc, url, address, f, t, problems, url);
      if (!part) {
        ok = false;
        continue;
      }
      all.push(...part);
    }
    perRpc.push(ok ? all : null);
  }

  // Drop removed / out-of-range / foreign logs, flag them.
  const cleaned = perRpc.map((logs, i) => {
    if (!logs) return null;
    const out: RpcLog[] = [];
    for (const l of logs) {
      const bn = hexNum(l.blockNumber ?? "0x0");
      if ((l as { removed?: boolean }).removed) {
        problems.push(`${opts.rpcUrls[i]}: removed log ${logKey(l)}`);
        continue;
      }
      if (bn < opts.fromBlock || bn > opts.toBlock || l.address.toLowerCase() !== address.toLowerCase()) {
        problems.push(`${opts.rpcUrls[i]}: unexpected log ${logKey(l)}`);
        continue;
      }
      out.push(l);
    }
    return out;
  });

  // Cross-check endpoints.
  const maps = cleaned.map((logs) => {
    if (!logs) return null;
    const m = new Map<string, string>();
    for (const l of logs) {
      const k = logKey(l);
      const s = logSig(l);
      if (m.has(k) && m.get(k) !== s) problems.push(`duplicate log key with different content: ${k}`);
      m.set(k, s);
    }
    return m;
  });
  const base = maps.find((m) => m !== null) ?? null;
  for (let i = 0; i < maps.length; i++) {
    const m = maps[i];
    if (!m || !base || m === base) continue;
    const keys = new Set([...m.keys(), ...base.keys()]);
    let diff = 0;
    for (const k of keys) if (m.get(k) !== base.get(k)) diff++;
    if (diff > 0) problems.push(`RPC results differ: ${diff} log(s) not identical between ${opts.rpcUrls[0]} and ${opts.rpcUrls[i]}`);
  }

  const chosen = cleaned.find((l) => l !== null) ?? [];
  const newCommitments: NewCommitmentEvent[] = [];
  const nullified: NullifiedEvent[] = [];
  for (const l of chosen) {
    const bn = hexNum(l.blockNumber ?? "0x0");
    const logIndex = hexNum(l.logIndex ?? "0x0");
    const txHash = (l.transactionHash ?? "").toLowerCase();
    try {
      if (l.topics[0] === TOPIC_NEW_COMMITMENT) {
        const [commitment, index, encryptedOutput] = coder.decode(["uint256", "int256", "bytes"], l.data) as unknown as [bigint, bigint, string];
        newCommitments.push({ commitment, index, encryptedOutput, blockNumber: bn, txHash, logIndex });
      } else if (l.topics[0] === TOPIC_NULLIFIED) {
        if (!/^0x[0-9a-fA-F]{1,64}$/.test(l.data)) throw new Error("malformed Nullified data");
        nullified.push({ nullifier: BigInt(l.data), blockNumber: bn, txHash, logIndex });
      }
    } catch (e) {
      problems.push(`malformed log ${logKey(l)}: ${(e as Error).message}`);
    }
  }
  const order = (a: { blockNumber: number; logIndex: number }, b: { blockNumber: number; logIndex: number }) =>
    a.blockNumber - b.blockNumber || a.logIndex - b.logIndex;
  newCommitments.sort(order);
  nullified.sort(order);

  // Leaf-index continuity: distinct leaves must be consecutive; the same leaf with two commitments is a conflict.
  const byLeaf = new Map<bigint, bigint>();
  for (const e of newCommitments) {
    const { leaf } = splitIndex(e.index);
    const prev = byLeaf.get(leaf);
    if (prev !== undefined && prev !== e.commitment) problems.push(`leaf ${leaf} written with two different commitments`);
    byLeaf.set(leaf, e.commitment);
  }
  const leaves = [...byLeaf.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 1; i < leaves.length; i++) {
    if (leaves[i]! !== leaves[i - 1]! + 1n) problems.push(`NewCommitment index gap between leaf ${leaves[i - 1]} and ${leaves[i]}`);
  }
  if (opts.expectFirstLeaf !== undefined) {
    if (leaves.length === 0) {
      problems.push(`expected first leaf ${opts.expectFirstLeaf}, but no NewCommitment events were returned`);
    } else if (leaves[0] !== opts.expectFirstLeaf) {
      problems.push(`first leaf is ${leaves[0]}, expected ${opts.expectFirstLeaf}`);
    }
  }

  return {
    status: problems.length === 0 ? "complete" : "incomplete",
    problems,
    newCommitments,
    nullified,
    fromBlock: opts.fromBlock,
    toBlock: opts.toBlock,
    rpcUrls: opts.rpcUrls,
    logCounts: cleaned.map((l) => (l ? l.length : -1)),
  };
}
