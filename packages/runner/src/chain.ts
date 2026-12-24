import { performance } from "node:perf_hooks";
import { recomputeOutputCommitment } from "@veilroll/audit/src/commitment.js";
import { buildAccountNotes, type SpendingPublicKey } from "@veilroll/audit/src/decrypt.js";
import { defaultRpc, fetchHinkalEvents, type RpcCall } from "@veilroll/audit/src/events.js";
import { parseHinkalTx, type RpcReceipt, type RpcTx } from "@veilroll/audit/src/txparse.js";
import type { AccountView, ChainReader, ConfirmResult, NoteRef, RunnerConfig } from "./types.js";

const sameAddr = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

/** Checks `eth_chainId` on all configured endpoints and returns the minimum tip block across them (VR-11). */
export async function checkChainAndMinTip(opts: {
  rpcUrls: string[];
  chainId: number;
  rpc?: RpcCall;
}): Promise<number> {
  const rpc = opts.rpc ?? defaultRpc;
  if (opts.rpcUrls.length < 2) throw new Error("at least two RPC endpoints are required");
  const tips: number[] = [];
  for (const url of opts.rpcUrls) {
    const cidHex = (await rpc(url, "eth_chainId", [])) as string;
    const cid = Number(BigInt(cidHex));
    if (cid !== opts.chainId) {
      throw new Error(`${url}: eth_chainId ${cid} does not match configured chainId ${opts.chainId}`);
    }
    const bnHex = (await rpc(url, "eth_blockNumber", [])) as string;
    tips.push(Number(BigInt(bnHex)));
  }
  return Math.min(...tips);
}

/** Reads ERC-20 `decimals()` via `eth_call` (`0x313ce567`) across endpoints to cross-check config tokenDecimals (VR-08). */
export async function readOnChainDecimals(opts: {
  rpcUrls: string[];
  token: string;
  rpc?: RpcCall;
}): Promise<number> {
  const rpc = opts.rpc ?? defaultRpc;
  const vals: number[] = [];
  for (const url of opts.rpcUrls) {
    const hex = (await rpc(url, "eth_call", [{ to: opts.token, data: "0x313ce567" }, "latest"])) as string;
    vals.push(Number(BigInt(hex)));
  }
  if (vals.length === 0 || new Set(vals).size > 1) {
    throw new Error(`RPC endpoints disagree on token ${opts.token} decimals(): ${vals.join(", ")}`);
  }
  return vals[0]!;
}

/** Account view backed by the audit package: public events only, decrypted locally with the account's own key. */
export function createChainView(opts: {
  cfg: RunnerConfig;
  nullifyingKey: string;
  spendingPublicKey?: SpendingPublicKey;
  rpc?: RpcCall;
  chunk?: number;
}): AccountView {
  const rpc = opts.rpc ?? defaultRpc;
  const load = async () => {
    const tip = await checkChainAndMinTip({ rpcUrls: opts.cfg.rpcUrls, chainId: opts.cfg.chainId, rpc });
    const ev = await fetchHinkalEvents({
      rpcUrls: opts.cfg.rpcUrls,
      fromBlock: opts.cfg.startBlock,
      toBlock: tip,
      chunk: opts.chunk ?? 9_000,
      rpc,
      address: opts.cfg.hinkal,
    });
    if (ev.status !== "complete") throw new Error("event read incomplete: " + ev.problems.join("; "));
    return buildAccountNotes(opts.nullifyingKey, ev.newCommitments, ev.nullified, {
      ...(opts.spendingPublicKey ? { spendingPublicKey: opts.spendingPublicKey } : {}),
    });
  };
  return {
    async unspentNotes(token): Promise<NoteRef[]> {
      const { notes } = await load();
      return notes
        .filter((n) => !n.spentTx && n.token.toLowerCase() === token.toLowerCase())
        .map((n) => ({ commitment: n.commitment, nullifier: n.nullifier, amount: n.amount }));
    },
    async spentBy(nullifier) {
      const { notes } = await load();
      const n = notes.find((x) => x.nullifier === nullifier);
      return n?.spentTx ? { txHash: n.spentTx, block: n.spentBlock ?? 0 } : null;
    },
    async verifySpendTx(txHash, intent) {
      // Cross-check tx & receipt from endpoints and verify actual payout recipient & amount (VR-05).
      let tx: RpcTx | null = null;
      let rc: RpcReceipt | null = null;
      for (const url of opts.cfg.rpcUrls) {
        try {
          const t = (await rpc(url, "eth_getTransactionByHash", [txHash])) as RpcTx | null;
          const r = (await rpc(url, "eth_getTransactionReceipt", [txHash])) as RpcReceipt | null;
          if (t && r) {
            tx = t;
            rc = r;
            break;
          }
        } catch {
          /* try next endpoint */
        }
      }
      if (!tx || !rc) return "unknown";
      const parsed = parseHinkalTx(tx, rc, opts.cfg.hinkal);
      if (!parsed.success || !parsed.toHinkal) return "unmatched";
      if (intent.method === "public" || intent.method === "private_routing") {
        const hit = parsed.payouts.some(
          (p) => sameAddr(p.to, intent.to) && sameAddr(p.token, intent.token) && p.amount === intent.amount,
        );
        return hit ? "matched" : "unmatched";
      }
      if (!parsed.circom) return "unknown";
      const expected = await recomputeOutputCommitment({
        amount: intent.amount,
        token: intent.token,
        recipientPrivateAddress: intent.to,
        timeStamp: parsed.circom.timeStamp,
      });
      const hit = parsed.circom.outputs.some((o) => o.emitted && o.commitment === expected);
      return hit ? "matched" : "unmatched";
    },
  };
}

/**
 * Waits for a receipt and `confirmations` blocks on top using a monotonic clock,
 * cross-checking agreement across at least 2 endpoints when available (VR-11).
 */
export function createChainReader(opts: {
  rpcUrls: string[];
  chainId?: number;
  rpc?: RpcCall;
  pollMs?: number;
  timeoutMs?: number;
}): ChainReader {
  const rpc = opts.rpc ?? defaultRpc;
  const requiredAgree = opts.rpcUrls.length >= 2 ? 2 : 1;
  return {
    async waitConfirmed(txHash, confirmations): Promise<ConfirmResult | null> {
      const deadline = performance.now() + (opts.timeoutMs ?? 10 * 60_000);
      while (performance.now() < deadline) {
        const observed: ConfirmResult[] = [];
        for (const url of opts.rpcUrls) {
          try {
            if (opts.chainId !== undefined) {
              const cid = Number(BigInt((await rpc(url, "eth_chainId", [])) as string));
              if (cid !== opts.chainId) continue;
            }
            const r = (await rpc(url, "eth_getTransactionReceipt", [txHash])) as { blockNumber: string; status: string } | null;
            if (!r) continue;
            const tip = Number(BigInt((await rpc(url, "eth_blockNumber", [])) as string));
            const bn = Number(BigInt(r.blockNumber));
            if (tip - bn + 1 >= confirmations) {
              observed.push({ block: bn, success: BigInt(r.status) === 1n });
            }
          } catch {
            /* try the next endpoint */
          }
        }
        if (observed.length >= requiredAgree) {
          const first = observed[0]!;
          if (observed.slice(0, requiredAgree).every((x) => x.block === first.block && x.success === first.success)) {
            return first;
          }
        }
        await new Promise((res) => setTimeout(res, opts.pollMs ?? 2_000));
      }
      return null;
    },
  };
}
