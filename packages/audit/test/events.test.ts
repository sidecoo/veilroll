import { describe, expect, it, vi } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { defaultRpc, fetchHinkalEvents, type RpcCall } from "../src/events.js";
import { splitIndex } from "../src/decrypt.js";
import { HINKAL_BSC } from "../src/txparse.js";
import { here } from "./helpers.js";

type Log = { blockNumber: string; address: string; topics: string[]; [k: string]: unknown };
const logs: Log[] = readFileSync(path.join(here, "fixtures/hinkal-logs-400k-blocks.jsonl"), "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l));
const NEW = "0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d";
const NUL = "0xda5c236f484b8df30f1352feea0a68beb5b0981b991061fdc8cdf3ce135c08fe";
const usable = logs.filter((l) => l.topics[0] === NEW || l.topics[0] === NUL);
const blocks = usable.map((l) => Number(BigInt(l.blockNumber)));
const FROM = Math.min(...blocks);
const TO = Math.max(...blocks);

/** Local RPC: serves the jsonl file like eth_getLogs would. `mut` lets a test tamper per endpoint. */
const server = (mut: (url: string, l: Log[]) => Log[] = (_u, l) => l, maxRange = Infinity): RpcCall => async (url, method, params) => {
  expect(method).toBe("eth_getLogs");
  const p = (params as any[])[0];
  const f = Number(BigInt(p.fromBlock));
  const t = Number(BigInt(p.toBlock));
  if (t - f + 1 > maxRange) throw new Error("range too large");
  return mut(url, usable.filter((l) => {
    const b = Number(BigInt(l.blockNumber));
    return b >= f && b <= t && p.topics[0].includes(l.topics[0]);
  }));
};
const urls = ["http://a.invalid", "http://b.invalid"];

describe("fetchHinkalEvents (local data, no network)", () => {
  it("complete when both endpoints agree and indexes are consecutive", async () => {
    const r = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server() });
    expect(r.problems).toEqual([]);
    expect(r.status).toBe("complete");
    expect(r.newCommitments.length).toBe(37);
    expect(r.nullified.length).toBe(33);
    expect(r.logCounts).toEqual([70, 70]);
    const leaves = r.newCommitments.map((e) => splitIndex(e.index).leaf);
    expect(leaves[1]! - leaves[0]!).toBe(1n);
  });

  it("small chunks and range-limited endpoints (auto split) give the same result", async () => {
    const a = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 7_000, rpc: server() });
    const b = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 100_000, rpc: server(undefined, 20_000) });
    expect(a.status).toBe("complete");
    expect(b.status).toBe("complete");
    expect(b.newCommitments.length).toBe(a.newCommitments.length);
  });

  it("incomplete when the endpoints disagree", async () => {
    const r = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server((u, l) => (u === urls[1] ? l.slice(0, -1) : l)) });
    expect(r.status).toBe("incomplete");
    expect(r.problems.join(" ")).toMatch(/differ/);
  });

  it("incomplete when a NewCommitment is missing from both endpoints (index gap)", async () => {
    const victim = usable.filter((l) => l.topics[0] === NEW)[10]!;
    const r = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server((_u, l) => l.filter((x) => x !== victim)) });
    expect(r.status).toBe("incomplete");
    expect(r.problems.join(" ")).toMatch(/gap/);
  });

  it("incomplete when a range never answers", async () => {
    const rpc: RpcCall = async (u, m, p) => {
      const f = Number(BigInt((p as any[])[0].fromBlock));
      if (u === urls[0] && f > FROM + 100_000) throw new Error("boom");
      return server()(u, m, p);
    };
    const r = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc });
    expect(r.status).toBe("incomplete");
  });

  it("needs two endpoints", async () => {
    const r = await fetchHinkalEvents({ rpcUrls: [urls[0]!], fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server() });
    expect(r.status).toBe("incomplete");
  });

  it("same leaf with a different commitment is a conflict", async () => {
    const evs = usable.filter((l) => l.topics[0] === NEW);
    const dup = { ...evs[3]!, data: (evs[2]!.data as string).slice(0, 66) + (evs[3]!.data as string).slice(66), transactionHash: "0x" + "ab".repeat(32), logIndex: "0x1" };
    const r = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server((_u, l) => [...l, dup as Log]) });
    expect(r.status).toBe("incomplete");
    expect(r.problems.join(" ")).toMatch(/two different commitments/);
  });

  it("validates chunk and block range options", async () => {
    await expect(fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 0, rpc: server() })).rejects.toThrow("chunk must be >= 1");
    await expect(fetchHinkalEvents({ rpcUrls: urls, fromBlock: 10, toBlock: 9, chunk: 5, rpc: server() })).rejects.toThrow("toBlock < fromBlock");
    // single-block range and chunk=1 work
    const single = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: FROM, chunk: 1, rpc: server() });
    expect(single.status).toBe("complete");
    expect(single.newCommitments.length + single.nullified.length).toBeGreaterThan(0);
  });

  it("flags non-array response, removed logs, out-of-range logs, foreign address, duplicate key conflicts and expectFirstLeaf", async () => {
    const nonArr: RpcCall = async (u, m, p) => (u === urls[0] ? ({ bad: true } as unknown) : server()(u, m, p));
    const r1 = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: FROM, chunk: 1, rpc: nonArr });
    expect(r1.status).toBe("incomplete");
    expect(r1.problems[0]).toMatch(/returned a non-array/);
    expect(r1.logCounts[0]).toBe(-1);

    const sample = usable[0]!;
    const rRemoved = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...sample, removed: true }]),
    });
    expect(rRemoved.status).toBe("incomplete");
    expect(rRemoved.problems.some((p) => p.includes("removed log"))).toBe(true);

    const rLow = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...sample, blockNumber: "0x" + (FROM - 1).toString(16) }]),
    });
    expect(rLow.problems.some((p) => p.includes("unexpected log"))).toBe(true);

    const rHigh = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...sample, blockNumber: "0x" + (FROM + 1).toString(16) }]),
    });
    expect(rHigh.problems.some((p) => p.includes("unexpected log"))).toBe(true);

    const rForeign = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...sample, address: "0x" + "11".repeat(20) }]),
    });
    expect(rForeign.problems.some((p) => p.includes("unexpected log"))).toBe(true);

    // Duplicate log key with identical content is tolerated (no conflict); different content is flagged
    const rDupSame = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...l[0]! }]),
    });
    expect(rDupSame.status).toBe("complete");

    // Duplicate log key with different content vs identical content
    const rDupDiff = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => {
        const d = String(l[0]!.data);
        const flipped = "0x" + (d[2] === "0" ? "1" : "0") + d.slice(3);
        return [...l, { ...l[0]!, data: flipped }];
      }),
    });
    expect(rDupDiff.problems.some((p) => p.includes("duplicate log key with different content"))).toBe(true);

    // Unknown topic log is ignored by decoder (neither NewCommitment nor Nullified)
    const rOtherTopic = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((_u, l) => [...l, { ...l[0]!, topics: ["0x" + "aa".repeat(32)], logIndex: "0xff" }]),
    });
    expect(rOtherTopic.status).toBe("complete");
    expect(rOtherTopic.newCommitments.length + rOtherTopic.nullified.length).toBeLessThan(rOtherTopic.logCounts[0]!);

    // Exact non-overlapping chunk bounds and exact split bounds (mid + 1)
    const seenRanges: [number, number][] = [];
    const rangeRpc: RpcCall = async (u, _m, params) => {
      const p = (params as any[])[0];
      const f = Number(BigInt(p.fromBlock));
      const t = Number(BigInt(p.toBlock));
      if (u === urls[0]) seenRanges.push([f, t]);
      if (t - f + 1 > 3) throw new Error("too wide");
      return [];
    };
    const rRanges = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: 10, toBlock: 19, chunk: 6, rpc: rangeRpc });
    expect(rRanges.status).toBe("complete");
    expect(seenRanges).toEqual([
      [10, 15],
      [10, 12],
      [13, 15],
      [16, 19],
      [16, 17],
      [18, 19],
    ]);

    // Out-of-order leaves across blocks still pass continuity check after sorting
    const newLogs = usable.filter((l) => l.topics[0] === NEW).slice(0, 3);
    const swapped = [
      { ...newLogs[2]!, blockNumber: newLogs[0]!.blockNumber, logIndex: "0x1" },
      { ...newLogs[0]!, blockNumber: newLogs[2]!.blockNumber, logIndex: "0x2" },
      { ...newLogs[1]!, blockNumber: newLogs[1]!.blockNumber, logIndex: "0x3" },
    ];
    const rOrder = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: Number(BigInt(newLogs[0]!.blockNumber)),
      toBlock: Number(BigInt(newLogs[2]!.blockNumber)),
      chunk: 500_000,
      rpc: async () => swapped,
    });
    expect(rOrder.status).toBe("complete");
    expect(rOrder.newCommitments[0]!.logIndex).toBe(1);

    // Case-insensitive address/data/txHash cross-check still matches when identical
    const rCase = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: FROM,
      toBlock: FROM,
      chunk: 1,
      rpc: server((u, l) =>
        u === urls[1]
          ? l.map((x) => ({
              ...x,
              address: x.address.toUpperCase().replace("0X", "0x"),
              data: String(x.data).toUpperCase().replace("0X", "0x"),
              transactionHash: String(x.transactionHash).toUpperCase().replace("0X", "0x"),
            }))
          : l,
      ),
    });
    expect(rCase.status).toBe("complete");

    // expectFirstLeaf check
    const full = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server() });
    const firstLeaf = splitIndex(full.newCommitments[0]!.index).leaf;
    const okFirst = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server(), expectFirstLeaf: firstLeaf });
    expect(okFirst.status).toBe("complete");
    const badFirst = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server(), expectFirstLeaf: firstLeaf + 1n });
    expect(badFirst.status).toBe("incomplete");
    expect(badFirst.problems.join(" ")).toMatch(/first leaf is .* expected/);
    const emptyFirst = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: 1, toBlock: 2, chunk: 5, rpc: async () => [], expectFirstLeaf: 0n });
    expect(emptyFirst.status).toBe("incomplete");
    expect(emptyFirst.problems.join(" ")).toMatch(/expected first leaf 0/);
  });

  it("sorts out-of-order logs by (blockNumber, logIndex), decodes Nullified fields, and respects depth limit when splitting", async () => {
    const rev = await fetchHinkalEvents({ rpcUrls: urls, fromBlock: FROM, toBlock: TO, chunk: 50_000, rpc: server((_u, l) => [...l].reverse()) });
    expect(rev.status).toBe("complete");
    for (let i = 1; i < rev.newCommitments.length; i++) {
      const a = rev.newCommitments[i - 1]!;
      const b = rev.newCommitments[i]!;
      expect(a.blockNumber < b.blockNumber || (a.blockNumber === b.blockNumber && a.logIndex <= b.logIndex)).toBe(true);
    }
    for (let i = 1; i < rev.nullified.length; i++) {
      const a = rev.nullified[i - 1]!;
      const b = rev.nullified[i]!;
      expect(a.blockNumber < b.blockNumber || (a.blockNumber === b.blockNumber && a.logIndex <= b.logIndex)).toBe(true);
    }
    expect(rev.nullified[0]!.nullifier).toBeTypeOf("bigint");
    expect(rev.nullified[0]!.txHash).toMatch(/^0x[0-9a-f]{64}$/);

    // Failing all endpoints leaves empty events and logCounts [-1, -1]
    const allFail = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: 100,
      toBlock: 100,
      chunk: 1,
      rpc: async () => {
        throw new Error("down");
      },
    });
    expect(allFail.status).toBe("incomplete");
    expect(allFail.logCounts).toEqual([-1, -1]);
    expect(allFail.newCommitments).toEqual([]);
    expect(allFail.problems[0]).toMatch(/blocks 100-100 could not be read \(down\)/);

    // Depth limit: maxRange=1 on a 200-block chunk exceeds depth 6 (200 / 2^6 = 3.125 > 1)
    const tooDeep = await fetchHinkalEvents({
      rpcUrls: urls,
      fromBlock: 100,
      toBlock: 299,
      chunk: 200,
      rpc: async (_u, _m, params) => {
        const p = (params as any[])[0];
        if (Number(BigInt(p.toBlock)) - Number(BigInt(p.fromBlock)) + 1 > 1) throw new Error("too wide");
        return [];
      },
    });
    expect(tooDeep.status).toBe("incomplete");

    // Single endpoint exact message
    const one = await fetchHinkalEvents({ rpcUrls: [urls[0]!], fromBlock: FROM, toBlock: FROM, chunk: 1, rpc: server() });
    expect(one.problems).toEqual(["at least two RPC endpoints are required to cross-check the logs"]);
  });

  it("defaultRpc handles ok, HTTP error, and JSON-RPC error", async () => {
    const orig = globalThis.fetch;
    try {
      globalThis.fetch = vi.fn(async (_u, init) => {
        expect(init?.method).toBe("POST");
        expect(init?.headers).toEqual({ "content-type": "application/json" });
        const body = JSON.parse(String(init?.body));
        expect(body).toEqual({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] });
        return { ok: true, status: 200, json: async () => ({ result: "0x10" }) } as unknown as Response;
      }) as unknown as typeof fetch;
      expect(await defaultRpc("http://rpc.invalid", "eth_blockNumber", [])).toBe("0x10");

      globalThis.fetch = vi.fn(async () => ({ ok: false, status: 503, json: async () => ({}) }) as unknown as Response) as unknown as typeof fetch;
      await expect(defaultRpc("http://rpc.invalid", "eth_blockNumber", [])).rejects.toThrow("HTTP 503 from http://rpc.invalid");

      globalThis.fetch = vi.fn(async () => ({ ok: true, status: 200, json: async () => ({ error: { message: "bad params" } }) }) as unknown as Response) as unknown as typeof fetch;
      await expect(defaultRpc("http://rpc.invalid", "eth_blockNumber", [])).rejects.toThrow("bad params");
    } finally {
      globalThis.fetch = orig;
    }
  });
});
void HINKAL_BSC;
