import { beforeAll, describe, expect, it } from "vitest";
import { AbiCoder } from "ethers";
import { readFileSync } from "node:fs";
import path from "node:path";
import { ceilLog2, checkRootOnChain, computeRoot, decodeNewCommitmentLogs, rebuildRoot } from "../src/merkle.js";
import { reconcile } from "../src/reconcile.js";
import { TREE_OFFSET, type NewCommitmentEvent } from "../src/decrypt.js";
import { SdkMerkleTree, initCrypto, poseidonFunction } from "../src/sdk.js";
import type { RpcCall } from "../src/events.js";
import { PAYER, USDT, baseTx, circomStub, here, mkLine, ownNote, testKey } from "./helpers.js";
import { HINKAL_BSC } from "../src/txparse.js";

// TEST ONLY: synthetic leaves, no chain data.
const leaf = (i: number): bigint => poseidonFunction(BigInt(i + 1), 7n);
const ev = (i: number, block = 100 + i, commitment = leaf(i)): NewCommitmentEvent => ({
  commitment,
  index: TREE_OFFSET + BigInt(i),
  encryptedOutput: "0x",
  blockNumber: block,
  txHash: "0x" + i.toString(16).padStart(64, "0"),
  logIndex: 0,
});
const events = (n: number) => Array.from({ length: n }, (_, i) => ev(i));

/** Reference: the SDK's own MerkleTree class, fed leaf by leaf the way the SDK does. */
function sdkRoot(leaves: bigint[]): bigint {
  const t = SdkMerkleTree.create(poseidonFunction, 0n);
  const start = t.getStartIndex();
  leaves.forEach((v, i) => t.insert(v, start + BigInt(i)));
  return t.getRootHash() ?? 0n;
}

beforeAll(async () => {
  await initCrypto();
});

describe("tree root", () => {
  it("ceilLog2", () => {
    expect([1n, 2n, 3n, 4n, 5n, 8n, 9n].map(ceilLog2)).toEqual([0, 1, 2, 2, 3, 3, 4]);
  });
  it("matches the SDK MerkleTree for 0..70 leaves (dynamic height, empty = 0)", async () => {
    for (let n = 0; n <= 70; n++) {
      const leaves = Array.from({ length: n }, (_, i) => leaf(i));
      expect(await computeRoot(leaves), `n=${n}`).toBe(sdkRoot(leaves));
    }
  });
  it("small shapes by hand", async () => {
    expect(await computeRoot([5n])).toBe(5n);
    expect(await computeRoot([5n, 6n])).toBe(poseidonFunction(5n, 6n));
    expect(await computeRoot([5n, 6n, 7n])).toBe(poseidonFunction(poseidonFunction(5n, 6n), poseidonFunction(7n, 0n)));
  });
  it("changing one leaf, swapping two, or adding one changes the root", async () => {
    const base = Array.from({ length: 9 }, (_, i) => leaf(i));
    const r = await computeRoot(base);
    expect(await computeRoot(base.map((v, i) => (i === 4 ? v + 1n : v)))).not.toBe(r);
    const sw = [...base];
    [sw[2], sw[3]] = [sw[3]!, sw[2]!];
    expect(await computeRoot(sw)).not.toBe(r);
    expect(await computeRoot([...base, leaf(9)])).not.toBe(r);
  });
});

describe("rebuildRoot", () => {
  it("rebuilds from events in any order and honours atBlock", async () => {
    const e = events(13);
    const shuffled = [...e].reverse();
    const all = await rebuildRoot(shuffled);
    expect(all.ok).toBe(true);
    expect(all.root).toBe(await computeRoot(e.map((x) => x.commitment)));
    const part = await rebuildRoot(e, 100 + 5);
    expect(part.leafCount).toBe(6);
    expect(part.root).toBe(await computeRoot(e.slice(0, 6).map((x) => x.commitment)));
  });
  it("a missing leaf or a conflicting duplicate is not ok; an identical duplicate is ok", async () => {
    const e = events(6).filter((x) => x.index !== TREE_OFFSET + 3n);
    const r = await rebuildRoot(e);
    expect(r.ok).toBe(false);
    expect(r.problems.join()).toMatch(/leaf 3 is missing/);
    const c = await rebuildRoot([...events(4), ev(2, 102, 12345n)]);
    expect(c.ok).toBe(false);
    expect(c.problems.join()).toMatch(/two different commitments/);
    const sameDup = await rebuildRoot([...events(4), ev(2, 102)]);
    expect(sameDup.ok).toBe(true);
    expect(sameDup.leafCount).toBe(4);
  });
  it("does not start at leaf 0 or has negative leaf index -> not ok", async () => {
    const r = await rebuildRoot(events(5).slice(1));
    expect(r.ok).toBe(false);
    const neg = await rebuildRoot([{ ...ev(0), index: TREE_OFFSET - 1n }]);
    expect(neg.ok).toBe(false);
    expect(neg.problems.join()).toMatch(/negative/);
  });
});

const coder = AbiCoder.defaultAbiCoder();
/** Fake chain: answers getRootHash / m_index by selector from a table of per-block states. */
function chain(
  states: Record<number, { root: bigint; count: bigint }>,
  mut?: (url: string, root: bigint, count: bigint) => { root: bigint; count: bigint },
  expectedTo?: string,
): RpcCall {
  return async (url, method, params) => {
    if (method !== "eth_call") throw new Error("unexpected " + method);
    const [call, tag] = params as [{ to: string; data: string }, string];
    if (expectedTo) expect(call.to.toLowerCase()).toBe(expectedTo.toLowerCase());
    const st = states[Number(BigInt(tag))];
    if (!st) throw new Error("header not found");
    const vals = mut ? mut(url, st.root, st.count) : st;
    if (call.data === rootSel) return coder.encode(["uint256"], [vals.root]);
    if (call.data === indexSel) return coder.encode(["uint256"], [TREE_OFFSET + vals.count]);
    throw new Error("unexpected selector " + call.data);
  };
}
import { id } from "ethers";
const rootSel = id("getRootHash()").slice(0, 10);
const indexSel = id("m_index()").slice(0, 10);
const urls = ["https://rpc-a.test", "https://rpc-b.test"];

describe("checkRootOnChain", () => {
  it("matching root and leaf count at the block -> ok", async () => {
    const e = events(21);
    const root = await computeRoot(e.map((x) => x.commitment));
    const r = await checkRootOnChain({ events: e, rpcUrls: urls, blockNumber: 500, rpc: chain({ 500: { root, count: 21n } }) });
    expect(r.ok, r.problems.join()).toBe(true);
    expect(r.leafCount).toBe(21);
    expect(r.computedRoot).toBe(root);
  });
  it("uses only events up to the block", async () => {
    const e = events(21); // blocks 100..120
    const root = await computeRoot(e.slice(0, 11).map((x) => x.commitment));
    const r = await checkRootOnChain({ events: e, rpcUrls: urls, blockNumber: 110, rpc: chain({ 110: { root, count: 11n } }) });
    expect(r.ok, r.problems.join()).toBe(true);
  });
  it("one tampered / missing / extra commitment -> mismatch", async () => {
    const e = events(21);
    const root = await computeRoot(e.map((x) => x.commitment));
    const rpc = chain({ 500: { root, count: 21n } });
    const tampered = e.map((x, i) => (i === 7 ? { ...x, commitment: x.commitment + 1n } : x));
    const a = await checkRootOnChain({ events: tampered, rpcUrls: urls, blockNumber: 500, rpc });
    expect(a.ok).toBe(false);
    expect(a.problems.join()).toMatch(/rebuilt root .* != on-chain root/);
    const missingLast = await checkRootOnChain({ events: e.slice(0, 20), rpcUrls: urls, blockNumber: 500, rpc });
    expect(missingLast.ok).toBe(false);
    expect(missingLast.problems.join()).toMatch(/leaf count 21 differs from the 20/);
    const missingMid = await checkRootOnChain({ events: e.filter((_, i) => i !== 5), rpcUrls: urls, blockNumber: 500, rpc });
    expect(missingMid.ok).toBe(false);
  });
  it("endpoints that disagree, or cannot answer, are not ok", async () => {
    const e = events(5);
    const root = await computeRoot(e.map((x) => x.commitment));
    const lie = chain({ 500: { root, count: 5n } }, (u, r, c) => ({ root: u === urls[1] ? r + 1n : r, count: c }));
    const a = await checkRootOnChain({ events: e, rpcUrls: urls, blockNumber: 500, rpc: lie });
    expect(a.ok).toBe(false);
    expect(a.problems.join()).toMatch(/disagree on the on-chain root/);
    const lieCount = chain({ 500: { root, count: 5n } }, (u, r, c) => ({ root: r, count: u === urls[1] ? c + 1n : c }));
    const ac = await checkRootOnChain({ events: e, rpcUrls: urls, blockNumber: 500, rpc: lieCount });
    expect(ac.ok).toBe(false);
    expect(ac.problems).toContain("endpoints disagree on the on-chain leaf count");
    const b = await checkRootOnChain({ events: e, rpcUrls: urls, blockNumber: 999, rpc: chain({ 500: { root, count: 5n } }) });
    expect(b.ok).toBe(false);
    expect(b.onChainRoots).toEqual([null, null]);
    expect(b.onChainLeafCounts).toEqual([null, null]);
    expect(b.problems.join()).toMatch(/could not read/);
    expect(b.problems.join()).toMatch(/no endpoint returned/);
    const c = await checkRootOnChain({ events: e, rpcUrls: [], blockNumber: 500, rpc: chain({}) });
    expect(c.ok).toBe(false);
    expect(c.problems).toEqual(["no RPC endpoint given for the root check"]);
    const customAddr = "0x" + "99".repeat(20);
    const custom = await checkRootOnChain({
      events: e,
      rpcUrls: urls,
      blockNumber: 500,
      address: customAddr,
      rpc: chain({ 500: { root, count: 5n } }, undefined, customAddr),
    });
    expect(custom.ok).toBe(true);
  });

  it("decodeNewCommitmentLogs ignores unrelated topics, lower-cases txHash, and defaults optional fields", () => {
    const enc = coder.encode(["uint256", "int256", "bytes"], [42n, TREE_OFFSET + 3n, "0x1234"]);
    const decoded = decodeNewCommitmentLogs([
      { address: HINKAL_BSC, topics: ["0x" + "11".repeat(32)], data: "0x" },
      { address: HINKAL_BSC, topics: ["0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d"], data: enc, blockNumber: "0x10", transactionHash: "0xABCD", logIndex: "0x5" },
      { address: HINKAL_BSC, topics: ["0xc2e3bd2d00c3cf4d09298e5a0cfd317cf7a6e5bf15d467cfa805a91e1a4a221d"], data: enc },
    ]);
    expect(decoded).toHaveLength(2);
    expect(decoded[0]).toMatchObject({ commitment: 42n, index: TREE_OFFSET + 3n, encryptedOutput: "0x1234", blockNumber: 16, txHash: "0xabcd", logIndex: 5 });
    expect(decoded[1]).toMatchObject({ blockNumber: 0, txHash: "", logIndex: 0 });
  });
});

describe("reconcile uses the root check", () => {
  async function input() {
    const key = testKey("root-check");
    const D = baseTx({ blockNumber: 10, depositsIn: [{ token: USDT, from: PAYER, to: HINKAL_BSC, amount: 100n, logIndex: 1 }], circom: circomStub(1n, [], undefined, 100n) });
    const N0 = await ownNote(key, 100n, USDT, 1n, { createdTx: D.txHash });
    return { lines: [mkLine({ seq: 1 })], notes: [N0], txs: [D], completeness: { complete: true, problems: [] }, payerAddress: PAYER };
  }
  it("root mismatch -> INCOMPLETE, no line PASS", async () => {
    const r = await reconcile({ ...(await input()), rootCheck: { ok: false, problems: ["rebuilt root 0x1 != on-chain root 0x2"] } });
    expect(r.status).toBe("INCOMPLETE");
    expect(r.reasons.join()).toMatch(/tree root: rebuilt root/);
    expect(r.lines.every((l) => l.verdict === "INCOMPLETE")).toBe(true);
  });
  it("root ok -> no effect; absent -> warning, or INCOMPLETE when required", async () => {
    const base = await input();
    const ok = await reconcile({ ...base, rootCheck: { ok: true, problems: [] } });
    expect(ok.status).not.toBe("INCOMPLETE");
    expect(ok.warnings.join()).not.toMatch(/root was not compared/);
    const none = await reconcile(base);
    expect(none.status).not.toBe("INCOMPLETE");
    expect(none.warnings.join()).toMatch(/root was not compared/);
    const req = await reconcile({ ...base, requireRootCheck: true });
    expect(req.status).toBe("INCOMPLETE");
    const empty = await reconcile({ ...base, rootCheck: { ok: false, problems: [] } });
    expect(empty.status).toBe("INCOMPLETE");
  });
});

describe("real BSC data: all 1337 NewCommitment events of the Hinkal contract", () => {
  // Read from chain on 2026-12-18 (blocks 112,880,948 .. 139,968,208). On-chain getRootHash() at block 140,039,538
  // (publicnode and bsc-dataseed agreed) was 0x01a72a7e...a791 with m_index leaf count 1337.
  const ROOT = 0x01a72a7ec7d1d36e619289ec665080e9c6ccb3da3327d0c403ae9d0becafa791n;
  const logs = readFileSync(path.join(here, "fixtures/hinkal-newcommitments-all-1337.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const evs = decodeNewCommitmentLogs(logs);
  it("rebuilds exactly the on-chain root", async () => {
    expect(evs).toHaveLength(1337);
    const r = await rebuildRoot(evs);
    expect(r.ok).toBe(true);
    expect(r.root).toBe(ROOT);
  });
  it("passes the on-chain comparison with a recorded chain, and fails if any one commitment is altered or dropped", async () => {
    const rpc = chain({ 140039538: { root: ROOT, count: 1337n } });
    const ok = await checkRootOnChain({ events: evs, rpcUrls: urls, blockNumber: 140039538, rpc });
    expect(ok.ok, ok.problems.join()).toBe(true);
    const altered = evs.map((e, i) => (i === 700 ? { ...e, commitment: e.commitment ^ 1n } : e));
    expect((await checkRootOnChain({ events: altered, rpcUrls: urls, blockNumber: 140039538, rpc })).ok).toBe(false);
    expect((await checkRootOnChain({ events: evs.slice(0, 1336), rpcUrls: urls, blockNumber: 140039538, rpc })).ok).toBe(false);
  });
});

describe("real BSC full-height Merkle tree (1,586 leaves covering Scopes A, B, C, and D)", () => {
  const full = JSON.parse(
    readFileSync(path.join(here, "fixtures/hinkal-commitments-all-1586.json"), "utf8"),
  ) as {
    blockNumber: number;
    leafCount: number;
    computedRoot: string;
    scopeLeafIndices: Record<string, number>;
    leaves: string[];
  };

  it("rebuilds exact 1,586-leaf on-chain Poseidon root covering Scope A (#1348), Scope B (#1466), Scope C (#1556..1558), and Scope D (#1576, #1578, #1580, #1582)", async () => {
    expect(full.leafCount).toBe(1586);
    expect(full.leaves).toHaveLength(1586);
    expect(full.scopeLeafIndices.scopeA_2026_12_18_L001).toBe(1348);
    expect(full.scopeLeafIndices.scopeB_2026_12_24_PR01).toBe(1466);
    expect(full.scopeLeafIndices.scopeC_2026_12_31_Batch1).toBe(1556);
    expect(full.scopeLeafIndices.scopeC_2026_12_31_Batch2).toBe(1557);
    expect(full.scopeLeafIndices.scopeC_2026_12_31_Batch3).toBe(1558);
    expect(full.scopeLeafIndices.scopeD_2027_01_01_Deposit).toBe(1576);
    expect(full.scopeLeafIndices.scopeD_2027_01_01_SD01).toBe(1578);
    expect(full.scopeLeafIndices.scopeD_2027_01_01_SD02).toBe(1580);
    expect(full.scopeLeafIndices.scopeD_2027_01_01_SD03).toBe(1582);

    const leavesBig = full.leaves.map((h) => BigInt(h));
    const root = await computeRoot(leavesBig);
    expect("0x" + root.toString(16).padStart(64, "0")).toBe(full.computedRoot);

    // Tampering any single leaf breaks root parity immediately
    const tampered = leavesBig.map((v, i) => (i === 1578 ? v ^ 1n : v));
    expect(await computeRoot(tampered)).not.toBe(root);
  });
});
