import { describe, expect, it } from "vitest";
import fc from "fast-check";
import { Wallet } from "ethers";
import {
  ManifestError, buildAuditMessage, buildProof, buildSlipMessage, buildTree, leafHash, parseAmount, parseCsvRecords,
  parseManifestCsv, verifyAuditEnvelope, verifyProof, verifySlip, totalsByToken, type ManifestLine,
} from "../src/manifest.js";
import { USDT, mkLine, privateAddressFor } from "./helpers.js";

const DEC = { [USDT]: 18 };
const salt = (n: number) => "0x" + n.toString(16).padStart(64, "0");
const A1 = "0x" + "a1".repeat(20);
const A2 = "0x" + "a2".repeat(20);
const HEAD = "seq,lineId,payee,method,address,token,amount,memo,salt\n";
const row = (seq: number, id: string, addr: string, amt: string, method = "public", memo = "") =>
  `${seq},${id},p${seq},${method},${addr},${USDT},${amt},${memo},${salt(seq)}\n`;

describe("CSV parsing", () => {
  it("parses a valid file (CRLF, BOM, quoted memo with comma, quote and newline)", async () => {
    const priv = await privateAddressFor("c1");
    const csv =
      "\ufeff" + HEAD.replace(/\n/g, "\r\n") +
      row(1, "a", A1, "12.5").replace(/\n/, "\r\n") +
      `2,b,p2,private,"${priv}",${USDT},0.000000000000000001,"he said ""hi"",\nok",${salt(2)}\r\n`;
    const lines = parseManifestCsv(csv, DEC);
    expect(lines).toHaveLength(2);
    expect(lines[0]!.amount).toBe(12_500000000000000000n);
    expect(lines[1]!.amount).toBe(1n);
    expect(lines[1]!.address).toBe(priv);
    expect(lines[1]!.memo).toBe('he said "hi",\nok');
  });

  it.each([
    ["duplicate lineId", HEAD + row(1, "a", A1, "1") + row(2, "a", A2, "1")],
    ["duplicate address", HEAD + row(1, "a", A1, "1") + row(2, "b", A1, "1")],
    ["too many decimals", HEAD + row(1, "a", A1, "0.0000000000000000001")],
    ["zero amount", HEAD + row(1, "a", A1, "0")],
    ["negative amount", HEAD + row(1, "a", A1, "-1")],
    ["exponent amount", HEAD + row(1, "a", A1, "1e3")],
    ["truncated row", HEAD + row(1, "a", A1, "1") + "2,b,p2,public,0xa2"],
    ["truncated inside quotes", HEAD + row(1, "a", A1, "1") + '2,b,"p2'],
    ["gap in seq (a deleted row)", HEAD + row(1, "a", A1, "1") + row(3, "c", A2, "1")],
    ["wrong order is fine but repeated seq is not", HEAD + row(1, "a", A1, "1") + row(1, "b", A2, "1")],
    ["bad address", HEAD + row(1, "a", "0x1234", "1")],
    ["bad private address", HEAD + row(1, "a", "not,enough", "1", "private")],
    ["unknown token", HEAD + `1,a,p,public,${A1},0x${"cc".repeat(20)},1,,${salt(1)}\n`],
    ["bad salt", HEAD + `1,a,p,public,${A1},${USDT},1,,0x12\n`],
    ["bad method", HEAD + row(1, "a", A1, "1", "wire")],
    ["stray quote", HEAD + `1,a"x,p,public,${A1},${USDT},1,,${salt(1)}\n`],
    ["text after closing quote", HEAD + `1,"a"x,p,public,${A1},${USDT},1,,${salt(1)}\n`],
    ["blank line in the middle", HEAD + row(1, "a", A1, "1") + "\n" + row(2, "b", A2, "1")],
    ["header only", HEAD],
    ["wrong header", "a,b,c\n1,2,3\n"],
  ])("rejects: %s", (_n, csv) => {
    expect(() => parseManifestCsv(csv, DEC)).toThrow(ManifestError);
  });

  it("accepts rows in any order and sorts by seq", () => {
    const l = parseManifestCsv(HEAD + row(2, "b", A2, "2") + row(1, "a", A1, "1"), DEC);
    expect(l.map((x) => x.seq)).toEqual([1, 2]);
  });

  it("parseAmount handles precision exactly", () => {
    expect(parseAmount("1", 6)).toBe(1_000_000n);
    expect(parseAmount("0.5", 6)).toBe(500_000n);
    expect(() => parseAmount("0.1234567", 6)).toThrow();
    expect(() => parseAmount(".5", 6)).toThrow();
    expect(() => parseAmount("", 6)).toThrow();
  });

  it("property: CSV writer/reader round-trip for arbitrary text fields", () => {
    const enc = (s: string) => `"${s.replace(/"/g, '""')}"`;
    fc.assert(
      fc.property(fc.array(fc.array(fc.string({ maxLength: 12 }).filter((s) => !s.includes("\r")), { minLength: 3, maxLength: 3 }), { minLength: 1, maxLength: 5 }), (rows) => {
        const text = rows.map((r) => r.map(enc).join(",")).join("\n") + "\n";
        expect(parseCsvRecords(text)).toEqual(rows);
      }),
    );
  });
});

const lines = (n: number): ManifestLine[] => Array.from({ length: n }, (_, i) => mkLine({ seq: i + 1, amount: BigInt(i + 1) * 100n }));

describe("leaf, tree, proofs", () => {
  it("proofs verify for every leaf of trees of every small size", () => {
    for (let n = 1; n <= 17; n++) {
      const ls = lines(n);
      const t = buildTree(ls);
      ls.forEach((l, i) => expect(verifyProof(leafHash(l), buildProof(t, i), t.root)).toBe(true));
    }
  });

  it("a proof proves only its own line", () => {
    const ls = lines(5);
    const t = buildTree(ls);
    const p = buildProof(t, 2);
    expect(verifyProof(leafHash(ls[3]!), p, t.root)).toBe(false);
    expect(verifyProof(leafHash(ls[2]!), buildProof(t, 3), t.root)).toBe(false);
  });

  it("changing any field, the salt, the order or the line count changes the root", () => {
    const ls = lines(6);
    const root = buildTree(ls).root;
    const mutate = (i: number, p: Partial<ManifestLine>) => buildTree(ls.map((l, j) => (j === i ? { ...l, ...p } : l))).root;
    for (const [name, p] of Object.entries({
      lineId: { lineId: "zzz" }, payee: { payee: "Mallory" }, amount: { amount: 1n }, memo: { memo: "x" }, salt: { salt: salt(999) },
      address: { address: A1 }, token: { token: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d" }, method: { method: "private" as const },
    })) expect(mutate(2, p as Partial<ManifestLine>), name).not.toBe(root);
    const swapped = [...ls];
    [swapped[0], swapped[1]] = [{ ...ls[1]!, seq: 1 }, { ...ls[0]!, seq: 2 }];
    expect(buildTree(swapped).root).not.toBe(root);
    expect(buildTree(ls.slice(0, 5)).root).not.toBe(root);
    expect(buildTree([...ls, mkLine({ seq: 7 })]).root).not.toBe(root);
  });

  it("property: random single-field mutation always changes the root", () => {
    const ls = lines(8);
    const root = buildTree(ls).root;
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 7 }), fc.bigInt({ min: 1n, max: 10n ** 30n }), (i, amt) => {
        fc.pre(amt !== ls[i]!.amount);
        expect(buildTree(ls.map((l, j) => (j === i ? { ...l, amount: amt } : l))).root).not.toBe(root);
      }),
      { numRuns: 60 },
    );
  });

  it("rejects empty lists and seq gaps", () => {
    expect(() => buildTree([])).toThrow();
    expect(() => buildTree([mkLine({ seq: 2 })])).toThrow();
  });
});

describe("EIP-191 envelopes", () => {
  const wallet = new Wallet("0x" + "01".repeat(31) + "02"); // TEST ONLY
  const ls = lines(3);
  const root = buildTree(ls).root;
  const total = totalsByToken(ls);
  const fields = { chainId: 56, hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4", period: "2026-12", payerAddress: wallet.address, root, total, lineCount: 3, depositPlan: { [USDT]: 5000n } };

  it("audit envelope verifies, and fails on any tamper", async () => {
    const sig = await wallet.signMessage(buildAuditMessage(fields));
    expect(verifyAuditEnvelope({ lines: ls, fields, signature: sig }).ok).toBe(true);
    expect(verifyAuditEnvelope({ lines: ls, fields: { ...fields, lineCount: 2 }, signature: sig }).ok).toBe(false);
    expect(verifyAuditEnvelope({ lines: ls, fields: { ...fields, period: "2027" }, signature: sig }).ok).toBe(false);
    expect(verifyAuditEnvelope({ lines: ls.slice(0, 2), fields, signature: sig }).ok).toBe(false);
    expect(verifyAuditEnvelope({ lines: ls, fields: { ...fields, depositPlan: { [USDT]: 1n } }, signature: sig }).ok).toBe(false);
    const forged = await Wallet.createRandom().signMessage(buildAuditMessage(fields));
    expect(verifyAuditEnvelope({ lines: ls, fields, signature: forged }).problems.join()).toMatch(/not made by payerAddress/);
    expect(verifyAuditEnvelope({ lines: ls, fields, signature: "0x12" }).ok).toBe(false);
  });

  it("slip envelope: proves own line, hides total and headcount", async () => {
    const sf = { chainId: 56, period: "2026-12", payerAddress: wallet.address, root };
    const msg = buildSlipMessage(sf);
    expect(msg).not.toMatch(/lineCount|total/);
    const sig = await wallet.signMessage(msg);
    const t = buildTree(ls);
    expect(verifySlip({ line: ls[1]!, proof: buildProof(t, 1), fields: sf, signature: sig }).ok).toBe(true);
    expect(verifySlip({ line: ls[0]!, proof: buildProof(t, 1), fields: sf, signature: sig }).ok).toBe(false);
    expect(verifySlip({ line: ls[1]!, proof: buildProof(t, 1), fields: { ...sf, period: "x" }, signature: sig }).ok).toBe(false);
  });

  it("audit and slip messages cannot be swapped", async () => {
    expect(buildAuditMessage(fields)).not.toBe(buildSlipMessage({ chainId: 56, period: "2026-12", payerAddress: wallet.address, root }));
  });
});
