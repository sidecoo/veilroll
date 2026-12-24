// Exact-output tests for manifest.ts (written against surviving mutants: they pin messages, edges and orderings).
import { describe, expect, it } from "vitest";
import { Wallet, getAddress, keccak256, toUtf8Bytes } from "ethers";
import {
  ManifestError, addressBytes, buildAuditMessage, buildProof, buildSlipMessage, buildTree, canonicalPrivateAddress, leafHash,
  parseAmount, parseCsvRecords, parseManifestCsv, recoverSigner, totalsByToken, verifyAuditEnvelope, verifySlip, type AuditFields,
} from "../src/manifest.js";
import { USDC, USDT, mkLine, privateAddressFor } from "./helpers.js";

const DEC = { [USDT]: 18, [USDC]: 6 };
const salt = (n: number) => "0x" + n.toString(16).padStart(64, "0");
const A1 = getAddress("0x" + "a1".repeat(20));
const A2 = getAddress("0x" + "a2".repeat(20));
const HEAD = "seq,lineId,payee,method,address,token,amount,memo,salt\n";
const row = (seq: number, id: string, addr: string, amt: string, method = "public", memo = "", token = USDT) =>
  `${seq},${id},p${seq},${method},${addr},${token},${amt},${memo},${salt(seq)}\n`;
const msg = (csv: string): string => {
  try {
    parseManifestCsv(csv, DEC);
  } catch (e) {
    expect(e).toBeInstanceOf(ManifestError);
    return (e as Error).message;
  }
  return "NO ERROR";
};

describe("parseCsvRecords exact", () => {
  it("records, trailing newline, empty trailing line, BOM", () => {
    expect(parseCsvRecords("a,b\n")).toEqual([["a", "b"]]);
    expect(parseCsvRecords("a,b")).toEqual([["a", "b"]]);
    expect(parseCsvRecords("a,b\n\n")).toEqual([["a", "b"], [""]]);
    expect(parseCsvRecords("a,\n")).toEqual([["a", ""]]);
    expect(parseCsvRecords("\ufeffa\n")).toEqual([["a"]]);
    expect(parseCsvRecords("")).toEqual([]);
    expect(parseCsvRecords("a\r\nb\r\n")).toEqual([["a"], ["b"]]);
    expect(parseCsvRecords("\"a\"")).toEqual([["a"]]);
    expect(parseCsvRecords('"a"\r\n"b"')).toEqual([["a"], ["b"]]);
    expect(parseCsvRecords('"a","b"\n')).toEqual([["a", "b"]]);
    expect(parseCsvRecords('"x""y",z\n')).toEqual([['x"y', "z"]]);
    expect(parseCsvRecords('"a\nb",c\n')).toEqual([["a\nb", "c"]]);
    expect(parseCsvRecords(",\n")).toEqual([["", ""]]);
    expect(parseCsvRecords('""\n')).toEqual([[""]]);
  });
  it("errors, with their messages", () => {
    expect(() => parseCsvRecords('"abc')).toThrow("CSV truncated: unterminated quoted field");
    expect(() => parseCsvRecords('"abc""')).toThrow("CSV truncated: unterminated quoted field");
    expect(() => parseCsvRecords('"a"x')).toThrow("CSV: unexpected character after closing quote");
    expect(() => parseCsvRecords("a\rb")).toThrow("CSV: bare CR line ending");
    expect(() => parseCsvRecords("a\r")).toThrow("CSV: bare CR line ending");
    expect(() => parseCsvRecords('a"b')).toThrow("CSV: quote inside an unquoted field");
    expect(() => parseCsvRecords('a,"b"c')).toThrow("CSV: unexpected character after closing quote");
  });
});

describe("parseAmount and canonicalPrivateAddress", () => {
  it("amounts", () => {
    expect(parseAmount("1", 6)).toBe(1_000_000n);
    expect(parseAmount("0.5", 6)).toBe(500_000n);
    expect(parseAmount("0.000001", 6)).toBe(1n);
    for (const bad of ["", "abc", "1.", ".5", "-1", "+1", "1e3", " 1", "1 ", "1.2.3"]) expect(() => parseAmount(bad, 6)).toThrow(`bad amount "${bad}"`);
    expect(() => parseAmount("0.0000001", 6)).toThrow("more than 6 decimal places");
    expect(() => parseAmount("0", 6)).toThrow("amount must be > 0");
    expect(() => parseAmount("0.000000", 6)).toThrow("amount must be > 0");
  });
  it("private address is trimmed and 0x parts are lower-cased, decimal parts untouched", async () => {
    const a = await privateAddressFor("canon");
    const parts = a.split(",");
    const noisy = parts.map((p, i) => (p.startsWith("0x") ? "0x" + p.slice(2).toUpperCase() : p)).map((p) => ` ${p} `).join(",");
    expect(canonicalPrivateAddress(noisy)).toBe(a);
    expect(canonicalPrivateAddress(a)).toBe(a);
  });
});

describe("parseManifestCsv exact errors", () => {
  it("accepts one data row, spaces in the header, any column order", () => {
    expect(parseManifestCsv(HEAD + row(1, "a", A1, "1"), DEC)).toHaveLength(1);
    const spaced = " seq , lineId,payee,method,address,token,amount,memo,salt \n" + row(1, "a", A1, "1");
    expect(parseManifestCsv(spaced, DEC)[0]!.lineId).toBe("a");
    const reordered = "salt,memo,amount,token,address,method,payee,lineId,seq\n" + `${salt(1)},m,2,${USDT},${A1},public,p,a,1\n`;
    const l = parseManifestCsv(reordered, DEC)[0]!;
    expect([l.seq, l.lineId, l.memo, l.amount]).toEqual([1, "a", "m", 2n * 10n ** 18n]);
  });
  it("messages and row numbers", () => {
    expect(msg(HEAD)).toBe("CSV has no data rows");
    expect(msg("")).toBe("CSV has no data rows");
    expect(msg("seq,lineId,payee,method,address,token,amount,memo,nope\n" + row(1, "a", A1, "1"))).toMatch(/^CSV header must contain exactly: seq,lineId/);
    expect(msg("seq,lineId,payee,method,address,token,amount,memo\n1,a,p,public,x,y,1,m\n")).toMatch(/^CSV header must contain exactly/);
    expect(msg(HEAD.trim() + ",extra\n" + row(1, "a", A1, "1"))).toMatch(/^CSV header must contain exactly/);
    expect(msg(HEAD + row(1, "a", A1, "1") + "2,b,p2,public,0xa2")).toBe("row 3: expected 9 fields, got 5 (truncated or malformed)");
    expect(msg(HEAD + row(1, "a", A1, "1") + row(2, "b", A2, "1") + "x\n")).toBe("row 4: expected 9 fields, got 1 (truncated or malformed)");
    for (const bad of ["0", "01", "x1", "1x", "1234567890", "-1", ""]) expect(msg(HEAD + row(1, "a", A1, "1").replace(/^1,/, `${bad},`))).toBe("row 2: bad seq");
    expect(msg(HEAD + row(1, "a", A1, "1") + row(1, "b", A2, "1"))).toMatch(/^seq must run 1\.\.n without gaps or repeats/);
  });
  it("seq of nine digits is syntactically valid (the gap check then fires)", () => {
    expect(msg(HEAD + row(123456789, "a", A1, "1"))).toMatch(/^seq must run 1\.\.n/);
  });
  it("lineId rules", () => {
    const withId = (id: string) => HEAD + `1,${id.includes(",") ? `"${id}"` : id},p,public,${A1},${USDT},1,,${salt(1)}\n`;
    expect(msg(withId(""))).toBe("row 2: bad lineId");
    expect(msg(withId(" a"))).toBe("row 2: bad lineId");
    expect(msg(withId("a "))).toBe("row 2: bad lineId");
    expect(msg(withId("a\tb"))).toBe("row 2: bad lineId");
    expect(msg(withId("a\u0001b"))).toBe("row 2: bad lineId");
    expect(msg(withId("x".repeat(129)))).toBe("row 2: bad lineId");
    expect(msg(withId("x".repeat(128)))).toBe("NO ERROR");
    expect(msg(withId("a b"))).toBe("NO ERROR");
    expect(msg(HEAD + row(1, "a", A1, "1") + row(2, "a", A2, "1"))).toBe("row 3: duplicate lineId a");
  });
  it("method, token, address, salt, amount", async () => {
    expect(msg(HEAD + row(1, "a", A1, "1", "wire"))).toBe("row 2: method must be private, public, or private_routing");
    expect(msg(HEAD + row(1, "a", A1, "1", "Public"))).toBe("row 2: method must be private, public, or private_routing");
    expect(msg(HEAD + row(1, "a", A1, "1", "public", "", "0x12"))).toBe("row 2: bad token address");
    expect(msg(HEAD + row(1, "a", A1, "1", "public", "", "0x" + "cc".repeat(20)))).toMatch(/^row 2: token 0x.* has no known decimals$/);
    expect(msg(HEAD + row(1, "a", "0x1234", "1"))).toBe("row 2: bad public address");
    expect(msg(HEAD + row(1, "a", "0x" + "00".repeat(20), "1"))).toBe("row 2: zero address");
    expect(msg(HEAD + row(1, "a", A1, "1") + row(2, "b", A1.toLowerCase(), "1"))).toBe("row 3: duplicate address");
    expect(msg(HEAD + row(1, "a", '"x,y"', "1", "private"))).toMatch(/^row 2: bad private address \(/);
    expect(msg(HEAD + `1,a,p,public,${A1},${USDT},1,,0x12\n`)).toBe("row 2: salt must be 0x + 32 bytes");
    expect(msg(HEAD + `1,a,p,public,${A1},${USDT},1,,${salt(1)}zz\n`)).toBe("row 2: salt must be 0x + 32 bytes");
    expect(msg(HEAD + `1,a,p,public,${A1},${USDT},1,,zz${salt(1)}\n`)).toBe("row 2: salt must be 0x + 32 bytes");
    expect(msg(HEAD + row(1, "a", A1, "0.0000000000000000001"))).toBe("row 2: amount \"0.0000000000000000001\" has more than 18 decimal places");
    expect(msg(HEAD + row(1, "a", A1, "x"))).toBe('row 2: bad amount "x"');
    // output normalisation
    const priv = await privateAddressFor("n1");
    const up = priv.split(",").map((p) => (p.startsWith("0x") ? "0x" + p.slice(2).toUpperCase() : p)).join(",");
    const csv = HEAD + `1,a,p,private,"${up}",${USDT},1,,0x${"AB".repeat(32)}\n` + row(2, "b", A1.toLowerCase(), "2", "public", "", USDT.toLowerCase());
    const [l1, l2] = parseManifestCsv(csv, DEC);
    expect(l1!.address).toBe(priv);
    expect(l1!.salt).toBe("0x" + "ab".repeat(32));
    expect(l2!.address).toBe(A1);
    expect(l2!.token).toBe(USDT);
    expect(l1!.token).toBe(USDT);
  });
  it("two tokens with their own decimals", () => {
    const l = parseManifestCsv(HEAD + row(1, "a", A1, "1") + row(2, "b", A2, "1", "public", "", USDC), DEC);
    expect(l.map((x) => x.amount)).toEqual([10n ** 18n, 10n ** 6n]);
  });
});

describe("leaf, tree, proof exact", () => {
  it("addressBytes", async () => {
    expect(addressBytes({ method: "public", address: A1 })).toEqual(Uint8Array.from(Buffer.from("a1".repeat(20), "hex")));
    expect(addressBytes({ method: "private", address: "0xab,12" })).toEqual(toUtf8Bytes("0xab,12"));
  });
  it("leaf of a private and a public line with the same text differ by method code", () => {
    const base = mkLine({ seq: 1 });
    expect(leafHash({ ...base, method: "private", address: A1 })).not.toBe(leafHash({ ...base, method: "public", address: A1 }));
    expect(leafHash(base)).toMatch(/^0x[0-9a-f]{64}$/);
  });
  it("tree is built over the seq order whatever the input order", () => {
    const ls = [1, 2, 3, 4, 5].map((s) => mkLine({ seq: s }));
    const a = buildTree(ls);
    const b = buildTree([...ls].reverse());
    expect(b.root).toBe(a.root);
    expect(b.leaves).toEqual(ls.map(leafHash));
    expect(() => buildTree([mkLine({ seq: 1 }), mkLine({ seq: 3 })])).toThrow("seq must be 1..n");
    expect(() => buildTree([mkLine({ seq: 2 }), mkLine({ seq: 3 })])).toThrow("seq must be 1..n");
    expect(() => buildTree([])).toThrow("empty manifest");
  });
  it("buildProof bounds", () => {
    const t = buildTree([1, 2, 3].map((s) => mkLine({ seq: s })));
    expect(() => buildProof(t, -1)).toThrow("index out of range");
    expect(() => buildProof(t, 3)).toThrow("index out of range");
    expect(buildProof(t, 0).length).toBeGreaterThan(0);
    expect(buildProof(t, 2).length).toBe(1); // promoted node: only one sibling
    expect(buildProof(buildTree([mkLine({ seq: 1 })]), 0)).toEqual([]);
  });
});

describe("signed messages exact", () => {
  const w = Wallet.createRandom(); // test only, never funded
  const mixed: AuditFields = {
    chainId: 56,
    hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
    period: "2026-12",
    payerAddress: w.address,
    root: "0x" + "AB".repeat(32),
    total: { [USDT]: 5n, [USDC]: 7n },
    lineCount: 2,
    depositPlan: { [USDT]: 6n, [USDC]: 8n },
  };
  it("audit message: fixed keys, lower-case addresses/root, token maps sorted by lower-case token whatever the insertion order", () => {
    const m = buildAuditMessage(mixed);
    const lowUSDT = USDT.toLowerCase();
    const lowUSDC = USDC.toLowerCase();
    expect(m).toBe(
      `{"type":"veilroll/v1/audit","chainId":56,"hinkalContract":"0x7cb60446d7635c68edf1c568cac74a1f98c1cfa4","period":"2026-12","payerAddress":"${w.address.toLowerCase()}","root":"0x${"ab".repeat(32)}","total":{"${lowUSDT}":"5","${lowUSDC}":"7"},"lineCount":2,"depositPlan":{"${lowUSDT}":"6","${lowUSDC}":"8"}}`,
    );
    const swapped = buildAuditMessage({ ...mixed, total: { [USDC]: 7n, [USDT]: 5n }, depositPlan: { [USDC]: 8n, [USDT]: 6n } });
    expect(swapped).toBe(m);
  });
  it("slip message", () => {
    expect(buildSlipMessage({ chainId: 56, period: "p", payerAddress: w.address, root: "0x" + "CD".repeat(32) })).toBe(
      `{"type":"veilroll/v1/slip","chainId":56,"period":"p","payerAddress":"${w.address.toLowerCase()}","root":"0x${"cd".repeat(32)}"}`,
    );
  });
  it("recoverSigner returns null for garbage and the signer for a real signature", async () => {
    expect(recoverSigner("m", "0x12")).toBeNull();
    expect(recoverSigner("m", "garbage")).toBeNull();
    expect(recoverSigner("m", await w.signMessage("m"))).toBe(w.address);
  });
  it("totalsByToken sums per lower-case token", () => {
    const t = totalsByToken([mkLine({ seq: 1, amount: 5n }), mkLine({ seq: 2, amount: 7n }), mkLine({ seq: 3, amount: 2n, token: USDC })]);
    expect(t).toEqual({ [USDT.toLowerCase()]: 12n, [USDC.toLowerCase()]: 2n });
  });
});

describe("verifyAuditEnvelope exact problems", () => {
  const w = Wallet.createRandom();
  const lines = [mkLine({ seq: 1, amount: 5n }), mkLine({ seq: 2, amount: 7n, token: USDC })];
  const tree = buildTree(lines);
  const good: AuditFields = {
    chainId: 56,
    hinkalContract: "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4",
    period: "p",
    payerAddress: w.address,
    root: tree.root,
    total: totalsByToken(lines),
    lineCount: 2,
    depositPlan: totalsByToken(lines),
  };
  const sign = (f: AuditFields) => w.signMessage(buildAuditMessage(f));
  const check = async (f: AuditFields, opts: { sig?: string; expectedSigner?: string } = {}) =>
    verifyAuditEnvelope({ lines, fields: f, signature: opts.sig ?? (await sign(f)), expectedSigner: opts.expectedSigner });

  it("clean envelope", async () => {
    const r = await check(good);
    expect(r.problems).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.signer).toBe(w.address);
    expect(r.root).toBe(tree.root);
  });
  it("each defect gives exactly its own problem", async () => {
    expect((await check({ ...good, root: "0x" + "00".repeat(32) })).problems).toEqual(["root does not match the line list"]);
    expect((await check({ ...good, root: tree.root.toUpperCase().replace("0X", "0x") })).problems).toEqual([]);
    expect((await check({ ...good, lineCount: 3 })).problems).toEqual(["lineCount does not match the line list"]);
    const u = USDT.toLowerCase();
    const c = USDC.toLowerCase();
    expect((await check({ ...good, total: { [u]: 6n, [c]: 7n } })).problems).toEqual([`total for ${u} does not match the line list`]);
    expect((await check({ ...good, total: { [u]: 5n } })).problems).toEqual([`total for ${c} does not match the line list`]);
    const ghost = "0x" + "ee".repeat(20);
    expect((await check({ ...good, total: { ...good.total, [ghost]: 1n } })).problems).toEqual([`total for ${ghost} does not match the line list`]);
    expect((await check({ ...good, total: { [USDT]: 5n, [USDC.toUpperCase().replace("0X", "0x")]: 7n } })).problems).toEqual([]);
    expect((await check({ ...good, depositPlan: { [u]: 4n, [c]: 7n } })).problems).toEqual([`depositPlan for ${u} is below the total`]);
    expect((await check({ ...good, depositPlan: { [u]: 5n } })).problems).toEqual([`depositPlan for ${c} is below the total`]);
    expect((await check({ ...good, depositPlan: { [u]: 6n, [c]: 9n } })).problems).toEqual([]);
    expect((await check(good, { expectedSigner: Wallet.createRandom().address })).problems).toContain("payerAddress is not the expected signer");
    expect((await check(good, { expectedSigner: w.address.toLowerCase() })).problems).toEqual([]);
    expect((await check(good, { sig: "0x12" })).problems).toEqual(["signature is not valid EIP-191"]);
    const other = Wallet.createRandom();
    expect((await check(good, { sig: await other.signMessage(buildAuditMessage(good)) })).problems).toEqual(["signature was not made by payerAddress"]);
    expect((await check({ ...good, period: "other" }, { sig: await sign(good) })).problems).toEqual(["signature was not made by payerAddress"]);
  });
  it("slip: exact problems", async () => {
    const slipFields = { chainId: 56, period: "p", payerAddress: w.address, root: tree.root };
    const sig = await w.signMessage(buildSlipMessage(slipFields));
    const proof = buildProof(tree, 0);
    expect(verifySlip({ line: lines[0]!, proof, fields: slipFields, signature: sig })).toEqual({ ok: true, problems: [] });
    expect(verifySlip({ line: lines[1]!, proof, fields: slipFields, signature: sig }).problems).toEqual(["line is not under the signed root"]);
    expect(verifySlip({ line: lines[0]!, proof, fields: slipFields, signature: "0x12" }).problems).toEqual(["slip signature was not made by payerAddress"]);
    expect(verifySlip({ line: lines[0]!, proof, fields: { ...slipFields, payerAddress: Wallet.createRandom().address }, signature: sig }).problems).toEqual([
      "slip signature was not made by payerAddress",
    ]);
  });
});
void keccak256;
