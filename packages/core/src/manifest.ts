import { AbiCoder, getAddress, getBytes, isAddress, keccak256, toUtf8Bytes, verifyMessage, ZeroAddress } from "ethers";
import { BN254_FIELD_PRIME, canonicalPrivateAddress, parsePrivateAddress } from "./commitment.js";
import { sameAddr } from "./util.js";

export { canonicalPrivateAddress };

export type Method = "private" | "public" | "private_routing";

/** One payroll line (spec 3.2). `amount` is in the token's smallest unit. */
export interface ManifestLine {
  seq: number;
  lineId: string;
  payee: string;
  method: Method;
  /** public / private_routing: checksummed EVM address. private: canonical Hinkal private address (6 parts, no spaces). */
  address: string;
  /** Checksummed ERC-20 address. */
  token: string;
  amount: bigint;
  memo: string;
  /** 0x + 32 bytes, lowercase. */
  salt: string;
  /** Optional parent payroll line ID when this line is a denomination-split leg (encoded via `[parent:<id>]` in memo). */
  parentLineId?: string;
}

const PARENT_LINE_TAG_RE = /\[parent:([A-Za-z0-9._-]{1,64})\]/;

/** Extracts a denomination-split parent line ID from a structured memo prefix/tag (`[parent:<id>]`). */
export function extractParentLineId(memo: string): string | undefined {
  const m = PARENT_LINE_TAG_RE.exec(memo);
  return m ? m[1] : undefined;
}

export class ManifestError extends Error {}

// ---------------------------------------------------------------- CSV

/** Strict RFC 4180 reader: quoted fields, "" escapes, CRLF or LF, rejects stray quotes and unterminated quotes. */
export function parseCsvRecords(text: string): string[][] {
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let i = 0;
  const n = text.length;
  let atFieldStart = true;
  const endRow = (): void => {
    row.push(field);
    rows.push(row);
    row = [];
    field = "";
    atFieldStart = true;
  };
  while (i < n) {
    const ch = text[i]!;
    if (atFieldStart && ch === '"') {
      i++;
      let closed = false;
      while (i < n) {
        const c = text[i]!;
        if (c === '"') {
          if (text[i + 1] === '"') {
            field += '"';
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        field += c;
        i++;
      }
      if (!closed) throw new ManifestError("CSV truncated: unterminated quoted field");
      const next = text[i];
      if (next !== undefined && next !== "," && next !== "\n" && next !== "\r") {
        throw new ManifestError("CSV: unexpected character after closing quote");
      }
      atFieldStart = false;
      continue;
    }
    if (ch === ",") {
      row.push(field);
      field = "";
      atFieldStart = true;
      i++;
      continue;
    }
    if (ch === "\n" || ch === "\r") {
      if (ch === "\r") {
        if (text[i + 1] !== "\n") throw new ManifestError("CSV: bare CR line ending");
        i++;
      }
      i++;
      endRow();
      continue;
    }
    if (ch === '"') throw new ManifestError("CSV: quote inside an unquoted field");
    field += ch;
    atFieldStart = false;
    i++;
  }
  if (!(atFieldStart && field === "" && row.length === 0)) endRow();
  return rows;
}

export const CSV_COLUMNS = ["seq", "lineId", "payee", "method", "address", "token", "amount", "memo", "salt"] as const;

/** Decimal string -> smallest unit. Rejects signs, exponents, empty, too many decimals, and values >= BN254_FIELD_PRIME. */
export function parseAmount(s: string, decimals = 18): bigint {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new ManifestError(`bad amount "${s}"`);
  const frac = m[2] ?? "";
  if (frac.length > decimals) throw new ManifestError(`amount "${s}" has more than ${decimals} decimal places`);
  const v = BigInt(m[1]! + frac.padEnd(decimals, "0"));
  if (v === 0n) throw new ManifestError("amount must be > 0");
  if (v >= BN254_FIELD_PRIME) throw new ManifestError("amount exceeds BN254 field limit");
  return v;
}

/** Human display formatter (truncates to `precision` decimals for UI display ONLY — NEVER use for CSV/accounting). */
export function formatTokenAmount(wei: bigint, decimals = 18, precision = 4): string {
  const negative = wei < 0n;
  const abs = negative ? -wei : wei;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const fracRaw = (abs % base).toString().padStart(decimals, "0");
  const trimmed = fracRaw.slice(0, precision).replace(/0+$/, "");
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
  const formatted = trimmed.length > 0 ? `${wholeStr}.${trimmed}` : `${wholeStr}.00`;
  return negative ? `-${formatted}` : formatted;
}

/** Exact lossless decimal string with zero rounding/truncation (safe for accounting CSV & reconciliation). */
export function formatExactWeiDecimal(wei: bigint, decimals = 18): string {
  const negative = wei < 0n;
  const abs = negative ? -wei : wei;
  if (decimals === 0) return `${negative ? "-" : ""}${abs.toString()}`;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const fracRaw = (abs % base).toString().padStart(decimals, "0");
  const trimmed = fracRaw.replace(/0+$/, "");
  const out = trimmed.length > 0 ? `${whole.toString()}.${trimmed}` : whole.toString();
  return negative ? `-${out}` : out;
}

export function parseManifestCsv(
  text: string,
  tokenDecimals: Record<string, number>,
  maxLines = 1000,
): ManifestLine[] {
  const dec = new Map(Object.entries(tokenDecimals).map(([k, v]) => [k.toLowerCase(), v]));
  const rows = parseCsvRecords(text);
  if (rows.length < 2) throw new ManifestError("CSV has no data rows");
  if (rows.length - 1 > maxLines) throw new ManifestError(`CSV exceeds maximum line limit (${maxLines})`);
  const header = rows[0]!.map((h) => h.trim());
  if (header.length !== CSV_COLUMNS.length || !CSV_COLUMNS.every((c) => header.includes(c)) || new Set(header).size !== header.length) {
    throw new ManifestError(`CSV header must contain exactly: ${CSV_COLUMNS.join(",")}`);
  }
  const col = (r: string[], name: (typeof CSV_COLUMNS)[number]): string => r[header.indexOf(name)]!;
  const lines: ManifestLine[] = [];
  const ids = new Set<string>();
  const addrs = new Map<string, string | null>();
  const parentGroups = new Map<string, { method: Method; akey: string; token: string }>();
  rows.slice(1).forEach((r, idx) => {
    const where = `row ${idx + 2}`;
    if (r.length !== header.length) throw new ManifestError(`${where}: expected ${header.length} fields, got ${r.length} (truncated or malformed)`);
    const seqS = col(r, "seq");
    if (!/^[1-9]\d{0,8}$/.test(seqS)) throw new ManifestError(`${where}: bad seq`);
    const lineId = col(r, "lineId");
    if (!lineId || lineId !== lineId.trim() || /[\u0000-\u001f]/.test(lineId) || lineId.length > 128) {
      throw new ManifestError(`${where}: bad lineId`);
    }
    if (ids.has(lineId)) throw new ManifestError(`${where}: duplicate lineId ${lineId}`);
    ids.add(lineId);
    const methodS = col(r, "method");
    if (methodS !== "private" && methodS !== "public" && methodS !== "private_routing") {
      throw new ManifestError(`${where}: method must be private, public, or private_routing`);
    }
    const tokenS = col(r, "token");
    if (!isAddress(tokenS)) throw new ManifestError(`${where}: bad token address`);
    const d = dec.get(tokenS.toLowerCase());
    if (d === undefined) throw new ManifestError(`${where}: token ${tokenS} has no known decimals`);
    const addrS = col(r, "address");
    let address: string;
    let akey: string;
    if (methodS === "public" || methodS === "private_routing") {
      if (!isAddress(addrS)) throw new ManifestError(`${where}: bad public address`);
      address = getAddress(addrS.toLowerCase());
      if (address === ZeroAddress) throw new ManifestError(`${where}: zero address`);
      akey = `${methodS}:${address.toLowerCase()}`;
    } else {
      try {
        const parsed = parsePrivateAddress(addrS);
        address = canonicalPrivateAddress(addrS);
        akey = `private:${parsed.stealthAddress}`;
      } catch (e) {
        throw new ManifestError(`${where}: bad private address (${(e as Error).message})`);
      }
    }
    const memoVal = col(r, "memo");
    const parentLineId = extractParentLineId(memoVal);
    const normToken = getAddress(tokenS.toLowerCase());
    if (addrs.has(akey)) {
      const existingParent = addrs.get(akey);
      if (!parentLineId || existingParent !== parentLineId) {
        throw new ManifestError(`${where}: duplicate address`);
      }
    } else {
      addrs.set(akey, parentLineId ?? null);
    }
    if (parentLineId) {
      const prev = parentGroups.get(parentLineId);
      if (prev) {
        if (prev.method !== methodS || prev.akey !== akey || prev.token.toLowerCase() !== normToken.toLowerCase()) {
          throw new ManifestError(`${where}: split legs for parentLineId ${parentLineId} must share identical method, recipient address, and token`);
        }
      } else {
        parentGroups.set(parentLineId, { method: methodS, akey, token: normToken });
      }
    }
    const saltS = col(r, "salt");
    if (!/^0x[0-9a-fA-F]{64}$/.test(saltS)) throw new ManifestError(`${where}: salt must be 0x + 32 bytes`);
    let amount: bigint;
    try {
      amount = parseAmount(col(r, "amount"), d);
    } catch (e) {
      throw new ManifestError(`${where}: ${(e as Error).message}`);
    }
    lines.push({
      seq: Number(seqS),
      lineId,
      payee: col(r, "payee"),
      method: methodS,
      address,
      token: normToken,
      amount,
      memo: memoVal,
      salt: saltS.toLowerCase(),
      ...(parentLineId ? { parentLineId } : {}),
    });
  });
  lines.sort((a, b) => a.seq - b.seq);
  lines.forEach((l, i) => {
    if (l.seq !== i + 1) throw new ManifestError(`seq must run 1..n without gaps or repeats (problem at seq ${l.seq})`);
  });
  return lines;
}

// ---------------------------------------------------------------- Merkle tree (v1 + v2 padded)

const coder = AbiCoder.defaultAbiCoder();
const LEAF_TAG = "veilroll/v1/leaf";
const LEAF_V2_TAG = "veilroll/v2/leaf";
const EMPTY_V2_TAG = "veilroll/v2/empty";
const NODE_TAG = "veilroll/v1/node";
const METHOD_CODE: Record<Method, number> = { private: 0, public: 1, private_routing: 2 };

export function addressBytes(l: Pick<ManifestLine, "method" | "address">): Uint8Array {
  return l.method === "private" ? toUtf8Bytes(l.address) : getBytes(l.address);
}

/** v1 leaf hash (includes seq — matches 2026-12-18 mainnet envelope root). */
export function leafHash(l: ManifestLine): string {
  const addrBytes = addressBytes(l);
  return keccak256(
    coder.encode(
      ["string", "uint256", "string", "bytes32", "uint8", "bytes", "address", "uint256", "bytes32", "bytes32"],
      [LEAF_TAG, l.seq, l.lineId, keccak256(toUtf8Bytes(l.payee)), METHOD_CODE[l.method], addrBytes, l.token, l.amount, keccak256(toUtf8Bytes(l.memo)), l.salt],
    ),
  );
}

/** v2 leaf hash omits `seq` so contractor slips do not leak a headcount lower bound. */
export type SlipLineV2 = Omit<ManifestLine, "seq">;

export function leafHashV2(l: SlipLineV2): string {
  const addrBytes = l.method === "private" ? toUtf8Bytes(l.address) : getBytes(l.address);
  return keccak256(
    coder.encode(
      ["string", "string", "bytes32", "uint8", "bytes", "address", "uint256", "bytes32", "bytes32"],
      [LEAF_V2_TAG, l.lineId, keccak256(toUtf8Bytes(l.payee)), METHOD_CODE[l.method], addrBytes, l.token, l.amount, keccak256(toUtf8Bytes(l.memo)), l.salt],
    ),
  );
}

export function emptyLeafHashV2(slotIndex: number, treeSalt: string): string {
  if (!/^0x[0-9a-fA-F]{64}$/.test(treeSalt)) throw new ManifestError("treeSalt must be 0x + 32 bytes");
  return keccak256(coder.encode(["string", "uint256", "bytes32"], [EMPTY_V2_TAG, slotIndex, treeSalt.toLowerCase()]));
}

export const nodeHash = (a: string, b: string): string =>
  keccak256(coder.encode(["string", "bytes32", "bytes32"], [NODE_TAG, a, b]));

export interface ManifestTree {
  root: string;
  leaves: string[];
  levels: string[][];
}
export interface ProofStep {
  sibling: string;
  side: "left" | "right";
}

export function buildTree(lines: ManifestLine[]): ManifestTree {
  if (lines.length === 0) throw new ManifestError("empty manifest");
  const sorted = [...lines].sort((a, b) => a.seq - b.seq);
  sorted.forEach((l, i) => {
    if (l.seq !== i + 1) throw new ManifestError(`seq must be 1..n (got ${l.seq} at position ${i + 1})`);
  });
  const levels: string[][] = [sorted.map(leafHash)];
  while (levels[levels.length - 1]!.length > 1) {
    const cur = levels[levels.length - 1]!;
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(i + 1 < cur.length ? nodeHash(cur[i]!, cur[i + 1]!) : cur[i]!);
    }
    levels.push(next);
  }
  return { root: levels[levels.length - 1]![0]!, leaves: levels[0]!, levels };
}

export function buildManifestRoot(lines: ManifestLine[]): string {
  return buildTree(lines).root;
}

export function buildProof(tree: ManifestTree, index: number): ProofStep[] {
  if (index < 0 || index >= tree.levels[0]!.length) throw new ManifestError("index out of range");
  const steps: ProofStep[] = [];
  let i = index;
  for (let lvl = 0; lvl < tree.levels.length - 1; lvl++) {
    const cur = tree.levels[lvl]!;
    const sib = i % 2 === 0 ? i + 1 : i - 1;
    if (sib < cur.length) steps.push({ sibling: cur[sib]!, side: i % 2 === 0 ? "right" : "left" });
    i = Math.floor(i / 2);
  }
  return steps;
}

export function verifyProof(leaf: string, proof: ProofStep[], root: string): boolean {
  let h = leaf.toLowerCase();
  for (const s of proof) h = s.side === "right" ? nodeHash(h, s.sibling) : nodeHash(s.sibling, h);
  return h === root.toLowerCase();
}

/**
 * Fixed-capacity padded Merkle tree (default 2^8 = 256 leaves) for v2 contractor slips.
 * Every proof has identical depth (e.g. 8 steps) and leaves omit `seq`, preventing headcount leakage.
 */
export function buildPaddedSlipTree(
  lines: SlipLineV2[],
  treeSalt: string,
  depth = 8,
): { tree: ManifestTree; slotByLineId: Record<string, number>; capacity: number } {
  if (!Number.isInteger(depth) || depth < 1 || depth > 12) {
    throw new ManifestError("padded tree depth must be an integer in 1..12");
  }
  const capacity = 1 << depth;
  if (lines.length === 0) throw new ManifestError("cannot build padded tree from empty lines");
  if (lines.length > capacity) throw new ManifestError(`lines (${lines.length}) exceed padded tree capacity (${capacity})`);
  if (!/^0x[0-9a-fA-F]{64}$/.test(treeSalt)) throw new ManifestError("treeSalt must be 0x + 32 bytes");

  // Deterministically scatter real leaves across the fixed capacity using keccak256(treeSalt, line.salt)
  const leaves: (string | null)[] = new Array<string | null>(capacity).fill(null);
  const slotByLineId: Record<string, number> = {};
  for (const line of lines) {
    const startHash = BigInt(keccak256(coder.encode(["bytes32", "bytes32"], [treeSalt.toLowerCase(), line.salt.toLowerCase()])));
    let slot = Number(startHash % BigInt(capacity));
    while (leaves[slot] !== null) slot = (slot + 1) % capacity;
    leaves[slot] = leafHashV2(line);
    slotByLineId[line.lineId] = slot;
  }
  const filled = leaves.map((leaf, idx) => leaf ?? emptyLeafHashV2(idx, treeSalt));
  const levels: string[][] = [filled];
  while (levels[levels.length - 1]!.length > 1) {
    const cur = levels[levels.length - 1]!;
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(nodeHash(cur[i]!, cur[i + 1]!));
    }
    levels.push(next);
  }
  return { tree: { root: levels[levels.length - 1]![0]!, leaves: levels[0]!, levels }, slotByLineId, capacity };
}

// ---------------------------------------------------------------- signed messages (EIP-191)

export interface AuditFields {
  chainId: number;
  hinkalContract: string;
  period: string;
  payerAddress: string;
  root: string;
  total: Record<string, bigint>;
  lineCount: number;
  depositPlan: Record<string, bigint>;
}

export interface SlipFields {
  chainId: number;
  period: string;
  payerAddress: string;
  root: string;
}

export interface SlipFieldsV2 extends SlipFields {
  paddedDepth: number;
}

/** EIP-191 attestation signed by an offline CLI auditor holding the viewing key (Tier 3). */
export interface AuditorAttestationFields {
  chainId: number;
  hinkalContract: string;
  period: string;
  payerAddress: string;
  auditorAddress: string;
  reportHash: string;
  bundleSha256: string;
  fromBlock: number;
  toBlock: number;
  blockHashes: string[];
  rootCheckOk: boolean;
  rootCheckBlock: number | null;
  hinkalApiCalls: 0;
}

function normaliseTokenMap(m: Record<string, bigint>, fieldName: string): Map<string, bigint> {
  const out = new Map<string, bigint>();
  for (const [key, val] of Object.entries(m)) {
    const low = key.toLowerCase();
    if (out.has(low)) throw new ManifestError(`duplicate token key ${low} in ${fieldName}`);
    out.set(low, val);
  }
  return out;
}

const sortedMap = (m: Record<string, bigint>, fieldName: string): Record<string, string> => {
  const norm = normaliseTokenMap(m, fieldName);
  return Object.fromEntries(
    [...norm.entries()]
      .map(([k, v]) => [k, v.toString()] as const)
      .sort(([a], [b]) => (a < b ? -1 : 1)),
  );
};

export function buildAuditMessage(f: AuditFields): string {
  return JSON.stringify({
    type: "veilroll/v1/audit",
    chainId: f.chainId,
    hinkalContract: f.hinkalContract.toLowerCase(),
    period: f.period,
    payerAddress: f.payerAddress.toLowerCase(),
    root: f.root.toLowerCase(),
    total: sortedMap(f.total, "total"),
    lineCount: f.lineCount,
    depositPlan: sortedMap(f.depositPlan, "depositPlan"),
  });
}

export function buildSlipMessage(f: SlipFields): string {
  return JSON.stringify({
    type: "veilroll/v1/slip",
    chainId: f.chainId,
    period: f.period,
    payerAddress: f.payerAddress.toLowerCase(),
    root: f.root.toLowerCase(),
  });
}

export function buildSlipMessageV2(f: SlipFieldsV2): string {
  return JSON.stringify({
    type: "veilroll/v2/slip",
    chainId: f.chainId,
    period: f.period,
    payerAddress: f.payerAddress.toLowerCase(),
    root: f.root.toLowerCase(),
    paddedDepth: f.paddedDepth,
  });
}

export function buildAuditorAttestationMessage(f: AuditorAttestationFields): string {
  return JSON.stringify({
    type: "veilroll/v2/auditor-attestation",
    chainId: f.chainId,
    hinkalContract: f.hinkalContract.toLowerCase(),
    period: f.period,
    payerAddress: f.payerAddress.toLowerCase(),
    auditorAddress: f.auditorAddress.toLowerCase(),
    reportHash: f.reportHash.toLowerCase(),
    bundleSha256: f.bundleSha256.toLowerCase(),
    fromBlock: f.fromBlock,
    toBlock: f.toBlock,
    blockHashes: [...f.blockHashes].map((h) => h.toLowerCase()).sort(),
    rootCheckOk: f.rootCheckOk,
    rootCheckBlock: f.rootCheckBlock,
    hinkalApiCalls: f.hinkalApiCalls,
  });
}

export function recoverSigner(message: string, signature: string): string | null {
  try {
    return verifyMessage(message, signature);
  } catch {
    return null;
  }
}

export function totalsByToken(lines: ManifestLine[]): Record<string, bigint> {
  const t: Record<string, bigint> = {};
  for (const l of lines) t[l.token.toLowerCase()] = (t[l.token.toLowerCase()] ?? 0n) + l.amount;
  return t;
}

export interface AuditVerification {
  ok: boolean;
  problems: string[];
  root: string;
  signer: string | null;
}

export function verifyAuditEnvelope(args: {
  lines: ManifestLine[];
  fields: AuditFields;
  signature: string;
  expectedSigner?: string;
}): AuditVerification {
  const problems: string[] = [];
  const { lines, fields } = args;
  const tree = buildTree(lines);
  if (tree.root.toLowerCase() !== fields.root.toLowerCase()) problems.push("root does not match the line list");
  if (fields.lineCount !== lines.length) problems.push("lineCount does not match the line list");
  const tot = totalsByToken(lines);
  let totalMap: Map<string, bigint> | null = null;
  let depMap: Map<string, bigint> | null = null;
  try {
    totalMap = normaliseTokenMap(fields.total, "total");
  } catch (e) {
    problems.push((e as Error).message);
  }
  try {
    depMap = normaliseTokenMap(fields.depositPlan, "depositPlan");
  } catch (e) {
    problems.push((e as Error).message);
  }
  if (totalMap) {
    for (const k of new Set([...Object.keys(tot), ...totalMap.keys()])) {
      const have = totalMap.get(k) ?? 0n;
      if ((tot[k] ?? 0n) !== have) problems.push(`total for ${k} does not match the line list`);
    }
  }
  if (depMap) {
    for (const k of Object.keys(tot)) {
      const dep = depMap.get(k) ?? 0n;
      if (dep < tot[k]!) problems.push(`depositPlan for ${k} is below the total`);
    }
  }
  if (!sameAddr(fields.payerAddress, args.expectedSigner ?? fields.payerAddress)) {
    problems.push("payerAddress is not the expected signer");
  }
  let signer: string | null = null;
  if (totalMap && depMap) {
    signer = recoverSigner(buildAuditMessage(fields), args.signature);
    if (!signer) problems.push("signature is not valid EIP-191");
    else if (!sameAddr(signer, fields.payerAddress)) problems.push("signature was not made by payerAddress");
  }
  return { ok: problems.length === 0, problems, root: tree.root, signer };
}

export function verifySlip(args: {
  line: ManifestLine;
  proof: ProofStep[];
  fields: SlipFields;
  signature: string;
  expectedPayerAddress?: string;
}): { ok: boolean; problems: string[] } {
  const problems: string[] = [];
  if (!verifyProof(leafHash(args.line), args.proof, args.fields.root)) {
    problems.push("line is not under the signed root");
  }
  if (args.expectedPayerAddress && !sameAddr(args.fields.payerAddress, args.expectedPayerAddress)) {
    problems.push("slip payerAddress is not the expected payer");
  }
  const signer = recoverSigner(buildSlipMessage(args.fields), args.signature);
  if (!signer || !sameAddr(signer, args.fields.payerAddress)) {
    problems.push("slip signature was not made by payerAddress");
  }
  return { ok: problems.length === 0, problems };
}

export const MIN_PADDED_DEPTH_V2 = 8;
export const MAX_PADDED_DEPTH_V2 = 20;

export function verifySlipV2(args: {
  line: SlipLineV2;
  proof: ProofStep[];
  fields: SlipFieldsV2;
  signature: string;
  expectedPayerAddress?: string;
}): { ok: boolean; problems: string[]; signer: string | null; merkleProofOk: boolean } {
  const problems: string[] = [];
  if (
    !Number.isInteger(args.fields.paddedDepth) ||
    args.fields.paddedDepth < MIN_PADDED_DEPTH_V2 ||
    args.fields.paddedDepth > MAX_PADDED_DEPTH_V2
  ) {
    problems.push(`paddedDepth must be an integer between ${MIN_PADDED_DEPTH_V2} and ${MAX_PADDED_DEPTH_V2}`);
  }
  if (args.proof.length !== args.fields.paddedDepth) {
    problems.push(`proof length (${args.proof.length}) does not match paddedDepth (${args.fields.paddedDepth})`);
  }
  const merkleProofOk =
    args.proof.length === args.fields.paddedDepth &&
    args.fields.paddedDepth >= MIN_PADDED_DEPTH_V2 &&
    verifyProof(leafHashV2(args.line), args.proof, args.fields.root);
  if (!merkleProofOk) {
    problems.push("v2 line is not under the padded signed root");
  }
  if (args.expectedPayerAddress && !sameAddr(args.fields.payerAddress, args.expectedPayerAddress)) {
    problems.push("slip payerAddress is not the expected payer");
  }
  const signer = recoverSigner(buildSlipMessageV2(args.fields), args.signature);
  if (!signer || !sameAddr(signer, args.fields.payerAddress)) {
    problems.push("v2 slip signature was not made by payerAddress");
  }
  return { ok: problems.length === 0, problems, signer, merkleProofOk };
}

export function verifyAuditorAttestation(args: {
  fields: AuditorAttestationFields;
  signature: string;
  expectedBundleSha256?: string;
  expectedReportHash?: string;
}): { ok: boolean; problems: string[]; signer: string | null } {
  const problems: string[] = [];
  if (args.fields.hinkalApiCalls !== 0) {
    problems.push("attestation hinkalApiCalls must be 0");
  }
  if (args.expectedBundleSha256 && args.fields.bundleSha256.toLowerCase() !== args.expectedBundleSha256.toLowerCase()) {
    problems.push("attestation bundleSha256 does not match the bundle");
  }
  if (args.expectedReportHash && args.fields.reportHash.toLowerCase() !== args.expectedReportHash.toLowerCase()) {
    problems.push("attestation reportHash does not match the report");
  }
  const signer = recoverSigner(buildAuditorAttestationMessage(args.fields), args.signature);
  if (!signer) problems.push("auditor attestation signature is not valid EIP-191");
  else if (!sameAddr(signer, args.fields.auditorAddress)) {
    problems.push("auditor attestation signature was not made by auditorAddress");
  }
  return { ok: problems.length === 0, problems, signer };
}
