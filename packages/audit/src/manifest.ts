import { AbiCoder, getAddress, getBytes, isAddress, keccak256, toUtf8Bytes, verifyMessage, ZeroAddress } from "ethers";
import { BN254_FIELD_PRIME, parsePrivateAddress } from "./commitment.js";

export type Method = "private" | "public";

/** One payroll line (spec 3.2). `amount` is in the token's smallest unit. */
export interface ManifestLine {
  seq: number;
  lineId: string;
  payee: string;
  method: Method;
  /** public: checksummed EVM address. private: canonical Hinkal private address (6 parts, no spaces). */
  address: string;
  /** Checksummed ERC-20 address. */
  token: string;
  amount: bigint;
  memo: string;
  /** 0x + 32 bytes, lowercase. */
  salt: string;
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
  // Last record without trailing newline (an empty trailing line is not a record).
  if (!(atFieldStart && field === "" && row.length === 0)) endRow();
  return rows;
}

export const CSV_COLUMNS = ["seq", "lineId", "payee", "method", "address", "token", "amount", "memo", "salt"] as const;

/** Decimal string -> smallest unit. Rejects signs, exponents, empty, too many decimals, and values >= BN254_FIELD_PRIME. */
export function parseAmount(s: string, decimals: number): bigint {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new ManifestError(`bad amount "${s}"`);
  const frac = m[2] ?? "";
  if (frac.length > decimals) throw new ManifestError(`amount "${s}" has more than ${decimals} decimal places`);
  const v = BigInt(m[1]! + frac.padEnd(decimals, "0"));
  if (v === 0n) throw new ManifestError("amount must be > 0");
  if (v >= BN254_FIELD_PRIME) throw new ManifestError("amount exceeds BN254 field limit");
  return v;
}

export function canonicalPrivateAddress(a: string): string {
  const p = parsePrivateAddress(a);
  return [p.stealthAddress, p.H0[0].toString(), p.H0[1].toString(), p.H1[0].toString(), p.H1[1].toString(), p.encryptionKey].join(",");
}

/**
 * Parses and validates a payroll CSV. Columns (exactly, any order): seq,lineId,payee,method,address,token,amount,memo,salt.
 * `amount` is a decimal in token units; `tokenDecimals` maps token address (any case) -> decimals.
 * Rejects: duplicate lineId, duplicate address, too many decimals, rows with missing fields (truncation),
 * non-consecutive seq (a deleted row), unknown token, bad address/salt.
 */
export function parseManifestCsv(text: string, tokenDecimals: Record<string, number>): ManifestLine[] {
  const dec = new Map(Object.entries(tokenDecimals).map(([k, v]) => [k.toLowerCase(), v]));
  const rows = parseCsvRecords(text);
  if (rows.length < 2) throw new ManifestError("CSV has no data rows");
  const header = rows[0]!.map((h) => h.trim());
  if (header.length !== CSV_COLUMNS.length || !CSV_COLUMNS.every((c) => header.includes(c)) || new Set(header).size !== header.length) {
    throw new ManifestError(`CSV header must contain exactly: ${CSV_COLUMNS.join(",")}`);
  }
  const col = (r: string[], name: (typeof CSV_COLUMNS)[number]): string => r[header.indexOf(name)]!;
  const lines: ManifestLine[] = [];
  const ids = new Set<string>();
  const addrs = new Set<string>();
  rows.slice(1).forEach((r, k) => {
    const where = `row ${k + 2}`;
    if (r.length !== header.length) throw new ManifestError(`${where}: expected ${header.length} fields, got ${r.length} (truncated or malformed)`);
    const seqS = col(r, "seq");
    if (!/^[1-9]\d{0,8}$/.test(seqS)) throw new ManifestError(`${where}: bad seq`);
    const lineId = col(r, "lineId");
    if (!lineId || lineId !== lineId.trim() || /[\u0000-\u001f]/.test(lineId) || lineId.length > 128) throw new ManifestError(`${where}: bad lineId`);
    if (ids.has(lineId)) throw new ManifestError(`${where}: duplicate lineId ${lineId}`);
    ids.add(lineId);
    const methodS = col(r, "method");
    if (methodS !== "private" && methodS !== "public") throw new ManifestError(`${where}: method must be private or public`);
    const tokenS = col(r, "token");
    if (!isAddress(tokenS)) throw new ManifestError(`${where}: bad token address`);
    const d = dec.get(tokenS.toLowerCase());
    if (d === undefined) throw new ManifestError(`${where}: token ${tokenS} has no known decimals`);
    const addrS = col(r, "address");
    let address: string;
    let akey: string;
    if (methodS === "public") {
      if (!isAddress(addrS)) throw new ManifestError(`${where}: bad public address`);
      address = getAddress(addrS.toLowerCase());
      if (address === ZeroAddress) throw new ManifestError(`${where}: zero address`);
      akey = `public:${address.toLowerCase()}`;
    } else {
      try {
        const parsed = parsePrivateAddress(addrS);
        address = canonicalPrivateAddress(addrS);
        // Deduplicate private recipients by canonical stealth address (blocks padding, H0/H1 swap, and mod-p aliasing).
        akey = `private:${parsed.stealthAddress}`;
      } catch (e) {
        throw new ManifestError(`${where}: bad private address (${(e as Error).message})`);
      }
    }
    if (addrs.has(akey)) throw new ManifestError(`${where}: duplicate address`);
    addrs.add(akey);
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
      token: getAddress(tokenS.toLowerCase()),
      amount,
      memo: col(r, "memo"),
      salt: saltS.toLowerCase(),
    });
  });
  lines.sort((a, b) => a.seq - b.seq);
  lines.forEach((l, i) => {
    if (l.seq !== i + 1) throw new ManifestError(`seq must run 1..n without gaps or repeats (problem at seq ${l.seq})`);
  });
  return lines;
}

// ---------------------------------------------------------------- leaves and Merkle tree

const coder = AbiCoder.defaultAbiCoder();
export const LEAF_TAG = "veilroll/v1/leaf";
export const NODE_TAG = "veilroll/v1/node";
export const METHOD_CODE: Record<Method, number> = { private: 0, public: 1 };

export function addressBytes(line: Pick<ManifestLine, "method" | "address">): Uint8Array {
  return line.method === "public" ? getBytes(line.address) : toUtf8Bytes(line.address);
}

/** leaf = keccak256(abi.encode("veilroll/v1/leaf", seq, lineId, keccak(payee), method, addressBytes, token, amount, keccak(memo), salt)). */
export function leafHash(l: ManifestLine): string {
  return keccak256(
    coder.encode(
      ["string", "uint256", "string", "bytes32", "uint8", "bytes", "address", "uint256", "bytes32", "bytes32"],
      [LEAF_TAG, l.seq, l.lineId, keccak256(toUtf8Bytes(l.payee)), METHOD_CODE[l.method], addressBytes(l), l.token, l.amount, keccak256(toUtf8Bytes(l.memo)), l.salt],
    ),
  );
}
const nodeHash = (a: string, b: string): string => keccak256(coder.encode(["string", "bytes32", "bytes32"], [NODE_TAG, a, b]));

export interface ProofStep {
  sibling: string;
  /** Where the sibling sits relative to the running hash. */
  side: "left" | "right";
}
export interface MerkleTree {
  root: string;
  /** leaves in seq order. */
  leaves: string[];
  levels: string[][];
}

/** Merkle tree over the leaves ordered by seq. An unpaired node is promoted unchanged (never duplicated). */
export function buildTree(lines: ManifestLine[]): MerkleTree {
  if (lines.length === 0) throw new ManifestError("empty manifest");
  const sorted = [...lines].sort((a, b) => a.seq - b.seq);
  sorted.forEach((l, i) => {
    if (l.seq !== i + 1) throw new ManifestError("seq must be 1..n");
  });
  const leaves = sorted.map(leafHash);
  const levels: string[][] = [leaves];
  while (levels[levels.length - 1]!.length > 1) {
    const cur = levels[levels.length - 1]!;
    const next: string[] = [];
    for (let i = 0; i < cur.length; i += 2) next.push(i + 1 < cur.length ? nodeHash(cur[i]!, cur[i + 1]!) : cur[i]!);
    levels.push(next);
  }
  return { root: levels[levels.length - 1]![0]!, leaves, levels };
}

/** Proof for the line at 0-based position `index` (= seq - 1). */
export function buildProof(tree: MerkleTree, index: number): ProofStep[] {
  if (index < 0 || index >= tree.leaves.length) throw new ManifestError("index out of range");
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

// ---------------------------------------------------------------- signed messages (EIP-191)

export interface AuditFields {
  chainId: number;
  hinkalContract: string;
  period: string;
  payerAddress: string;
  root: string;
  /** token -> total of all lines, smallest unit. */
  total: Record<string, bigint>;
  lineCount: number;
  /** token -> amount that will be shielded. */
  depositPlan: Record<string, bigint>;
}
export interface SlipFields {
  chainId: number;
  period: string;
  payerAddress: string;
  root: string;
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

/** Message the payer wallet signs for the auditor (sent BEFORE paying). Fixed key order, addresses lower-case. */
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
/** Message the payer wallet signs for each contractor: root only, no totals, no headcount. */
export function buildSlipMessage(f: SlipFields): string {
  return JSON.stringify({
    type: "veilroll/v1/slip",
    chainId: f.chainId,
    period: f.period,
    payerAddress: f.payerAddress.toLowerCase(),
    root: f.root.toLowerCase(),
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
/** Checks an audit envelope against the full line list: root, count, totals, deposit coverage, signer. */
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
  if (!sameAddress(fields.payerAddress, args.expectedSigner ?? fields.payerAddress)) problems.push("payerAddress is not the expected signer");
  let signer: string | null = null;
  if (totalMap && depMap) {
    signer = recoverSigner(buildAuditMessage(fields), args.signature);
    if (!signer) problems.push("signature is not valid EIP-191");
    else if (!sameAddress(signer, fields.payerAddress)) problems.push("signature was not made by payerAddress");
  }
  return { ok: problems.length === 0, problems, root: tree.root, signer };
}

function sameAddress(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** Contractor-side check: line is under the signed root and the slip signature is the payer's. */
export function verifySlip(args: {
  line: ManifestLine;
  proof: ProofStep[];
  fields: SlipFields;
  signature: string;
  expectedPayerAddress?: string;
}): { ok: boolean; problems: string[] } {
  const problems: string[] = [];
  if (!verifyProof(leafHash(args.line), args.proof, args.fields.root)) problems.push("line is not under the signed root");
  if (args.expectedPayerAddress && !sameAddress(args.fields.payerAddress, args.expectedPayerAddress)) {
    problems.push("slip payerAddress is not the expected payer");
  }
  const signer = recoverSigner(buildSlipMessage(args.fields), args.signature);
  if (!signer || !sameAddress(signer, args.fields.payerAddress)) problems.push("slip signature was not made by payerAddress");
  return { ok: problems.length === 0, problems };
}
