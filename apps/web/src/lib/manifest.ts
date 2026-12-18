import { AbiCoder, getAddress, getBytes, isAddress, keccak256, toUtf8Bytes, ZeroAddress } from "ethers";

export type Method = "private" | "public";

export interface ManifestLine {
  seq: number;
  lineId: string;
  payee: string;
  method: Method;
  address: string;
  token: string;
  amount: bigint;
  memo: string;
  salt: string;
}

export interface PrivateAddress {
  stealthAddress: string;
  H0: [bigint, bigint];
  H1: [bigint, bigint];
  encryptionKey: string;
}

export class ManifestError extends Error {}

export const USDT_BSC = "0x55d398326f99059fF775485246999027B3197955";
export const HINKAL_BSC = "0x7cb60446d7635C68EDf1c568cac74A1f98c1Cfa4";
export const BN254_FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export const CSV_COLUMNS = [
  "seq",
  "lineId",
  "payee",
  "method",
  "address",
  "token",
  "amount",
  "memo",
  "salt",
] as const;

export function parsePrivateAddress(addr: string): PrivateAddress {
  const parts = addr.split(",").map((s) => s.trim());
  if (parts.length !== 6) {
    throw new ManifestError("private address must have 6 comma-separated parts");
  }
  const [stealth, h0x, h0y, h1x, h1y, enc] = parts as [string, string, string, string, string, string];
  if (!/^0x[0-9a-fA-F]+$/.test(stealth)) {
    throw new ManifestError("stealth part must be 0x-hex");
  }
  const stealthVal = BigInt(stealth);
  if (stealthVal <= 0n || stealthVal >= BN254_FIELD_PRIME) {
    throw new ManifestError("stealth part must be in (0, BN254_FIELD_PRIME)");
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(enc)) {
    throw new ManifestError("encryption key must be 32 bytes of 0x-hex");
  }
  const num = (s: string): bigint => {
    if (!/^(0x[0-9a-fA-F]+|[0-9]+)$/.test(s)) {
      throw new ManifestError(`not a number: ${s}`);
    }
    const v = BigInt(s);
    if (v >= BN254_FIELD_PRIME) {
      throw new ManifestError(`coordinate exceeds BN254_FIELD_PRIME: ${s}`);
    }
    return v;
  };
  return {
    stealthAddress: "0x" + stealthVal.toString(16).padStart(64, "0"),
    H0: [num(h0x), num(h0y)],
    H1: [num(h1x), num(h1y)],
    encryptionKey: enc.toLowerCase(),
  };
}

export function canonicalPrivateAddress(a: string): string {
  const p = parsePrivateAddress(a);
  return [
    p.stealthAddress,
    p.H0[0].toString(),
    p.H0[1].toString(),
    p.H1[0].toString(),
    p.H1[1].toString(),
    p.encryptionKey,
  ].join(",");
}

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

export function parseAmount(s: string, decimals = 18): bigint {
  const m = /^(\d+)(?:\.(\d+))?$/.exec(s);
  if (!m) throw new ManifestError(`bad amount "${s}"`);
  const frac = m[2] ?? "";
  if (frac.length > decimals) {
    throw new ManifestError(`amount "${s}" has more than ${decimals} decimal places`);
  }
  const v = BigInt(m[1]! + frac.padEnd(decimals, "0"));
  if (v === 0n) throw new ManifestError("amount must be > 0");
  if (v >= BN254_FIELD_PRIME) throw new ManifestError("amount exceeds BN254 field limit");
  return v;
}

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

export function parseManifestCsv(
  text: string,
  tokenDecimals: Record<string, number> = { [USDT_BSC]: 18 },
): ManifestLine[] {
  const dec = new Map(Object.entries(tokenDecimals).map(([k, v]) => [k.toLowerCase(), v]));
  const rows = parseCsvRecords(text);
  if (rows.length < 2) throw new ManifestError("CSV has no data rows");
  const header = rows[0]!.map((h) => h.trim());
  if (
    header.length !== CSV_COLUMNS.length ||
    !CSV_COLUMNS.every((c) => header.includes(c)) ||
    new Set(header).size !== header.length
  ) {
    throw new ManifestError(`CSV header must contain exactly: ${CSV_COLUMNS.join(",")}`);
  }
  const col = (r: string[], name: (typeof CSV_COLUMNS)[number]): string => r[header.indexOf(name)]!;
  const lines: ManifestLine[] = [];
  const ids = new Set<string>();
  const addrs = new Set<string>();

  rows.slice(1).forEach((r, idx) => {
    const where = `row ${idx + 2}`;
    if (r.length !== header.length) {
      throw new ManifestError(`${where}: expected ${header.length} fields, got ${r.length}`);
    }
    const seqS = col(r, "seq");
    if (!/^[1-9]\d{0,8}$/.test(seqS)) throw new ManifestError(`${where}: bad seq`);
    const lineId = col(r, "lineId");
    if (!lineId || lineId !== lineId.trim() || /[\u0000-\u001f]/.test(lineId) || lineId.length > 128) {
      throw new ManifestError(`${where}: bad lineId`);
    }
    if (ids.has(lineId)) throw new ManifestError(`${where}: duplicate lineId ${lineId}`);
    ids.add(lineId);

    const methodS = col(r, "method");
    if (methodS !== "private" && methodS !== "public") {
      throw new ManifestError(`${where}: method must be private or public`);
    }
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
      const parsed = parsePrivateAddress(addrS);
      address = canonicalPrivateAddress(addrS);
      akey = `private:${parsed.stealthAddress}`;
    }
    if (addrs.has(akey)) throw new ManifestError(`${where}: duplicate address`);
    addrs.add(akey);

    const saltS = col(r, "salt");
    if (!/^0x[0-9a-fA-F]{64}$/.test(saltS)) throw new ManifestError(`${where}: salt must be 0x + 32 bytes`);

    const amount = parseAmount(col(r, "amount"), d);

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
    if (l.seq !== i + 1) {
      throw new ManifestError(`seq must run 1..n without gaps or repeats (problem at seq ${l.seq})`);
    }
  });
  return lines;
}

const coder = AbiCoder.defaultAbiCoder();
const LEAF_TAG = "veilroll/v1/leaf";
const NODE_TAG = "veilroll/v1/node";
const METHOD_CODE: Record<Method, number> = { private: 0, public: 1 };

export function leafHash(l: ManifestLine): string {
  const addrBytes = l.method === "public" ? getBytes(l.address) : toUtf8Bytes(l.address);
  return keccak256(
    coder.encode(
      ["string", "uint256", "string", "bytes32", "uint8", "bytes", "address", "uint256", "bytes32", "bytes32"],
      [LEAF_TAG, l.seq, l.lineId, keccak256(toUtf8Bytes(l.payee)), METHOD_CODE[l.method], addrBytes, l.token, l.amount, keccak256(toUtf8Bytes(l.memo)), l.salt],
    ),
  );
}

const nodeHash = (a: string, b: string): string =>
  keccak256(coder.encode(["string", "bytes32", "bytes32"], [NODE_TAG, a, b]));

export function buildManifestRoot(lines: ManifestLine[]): string {
  if (lines.length === 0) throw new ManifestError("empty manifest");
  const sorted = [...lines].sort((a, b) => a.seq - b.seq);
  let level = sorted.map(leafHash);
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(i + 1 < level.length ? nodeHash(level[i]!, level[i + 1]!) : level[i]!);
    }
    level = next;
  }
  return level[0]!;
}
