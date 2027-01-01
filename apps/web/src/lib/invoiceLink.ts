/**
 * Contractor Shielded Payment Request Link builder & parser with SHA-256 integrity/typo checksum.
 * Encodes contractor invoice requests into URL hash fragments (`#invoice=<b64url>.<sha256_16>`)
 * so invoice details are never sent in HTTP request paths or server logs and fail closed on truncation/copy-paste typos.
 * Note: The SHA-256 checksum is an unauthenticated integrity/typo guard (not an EIP-191 identity signature);
 * Finance should still verify contractor payout addresses out-of-band before signing a payroll manifest.
 */
import { getAddress, isAddress } from "ethers";
import {
  USDT_BSC,
  canonicalPrivateAddress,
  parseAmount,
  parseManifestCsv,
  parsePrivateAddress,
  sha256Hex,
} from "@veilroll/core/src/index.js";

export type InvoiceRail = "private_routing" | "private";

export interface ContractorInvoiceDraft {
  payee: string;
  method: InvoiceRail;
  address: string;
  token?: string;
  amount: string;
  memo: string;
  /** Optional per-invoice salt/nonce (hex or alphanumeric, up to 32 chars) preventing salt collisions across distinct invoices with equal amounts. */
  invoiceSalt?: string;
}

export interface VerifiedContractorInvoice {
  v: 1;
  payee: string;
  method: InvoiceRail;
  address: string;
  token: string;
  amount: string;
  amountWei: bigint;
  memo: string;
  invoiceSalt?: string;
  checksum: string;
}

export interface BuiltInvoiceLink {
  invoice: VerifiedContractorInvoice;
  fragment: string;
  url: string;
  tokenParam: string;
}

export type InvoiceParseResult =
  | { ok: true; invoice: VerifiedContractorInvoice }
  | { ok: false; error: string };

const INVOICE_PREFIX = "invoice=";
const DECIMAL_RE = /^\d+(\.\d{1,18})?$/;

function toBase64Url(utf8: string): string {
  const bytes = new TextEncoder().encode(utf8);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(b64url: string): string {
  if (!/^[A-Za-z0-9_-]+$/.test(b64url)) {
    throw new Error("Invoice payload contains invalid base64url characters.");
  }
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64url.length % 4)) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
}

function sanitizeSingleLineText(raw: string, label: string, maxLen: number): string {
  const cleaned = raw.trim();
  if (/[\r\n]/.test(cleaned)) {
    throw new Error(`${label} cannot contain line breaks.`);
  }
  if (cleaned.length > maxLen) {
    throw new Error(`${label} exceeds ${maxLen} characters.`);
  }
  return cleaned;
}

function canonicalInvoiceString(fields: {
  payee: string;
  method: InvoiceRail;
  address: string;
  token: string;
  amount: string;
  memo: string;
  invoiceSalt?: string;
}): string {
  const parts = [
    "veilroll-invoice-v1",
    fields.payee,
    fields.method,
    fields.address,
    fields.token.toLowerCase(),
    fields.amount,
    fields.memo,
  ];
  if (fields.invoiceSalt) parts.push(fields.invoiceSalt);
  return parts.join("|");
}

export function validateInvoiceDraft(draft: ContractorInvoiceDraft): VerifiedContractorInvoice {
  const payee = sanitizeSingleLineText(draft.payee, "Contractor name", 64);
  if (!payee) throw new Error("Contractor name is required.");

  const method = draft.method;
  if (method !== "private_routing" && method !== "private") {
    throw new Error(`Unsupported payment rail "${String(method)}". Use "private_routing" or "private".`);
  }

  const rawToken = (draft.token ?? USDT_BSC).trim();
  if (!isAddress(rawToken)) {
    throw new Error("Invalid ERC-20 token address.");
  }
  const token = getAddress(rawToken.toLowerCase());

  const amount = draft.amount.trim();
  if (!DECIMAL_RE.test(amount)) {
    throw new Error("Amount must be a positive decimal USDT value (e.g. 0.50 or 250).");
  }
  const amountWei = parseAmount(amount, 18);
  if (amountWei <= 0n) {
    throw new Error("Amount must be greater than zero.");
  }

  const rawAddr = draft.address.trim();
  let normalizedAddress: string;
  if (method === "private_routing") {
    if (!isAddress(rawAddr)) {
      throw new Error("Private Routing requires a valid 20-byte BSC 0x address.");
    }
    const checksummed = getAddress(rawAddr.toLowerCase());
    if (checksummed === "0x0000000000000000000000000000000000000000") {
      throw new Error("Zero address is not permitted as a payout recipient.");
    }
    normalizedAddress = checksummed;
  } else {
    parsePrivateAddress(rawAddr);
    normalizedAddress = canonicalPrivateAddress(rawAddr);
  }

  const memo = sanitizeSingleLineText(draft.memo, "Invoice memo", 96);
  const rawSalt = draft.invoiceSalt !== undefined ? sanitizeSingleLineText(draft.invoiceSalt, "Invoice salt", 32) : "";
  const invoiceSalt = rawSalt.length > 0 ? rawSalt : undefined;
  if (invoiceSalt && !/^[A-Za-z0-9_-]{1,32}$/.test(invoiceSalt)) {
    throw new Error("Invoice salt must contain only letters, numbers, underscores, or hyphens.");
  }

  const checksum = sha256Hex(
    canonicalInvoiceString({
      payee,
      method,
      address: normalizedAddress,
      token,
      amount,
      memo,
      ...(invoiceSalt ? { invoiceSalt } : {}),
    }),
  ).slice(0, 16);

  return {
    v: 1,
    payee,
    method,
    address: normalizedAddress,
    token,
    amount,
    amountWei,
    memo,
    ...(invoiceSalt ? { invoiceSalt } : {}),
    checksum,
  };
}

/**
 * Generates a contractor invoice URL fragment (`#invoice=<b64url>.<chk16>`) with an integrity/typo SHA-256 checksum.
 * Using `#invoice=` keeps sensitive contractor metadata strictly client-side (never transmitted in HTTP requests).
 */
export function buildContractorInvoiceLink(draft: ContractorInvoiceDraft, baseUrl = "https://veilroll.sidecoo.com/pay"): BuiltInvoiceLink {
  const invoice = validateInvoiceDraft(draft);
  const compact: Record<string, unknown> = {
    v: 1 as const,
    p: invoice.payee,
    m: invoice.method,
    a: invoice.address,
    t: invoice.token,
    q: invoice.amount,
    n: invoice.memo,
    ...(invoice.invoiceSalt ? { s: invoice.invoiceSalt } : {}),
  };
  const encoded = toBase64Url(JSON.stringify(compact));
  const tokenParam = `${encoded}.${invoice.checksum}`;
  const fragment = `#${INVOICE_PREFIX}${tokenParam}`;
  const cleanBase = baseUrl.split("#")[0]!.split("?")[0]!;
  return {
    invoice,
    fragment,
    url: `${cleanBase}${fragment}`,
    tokenParam,
  };
}

function extractInvoiceToken(rawInput: string): string | null {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;

  // Accept full URL, #invoice=..., ?invoice=..., or bare <b64url>.<chk16>
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx >= 0) {
    const frag = trimmed.slice(hashIdx + 1);
    for (const part of frag.split("&")) {
      if (part.startsWith(INVOICE_PREFIX)) {
        return decodeURIComponent(part.slice(INVOICE_PREFIX.length));
      }
    }
  }

  const qIdx = trimmed.indexOf("?");
  if (qIdx >= 0) {
    const qs = trimmed.slice(qIdx + 1).split("#")[0]!;
    for (const part of qs.split("&")) {
      if (part.startsWith(INVOICE_PREFIX)) {
        return decodeURIComponent(part.slice(INVOICE_PREFIX.length));
      }
    }
  }

  if (trimmed.startsWith(INVOICE_PREFIX)) {
    return decodeURIComponent(trimmed.slice(INVOICE_PREFIX.length));
  }

  if (/^[A-Za-z0-9_-]+\.[0-9a-f]{16}$/i.test(trimmed)) {
    return trimmed;
  }

  return null;
}

export function parseContractorInvoiceLink(rawInput: string): InvoiceParseResult {
  const token = extractInvoiceToken(rawInput);
  if (!token) {
    return { ok: false, error: "No #invoice= payload found in link." };
  }

  const dotIdx = token.lastIndexOf(".");
  if (dotIdx <= 0 || dotIdx === token.length - 1) {
    return { ok: false, error: "Malformed invoice link: missing integrity checksum suffix." };
  }

  const encoded = token.slice(0, dotIdx);
  const declaredChecksum = token.slice(dotIdx + 1).toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(declaredChecksum)) {
    return { ok: false, error: "Malformed invoice link: checksum must be 16 lowercase hex characters." };
  }

  let parsedObj: unknown;
  try {
    parsedObj = JSON.parse(fromBase64Url(encoded));
  } catch (e) {
    return { ok: false, error: `Corrupted invoice link payload: ${(e as Error).message}` };
  }

  if (!parsedObj || typeof parsedObj !== "object") {
    return { ok: false, error: "Invoice payload is not a JSON object." };
  }

  const obj = parsedObj as Record<string, unknown>;
  if (obj.v !== 1) {
    return { ok: false, error: `Unsupported invoice schema version: ${String(obj.v)}` };
  }
  if (
    typeof obj.p !== "string" ||
    typeof obj.m !== "string" ||
    typeof obj.a !== "string" ||
    typeof obj.t !== "string" ||
    typeof obj.q !== "string" ||
    typeof obj.n !== "string"
  ) {
    return { ok: false, error: "Invoice payload is missing required string fields." };
  }

  try {
    const validated = validateInvoiceDraft({
      payee: obj.p,
      method: obj.m as InvoiceRail,
      address: obj.a,
      token: obj.t,
      amount: obj.q,
      memo: obj.n,
      ...(typeof obj.s === "string" && obj.s.length > 0 ? { invoiceSalt: obj.s } : {}),
    });
    if (validated.checksum !== declaredChecksum) {
      return {
        ok: false,
        error: `Invoice integrity/typo checksum mismatch (expected ${validated.checksum}, got ${declaredChecksum}) — link was corrupted or truncated.`,
      };
    }
    return { ok: true, invoice: validated };
  } catch (e) {
    return { ok: false, error: (e as Error).message };
  }
}

function escapeCsvCell(val: string): string {
  if (/[",\r\n]/.test(val)) {
    return `"${val.replace(/"/g, '""')}"`;
  }
  return val;
}

export interface InvoiceAddressConflict {
  existingLineId: string;
  existingAmountWei: bigint;
  incomingAmountWei: bigint;
  reason: string;
}

/**
 * Appends a verified contractor invoice as the next sequential line in a Veilroll payroll CSV manifest.
 * - Uses per-invoice deterministic salt (binding checksum, payee, address, amount, memo, and optional invoiceSalt)
 *   so two different contractors with identical amounts never collide.
 * - Reloading the exact same `#invoice=` URL deduplicates idempotently (`alreadyPresent: true`).
 * - A second distinct invoice targeting an address that is already in the manifest NEVER silently claims
 *   `alreadyPresent: true`; instead it returns an explicit `conflict` warning so Finance never drops a payment.
 */
export function appendInvoiceToManifestCsv(
  existingCsv: string,
  invoice: VerifiedContractorInvoice,
): {
  csv: string;
  lineId: string;
  seq: number;
  alreadyPresent: boolean;
  conflict?: InvoiceAddressConflict;
} {
  const deterministicSalt = `0x${sha256Hex(
    [
      "veilroll-invoice-salt",
      invoice.checksum,
      invoice.payee,
      invoice.address.toLowerCase(),
      invoice.amount,
      invoice.memo,
      invoice.invoiceSalt ?? "",
    ].join("|"),
  )}`;

  const existingLines = (() => {
    try {
      return parseManifestCsv(existingCsv, { [USDT_BSC]: 18 });
    } catch {
      return [];
    }
  })();

  const duplicateBySalt = existingLines.find((l) => l.salt.toLowerCase() === deterministicSalt.toLowerCase());
  if (duplicateBySalt) {
    return { csv: existingCsv, lineId: duplicateBySalt.lineId, seq: duplicateBySalt.seq, alreadyPresent: true };
  }

  const duplicateByAddress = existingLines.find((l) => {
    if (l.method !== invoice.method) return false;
    return l.address.toLowerCase() === invoice.address.toLowerCase();
  });
  if (duplicateByAddress) {
    return {
      csv: existingCsv,
      lineId: duplicateByAddress.lineId,
      seq: duplicateByAddress.seq,
      alreadyPresent: false,
      conflict: {
        existingLineId: duplicateByAddress.lineId,
        existingAmountWei: duplicateByAddress.amount,
        incomingAmountWei: invoice.amountWei,
        reason: `Address ${invoice.address.slice(0, 12)}… already appears on line ${duplicateByAddress.lineId} (${(Number(duplicateByAddress.amount) / 1e18).toString()} USDT). Incoming invoice for ${invoice.amount} USDT (checksum ${invoice.checksum}) was NOT silently skipped — edit/combine line ${duplicateByAddress.lineId} or pay in a separate period to avoid underpaying.`,
      },
    };
  }

  const nextSeq = existingLines.length > 0 ? existingLines[existingLines.length - 1]!.seq + 1 : 1;
  const existingIds = new Set(existingLines.map((l) => l.lineId));
  let invIdx = 1;
  let lineId = `INV-${String(invIdx).padStart(2, "0")}`;
  while (existingIds.has(lineId)) {
    invIdx++;
    lineId = `INV-${String(invIdx).padStart(2, "0")}`;
  }

  const memoTag = invoice.memo ? `${invoice.memo} [inv:${invoice.checksum.slice(0, 8)}]` : `[inv:${invoice.checksum.slice(0, 8)}]`;
  const row = [
    String(nextSeq),
    escapeCsvCell(lineId),
    escapeCsvCell(invoice.payee),
    invoice.method,
    escapeCsvCell(invoice.address),
    invoice.token,
    invoice.amount,
    escapeCsvCell(memoTag),
    deterministicSalt,
  ].join(",");

  const trimmed = existingCsv.trimEnd();
  const header = "seq,lineId,payee,method,address,token,amount,memo,salt";
  const nextCsv = trimmed.length > 0 ? `${trimmed}\n${row}` : `${header}\n${row}`;
  return { csv: nextCsv, lineId, seq: nextSeq, alreadyPresent: false };
}
