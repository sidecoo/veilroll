import { formatExactWeiDecimal } from "./manifest.js";

export interface AccountingCsvRow {
  period: string;
  dateUtc: string;
  lineId: string;
  payee: string;
  rail: "private" | "public" | "private_routing" | "fee" | "refund" | "deposit" | "closing_balance" | "conservation_delta";
  token: string;
  amountWei: bigint;
  decimals: number;
  verdict: string;
  txHash: string;
  proofRef: string;
  memo: string;
  manifestRoot: string;
  reportHash: string;
  bundleSha256: string;
}

const FORMULA_LEAD_RE = /^[ \t]*[=+\-@\t\r]/;
const NUMERIC_RE = /^-?\d+(\.\d+)?$/;

/** Neutralizes spreadsheet formula injection ONLY on free-text columns (never called on numeric/wei columns). */
export function sanitizeCsvTextCell(value: string): string {
  const cleaned = value.replace(/\r\n|\r|\n/g, " ");
  const safe = FORMULA_LEAD_RE.test(cleaned) ? `'${cleaned}` : cleaned;
  return csvEscape(safe);
}

/** Validates and emits exact numeric strings without prefixing negative numbers (so Xero/QuickBooks parse deltas cleanly). */
export function formatCsvNumericCell(value: string, label: string): string {
  if (!NUMERIC_RE.test(value)) {
    throw new Error(`CSV numeric column "${label}" received non-numeric value "${value}"`);
  }
  return value;
}

function csvEscape(s: string): string {
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

export const ACCOUNTING_CSV_HEADERS = [
  "Period",
  "Date_UTC",
  "LineId",
  "Payee",
  "Rail",
  "Token",
  "Amount_Wei",
  "Amount_Exact_Decimal",
  "Verdict",
  "TxHash",
  "Proof_Ref",
  "Memo",
  "ManifestRoot",
  "ReportHash",
  "BundleSha256",
] as const;

/**
 * Generates an RFC 4180 lossless accounting CSV (compatible with Xero / QuickBooks / NetSuite sub-ledgers).
 * - Preserves exact wei integers (`Amount_Wei`) and lossless full-precision decimals (`Amount_Exact_Decimal`).
 * - Applies spreadsheet formula-injection neutralization ONLY to free-text fields (`Period`, `LineId`, `Payee`, `Memo`).
 */
export function buildAccountingCsv(rows: AccountingCsvRow[]): string {
  const out: string[] = [ACCOUNTING_CSV_HEADERS.join(",")];
  for (const r of rows) {
    const weiStr = formatCsvNumericCell(r.amountWei.toString(), "Amount_Wei");
    const decStr = formatCsvNumericCell(formatExactWeiDecimal(r.amountWei, r.decimals), "Amount_Exact_Decimal");
    out.push(
      [
        sanitizeCsvTextCell(r.period),
        csvEscape(r.dateUtc),
        sanitizeCsvTextCell(r.lineId),
        sanitizeCsvTextCell(r.payee),
        csvEscape(r.rail),
        csvEscape(r.token),
        weiStr,
        decStr,
        csvEscape(r.verdict),
        csvEscape(r.txHash),
        csvEscape(r.proofRef),
        sanitizeCsvTextCell(r.memo),
        csvEscape(r.manifestRoot),
        csvEscape(r.reportHash),
        csvEscape(r.bundleSha256),
      ].join(","),
    );
  }
  return out.join("\r\n") + "\r\n";
}
