import { isAddress } from "ethers";
import { recoverSigner } from "./manifest.js";
import { parseSafeJson, sameAddr } from "./util.js";

/**
 * Corporate Legal Entity EIP-191 Delegation Certificate (`veilroll/v3/corporate-delegation`).
 *
 * Cryptographically binds a disposable single-period payer EOA (used once for a payroll cycle and
 * retired so `getNullifyingKey()` remains strictly period-scoped) to a long-term corporate / DAO
 * treasury identity — without exposing the corporate treasury's address or history in public Hinkal
 * pool transactions (Garman, Green & Miers FC 2017 Accountable Privacy).
 *
 * Honest trust boundary:
 * - A verifier MUST bind `expectedTreasuryAddress` to a known out-of-band corporate treasury address;
 *   without it, any key can self-sign an arbitrary `legalName` (surfaced via `trustedTreasuryBound: false`).
 * - `nonce` makes each delegation message unique; stateful revocation/nonce registries remain off-chain.
 */

export const CORPORATE_DELEGATION_SCHEMA = "veilroll/v3/corporate-delegation" as const;

export interface CorporateDelegationFields {
  chainId: number;
  hinkalContract: string;
  entityId: string;
  legalName: string;
  treasuryAddress: string;
  period: string;
  ephemeralPayerAddress: string;
  token: string;
  maxBudgetWei: string;
  issuedAt: number;
  expiresAt: number;
  /** Unique 32-byte per-certificate nonce (stateful revocation/registry is off-chain). */
  nonce: string;
}

export interface CorporateDelegationCert {
  schema: typeof CORPORATE_DELEGATION_SCHEMA;
  fields: CorporateDelegationFields;
  signature: string;
}

export interface CorporateDelegationVerification {
  ok: boolean;
  /** True ONLY when caller supplied expectedTreasuryAddress AND recovered signer matched it. */
  trustedTreasuryBound: boolean;
  treasurySigner: string | null;
  treasuryAddress: string;
  ephemeralPayerAddress: string;
  entityId: string;
  legalName: string;
  period: string;
  token: string;
  maxBudgetWei: bigint;
  isolatesTreasuryHistory: boolean;
  withinValidityWindow: boolean;
  timestampChecked: boolean;
  budgetSufficient: boolean | null;
  problems: string[];
}

const DEC_UINT_RE = /^\d+$/;
const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;

export function buildCorporateDelegationMessage(f: CorporateDelegationFields): string {
  if (!Number.isInteger(f.chainId) || f.chainId <= 0) throw new Error("invalid chainId");
  if (!isAddress(f.hinkalContract)) throw new Error("invalid hinkalContract");
  if (!isAddress(f.treasuryAddress)) throw new Error("invalid treasuryAddress");
  if (!isAddress(f.ephemeralPayerAddress)) throw new Error("invalid ephemeralPayerAddress");
  if (!isAddress(f.token)) throw new Error("invalid token");
  if (!DEC_UINT_RE.test(f.maxBudgetWei) || BigInt(f.maxBudgetWei) <= 0n) {
    throw new Error("maxBudgetWei must be a positive decimal integer string");
  }
  if (!HEX32_RE.test(f.nonce)) throw new Error("nonce must be 0x + 32 bytes");
  return JSON.stringify({
    type: CORPORATE_DELEGATION_SCHEMA,
    chainId: f.chainId,
    hinkalContract: f.hinkalContract.toLowerCase(),
    entityId: f.entityId.trim(),
    legalName: f.legalName.trim(),
    treasuryAddress: f.treasuryAddress.toLowerCase(),
    period: f.period.trim(),
    ephemeralPayerAddress: f.ephemeralPayerAddress.toLowerCase(),
    token: f.token.toLowerCase(),
    maxBudgetWei: f.maxBudgetWei,
    issuedAt: f.issuedAt,
    expiresAt: f.expiresAt,
    nonce: f.nonce.toLowerCase(),
  });
}

export function validateCorporateDelegationObject(raw: unknown): CorporateDelegationCert {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("corporate delegation certificate must be a JSON object");
  }
  const o = raw as Record<string, unknown>;
  if (o.schema !== CORPORATE_DELEGATION_SCHEMA) {
    throw new Error(`unsupported corporate delegation schema (expected ${CORPORATE_DELEGATION_SCHEMA})`);
  }
  if (!o.fields || typeof o.fields !== "object" || Array.isArray(o.fields)) {
    throw new Error("corporate delegation fields object is required");
  }
  if (typeof o.signature !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(o.signature)) {
    throw new Error("corporate delegation signature must be a 65-byte 0x-hex EIP-191 signature");
  }
  const f = o.fields as Record<string, unknown>;
  if (typeof f.chainId !== "number" || !Number.isInteger(f.chainId) || f.chainId <= 0) {
    throw new Error("invalid delegation chainId");
  }
  if (typeof f.hinkalContract !== "string" || !isAddress(f.hinkalContract)) {
    throw new Error("invalid delegation hinkalContract");
  }
  if (typeof f.entityId !== "string" || f.entityId.trim().length === 0 || f.entityId.length > 128) {
    throw new Error("invalid delegation entityId");
  }
  if (typeof f.legalName !== "string" || f.legalName.trim().length === 0 || f.legalName.length > 200) {
    throw new Error("invalid delegation legalName");
  }
  if (typeof f.treasuryAddress !== "string" || !isAddress(f.treasuryAddress)) {
    throw new Error("invalid delegation treasuryAddress");
  }
  if (typeof f.ephemeralPayerAddress !== "string" || !isAddress(f.ephemeralPayerAddress)) {
    throw new Error("invalid delegation ephemeralPayerAddress");
  }
  if (typeof f.period !== "string" || f.period.trim().length === 0 || f.period.length > 128) {
    throw new Error("invalid delegation period");
  }
  if (typeof f.token !== "string" || !isAddress(f.token)) {
    throw new Error("invalid delegation token");
  }
  if (typeof f.maxBudgetWei !== "string" || !DEC_UINT_RE.test(f.maxBudgetWei) || BigInt(f.maxBudgetWei) <= 0n) {
    throw new Error("invalid delegation maxBudgetWei");
  }
  if (typeof f.issuedAt !== "number" || !Number.isSafeInteger(f.issuedAt) || f.issuedAt <= 0) {
    throw new Error("invalid delegation issuedAt");
  }
  if (typeof f.expiresAt !== "number" || !Number.isSafeInteger(f.expiresAt) || f.expiresAt <= f.issuedAt) {
    throw new Error("delegation expiresAt must be strictly greater than issuedAt");
  }
  if (typeof f.nonce !== "string" || !HEX32_RE.test(f.nonce)) {
    throw new Error("invalid delegation nonce");
  }
  return o as unknown as CorporateDelegationCert;
}

export function parseCorporateDelegationJson(rawText: string): CorporateDelegationCert {
  return validateCorporateDelegationObject(parseSafeJson(rawText, 128 * 1024));
}

export function verifyCorporateDelegation(args: {
  cert: CorporateDelegationCert;
  expectedPayerAddress?: string;
  expectedPeriod?: string;
  expectedChainId?: number;
  expectedHinkalContract?: string;
  expectedTreasuryAddress?: string;
  expectedToken?: string;
  requiredBudgetWei?: bigint;
  /** Reference Unix timestamp (seconds) checked against [issuedAt, expiresAt]. Defaults to current wall clock if omitted. */
  atTimestampSec?: number;
}): CorporateDelegationVerification {
  const problems: string[] = [];
  let cert: CorporateDelegationCert;
  try {
    cert = validateCorporateDelegationObject(args.cert);
  } catch (e) {
    return {
      ok: false,
      trustedTreasuryBound: false,
      treasurySigner: null,
      treasuryAddress: "",
      ephemeralPayerAddress: "",
      entityId: "",
      legalName: "",
      period: "",
      token: "",
      maxBudgetWei: 0n,
      isolatesTreasuryHistory: false,
      withinValidityWindow: false,
      timestampChecked: false,
      budgetSufficient: null,
      problems: [`malformed corporate delegation certificate: ${(e as Error).message}`],
    };
  }

  const f = cert.fields;
  const maxBudgetWei = BigInt(f.maxBudgetWei);

  const isolatesTreasuryHistory = !sameAddr(f.ephemeralPayerAddress, f.treasuryAddress);
  if (!isolatesTreasuryHistory) {
    problems.push(
      "ephemeralPayerAddress equals treasuryAddress: single-period key isolation violated (never reuse corporate treasury as period payer)",
    );
  }

  // Always enforce validity window against explicit reference timestamp or current wall-clock time (M1 fix)
  const checkTs = args.atTimestampSec ?? Math.floor(Date.now() / 1000);
  const timestampChecked = true;
  let withinValidityWindow = f.expiresAt > f.issuedAt;
  if (checkTs < f.issuedAt || checkTs > f.expiresAt) {
    withinValidityWindow = false;
    problems.push(`timestamp ${checkTs} is outside delegation validity [${f.issuedAt}, ${f.expiresAt}]`);
  }

  if (args.expectedChainId !== undefined && f.chainId !== args.expectedChainId) {
    problems.push(`delegation chainId (${f.chainId}) does not match expected chainId (${args.expectedChainId})`);
  }
  if (args.expectedHinkalContract && !sameAddr(f.hinkalContract, args.expectedHinkalContract)) {
    problems.push("delegation hinkalContract does not match expected Hinkal contract");
  }
  if (args.expectedToken && !sameAddr(f.token, args.expectedToken)) {
    problems.push("delegation token does not match payroll token");
  }
  if (args.expectedPeriod && f.period.trim() !== args.expectedPeriod.trim()) {
    problems.push("delegation period does not match payroll period");
  }
  if (args.expectedPayerAddress && !sameAddr(f.ephemeralPayerAddress, args.expectedPayerAddress)) {
    problems.push("delegation ephemeralPayerAddress does not match payroll payerAddress");
  }

  let budgetSufficient: boolean | null = null;
  if (args.requiredBudgetWei !== undefined) {
    budgetSufficient = maxBudgetWei >= args.requiredBudgetWei;
    if (!budgetSufficient) {
      problems.push(
        `authorized maxBudgetWei (${maxBudgetWei.toString()}) is below required payroll budget (${args.requiredBudgetWei.toString()})`,
      );
    }
  }

  let treasurySigner: string | null = null;
  try {
    const msg = buildCorporateDelegationMessage(f);
    treasurySigner = recoverSigner(msg, cert.signature);
    if (!treasurySigner) {
      problems.push("corporate delegation EIP-191 signature is invalid");
    } else if (!sameAddr(treasurySigner, f.treasuryAddress)) {
      problems.push("corporate delegation signature was not made by treasuryAddress");
    }
  } catch (e) {
    problems.push(`corporate delegation message error: ${(e as Error).message}`);
  }

  const expectedTrimmed = args.expectedTreasuryAddress?.trim() ?? "";
  const trustedTreasuryBound = Boolean(
    expectedTrimmed.length > 0 &&
      isAddress(expectedTrimmed) &&
      treasurySigner &&
      sameAddr(treasurySigner, expectedTrimmed) &&
      sameAddr(f.treasuryAddress, expectedTrimmed),
  );
  if (expectedTrimmed.length > 0 && !trustedTreasuryBound) {
    problems.push("delegation treasuryAddress does not match expectedTreasuryAddress");
  }

  return {
    ok: problems.length === 0,
    trustedTreasuryBound,
    treasurySigner,
    treasuryAddress: f.treasuryAddress,
    ephemeralPayerAddress: f.ephemeralPayerAddress,
    entityId: f.entityId,
    legalName: f.legalName,
    period: f.period,
    token: f.token,
    maxBudgetWei,
    isolatesTreasuryHistory,
    withinValidityWindow,
    timestampChecked,
    budgetSufficient,
    problems,
  };
}
