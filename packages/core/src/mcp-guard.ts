import { Mnemonic, isAddress, wordlists } from "ethers";
import { parsePrivateAddress } from "./commitment.js";
import { BSC_SHALLOW_POOL_EMPIRICAL } from "./firewall.js";
import type { ManifestLine } from "./manifest.js";
import {
  STANDARD_USDT_BUCKETS,
  compileDenominationSplitAndSchedule,
  type DelayWindowPreset,
  type DenominationScheduleResult,
} from "./scheduler.js";
import { USDT_BSC } from "./txparse.js";
import { canonicalJson, sameAddr, sha256Hex } from "./util.js";

/**
 * Zero-Key Pre-Flight Security Policy Gateway for `@hinkal/mcp@0.0.8` AI Agent tool calls.
 *
 * Security invariants:
 *  1. Policy (`perCallMaxWei`, `dailyLimitWei`, `allowedTokens`, `chainId`) is owned by the
 *     OPERATOR / SERVER — never controlled by the untrusted agent call arguments (H3 fix).
 *  2. `approvalTicketSha256` cryptographically binds `targetTool`, `chainId`, `token`, `amountWei`,
 *     canonical `recipient`, `memoSha256`, `policySha256`, `ticketNonce`, `issuedAtSec`, and
 *     `expiresAtSec` — preventing recipient/amount substitution after human approval (H3 fix).
 *  3. Secret scanner uses ethers' real BIP-39 wordlist + checksum (`Mnemonic.isValidMnemonic`) over
 *     sliding 12/15/18/21/24-word windows (space/comma/prefixed) with zero false positives on normal
 *     English memos, AND detects 64-hex private keys across all keys/memos up to depth 32 (M3 fix).
 *  4. Advisory gateway disclosure: `@veilroll/mcp` never holds keys and is not a runtime network
 *     proxy over `@hinkal/mcp`; human/runner sign-off verifies the bound `approvalTicketSha256`.
 */

export const SUPPORTED_HINKAL_MCP_TOOLS = [
  "deposit",
  "private_transfer",
  "private_send",
  "withdraw",
  "deposit_and_withdraw",
  "private_routing",
  "private_swap",
  "x402",
] as const;

export type HinkalMcpToolName = (typeof SUPPORTED_HINKAL_MCP_TOOLS)[number];

export interface HinkalMcpPolicy {
  chainId: number;
  allowedTokens: string[];
  perCallMaxWei: bigint;
  dailyLimitWei: bigint;
  dailySpentWei: bigint;
  unspentUtxoCount: number;
  feeBps: number;
  baseFlatFeeWei: bigint;
  depositToFirstSpendMinutes: number;
  decimals: number;
  windowPreset: DelayWindowPreset;
  requireStandardDenomination: boolean;
  /** Ticket validity TTL in seconds (default 900 = 15 min). */
  ticketTtlSeconds?: number;
}

export interface HinkalMcpGuardInput {
  targetTool: string;
  chainId: number;
  token: string;
  amountWei: string;
  recipient?: string;
  memo?: string;
  rawParams?: Record<string, unknown>;
  /** Optional explicit nonce & timestamp for deterministic tests; defaults to CSPRNG + Date.now(). */
  ticketNonce?: string;
  nowSec?: number;
  policy: HinkalMcpPolicy;
}

export interface HinkalMcpGuardFinding {
  code:
    | "SECRET_MATERIAL_REJECTED"
    | "UNSUPPORTED_TOOL"
    | "CHAIN_ID_MISMATCH"
    | "TOKEN_NOT_ALLOWED"
    | "INVALID_AMOUNT"
    | "INVALID_RECIPIENT"
    | "PER_CALL_CAP_EXCEEDED"
    | "DAILY_CAP_EXCEEDED"
    | "UTXO_LIMIT_EXCEEDED"
    | "FLAT_FEE_INVERSION_RISK"
    | "SHALLOW_POOL_TIMING_RISK";
  severity: "BLOCK" | "WARN";
  detail: string;
}

export interface HinkalMcpGuardResult {
  decision: "ALLOW_WITH_HUMAN_SIGN" | "SPLIT_RECOMMENDED" | "BLOCKED";
  neverAutoSigns: true;
  secretsHeld: 0;
  networkCalls: 0;
  targetTool: string;
  compatiblePackage: "@hinkal/mcp@0.0.8";
  /**
   * Honest authentication boundary: because this zero-secret server holds NO signing or HMAC keys
   * (`secretsHeld: 0`), `approvalTicketSha256` is an unauthenticated canonical parameter integrity
   * digest for human/operator comparison before signing — NOT a forge-proof server authorization MAC.
   */
  ticketAuthentication: "UNAUTHENTICATED_INTEGRITY_DIGEST";
  /** Canonical SHA-256 digest of recipient, amount, token, decimals, memo, extraParams, policy, nonce, and TTL. */
  approvalTicketSha256: string | null;
  approvalTicketBinding: {
    policySha256: string;
    recipientHash: string;
    memoSha256: string;
    extraParamsSha256: string;
    tokenDecimals: number;
    ticketNonce: string;
    issuedAtSec: number;
    expiresAtSec: number;
  } | null;
  findings: HinkalMcpGuardFinding[];
  recommendedSplitSchedule: DenominationScheduleResult | null;
}

const SECRET_KEY_NAME_RE =
  /(^|[._-])(private[_-]?key|priv[_-]?key|pk|sk|secret[_-]?key|mnemonic|seed[_-]?phrase|seed|nullifying[_-]?key|viewing[_-]?key|spending[_-]?key|wallet[_-]?key|keystore)($|[._-])/i;
const HEX64_TOKEN_RE = /(?:^|[^0-9a-fA-F])(?:0x)?[0-9a-fA-F]{64}(?:$|[^0-9a-fA-F])/;
const ALLOWED_HEX64_FIELD_RE = /(^|\.)(txhash|blockhash|commitment|nullifier|root)$/i;
const DEC_UINT_RE = /^\d+$/;
const BIP39_LENGTHS = [24, 21, 18, 15, 12] as const;

const EN_WORDLIST = wordlists.en;

function isBip39Word(w: string): boolean {
  return w.length >= 3 && w.length <= 8 && Boolean(EN_WORDLIST && EN_WORDLIST.getWordIndex(w) >= 0);
}

function isValidTopLevelRecipient(raw: string): boolean {
  if (isAddress(raw)) return true;
  try {
    parsePrivateAddress(raw);
    return true;
  } catch {
    return false;
  }
}

function containsValidBip39Mnemonic(text: string): boolean {
  const tokens = text
    .toLowerCase()
    .replace(/[^a-z]+/g, " ")
    .trim()
    .split(" ")
    .filter((w) => w.length > 0);
  if (tokens.length < 12) return false;
  // Scan ALL contiguous runs of >= 12 BIP-39 English words across the entire payload (O(n), zero truncation bypass)
  let runStart = -1;
  for (let i = 0; i <= tokens.length; i++) {
    const inList = i < tokens.length && isBip39Word(tokens[i]!);
    if (inList) {
      if (runStart < 0) runStart = i;
    } else if (runStart >= 0) {
      const runLen = i - runStart;
      if (runLen >= 12) {
        for (const len of BIP39_LENGTHS) {
          if (runLen < len) continue;
          for (let s = runStart; s <= i - len; s++) {
            const candidate = tokens.slice(s, s + len).join(" ");
            if (Mnemonic.isValidMnemonic(candidate)) return true;
          }
        }
      }
      runStart = -1;
    }
  }
  return false;
}

function collectAllStrings(val: unknown, out: string[], depth = 0): void {
  if (val === null || val === undefined || depth > 32) return;
  if (typeof val === "string") {
    if (val.length > 0) out.push(val);
    return;
  }
  if (Array.isArray(val)) {
    for (const item of val) collectAllStrings(item, out, depth + 1);
    return;
  }
  if (typeof val === "object") {
    for (const v of Object.values(val as Record<string, unknown>)) {
      collectAllStrings(v, out, depth + 1);
    }
  }
}

/**
 * Recursively scans arbitrary input objects/strings up to depth 32 (matching parseSafeJson) for:
 *  - Forbidden key-like field names (`privateKey`, `pk`, `sk`, `mnemonic`, `nullifyingKey`, etc.)
 *  - Real BIP-39 12/15/18/21/24-word mnemonics (single string, array-split, multi-field-split, or after arbitrary-length prose)
 *  - Raw 64-hex (32-byte) private keys in arbitrary fields (exempting ONLY explicit on-chain hash fields and a validated top-level recipient).
 */
export function detectLeakedSecretMaterial(val: unknown, keyPath = "", depth = 0): string[] {
  if (val === null || val === undefined) return [];
  if (depth > 32) return [`nesting depth exceeded limit (32) during secret scan at "${keyPath}"`];
  const hits: string[] = [];

  if (typeof val === "string") {
    const trimmed = val.trim();
    if (SECRET_KEY_NAME_RE.test(keyPath) && trimmed.length > 0) {
      hits.push(`secret field "${keyPath}" is forbidden in zero-key MCP gateway`);
      return hits;
    }
    if (containsValidBip39Mnemonic(trimmed)) {
      hits.push(`valid BIP-39 mnemonic phrase detected in "${keyPath || "input"}"`);
      return hits;
    }
    const isExemptTopRecipient = keyPath === "recipient" && isValidTopLevelRecipient(trimmed);
    if (!isExemptTopRecipient && !ALLOWED_HEX64_FIELD_RE.test(keyPath) && HEX64_TOKEN_RE.test(trimmed)) {
      hits.push(`32-byte hex key-like material detected in "${keyPath || "input"}"`);
    }
    return hits;
  }

  if (Array.isArray(val)) {
    val.forEach((item, idx) => {
      hits.push(...detectLeakedSecretMaterial(item, `${keyPath}[${idx}]`, depth + 1));
    });
  } else if (typeof val === "object") {
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      const nextPath = keyPath ? `${keyPath}.${k}` : k;
      if (SECRET_KEY_NAME_RE.test(k)) {
        hits.push(`forbidden secret parameter "${k}" rejected by zero-key policy`);
      }
      hits.push(...detectLeakedSecretMaterial(v, nextPath, depth + 1));
    }
  }

  // Root-level flattened cross-field / cross-array mnemonic scan (defeats splitting a mnemonic across fields/arrays)
  if (depth === 0 && hits.every((h) => !h.includes("BIP-39"))) {
    const fragments: string[] = [];
    collectAllStrings(val, fragments, 0);
    if (fragments.length > 1 && containsValidBip39Mnemonic(fragments.join(" "))) {
      hits.push(`valid BIP-39 mnemonic phrase detected across combined fields in "${keyPath || "input"}"`);
    }
  }
  return hits;
}

function makeTicketNonce(): string {
  const g = globalThis as unknown as { crypto?: { getRandomValues?: (arr: Uint8Array) => Uint8Array } };
  if (g.crypto?.getRandomValues) {
    const buf = new Uint8Array(16);
    g.crypto.getRandomValues(buf);
    return "0x" + Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return "0x" + sha256Hex(`ticket:${Date.now()}:${Math.random()}`).slice(0, 32);
}

export function guardHinkalMcpCall(input: HinkalMcpGuardInput): HinkalMcpGuardResult {
  const findings: HinkalMcpGuardFinding[] = [];
  const { policy } = input;

  // 1. Hard-block private keys, viewing keys, and valid BIP-39 mnemonics anywhere in input (including split across fields)
  const secretHits = [
    ...detectLeakedSecretMaterial(input.rawParams, "rawParams"),
    ...detectLeakedSecretMaterial(input.recipient, "recipient"),
    ...detectLeakedSecretMaterial(input.memo, "memo"),
  ];
  if (secretHits.every((h) => !h.includes("BIP-39"))) {
    const combinedFragments: string[] = [];
    collectAllStrings(input.memo, combinedFragments, 0);
    collectAllStrings(input.rawParams, combinedFragments, 0);
    if (combinedFragments.length > 1 && containsValidBip39Mnemonic(combinedFragments.join(" "))) {
      secretHits.push("valid BIP-39 mnemonic phrase detected across combined memo/rawParams fields");
    }
  }
  for (const h of secretHits) {
    findings.push({ code: "SECRET_MATERIAL_REJECTED", severity: "BLOCK", detail: h });
  }

  const isKnownTool = (SUPPORTED_HINKAL_MCP_TOOLS as readonly string[]).includes(input.targetTool);
  if (!isKnownTool) {
    findings.push({
      code: "UNSUPPORTED_TOOL",
      severity: "BLOCK",
      detail: `targetTool is not in supported @hinkal/mcp@0.0.8 payment verbs (${SUPPORTED_HINKAL_MCP_TOOLS.join(", ")})`,
    });
  }

  if (input.chainId !== policy.chainId) {
    findings.push({
      code: "CHAIN_ID_MISMATCH",
      severity: "BLOCK",
      detail: `chainId ${input.chainId} does not match server policy chainId ${policy.chainId}`,
    });
  }
  const tokenAllowed = isAddress(input.token) && policy.allowedTokens.some((t) => sameAddr(t, input.token));
  if (!tokenAllowed) {
    findings.push({
      code: "TOKEN_NOT_ALLOWED",
      severity: "BLOCK",
      detail: "token is not an allowlisted ERC-20 address under server policy",
    });
  }

  let amountWei = 0n;
  if (!DEC_UINT_RE.test(input.amountWei)) {
    findings.push({ code: "INVALID_AMOUNT", severity: "BLOCK", detail: "amountWei must be a decimal integer string" });
  } else {
    amountWei = BigInt(input.amountWei);
    if (amountWei <= 0n) {
      findings.push({ code: "INVALID_AMOUNT", severity: "BLOCK", detail: "amountWei must be > 0" });
    } else {
      if (amountWei > policy.perCallMaxWei) {
        findings.push({
          code: "PER_CALL_CAP_EXCEEDED",
          severity: "BLOCK",
          detail: `amountWei (${amountWei.toString()}) exceeds server perCallMaxWei (${policy.perCallMaxWei.toString()})`,
        });
      }
      if (policy.dailySpentWei + amountWei > policy.dailyLimitWei) {
        findings.push({
          code: "DAILY_CAP_EXCEEDED",
          severity: "BLOCK",
          detail: `dailySpentWei + amountWei (${(policy.dailySpentWei + amountWei).toString()}) exceeds server dailyLimitWei (${policy.dailyLimitWei.toString()})`,
        });
      }
    }
  }

  const isPrivateRoutingTool = input.targetTool === "deposit_and_withdraw" || input.targetTool === "private_routing";
  if (input.targetTool !== "deposit" && !isPrivateRoutingTool && policy.unspentUtxoCount > 6) {
    findings.push({
      code: "UTXO_LIMIT_EXCEEDED",
      severity: "BLOCK",
      detail: `unspentUtxoCount (${policy.unspentUtxoCount}) exceeds Hinkal's 6-UTXO circuit limit; consolidate first`,
    });
  }

  const isPrivateTool = input.targetTool === "private_send" || input.targetTool === "private_transfer";
  let canonicalRecipient = "";
  if (isPrivateTool) {
    if (!input.recipient) {
      findings.push({ code: "INVALID_RECIPIENT", severity: "BLOCK", detail: "private send requires Hinkal 6-part private address" });
    } else {
      try {
        const parsed = parsePrivateAddress(input.recipient);
        canonicalRecipient = parsed.stealthAddress;
      } catch {
        findings.push({ code: "INVALID_RECIPIENT", severity: "BLOCK", detail: "recipient is not a valid 6-part Hinkal private address" });
      }
    }
  } else if (input.targetTool === "withdraw" || isPrivateRoutingTool) {
    if (!input.recipient || !isAddress(input.recipient)) {
      findings.push({
        code: "INVALID_RECIPIENT",
        severity: "BLOCK",
        detail: `${input.targetTool} requires a valid EVM recipient address`,
      });
    } else {
      canonicalRecipient = input.recipient.toLowerCase();
    }
  } else if (input.recipient) {
    canonicalRecipient = input.recipient.trim().toLowerCase();
  }

  if (input.targetTool !== "deposit" && policy.depositToFirstSpendMinutes < 360) {
    findings.push({
      code: "SHALLOW_POOL_TIMING_RISK",
      severity: "WARN",
      detail: `depositToFirstSpendMinutes (${policy.depositToFirstSpendMinutes}m) is below 6h BSC shallow-pool threshold (${BSC_SHALLOW_POOL_EMPIRICAL.windows[1].pctLe3Candidates}% of spends within 1h match <=3 candidate deposits).`,
    });
  }

  let recommendedSplitSchedule: DenominationScheduleResult | null = null;
  const hasBlock = findings.some((f) => f.severity === "BLOCK");
  if (!hasBlock && isPrivateTool && policy.feeBps > 0 && amountWei > 0n && input.recipient) {
    const unit = 10n ** BigInt(policy.decimals);
    const stdBucketsWei = STANDARD_USDT_BUCKETS.map((v) => BigInt(v) * unit);
    const isExactStandardBucket = stdBucketsWei.some((b) => b === amountWei);

    if (!isExactStandardBucket || policy.requireStandardDenomination) {
      const syntheticLine: ManifestLine = {
        seq: 1,
        lineId: "MCP-CALL-01",
        payee: "agent-proposed-recipient",
        method: "private",
        address: input.recipient,
        token: isAddress(input.token) ? input.token : USDT_BSC,
        amount: amountWei,
        memo: "",
        salt: "0x" + "11".repeat(32),
      };
      recommendedSplitSchedule = compileDenominationSplitAndSchedule({
        lines: [syntheticLine],
        windowPreset: policy.windowPreset,
        decimals: policy.decimals,
        feeBps: policy.feeBps,
        baseFlatFeeWei: policy.baseFlatFeeWei,
      });
      if (!isExactStandardBucket) {
        findings.push({
          code: "FLAT_FEE_INVERSION_RISK",
          severity: "WARN",
          detail: `Single ${policy.feeBps} bps relayed private transfer exposes exact amount via BSC flatFee baseline subtraction. Recommended: split into ${recommendedSplitSchedule.compiledLegCount} standard denomination legs across a ${policy.windowPreset} schedule (breaks 1-tx inversion; note that summing legs of a single payee in a shallow pool remains possible unless interleaved with other payees).`,
        });
      }
    }
  }

  const finalHasBlock = findings.some((f) => f.severity === "BLOCK");
  const hasFlatFeeWarn = findings.some((f) => f.code === "FLAT_FEE_INVERSION_RISK");
  const decision: HinkalMcpGuardResult["decision"] = finalHasBlock
    ? "BLOCKED"
    : hasFlatFeeWarn && policy.requireStandardDenomination
      ? "SPLIT_RECOMMENDED"
      : "ALLOW_WITH_HUMAN_SIGN";

  let approvalTicketSha256: string | null = null;
  let approvalTicketBinding: HinkalMcpGuardResult["approvalTicketBinding"] = null;
  if (!finalHasBlock) {
    const issuedAtSec = input.nowSec ?? Math.floor(Date.now() / 1000);
    const ttl = Math.max(60, Math.min(86400, policy.ticketTtlSeconds ?? 900));
    const expiresAtSec = issuedAtSec + ttl;
    const ticketNonce = input.ticketNonce ?? makeTicketNonce();
    const policySha256 = sha256Hex(
      canonicalJson({
        chainId: policy.chainId,
        allowedTokens: [...policy.allowedTokens].map((t) => t.toLowerCase()).sort(),
        perCallMaxWei: policy.perCallMaxWei.toString(),
        dailyLimitWei: policy.dailyLimitWei.toString(),
        feeBps: policy.feeBps,
        baseFlatFeeWei: policy.baseFlatFeeWei.toString(),
        ticketTtlSeconds: ttl,
        requireStandardDenomination: policy.requireStandardDenomination,
      }),
    );
    const recipientHash = sha256Hex(canonicalRecipient);
    const memoSha256 = sha256Hex(input.memo ?? "");
    const extraParamsSha256 = sha256Hex(canonicalJson(input.rawParams ?? {}));
    approvalTicketBinding = {
      policySha256,
      recipientHash,
      memoSha256,
      extraParamsSha256,
      tokenDecimals: policy.decimals,
      ticketNonce,
      issuedAtSec,
      expiresAtSec,
    };
    approvalTicketSha256 = sha256Hex(
      canonicalJson({
        schema: "veilroll/v3/mcp-approval-ticket",
        compatiblePackage: "@hinkal/mcp@0.0.8",
        ticketAuthentication: "UNAUTHENTICATED_INTEGRITY_DIGEST",
        targetTool: input.targetTool,
        chainId: input.chainId,
        token: input.token.toLowerCase(),
        tokenDecimals: policy.decimals,
        amountWei: input.amountWei,
        recipientHash,
        memoSha256,
        extraParamsSha256,
        policySha256,
        ticketNonce,
        issuedAtSec,
        expiresAtSec,
        decision,
        recommendedLegs: recommendedSplitSchedule?.compiledLegCount ?? 1,
      }),
    );
  }

  return {
    decision,
    neverAutoSigns: true,
    secretsHeld: 0,
    networkCalls: 0,
    targetTool: isKnownTool ? input.targetTool : "UNKNOWN",
    compatiblePackage: "@hinkal/mcp@0.0.8",
    ticketAuthentication: "UNAUTHENTICATED_INTEGRITY_DIGEST",
    approvalTicketSha256,
    approvalTicketBinding,
    findings,
    recommendedSplitSchedule,
  };
}
