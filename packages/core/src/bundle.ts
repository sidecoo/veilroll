import { AbiCoder, getAddress, isAddress } from "ethers";
import { poseidon4 } from "poseidon-lite";
import { parsePrivateAddress, recomputeCommitmentPoseidon } from "./commitment.js";
import {
  buildTree,
  buildSlipMessage,
  leafHash,
  parseManifestCsv,
  recoverSigner,
  verifyAuditEnvelope,
  verifyAuditorAttestation,
  verifyProof,
  verifySlip,
  verifySlipV2,
  type AuditFields,
  type AuditorAttestationFields,
  type ManifestLine,
  type ProofStep,
  type SlipFields,
  type SlipFieldsV2,
  type SlipLineV2,
} from "./manifest.js";
import {
  verifyCorporateDelegation,
  type CorporateDelegationCert,
  type CorporateDelegationVerification,
} from "./delegation.js";
import { auditDoubleSpendInvariants, type DoubleSpendAuditResult } from "./legacy-note.js";
import {
  HINKAL_BSC,
  USDT_BSC,
  parseHinkalTx,
  type ParsedHinkalTx,
  type RpcBlockHeader,
  type RpcReceipt,
  type RpcTx,
} from "./txparse.js";
import { canonicalJson, hex64, parseSafeJson, sameAddr, sha256Hex } from "./util.js";

export const AUDIT_BUNDLE_SCHEMA = "veilroll/v2/audit-bundle" as const;
export const PAYMENT_PROOF_V1_SCHEMA = "veilroll/v1/payment-proof" as const;
export const PAYMENT_PROOF_V2_SCHEMA = "veilroll/v2/payment-proof" as const;

export interface SerializedAuditEnvelope {
  fields: {
    chainId: number;
    hinkalContract: string;
    period: string;
    payerAddress: string;
    root: string;
    total: Record<string, string>;
    lineCount: number;
    depositPlan: Record<string, string>;
  };
  signature: string;
}

export interface BundleRpcRecord {
  tx: RpcTx;
  receipt: RpcReceipt;
  blockHeader: RpcBlockHeader;
}

export interface SerializedCliReport {
  status: string;
  reasons: string[];
  warnings: string[];
  lines: unknown[];
  conservation: unknown[];
  nonPayroll: unknown[];
  txs: unknown[];
  coverage?: { fromBlock: number; toBlock: number; confirmedHeight?: number };
  reportHash: string;
}

export interface AuditBundleV2 {
  schema: typeof AUDIT_BUNDLE_SCHEMA;
  chainId: number;
  hinkalContract: string;
  tokenDecimals: Record<string, number>;
  manifestCsv: string;
  auditEnvelope: SerializedAuditEnvelope;
  /** Strictly raw RPC objects — never pre-digested chain snapshots. */
  rpcRecords: BundleRpcRecord[];
  /** Optional canonical CLI reconciliation report (for tamper-check hash integrity ONLY). */
  cliReport?: SerializedCliReport;
  /** Optional EIP-191 attestation signed by an offline CLI auditor holding the viewing key. */
  auditorAttestation?: {
    fields: AuditorAttestationFields;
    signature: string;
  };
  /** Optional corporate legal-entity EIP-191 delegation certificate binding the disposable period payer to a long-term treasury. */
  corporateDelegation?: CorporateDelegationCert;
  /** Optional human disclosure notes (e.g. demo principal recovery). */
  disclosure?: string;
}

export interface BundleLineVerification {
  seq: number;
  lineId: string;
  payee: string;
  method: "private" | "public" | "private_routing";
  token: string;
  amount: bigint;
  verifiedInRawReceipt: boolean;
  reasons: string[];
  txHash?: string;
  blockNumber?: number;
  logIndex?: number;
  poseidonCheck?: {
    receiptCommitment: string;
    calldataCommitment: string;
    recomputedCommitment: string;
    stealthAddress: string;
    timeStamp: string;
    matched: boolean;
  };
  /** Optional BN254 Poseidon4 check for DepositOnChainUtxos (Hinkal Private Routing) deposit commitments. */
  onChainDepositCheck?: {
    depositTxHash: string;
    depositBlockNumber?: number;
    receiptCommitment: string;
    recomputedCommitment: string;
    grossAmountWei: string;
    matched: boolean;
  };
}

export interface BundleTokenObservedTotals {
  token: string;
  depositsIn: bigint;
  linePaid: bigint;
  relayerFees: bigint;
  refundsToPayer: bigint;
  unlistedPublicPayouts: bigint;
  /** depositsIn - linePaid - relayerFees - refundsToPayer - unlistedPublicPayouts (cannot prove closing balance without viewing key). */
  unexplainedResidual: bigint;
}

export interface BundleAnchor {
  txHash: string;
  blockNumber: number;
  blockHash: string;
  receiptsRoot: string;
  timestampUtc: string;
  bscScanTxUrl: string;
  bscScanBlockUrl: string;
  /** Values parsed from the self-reported receipt to cross-check directly on BscScan. */
  observedCommitments: string[];
  observedPublicTransfers: { to: string; amountWei: string }[];
}

export interface BundleVerificationResult {
  bundleSha256: string;
  schemaValid: boolean;
  sourceLabel: "built-in-mainnet-proof" | "third-party-imported";
  /** Tier 1 (🟢): Cryptographically verified directly from raw CSV, EIP-191 signature, and raw RPC receipts. */
  tier1BrowserCrypto: {
    ok: boolean;
    envelopeOk: boolean;
    envelopeSigner: string | null;
    manifestRoot: string;
    lines: BundleLineVerification[];
    observedTotals: BundleTokenObservedTotals[];
    unlistedPublicPayouts: { txHash: string; token: string; to: string; amount: bigint; logIndex: number }[];
    cliReportHashIntegrity: {
      present: boolean;
      matched: boolean;
      declaredHash?: string;
      recomputedHash?: string;
      note: string;
    };
    /** Post-July-2026 legacy-note double-spend & nullifier-replay invariant check. */
    doubleSpendAudit: DoubleSpendAuditResult;
    /** Optional corporate treasury EIP-191 delegation check when corporateDelegation is attached. */
    corporateDelegation?: CorporateDelegationVerification;
    problems: string[];
  };
  /** Tier 2 (🔵): Canonical chain anchors (blocks & tx hashes) for one-click independent explorer cross-check. */
  tier2ChainAnchors: {
    anchors: BundleAnchor[];
    problems: string[];
  };
  /** Tier 3 (🟡): Requires viewing key (cannot be mathematically verified in a keyless browser). */
  tier3ViewingKeyBoundary: {
    status: "ATTESTED_BY_CLI_AUDITOR" | "UNATTESTED_NEEDS_CLI_VIEWING_KEY" | "ATTESTATION_INVALID";
    auditorAddress: string | null;
    rootCheckOk: boolean | null;
    rootCheckBlock: number | null;
    cliReportPresent: boolean;
    cliWarnings: string[];
    unverifiableWithoutViewingKey: string[];
    problems: string[];
  };
}

const MAX_RPC_RECORDS = 500;
const MAX_POSEIDON_OPS = 20_000;
const HEX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const DEC_BIG_RE = /^\d+$/;

function parseDecimalBigMap(raw: Record<string, string>, label: string): Record<string, bigint> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`${label} must be an object`);
  const out: Record<string, bigint> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (!isAddress(k)) throw new Error(`${label} contains an invalid EVM address`);
    if (typeof v !== "string" || !DEC_BIG_RE.test(v)) throw new Error(`${label} values must be decimal integer strings`);
    out[k] = BigInt(v);
  }
  return out;
}

/** Deterministic SHA-256 over the bundle core (excluding auditorAttestation so the auditor can sign bundleSha256). */
export function computeBundleSha256(bundle: AuditBundleV2): string {
  const core = {
    schema: bundle.schema,
    chainId: bundle.chainId,
    hinkalContract: bundle.hinkalContract.toLowerCase(),
    tokenDecimals: bundle.tokenDecimals,
    manifestCsv: bundle.manifestCsv,
    auditEnvelope: bundle.auditEnvelope,
    rpcRecords: bundle.rpcRecords,
    cliReport: bundle.cliReport ?? null,
  };
  return sha256Hex(canonicalJson(core));
}

export function parseAuditBundleJson(rawText: string): AuditBundleV2 {
  const raw = parseSafeJson(rawText, 2 * 1024 * 1024);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("audit bundle must be a JSON object");
  const o = raw as Record<string, unknown>;
  if (o.schema !== AUDIT_BUNDLE_SCHEMA) throw new Error(`unsupported audit bundle schema (expected ${AUDIT_BUNDLE_SCHEMA})`);
  if (typeof o.chainId !== "number" || !Number.isInteger(o.chainId) || o.chainId <= 0) throw new Error("invalid chainId");
  if (typeof o.hinkalContract !== "string" || !isAddress(o.hinkalContract)) throw new Error("invalid hinkalContract");
  if (typeof o.manifestCsv !== "string" || o.manifestCsv.length === 0) throw new Error("manifestCsv is required");
  if (!o.tokenDecimals || typeof o.tokenDecimals !== "object" || Array.isArray(o.tokenDecimals)) {
    throw new Error("tokenDecimals map is required");
  }
  for (const [addr, dec] of Object.entries(o.tokenDecimals as Record<string, unknown>)) {
    if (!isAddress(addr)) throw new Error("tokenDecimals contains an invalid EVM address");
    if (typeof dec !== "number" || !Number.isInteger(dec) || dec < 0 || dec > 36) {
      throw new Error("tokenDecimals contains invalid decimals");
    }
  }
  if (!o.auditEnvelope || typeof o.auditEnvelope !== "object" || Array.isArray(o.auditEnvelope)) {
    throw new Error("auditEnvelope is required");
  }
  const envObj = o.auditEnvelope as Record<string, unknown>;
  if (!envObj.fields || typeof envObj.fields !== "object" || Array.isArray(envObj.fields) || typeof envObj.signature !== "string") {
    throw new Error("auditEnvelope must include fields object and signature string");
  }
  if (!Array.isArray(o.rpcRecords)) throw new Error("rpcRecords array is required");
  if (o.rpcRecords.length > MAX_RPC_RECORDS) throw new Error(`rpcRecords exceeds cap (${MAX_RPC_RECORDS})`);
  for (let i = 0; i < o.rpcRecords.length; i++) {
    const rec = o.rpcRecords[i] as Record<string, unknown>;
    if (!rec || typeof rec !== "object" || !rec.tx || !rec.receipt || !rec.blockHeader) {
      throw new Error(`rpcRecords[${i}] must contain raw tx, receipt, and blockHeader`);
    }
  }
  if (o.cliReport !== undefined) {
    if (!o.cliReport || typeof o.cliReport !== "object" || Array.isArray(o.cliReport)) {
      throw new Error("cliReport must be an object when present");
    }
    const cr = o.cliReport as Record<string, unknown>;
    if (typeof cr.reportHash !== "string" || !Array.isArray(cr.warnings)) {
      throw new Error("cliReport must contain reportHash string and warnings array");
    }
  }
  if (o.auditorAttestation !== undefined) {
    if (!o.auditorAttestation || typeof o.auditorAttestation !== "object" || Array.isArray(o.auditorAttestation)) {
      throw new Error("auditorAttestation must be an object when present");
    }
    const aa = o.auditorAttestation as Record<string, unknown>;
    if (!aa.fields || typeof aa.fields !== "object" || Array.isArray(aa.fields) || typeof aa.signature !== "string") {
      throw new Error("auditorAttestation must contain fields object and signature string");
    }
    const af = aa.fields as Record<string, unknown>;
    if (!Array.isArray(af.blockHashes) || typeof af.auditorAddress !== "string" || typeof af.bundleSha256 !== "string") {
      throw new Error("auditorAttestation.fields is missing required properties");
    }
  }
  return o as unknown as AuditBundleV2;
}

/**
 * Verifies a self-contained AuditBundleV2 strictly from raw CSV, EIP-191 signatures, and raw RPC receipts.
 * Separates browser-verifiable cryptographic facts (Tier 1), block anchors (Tier 2), and viewing-key-only claims (Tier 3).
 */
export function verifyAuditBundle(
  bundle: AuditBundleV2,
  sourceLabel: "built-in-mainnet-proof" | "third-party-imported" = "third-party-imported",
  opts?: { expectedTreasuryAddress?: string; freshPeriodWallet?: boolean },
): BundleVerificationResult {
  const bundleSha256 = computeBundleSha256(bundle);
  const t1Problems: string[] = [];
  const t2Problems: string[] = [];
  const t3Problems: string[] = [];

  const hinkal = bundle.hinkalContract || HINKAL_BSC;
  let lines: ManifestLine[] = [];
  let manifestRoot = "";
  try {
    lines = parseManifestCsv(bundle.manifestCsv, bundle.tokenDecimals);
    manifestRoot = buildTree(lines).root;
  } catch (e) {
    t1Problems.push(`CSV manifest error: ${(e as Error).message}`);
  }

  let envelopeOk = false;
  let envelopeSigner: string | null = null;
  let payerAddress = "";
  try {
    const rawF = bundle.auditEnvelope.fields;
    payerAddress = rawF.payerAddress;
    const fields: AuditFields = {
      chainId: rawF.chainId,
      hinkalContract: rawF.hinkalContract,
      period: rawF.period,
      payerAddress: rawF.payerAddress,
      root: rawF.root,
      lineCount: rawF.lineCount,
      total: parseDecimalBigMap(rawF.total, "auditEnvelope.fields.total"),
      depositPlan: parseDecimalBigMap(rawF.depositPlan, "auditEnvelope.fields.depositPlan"),
    };
    if (lines.length > 0) {
      const check = verifyAuditEnvelope({ lines, fields, signature: bundle.auditEnvelope.signature });
      envelopeOk = check.ok;
      envelopeSigner = check.signer;
      if (!check.ok) t1Problems.push(...check.problems.map((p) => `envelope: ${p}`));
      if (fields.chainId !== bundle.chainId) {
        envelopeOk = false;
        t1Problems.push(`envelope chainId (${fields.chainId}) does not match bundle chainId (${bundle.chainId})`);
      }
      if (!sameAddr(fields.hinkalContract, hinkal)) {
        envelopeOk = false;
        t1Problems.push("envelope hinkalContract does not match bundle hinkalContract");
      }
    }
  } catch (e) {
    t1Problems.push(`envelope parse error: ${(e as Error).message}`);
  }

  // Parse all raw RPC records directly using shared parseHinkalTx (zero trust in pre-digested summaries)
  const parsedList: { parsed: ParsedHinkalTx; header: RpcBlockHeader }[] = [];
  const anchors: BundleAnchor[] = [];
  const seenTx = new Set<string>();
  const blockHashes: string[] = [];

  for (let i = 0; i < bundle.rpcRecords.length; i++) {
    const rec = bundle.rpcRecords[i]!;
    let parsed: ParsedHinkalTx;
    try {
      parsed = parseHinkalTx(rec.tx, rec.receipt, hinkal);
    } catch {
      t1Problems.push(`rpcRecords[${i}]: malformed raw tx or receipt`);
      continue;
    }
    if (seenTx.has(parsed.txHash)) {
      t1Problems.push(`duplicate txHash in rpcRecords: ${parsed.txHash}`);
      continue;
    }
    seenTx.add(parsed.txHash);

    // Cross-check receipt vs blockHeader (guard against malformed header hex/numbers)
    let headerNum = -1;
    let tsSec = 0;
    try {
      headerNum = Number(BigInt(rec.blockHeader.number));
      tsSec = Number(BigInt(rec.blockHeader.timestamp));
      if (!Number.isSafeInteger(headerNum) || headerNum < 0) throw new Error("bad block number");
      if (!Number.isSafeInteger(tsSec) || tsSec < 0) throw new Error("bad timestamp");
    } catch {
      t2Problems.push(`tx ${parsed.txHash}: malformed blockHeader.number or blockHeader.timestamp`);
      continue;
    }
    if (parsed.blockNumber !== undefined && parsed.blockNumber !== headerNum) {
      t2Problems.push(`tx ${parsed.txHash}: receipt blockNumber (${parsed.blockNumber}) != blockHeader.number (${headerNum})`);
    }
    if (typeof rec.blockHeader.hash !== "string" || !HEX_HASH_RE.test(rec.blockHeader.hash)) {
      t2Problems.push(`tx ${parsed.txHash}: malformed blockHeader.hash`);
    } else {
      blockHashes.push(rec.blockHeader.hash.toLowerCase());
      if (parsed.blockHash && parsed.blockHash !== rec.blockHeader.hash.toLowerCase()) {
        t2Problems.push(`tx ${parsed.txHash}: receipt blockHash != blockHeader.hash`);
      }
    }
    if (typeof rec.blockHeader.receiptsRoot !== "string" || !HEX_HASH_RE.test(rec.blockHeader.receiptsRoot)) {
      t2Problems.push(`tx ${parsed.txHash}: malformed blockHeader.receiptsRoot`);
    }
    if (!parsed.success) t1Problems.push(`tx ${parsed.txHash}: receipt status is not success`);
    if (!parsed.toHinkal) t1Problems.push(`tx ${parsed.txHash}: transaction not addressed to Hinkal contract`);
    for (const prob of parsed.problems) t1Problems.push(`tx ${parsed.txHash}: ${prob}`);

    parsedList.push({ parsed, header: rec.blockHeader });
    const safeTxHash = HEX_HASH_RE.test(parsed.txHash) ? parsed.txHash.toLowerCase() : "";
    const safeBlockHash =
      typeof rec.blockHeader.hash === "string" && HEX_HASH_RE.test(rec.blockHeader.hash)
        ? rec.blockHeader.hash.toLowerCase()
        : "";
    const safeReceiptsRoot =
      typeof rec.blockHeader.receiptsRoot === "string" && HEX_HASH_RE.test(rec.blockHeader.receiptsRoot)
        ? rec.blockHeader.receiptsRoot.toLowerCase()
        : "";
    anchors.push({
      txHash: safeTxHash,
      blockNumber: headerNum,
      blockHash: safeBlockHash,
      receiptsRoot: safeReceiptsRoot,
      timestampUtc: new Date(tsSec * 1000).toISOString(),
      bscScanTxUrl: safeTxHash ? `https://bscscan.com/tx/${safeTxHash}` : "",
      bscScanBlockUrl: `https://bscscan.com/block/${headerNum}`,
      observedCommitments: parsed.newCommitments.map((nc) => hex64(nc.commitment)),
      observedPublicTransfers: parsed.payouts.map((p) => ({ to: p.to, amountWei: p.amount.toString() })),
    });
  }

  // Collect public payouts & emitted private commitments directly from raw receipt logs
  const publicLegs = parsedList.flatMap(({ parsed }) =>
    parsed.payouts.map((p) => ({
      txHash: parsed.txHash,
      blockNumber: parsed.blockNumber ?? 0,
      token: p.token,
      to: p.to,
      amount: p.amount,
      logIndex: p.logIndex,
      used: false,
    })),
  );
  const spendTxs = parsedList
    .map((x) => x.parsed)
    .filter((p) => p.nullified.length > 0 && p.circom !== undefined);

  // Pre-index spend commitments and enforce Poseidon4 computation cap (DoS defense)
  const spendIndex = spendTxs.map((tx) => {
    const receiptByCommitment = new Map<bigint, typeof tx.newCommitments>();
    for (const nc of tx.newCommitments) {
      const list = receiptByCommitment.get(nc.commitment) ?? [];
      list.push(nc);
      receiptByCommitment.set(nc.commitment, list);
    }
    const calldataByCommitment = new Map<bigint, NonNullable<typeof tx.circom>["outputs"][number]>();
    for (const out of tx.circom!.outputs) {
      if (out.emitted && !calldataByCommitment.has(out.commitment)) {
        calldataByCommitment.set(out.commitment, out);
      }
    }
    return { tx, receiptByCommitment, calldataByCommitment };
  });
  let privateLineOpsCount = 0;

  // Pre-decode any DepositOnChainUtxos on-chain UTXO commitments (Hinkal Private Routing) for Tier 1 Poseidon4 parity
  const onChainCoder = AbiCoder.defaultAbiCoder();
  const onChainDepositChecks: {
    depositTxHash: string;
    depositBlockNumber?: number;
    token: string;
    receiptCommitment: string;
    recomputedCommitment: string;
    grossAmountWei: string;
    matched: boolean;
    used: boolean;
  }[] = [];
  for (const { parsed } of parsedList) {
    if (!parsed.depositOnChainUtxos) continue;
    for (const nc of parsed.newCommitments) {
      if (!nc.encryptedOutput || nc.encryptedOutput === "0x") continue;
      try {
        const [tuple] = onChainCoder.decode(
          ["tuple(uint256,address,tuple(uint256,uint256,uint256,uint256,uint256),uint256)", "bytes"],
          nc.encryptedOutput,
        ) as unknown as [[bigint, string, [bigint, bigint, bigint, bigint, bigint], bigint]];
        const [amt, tok, stealthTuple, ts] = tuple;
        const recomputed = poseidon4([amt, BigInt(tok), stealthTuple[4], ts]);
        onChainDepositChecks.push({
          depositTxHash: parsed.txHash,
          depositBlockNumber: parsed.blockNumber,
          token: getAddress(tok),
          receiptCommitment: hex64(nc.commitment),
          recomputedCommitment: hex64(recomputed),
          grossAmountWei: amt.toString(),
          matched: recomputed === nc.commitment,
          used: false,
        });
      } catch {
        /* ignore non-onchain encrypted payloads */
      }
    }
  }

  // Track which emitted commitment in each spend tx has already been matched
  const usedCommitmentKey = new Set<string>();

  const lineResults: BundleLineVerification[] = [];
  for (const line of lines) {
    if (line.method === "public" || line.method === "private_routing") {
      const matches = publicLegs.filter(
        (p) => !p.used && sameAddr(p.to, line.address) && sameAddr(p.token, line.token) && p.amount === line.amount,
      );
      if (matches.length === 1) {
        const hit = matches[0]!;
        hit.used = true;
        const depCheck =
          line.method === "private_routing"
            ? onChainDepositChecks.find((d) => !d.used && sameAddr(d.token, line.token) && BigInt(d.grossAmountWei) >= line.amount)
            : undefined;
        if (depCheck) depCheck.used = true;
        if (depCheck && !depCheck.matched) {
          t1Problems.push(`line ${line.seq} (${line.lineId}): DepositOnChainUtxos Poseidon4 commitment mismatch`);
        }
        lineResults.push({
          seq: line.seq,
          lineId: line.lineId,
          payee: line.payee,
          method: line.method,
          token: line.token,
          amount: line.amount,
          verifiedInRawReceipt: depCheck ? depCheck.matched : true,
          reasons: depCheck && !depCheck.matched ? ["ON_CHAIN_UTXO_POSEIDON_MISMATCH"] : [],
          txHash: hit.txHash,
          blockNumber: hit.blockNumber,
          logIndex: hit.logIndex,
          ...(depCheck
            ? {
                onChainDepositCheck: {
                  depositTxHash: depCheck.depositTxHash,
                  depositBlockNumber: depCheck.depositBlockNumber,
                  receiptCommitment: depCheck.receiptCommitment,
                  recomputedCommitment: depCheck.recomputedCommitment,
                  grossAmountWei: depCheck.grossAmountWei,
                  matched: depCheck.matched,
                },
              }
            : {}),
        });
      } else if (matches.length > 1) {
        const reason = `DUPLICATE_PAYMENT: ${matches.length} identical public Transfer logs matched ${line.lineId}`;
        t1Problems.push(`line ${line.seq} (${line.lineId}): ${reason}`);
        lineResults.push({
          seq: line.seq,
          lineId: line.lineId,
          payee: line.payee,
          method: line.method,
          token: line.token,
          amount: line.amount,
          verifiedInRawReceipt: false,
          reasons: [reason],
          txHash: matches[0]!.txHash,
          blockNumber: matches[0]!.blockNumber,
          logIndex: matches[0]!.logIndex,
        });
      } else {
        const near = publicLegs.find((p) => !p.used && sameAddr(p.to, line.address) && sameAddr(p.token, line.token));
        const reason = near
          ? `AMOUNT_MISMATCH: raw receipt Transfer paid ${near.amount.toString()} wei, manifest requires ${line.amount.toString()} wei`
          : "NOT_PAID: no raw ERC-20 Transfer(Hinkal -> recipient) log matched this line";
        t1Problems.push(`line ${line.seq} (${line.lineId}): ${reason}`);
        lineResults.push({
          seq: line.seq,
          lineId: line.lineId,
          payee: line.payee,
          method: line.method,
          token: line.token,
          amount: line.amount,
          verifiedInRawReceipt: false,
          reasons: [reason],
          txHash: near?.txHash,
          blockNumber: near?.blockNumber,
          logIndex: near?.logIndex,
        });
      }
      continue;
    }

    // Private line: recompute BN254 Poseidon4 and match directly against raw receipt NewCommitment log + calldata output
    if (privateLineOpsCount >= MAX_POSEIDON_OPS) {
      const reason = `POSEIDON_OP_CAP_EXCEEDED: bundle exceeds max ${MAX_POSEIDON_OPS} private-line × spend checks`;
      t1Problems.push(`line ${line.seq}: ${reason}`);
      lineResults.push({
        seq: line.seq,
        lineId: line.lineId,
        payee: line.payee,
        method: line.method,
        token: line.token,
        amount: line.amount,
        verifiedInRawReceipt: false,
        reasons: [reason],
      });
      continue;
    }
    const parsedAddr = parsePrivateAddress(line.address);
    let matched: BundleLineVerification | undefined;
    for (const sp of spendIndex) {
      privateLineOpsCount++;
      if (privateLineOpsCount > MAX_POSEIDON_OPS) {
        t1Problems.push(`POSEIDON_OP_CAP_EXCEEDED: aborted at ${MAX_POSEIDON_OPS} checks to prevent DoS`);
        break;
      }
      const ts = sp.tx.circom!.timeStamp;
      const recomputed = recomputeCommitmentPoseidon({
        amount: line.amount,
        token: line.token,
        recipientPrivateAddress: line.address,
        timeStamp: ts,
      });
      const receiptCandidates = sp.receiptByCommitment.get(recomputed);
      const receiptHit = receiptCandidates?.find((nc) => !usedCommitmentKey.has(`${sp.tx.txHash}:${nc.logIndex}`));
      const calldataHit = sp.calldataByCommitment.get(recomputed);
      if (receiptHit && calldataHit) {
        usedCommitmentKey.add(`${sp.tx.txHash}:${receiptHit.logIndex}`);
        matched = {
          seq: line.seq,
          lineId: line.lineId,
          payee: line.payee,
          method: line.method,
          token: line.token,
          amount: line.amount,
          verifiedInRawReceipt: true,
          reasons: [],
          txHash: sp.tx.txHash,
          blockNumber: sp.tx.blockNumber,
          logIndex: receiptHit.logIndex,
          poseidonCheck: {
            receiptCommitment: hex64(receiptHit.commitment),
            calldataCommitment: hex64(calldataHit.commitment),
            recomputedCommitment: hex64(recomputed),
            stealthAddress: parsedAddr.stealthAddress,
            timeStamp: ts.toString(),
            matched: true,
          },
        };
        break;
      }
    }
    if (matched) {
      lineResults.push(matched);
    } else {
      const reason =
        "NOT_VERIFIED_IN_RECEIPT: no raw NewCommitment receipt log matched Poseidon4(amount, token, stealthAddress, timeStamp)";
      t1Problems.push(`line ${line.seq} (${line.lineId}): ${reason}`);
      lineResults.push({
        seq: line.seq,
        lineId: line.lineId,
        payee: line.payee,
        method: line.method,
        token: line.token,
        amount: line.amount,
        verifiedInRawReceipt: false,
        reasons: [reason],
      });
    }
  }

  // Account for unconsumed public transfers (refunds back to payer vs unlisted public payouts)
  const unlistedPublicPayouts: BundleVerificationResult["tier1BrowserCrypto"]["unlistedPublicPayouts"] = [];
  const tokenSet = new Set<string>();
  for (const l of lines) tokenSet.add(l.token.toLowerCase());
  for (const { parsed } of parsedList) {
    for (const d of parsed.depositsIn) tokenSet.add(d.token.toLowerCase());
    for (const f of parsed.relayerFees) tokenSet.add(f.token.toLowerCase());
    for (const p of parsed.payouts) tokenSet.add(p.token.toLowerCase());
  }

  const refundsByTok = new Map<string, bigint>();
  const unlistedByTok = new Map<string, bigint>();
  for (const leg of publicLegs) {
    if (leg.used) continue;
    const tok = leg.token.toLowerCase();
    if (payerAddress && sameAddr(leg.to, payerAddress)) {
      refundsByTok.set(tok, (refundsByTok.get(tok) ?? 0n) + leg.amount);
    } else {
      unlistedByTok.set(tok, (unlistedByTok.get(tok) ?? 0n) + leg.amount);
      unlistedPublicPayouts.push({
        txHash: leg.txHash,
        token: leg.token,
        to: leg.to,
        amount: leg.amount,
        logIndex: leg.logIndex,
      });
      t1Problems.push(`unlisted public payout in ${leg.txHash}: ${leg.amount.toString()} wei to ${leg.to}`);
    }
  }

  const observedTotals: BundleTokenObservedTotals[] = [...tokenSet].sort().map((tok) => {
    const depositsIn = parsedList.reduce(
      (sum, { parsed }) => sum + parsed.depositsIn.filter((d) => d.token.toLowerCase() === tok).reduce((s, d) => s + d.amount, 0n),
      0n,
    );
    const linePaid = lineResults
      .filter((r) => r.verifiedInRawReceipt && r.token.toLowerCase() === tok)
      .reduce((s, r) => s + r.amount, 0n);
    const relayerFees = parsedList.reduce(
      (sum, { parsed }) => sum + parsed.relayerFees.filter((f) => f.token.toLowerCase() === tok).reduce((s, f) => s + f.amount, 0n),
      0n,
    );
    const refundsToPayer = refundsByTok.get(tok) ?? 0n;
    const unlisted = unlistedByTok.get(tok) ?? 0n;
    return {
      token: tok,
      depositsIn,
      linePaid,
      relayerFees,
      refundsToPayer,
      unlistedPublicPayouts: unlisted,
      unexplainedResidual: depositsIn - linePaid - relayerFees - refundsToPayer - unlisted,
    };
  });

  // Post-July-2026 legacy-note double-spend & nullifier replay audit
  const doubleSpendAudit = auditDoubleSpendInvariants({
    txs: parsedList.map((x) => x.parsed),
    observedTotals,
    freshPeriodWallet: opts?.freshPeriodWallet ?? true,
  });
  for (const p of doubleSpendAudit.problems) t1Problems.push(p);

  // Optional Corporate Legal Entity EIP-191 Delegation Certificate verification (enforces timestamp, token & optional treasury binding)
  let corporateDelegation: CorporateDelegationVerification | undefined;
  if (bundle.corporateDelegation !== undefined) {
    const requiredBudget = lines.reduce((s, l) => s + l.amount, 0n);
    const latestBlockTs = parsedList.reduce((maxTs, { header }) => {
      try {
        const ts = Number(BigInt(header.timestamp));
        return Number.isSafeInteger(ts) && ts > maxTs ? ts : maxTs;
      } catch {
        return maxTs;
      }
    }, 0);
    const primaryToken = lines[0]?.token;
    corporateDelegation = verifyCorporateDelegation({
      cert: bundle.corporateDelegation,
      expectedPayerAddress: payerAddress || undefined,
      expectedPeriod: bundle.auditEnvelope?.fields?.period,
      expectedChainId: bundle.chainId,
      expectedHinkalContract: hinkal,
      expectedTreasuryAddress: opts?.expectedTreasuryAddress,
      expectedToken: primaryToken,
      requiredBudgetWei: requiredBudget > 0n ? requiredBudget : undefined,
      atTimestampSec: latestBlockTs > 0 ? latestBlockTs : undefined,
    });
    if (!corporateDelegation.ok) {
      for (const p of corporateDelegation.problems) t1Problems.push(`corporateDelegation: ${p}`);
    }
  }

  // Check optional CLI report hash integrity (explicitly labeled as tamper check, NOT re-audit)
  let cliReportHashIntegrity: BundleVerificationResult["tier1BrowserCrypto"]["cliReportHashIntegrity"] = {
    present: false,
    matched: false,
    note: "No CLI reconciliation report attached to this bundle.",
  };
  let cliWarnings: string[] = [];
  if (bundle.cliReport && typeof bundle.cliReport === "object") {
    cliWarnings = Array.isArray(bundle.cliReport.warnings)
      ? bundle.cliReport.warnings.map((w) => String(w))
      : [];
    const declaredHashRaw = typeof bundle.cliReport.reportHash === "string" ? bundle.cliReport.reportHash : "";
    const body = {
      status: bundle.cliReport.status,
      reasons: bundle.cliReport.reasons,
      warnings: bundle.cliReport.warnings,
      lines: bundle.cliReport.lines,
      conservation: bundle.cliReport.conservation,
      nonPayroll: bundle.cliReport.nonPayroll,
      txs: bundle.cliReport.txs,
      coverage: bundle.cliReport.coverage,
    };
    const recomputedHash = sha256Hex(canonicalJson(body));
    const matched = HEX_HASH_RE.test(`0x${declaredHashRaw.replace(/^0x/i, "")}`) && recomputedHash === declaredHashRaw.toLowerCase();
    if (!matched) t1Problems.push("CLI reportHash tamper mismatch: body hash does not match declared reportHash");
    cliReportHashIntegrity = {
      present: true,
      matched,
      declaredHash: declaredHashRaw.toLowerCase(),
      recomputedHash,
      note: matched
        ? "Report integrity verified (canonical SHA-256 matches declared reportHash). Note: this proves the CLI report was not altered; full viewing-key re-audit requires running the offline CLI."
        : "CLI report body does not match its declared reportHash.",
    };
  }

  // Tier 3: Viewing-key boundary & optional CLI auditor EIP-191 attestation
  let tier3Status: BundleVerificationResult["tier3ViewingKeyBoundary"]["status"] = "UNATTESTED_NEEDS_CLI_VIEWING_KEY";
  let auditorAddress: string | null = null;
  let rootCheckOk: boolean | null = null;
  let rootCheckBlock: number | null = null;

  if (bundle.auditorAttestation && typeof bundle.auditorAttestation === "object") {
    try {
      const att = verifyAuditorAttestation({
        fields: bundle.auditorAttestation.fields,
        signature: bundle.auditorAttestation.signature,
        expectedBundleSha256: bundleSha256,
        expectedReportHash: bundle.cliReport?.reportHash,
      });
      auditorAddress = att.signer;
      // Also cross-check that every block hash in rpcRecords is covered by the attestation
      const attBlocks = new Set(
        (Array.isArray(bundle.auditorAttestation.fields.blockHashes) ? bundle.auditorAttestation.fields.blockHashes : []).map((h) =>
          String(h).toLowerCase(),
        ),
      );
      for (const bh of blockHashes) {
        if (!attBlocks.has(bh)) att.problems.push(`block hash ${bh} is not covered by auditor attestation`);
      }
      if (att.ok && att.problems.length === 0) {
        tier3Status = "ATTESTED_BY_CLI_AUDITOR";
        rootCheckOk = Boolean(bundle.auditorAttestation.fields.rootCheckOk);
        rootCheckBlock =
          typeof bundle.auditorAttestation.fields.rootCheckBlock === "number"
            ? bundle.auditorAttestation.fields.rootCheckBlock
            : null;
      } else {
        tier3Status = "ATTESTATION_INVALID";
        rootCheckOk = null;
        rootCheckBlock = null;
        t3Problems.push(...att.problems);
      }
    } catch {
      tier3Status = "ATTESTATION_INVALID";
      rootCheckOk = null;
      rootCheckBlock = null;
      t3Problems.push("auditorAttestation is malformed");
    }
  }

  return {
    bundleSha256,
    schemaValid: true,
    sourceLabel,
    tier1BrowserCrypto: {
      ok:
        t1Problems.length === 0 &&
        t2Problems.length === 0 &&
        envelopeOk &&
        lineResults.length > 0 &&
        lineResults.every((l) => l.verifiedInRawReceipt),
      envelopeOk,
      envelopeSigner,
      manifestRoot,
      lines: lineResults,
      observedTotals,
      unlistedPublicPayouts,
      cliReportHashIntegrity,
      doubleSpendAudit,
      ...(corporateDelegation ? { corporateDelegation } : {}),
      problems: t1Problems,
    },
    tier2ChainAnchors: {
      anchors,
      problems: t2Problems,
    },
    tier3ViewingKeyBoundary: {
      status: tier3Status,
      auditorAddress,
      rootCheckOk,
      rootCheckBlock,
      cliReportPresent: Boolean(bundle.cliReport),
      cliWarnings,
      unverifiableWithoutViewingKey: [
        "Closing shielded dust note balance (requires nullifyingKey to decrypt own change UTXO)",
        "Absence of hidden unlisted private-to-private outflows outside these transactions",
        "Own-output stealthAddress ownership check (G5-01: requires nullifyingKey + spendingPublicKey)",
        "Dual-RPC event log completeness across the entire block range",
      ],
      problems: t3Problems,
    },
  };
}

// ---------------------------------------------------------------- Proof-of-Payment Contractor Slip

export interface PaymentProofBundleV1 {
  schema: typeof PAYMENT_PROOF_V1_SCHEMA;
  line: {
    seq: number;
    lineId: string;
    payee: string;
    method: "private" | "public" | "private_routing";
    address: string;
    token: string;
    amountWei: string;
    memo: string;
    salt: string;
  };
  proof: ProofStep[];
  slipFields: SlipFields;
  slipSignature: string;
  /** Optional raw BSC mainnet tx + receipt + blockHeader proving actual on-chain payment! */
  paymentEvidence?: BundleRpcRecord;
  /** Optional Corporate Legal Entity EIP-191 delegation certificate binding disposable period payer to corporate treasury. */
  corporateDelegation?: CorporateDelegationCert;
  hinkalContract?: string;
  disclosure?: string;
}

export interface PaymentProofBundleV2 {
  schema: typeof PAYMENT_PROOF_V2_SCHEMA;
  line: {
    lineId: string;
    payee: string;
    method: "private" | "public" | "private_routing";
    address: string;
    token: string;
    amountWei: string;
    memo: string;
    salt: string;
  };
  proof: ProofStep[];
  slipFields: SlipFieldsV2;
  slipSignature: string;
  paymentEvidence?: BundleRpcRecord;
  corporateDelegation?: CorporateDelegationCert;
  hinkalContract?: string;
  disclosure?: string;
}

export type PaymentProofBundle = PaymentProofBundleV1 | PaymentProofBundleV2;

export interface PaymentProofVerification {
  ok: boolean;
  schema: typeof PAYMENT_PROOF_V1_SCHEMA | typeof PAYMENT_PROOF_V2_SCHEMA;
  slipSignatureOk: boolean;
  merkleProofOk: boolean;
  onChainPaymentOk: boolean;
  /** True ONLY when caller supplied expectedPayerAddress AND it matched the signed payerAddress. */
  payerBindingChecked: boolean;
  expectedPayerAddressProvided: boolean;
  payerSigner: string | null;
  lineId: string;
  payee: string;
  method: "private" | "public" | "private_routing";
  token: string;
  amountWei: bigint;
  leaksHeadcountLowerBound: boolean;
  privacyDisclosures: string[];
  poseidonCheck?: {
    receiptCommitment: string;
    calldataCommitment: string;
    recomputedCommitment: string;
    stealthAddress: string;
    timeStamp: string;
    matched: boolean;
  };
  anchor?: BundleAnchor;
  thresholdCheck?: {
    thresholdWei: bigint;
    meetsThreshold: boolean;
  };
  /** Optional corporate delegation chain verification (Corporate Treasury -> Single-Period Payer -> Payslip). */
  corporateDelegation?: CorporateDelegationVerification;
  problems: string[];
}

export function parsePaymentProofJson(rawText: string): PaymentProofBundle {
  const raw = parseSafeJson(rawText, 1 * 1024 * 1024);
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("payment proof must be a JSON object");
  const o = raw as Record<string, unknown>;
  if (o.schema !== PAYMENT_PROOF_V1_SCHEMA && o.schema !== PAYMENT_PROOF_V2_SCHEMA) {
    throw new Error("unsupported payment proof schema");
  }
  const line = o.line as Record<string, unknown> | undefined;
  if (!line || typeof line !== "object" || typeof line.amountWei !== "string" || !DEC_BIG_RE.test(line.amountWei)) {
    throw new Error("line.amountWei must be a decimal integer string");
  }
  if (!Array.isArray(o.proof) || o.proof.length > 32) throw new Error("proof must be an array of <= 32 steps");
  if (!o.slipFields || typeof o.slipFields !== "object" || Array.isArray(o.slipFields) || typeof o.slipSignature !== "string") {
    throw new Error("slipFields object and slipSignature string are required");
  }
  return o as unknown as PaymentProofBundle;
}

export function verifyPaymentProof(
  bundle: PaymentProofBundle,
  opts?: { expectedPayerAddress?: string; expectedTreasuryAddress?: string; minThresholdWei?: bigint },
): PaymentProofVerification {
  const problems: string[] = [];
  const amountWei = BigInt(bundle.line.amountWei);
  const hinkal = bundle.hinkalContract ?? HINKAL_BSC;
  const token = bundle.line.token || USDT_BSC;

  let slipOk = false;
  let merkleProofOk = false;
  let payerSigner: string | null = null;
  let leaksHeadcountLowerBound = false;

  if (bundle.schema === PAYMENT_PROOF_V1_SCHEMA) {
    leaksHeadcountLowerBound = true;
    const line: ManifestLine = {
      seq: bundle.line.seq,
      lineId: bundle.line.lineId,
      payee: bundle.line.payee,
      method: bundle.line.method,
      address: bundle.line.address,
      token,
      amount: amountWei,
      memo: bundle.line.memo,
      salt: bundle.line.salt,
    };
    const res = verifySlip({
      line,
      proof: bundle.proof,
      fields: bundle.slipFields,
      signature: bundle.slipSignature,
      expectedPayerAddress: opts?.expectedPayerAddress,
    });
    slipOk = res.ok;
    merkleProofOk = verifyProof(leafHash(line), bundle.proof, bundle.slipFields.root);
    payerSigner = recoverSigner(buildSlipMessage(bundle.slipFields), bundle.slipSignature);
    problems.push(...res.problems);
  } else {
    leaksHeadcountLowerBound = false;
    const line: SlipLineV2 = {
      lineId: bundle.line.lineId,
      payee: bundle.line.payee,
      method: bundle.line.method,
      address: bundle.line.address,
      token,
      amount: amountWei,
      memo: bundle.line.memo,
      salt: bundle.line.salt,
    };
    const res = verifySlipV2({
      line,
      proof: bundle.proof,
      fields: bundle.slipFields,
      signature: bundle.slipSignature,
      expectedPayerAddress: opts?.expectedPayerAddress,
    });
    slipOk = res.ok;
    merkleProofOk = res.merkleProofOk;
    payerSigner = res.signer;
    problems.push(...res.problems);
  }

  let onChainPaymentOk = false;
  let poseidonCheck: PaymentProofVerification["poseidonCheck"];
  let anchor: BundleAnchor | undefined;

  if (bundle.paymentEvidence) {
    try {
      const { tx, receipt, blockHeader } = bundle.paymentEvidence;
      const parsed = parseHinkalTx(tx, receipt, hinkal);
      const blockNumber = Number(BigInt(blockHeader.number));
      const tsSec = Number(BigInt(blockHeader.timestamp));
      const safeTxHash = HEX_HASH_RE.test(parsed.txHash) ? parsed.txHash.toLowerCase() : "";
      const safeBlockHash =
        typeof blockHeader.hash === "string" && HEX_HASH_RE.test(blockHeader.hash) ? blockHeader.hash.toLowerCase() : "";
      const safeReceiptsRoot =
        typeof blockHeader.receiptsRoot === "string" && HEX_HASH_RE.test(blockHeader.receiptsRoot)
          ? blockHeader.receiptsRoot.toLowerCase()
          : "";
      if (!safeBlockHash) problems.push("attached paymentEvidence has malformed blockHeader.hash");
      if (!safeReceiptsRoot) problems.push("attached paymentEvidence has malformed blockHeader.receiptsRoot");
      anchor = {
        txHash: safeTxHash,
        blockNumber,
        blockHash: safeBlockHash,
        receiptsRoot: safeReceiptsRoot,
        timestampUtc: new Date(tsSec * 1000).toISOString(),
        bscScanTxUrl: safeTxHash ? `https://bscscan.com/tx/${safeTxHash}` : "",
        bscScanBlockUrl: `https://bscscan.com/block/${blockNumber}`,
        observedCommitments: parsed.newCommitments.map((nc) => hex64(nc.commitment)),
        observedPublicTransfers: parsed.payouts.map((p) => ({ to: p.to, amountWei: p.amount.toString() })),
      };
      if (!parsed.success || !parsed.toHinkal) {
        problems.push("attached payment transaction failed or did not target Hinkal contract");
      } else if (safeBlockHash && parsed.blockHash && parsed.blockHash !== safeBlockHash) {
        problems.push("receipt blockHash does not match attached blockHeader.hash");
      } else if (bundle.line.method === "private") {
        if (!parsed.circom) {
          problems.push("attached transaction calldata could not be decoded as transact()");
        } else {
          try {
            const parsedAddr = parsePrivateAddress(bundle.line.address);
            const recomputed = recomputeCommitmentPoseidon({
              amount: amountWei,
              token,
              recipientPrivateAddress: bundle.line.address,
              timeStamp: parsed.circom.timeStamp,
            });
            const recHit = parsed.newCommitments.find((nc) => nc.commitment === recomputed);
            const cdHit = parsed.circom.outputs.find((o) => o.emitted && o.commitment === recomputed);
            poseidonCheck = {
              receiptCommitment: recHit ? hex64(recHit.commitment) : "NOT_FOUND_IN_RECEIPT",
              calldataCommitment: cdHit ? hex64(cdHit.commitment) : "NOT_FOUND_IN_CALLDATA",
              recomputedCommitment: hex64(recomputed),
              stealthAddress: parsedAddr.stealthAddress,
              timeStamp: parsed.circom.timeStamp.toString(),
              matched: Boolean(recHit && cdHit),
            };
            if (recHit && cdHit) onChainPaymentOk = true;
            else problems.push("Poseidon4 commitment does not match any emitted NewCommitment log in the attached BSC receipt");
          } catch {
            problems.push("private address check failed");
          }
        }
      } else {
        const hit = parsed.payouts.find(
          (p) => sameAddr(p.to, bundle.line.address) && sameAddr(p.token, token) && p.amount === amountWei,
        );
        if (hit) onChainPaymentOk = true;
        else problems.push("attached BSC receipt contains no ERC-20 Transfer(Hinkal -> recipient) matching line amount");
      }
    } catch {
      problems.push("attached paymentEvidence is malformed");
    }
  } else {
    problems.push("no raw BSC payment receipt attached (slip proves employer authorization only, not on-chain settlement)");
  }

  const thresholdCheck =
    opts?.minThresholdWei !== undefined
      ? { thresholdWei: opts.minThresholdWei, meetsThreshold: amountWei >= opts.minThresholdWei }
      : undefined;

  const expectedPayerAddressProvided = Boolean(opts?.expectedPayerAddress && opts.expectedPayerAddress.trim().length > 0);
  const payerBindingChecked = Boolean(
    expectedPayerAddressProvided &&
      payerSigner &&
      sameAddr(payerSigner, opts!.expectedPayerAddress!) &&
      sameAddr(bundle.slipFields.payerAddress, opts!.expectedPayerAddress!),
  );

  const rawDepth = leaksHeadcountLowerBound ? bundle.proof.length : (bundle as PaymentProofBundleV2).slipFields.paddedDepth;
  const safeDepth = Number.isInteger(rawDepth) && rawDepth >= 0 && rawDepth <= 20 ? rawDepth : null;
  const privacyDisclosures = [
    "Hidden from verifier: total payroll amount, colleagues' lines, and other contractors' addresses.",
    "Trust boundary: the on-chain receipt proves this exact commitment paid your stealth address; WHO the employer is comes solely from the EIP-191 signature and must be matched against a known employer address.",
    leaksHeadcountLowerBound
      ? `v1 format disclosure: line seq and unpadded Merkle depth (${bundle.proof.length}) leak a lower bound on payroll headcount. Use veilroll/v2/payment-proof (fixed 2^8 padded tree, no seq) to hide headcount.`
      : safeDepth !== null
        ? `v2 fixed-capacity tree (depth ${safeDepth}): leaf omits seq and pads to ${1 << safeDepth} slots so headcount is not leaked.`
        : "v2 fixed-capacity tree: invalid paddedDepth value.",
  ];

  const slipSignatureOk = Boolean(payerSigner && sameAddr(payerSigner, bundle.slipFields.payerAddress));

  let corporateDelegation: CorporateDelegationVerification | undefined;
  if (bundle.corporateDelegation !== undefined) {
    let refTs: number | undefined;
    if (bundle.paymentEvidence?.blockHeader?.timestamp) {
      try {
        const parsedTs = Number(BigInt(bundle.paymentEvidence.blockHeader.timestamp));
        if (Number.isSafeInteger(parsedTs) && parsedTs > 0) refTs = parsedTs;
      } catch {
        // fallback to wall clock in verifyCorporateDelegation
      }
    }
    corporateDelegation = verifyCorporateDelegation({
      cert: bundle.corporateDelegation,
      expectedPayerAddress: bundle.slipFields.payerAddress,
      expectedPeriod: bundle.slipFields.period,
      expectedChainId: bundle.slipFields.chainId,
      expectedHinkalContract: hinkal,
      expectedTreasuryAddress: opts?.expectedTreasuryAddress,
      expectedToken: token,
      requiredBudgetWei: amountWei,
      atTimestampSec: refTs,
    });
    if (!corporateDelegation.ok) {
      problems.push(...corporateDelegation.problems.map((p) => `corporateDelegation: ${p}`));
    }
  } else if (opts?.expectedTreasuryAddress) {
    problems.push("expectedTreasuryAddress provided but no corporateDelegation certificate is attached");
  }

  return {
    ok: problems.length === 0 && slipOk && onChainPaymentOk,
    schema: bundle.schema,
    slipSignatureOk,
    merkleProofOk,
    onChainPaymentOk,
    payerBindingChecked,
    expectedPayerAddressProvided,
    payerSigner,
    lineId: bundle.line.lineId,
    payee: bundle.line.payee,
    method: bundle.line.method,
    token,
    amountWei,
    leaksHeadcountLowerBound,
    privacyDisclosures,
    poseidonCheck,
    anchor,
    thresholdCheck,
    ...(corporateDelegation ? { corporateDelegation } : {}),
    problems,
  };
}
