import { getAddress } from "ethers";
import {
  HINKAL_BSC,
  USDT_BSC,
  buildManifestRoot,
  canonicalJson,
  computePoseidonMerkleRoot,
  formatTokenAmount,
  hex64,
  parseManifestCsv,
  parsePrivateAddress,
  recomputeCommitmentPoseidon,
  sameAddr,
  sha256Hex,
  type ManifestLine,
} from "@veilroll/core/src/index.js";

export { computePoseidonMerkleRoot, recomputeCommitmentPoseidon, sha256Hex };

export function hexCommitment(v: bigint): string {
  return hex64(v);
}

export type LineVerdict = "PASS" | "FAIL" | "UNVERIFIED_RECIPIENT" | "INCOMPLETE";
export type ReportStatus = "PASS" | "FAIL" | "UNVERIFIED" | "INCOMPLETE";

export type CheatId =
  | "none"
  | "missing_payout"
  | "duplicate_payment"
  | "tampered_amount"
  | "swapped_private_recipient"
  | "unlisted_outflow";

export interface CheatOption {
  id: CheatId;
  label: string;
  shortTag: string;
  description: string;
  targetLineId?: string;
}

export const CHEAT_OPTIONS: CheatOption[] = [
  {
    id: "none",
    label: "Honest Payroll (Baseline)",
    shortTag: "BASELINE",
    description: "Every line matches on-chain transfers or recomputed Poseidon commitments; exact wei conservation.",
  },
  {
    id: "missing_payout",
    label: "1. Missing Payout",
    shortTag: "NOT_PAID",
    description: "Payer omits the public withdrawal for PAY-03 and keeps funds in the shielded change note.",
    targetLineId: "PAY-03",
  },
  {
    id: "duplicate_payment",
    label: "2. Duplicate Payment",
    shortTag: "DUPLICATE_PAYMENT",
    description: "Payer sends PAY-03 twice on-chain (or claims one event twice), creating an unauthorized duplicate spend.",
    targetLineId: "PAY-03",
  },
  {
    id: "tampered_amount",
    label: "3. Tampered Amount",
    shortTag: "AMOUNT_MISMATCH",
    description: "Payer underpays PAY-04 by 60 USDT on-chain (590 instead of 650 USDT) while presenting the original manifest.",
    targetLineId: "PAY-04",
  },
  {
    id: "swapped_private_recipient",
    label: "4. Swapped Private Recipient",
    shortTag: "RECIPIENT_MISMATCH",
    description: "Payer sends 1,850 USDT privately to a colluding stealth address instead of PAY-02's listed private address.",
    targetLineId: "PAY-02",
  },
  {
    id: "unlisted_outflow",
    label: "5. Unlisted Private Outflow",
    shortTag: "UNLISTED_OUTFLOW",
    description: "All 4 manifest lines pass, but payer diverts 250 USDT to an unlisted address out of the period wallet.",
  },
];

export interface PublicTransferEvent {
  txHash: string;
  blockNumber: number;
  to: string;
  token: string;
  amount: bigint;
  logIndex: number;
}

export interface PrivateOutputEvent {
  txHash: string;
  blockNumber: number;
  timeStamp: bigint;
  commitment: bigint;
  /** Decrypted note commitment recorded in the fixture (matches calldata commitment unless tampered). */
  decryptedNoteCommitment: bigint;
  token: string;
  amount: bigint;
  stealthUsed: string;
}

export interface AuditTxFixture {
  txHash: string;
  blockNumber: number;
  role: "deposit" | "spend" | "refund";
  timeStamp: bigint;
  anchorNote: string;
  relayerFee: bigint;
  publicTransfers: PublicTransferEvent[];
  privateOutputs: PrivateOutputEvent[];
}

export interface AuditWorld {
  period: string;
  payerAddress: string;
  viewingKeyLabel: string;
  hinkalContract: string;
  token: string;
  depositAmount: bigint;
  openingBalance: bigint;
  closingBalance: bigint;
  txs: AuditTxFixture[];
  completeness: {
    complete: boolean;
    dualRpcAgree: boolean;
    rootCheckOk: boolean;
    problems: string[];
  };
  coverage: {
    fromBlock: number;
    toBlock: number;
    confirmedHeight: number;
  };
}

export interface CommitmentTriCheck {
  calldataCommitment: string;
  decryptedCommitment: string;
  recomputedCommitment: string;
  timeStamp: string;
  stealthAddress: string;
  matched: boolean;
}

export interface LineAuditResult {
  seq: number;
  lineId: string;
  payee: string;
  method: "private" | "public";
  amount: bigint;
  verdict: LineVerdict;
  reasons: string[];
  txHash?: string;
  triCheck?: CommitmentTriCheck;
}

export interface NonPayrollFinding {
  txHash: string;
  kind: "public_payout" | "unexplained_private_output" | "duplicate_payout";
  amount: bigint;
  to?: string;
  detail: string;
}

export interface ConservationLedger {
  token: string;
  opening: bigint;
  inflows: bigint;
  linePaid: bigint;
  fees: bigint;
  refunds: bigint;
  nonPayroll: bigint;
  closing: bigint;
  difference: bigint;
}

export interface OfflineAuditReport {
  status: ReportStatus;
  manifestRoot: string;
  reportHash: string;
  reasons: string[];
  lines: LineAuditResult[];
  nonPayroll: NonPayrollFinding[];
  conservation: ConservationLedger;
  networkCallsToHinkal: 0;
}

// Re-exported single-source crypto from @veilroll/core (zero duplicate Poseidon/SHA-256 in apps/web)

const U = 10n ** 18n;
const usdt = (whole: number, milli = 0): bigint => BigInt(whole) * U + BigInt(milli) * 10n ** 15n;

// Deterministic test-only contractor addresses (never funded)
export const PAYER_IDENTITY = "0x1111111111111111111111111111111111111111";
export const COLLUDING_STEALTH =
  "0x09d4a7c8b21f5e3904c2a1b8e7f6d5c4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8";
export const STRANGER_ADDRESS = "0x9999999999999999999999999999999999999999";

export const PRIVATE_ADDR_1 =
  "0x04a8c3f19d7e62b0451c8a9d3e2f7b6041a9c8d7e6f5a4b3c2d1e0f9a8b7c6d5,1042819201,2938475610,4819203745,5920384711,0x7a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff0";
export const PRIVATE_ADDR_2 =
  "0x07c1e5b28f3a94d6028e1c4b7a9d3f5e61b2c3d4e5f60718293a4b5c6d7e8f90,2184930219,3847561920,5829103847,6910293847,0x9f8e7d6c5b4a39281706f5e4d3c2b1a0ffeeddccbbaa99887766554433221100";
export const PUBLIC_ADDR_3 = getAddress("0xeb77e716bbbcd52c4e767905abd8f6981ff05d1a");
export const PUBLIC_ADDR_4 = getAddress("0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1");

export const DEFAULT_PAYROLL_CSV = [
  "seq,lineId,payee,method,address,token,amount,memo,salt",
  `1,PAY-01,Core Protocol Eng,private,"${PRIVATE_ADDR_1}",${USDT_BSC},2400,2026-12 sprint milestone,0x0000000000000000000000000000000000000000000000000000000000000001`,
  `2,PAY-02,Security Reviewer,private,"${PRIVATE_ADDR_2}",${USDT_BSC},1850,2026-12 audit retainer,0x0000000000000000000000000000000000000000000000000000000000000002`,
  `3,PAY-03,Infrastructure Ops,public,${PUBLIC_ADDR_3},${USDT_BSC},1200,2026-12 RPC + CI nodes,0x0000000000000000000000000000000000000000000000000000000000000003`,
  `4,PAY-04,Technical Writer,public,${PUBLIC_ADDR_4},${USDT_BSC},650,2026-12 protocol docs,0x0000000000000000000000000000000000000000000000000000000000000004`,
].join("\n");

const T_PAY1 = 1797547714n;
const T_PAY2 = 1797548020n;
const T_PAY3 = 1797548410n;
const T_PAY4 = 1797548890n;
const T_REFUND = 1797549200n;

/**
 * Builds an honest payroll audit world anchored on Hinkal BSC mainnet contract geometry
 * and real observed transaction shapes (deposit + relayed withdrawals + private transfers).
 */
export function createSampleAuditWorld(): AuditWorld {
  const c1 = recomputeCommitmentPoseidon({
    amount: usdt(2400),
    token: USDT_BSC,
    recipientPrivateAddress: PRIVATE_ADDR_1,
    timeStamp: T_PAY1,
  });
  const c2 = recomputeCommitmentPoseidon({
    amount: usdt(1850),
    token: USDT_BSC,
    recipientPrivateAddress: PRIVATE_ADDR_2,
    timeStamp: T_PAY2,
  });

  // Fee schedule observed on BSC mainnet: ~0.0205 USDT flat + 25 bps (0.25%)
  const fee1 = usdt(6, 21); // 6.021 USDT
  const fee2 = usdt(4, 646); // 4.646 USDT
  const fee3 = usdt(3, 21); // 3.021 USDT
  const fee4 = usdt(1, 646); // 1.646 USDT
  const feeRefund = usdt(1, 0); // 1.000 USDT
  const totalLines = usdt(2400 + 1850 + 1200 + 650); // 6,100 USDT
  const totalFees = fee1 + fee2 + fee3 + fee4 + feeRefund; // 16.334 USDT
  const depositAmount = usdt(6500);
  const refundAmount = depositAmount - totalLines - totalFees; // 383.666 USDT

  return {
    period: "2026-12",
    payerAddress: PAYER_IDENTITY,
    viewingKeyLabel: "nullifyingKey (read-only period key, never leaves browser)",
    hinkalContract: HINKAL_BSC,
    token: USDT_BSC,
    depositAmount,
    openingBalance: 0n,
    closingBalance: 0n,
    completeness: {
      complete: true,
      dualRpcAgree: true,
      rootCheckOk: true,
      problems: [],
    },
    coverage: {
      fromBlock: 139_919_505,
      toBlock: 140_053_520,
      confirmedHeight: 140_053_535,
    },
    txs: [
      {
        txHash: "0xbf233a6e2d1a6ec7fa0246c06cb39b92d44c5963569fe99dd2ee9f077a28a97d",
        blockNumber: 139_919_505,
        role: "deposit",
        timeStamp: T_PAY1 - 120n,
        anchorNote: "BSC mainnet deposit shape anchor (tx-0xbf233a6e2d)",
        relayerFee: 0n,
        publicTransfers: [],
        privateOutputs: [],
      },
      {
        txHash: "0x41b7c2d09e8f1a3b5c7d9e0f2a4b6c8d1e3f5a7b9c0d2e4f6a8b1c3d5e7f9011",
        blockNumber: 139_955_810,
        role: "spend",
        timeStamp: T_PAY1,
        anchorNote: "Private->Private transfer (PAY-01), verified by Poseidon4 commitment",
        relayerFee: fee1,
        publicTransfers: [],
        privateOutputs: [
          {
            txHash: "0x41b7c2d09e8f1a3b5c7d9e0f2a4b6c8d1e3f5a7b9c0d2e4f6a8b1c3d5e7f9011",
            blockNumber: 139_955_810,
            timeStamp: T_PAY1,
            commitment: c1,
            decryptedNoteCommitment: c1,
            token: USDT_BSC,
            amount: usdt(2400),
            stealthUsed: parsePrivateAddress(PRIVATE_ADDR_1).stealthAddress,
          },
        ],
      },
      {
        txHash: "0x72d9e4f1a0b3c5d7e9f1a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b01022",
        blockNumber: 139_955_890,
        role: "spend",
        timeStamp: T_PAY2,
        anchorNote: "Private->Private transfer (PAY-02), verified by Poseidon4 commitment",
        relayerFee: fee2,
        publicTransfers: [],
        privateOutputs: [
          {
            txHash: "0x72d9e4f1a0b3c5d7e9f1a2b4c6d8e0f2a4b6c8d0e2f4a6b8c0d2e4f6a8b01022",
            blockNumber: 139_955_890,
            timeStamp: T_PAY2,
            commitment: c2,
            decryptedNoteCommitment: c2,
            token: USDT_BSC,
            amount: usdt(1850),
            stealthUsed: parsePrivateAddress(PRIVATE_ADDR_2).stealthAddress,
          },
        ],
      },
      {
        txHash: "0x984f7279845f82c3563569560aeb9103c2fda045e07254bc2d3b90eb4dc8d095",
        blockNumber: 139_955_960,
        role: "spend",
        timeStamp: T_PAY3,
        anchorNote: "BSC mainnet relayed withdrawal anchor (tx-0x984f727984, PAY-03)",
        relayerFee: fee3,
        publicTransfers: [
          {
            txHash: "0x984f7279845f82c3563569560aeb9103c2fda045e07254bc2d3b90eb4dc8d095",
            blockNumber: 139_955_960,
            to: PUBLIC_ADDR_3,
            token: USDT_BSC,
            amount: usdt(1200),
            logIndex: 253,
          },
        ],
        privateOutputs: [],
      },
      {
        txHash: "0xb1de69526023bf81af3b9ce029268a6eab5b8f7f298739af5bb9e9376d49ee5a",
        blockNumber: 139_968_221,
        role: "spend",
        timeStamp: T_PAY4,
        anchorNote: "BSC mainnet relayed withdrawal anchor (tx-0xb1de695260, PAY-04)",
        relayerFee: fee4,
        publicTransfers: [
          {
            txHash: "0xb1de69526023bf81af3b9ce029268a6eab5b8f7f298739af5bb9e9376d49ee5a",
            blockNumber: 139_968_221,
            to: PUBLIC_ADDR_4,
            token: USDT_BSC,
            amount: usdt(650),
            logIndex: 184,
          },
        ],
        privateOutputs: [],
      },
      {
        txHash: "0x0693759e0ef4bce519562581b8b91056a3d40826f83736a88a6f4abbfa973cff",
        blockNumber: 139_968_450,
        role: "refund",
        timeStamp: T_REFUND,
        anchorNote: "Period-end remainder withdrawn back to payer wallet",
        relayerFee: feeRefund,
        publicTransfers: [
          {
            txHash: "0x0693759e0ef4bce519562581b8b91056a3d40826f83736a88a6f4abbfa973cff",
            blockNumber: 139_968_450,
            to: PAYER_IDENTITY,
            token: USDT_BSC,
            amount: refundAmount,
            logIndex: 92,
          },
        ],
        privateOutputs: [],
      },
    ],
  };
}

export function applyCheatScenario(base: AuditWorld, cheat: CheatId): AuditWorld {
  // Deep clone preserving bigints
  const w: AuditWorld = {
    ...base,
    completeness: { ...base.completeness, problems: [...base.completeness.problems] },
    coverage: { ...base.coverage },
    txs: base.txs.map((t) => ({
      ...t,
      publicTransfers: t.publicTransfers.map((p) => ({ ...p })),
      privateOutputs: t.privateOutputs.map((o) => ({ ...o })),
    })),
  };

  if (cheat === "none") return w;

  if (cheat === "missing_payout") {
    // Drop PAY-03 transfer; payer keeps 1,200 USDT in closing change balance
    const tx3 = w.txs[3]!;
    tx3.publicTransfers = [];
    w.closingBalance += usdt(1200);
    return w;
  }

  if (cheat === "duplicate_payment") {
    // Payer sends PAY-03 a second time (duplicate 1,200 USDT transfer) and shrinks closing/refund balance
    const tx3 = w.txs[3]!;
    const refundTx = w.txs[5]!;
    tx3.publicTransfers.push({
      txHash: "0xdeadbeef845f82c3563569560aeb9103c2fda045e07254bc2d3b90eb4dc89999",
      blockNumber: 139_955_978,
      to: PUBLIC_ADDR_3,
      token: USDT_BSC,
      amount: usdt(1200),
      logIndex: 261,
    });
    // Adjust deposit so conservation remains exact while excess payout is clearly flagged
    w.depositAmount += usdt(1200);
    void refundTx;
    return w;
  }

  if (cheat === "tampered_amount") {
    // Underpay PAY-04: send 590 USDT instead of 650 USDT, keep 60 USDT in closing note
    const tx4 = w.txs[4]!;
    tx4.publicTransfers[0]!.amount = usdt(590);
    w.closingBalance += usdt(60);
    return w;
  }

  if (cheat === "swapped_private_recipient") {
    // Pay 1,850 USDT in PAY-02's tx, but seal the output commitment to COLLUDING_STEALTH
    const tx2 = w.txs[2]!;
    const colludingPrivate = `${COLLUDING_STEALTH},1,2,3,4,0x${"ab".repeat(32)}`;
    const wrongCommitment = recomputeCommitmentPoseidon({
      amount: usdt(1850),
      token: USDT_BSC,
      recipientPrivateAddress: colludingPrivate,
      timeStamp: T_PAY2,
    });
    tx2.privateOutputs[0] = {
      ...tx2.privateOutputs[0]!,
      commitment: wrongCommitment,
      decryptedNoteCommitment: wrongCommitment,
      stealthUsed: COLLUDING_STEALTH,
    };
    return w;
  }

  if (cheat === "unlisted_outflow") {
    // All 4 manifest lines pass, but payer siphons 250 USDT to an unlisted address from the refund remainder
    const refundTx = w.txs[5]!;
    refundTx.publicTransfers[0]!.amount -= usdt(250);
    refundTx.publicTransfers.push({
      txHash: refundTx.txHash,
      blockNumber: refundTx.blockNumber,
      to: STRANGER_ADDRESS,
      token: USDT_BSC,
      amount: usdt(250),
      logIndex: 99,
    });
    return w;
  }

  return w;
}

function canonicalize(v: unknown): string {
  return canonicalJson(v);
}

export function reconcileOffline(csvText: string, world: AuditWorld): OfflineAuditReport {
  const lines: ManifestLine[] = parseManifestCsv(csvText, { [world.token]: 18 });
  const manifestRoot = buildManifestRoot(lines);
  const reasons: string[] = [];
  const nonPayroll: NonPayrollFinding[] = [];

  if (!world.completeness.complete || !world.completeness.dualRpcAgree || !world.completeness.rootCheckOk) {
    const probs = world.completeness.problems.length
      ? world.completeness.problems
      : ["event data or Merkle root verification is incomplete"];
    const incLines: LineAuditResult[] = lines.map((l) => ({
      seq: l.seq,
      lineId: l.lineId,
      payee: l.payee,
      method: l.method,
      amount: l.amount,
      verdict: "INCOMPLETE",
      reasons: ["data incomplete: no verdict can be given"],
    }));
    const body = { status: "INCOMPLETE" as const, manifestRoot, reasons: probs, lines: incLines };
    return {
      status: "INCOMPLETE",
      manifestRoot,
      reportHash: sha256Hex(canonicalize(body)),
      reasons: probs,
      lines: incLines,
      nonPayroll: [],
      conservation: {
        token: world.token,
        opening: world.openingBalance,
        inflows: world.depositAmount,
        linePaid: 0n,
        fees: 0n,
        refunds: 0n,
        nonPayroll: 0n,
        closing: world.closingBalance,
        difference: 0n,
      },
      networkCallsToHinkal: 0,
    };
  }

  const allPublic = world.txs.flatMap((t) => t.publicTransfers.map((p) => ({ ...p, used: false })));
  const allPrivate = world.txs.flatMap((t) => t.privateOutputs.map((o) => ({ ...o, used: false })));
  const totalFees = world.txs.reduce((acc, t) => acc + t.relayerFee, 0n);

  const lineResults: LineAuditResult[] = [];
  let linePaid = 0n;

  for (const l of lines) {
    if (l.method === "public") {
      const exactMatches = allPublic.filter(
        (p) => !p.used && sameAddr(p.to, l.address) && sameAddr(p.token, l.token) && p.amount === l.amount,
      );
      if (exactMatches.length > 1) {
        // Consume first as matched payout, flag excess duplicate(s) and fail the line explicitly
        const first = exactMatches[0]!;
        first.used = true;
        linePaid += l.amount;
        const extras = exactMatches.slice(1);
        for (const ex of extras) {
          ex.used = true;
          nonPayroll.push({
            txHash: ex.txHash,
            kind: "duplicate_payout",
            amount: ex.amount,
            to: ex.to,
            detail: `Duplicate transfer of ${formatTokenAmount(ex.amount)} USDT to ${ex.to} (exceeds single manifest authorization for ${l.lineId})`,
          });
        }
        const reason = `DUPLICATE_PAYMENT: ${exactMatches.length} matching transfers (${formatTokenAmount(l.amount)} USDT each) observed for ${l.lineId}; excess payment violates single-line authorization`;
        reasons.push(`line ${l.seq} (${l.lineId}): ${reason}`);
        lineResults.push({
          seq: l.seq,
          lineId: l.lineId,
          payee: l.payee,
          method: l.method,
          amount: l.amount,
          verdict: "FAIL",
          reasons: [reason],
          txHash: first.txHash,
        });
        continue;
      }

      if (exactMatches.length === 1) {
        const hit = exactMatches[0]!;
        hit.used = true;
        linePaid += l.amount;
        lineResults.push({
          seq: l.seq,
          lineId: l.lineId,
          payee: l.payee,
          method: l.method,
          amount: l.amount,
          verdict: "PASS",
          reasons: [],
          txHash: hit.txHash,
        });
        continue;
      }

      const near = allPublic.find((p) => !p.used && sameAddr(p.to, l.address) && sameAddr(p.token, l.token));
      const reason = near
        ? `AMOUNT_MISMATCH: ${formatTokenAmount(near.amount)} USDT was sent to ${l.address}, manifest requires ${formatTokenAmount(l.amount)} USDT`
        : "NOT_PAID: no Transfer(Hinkal -> recipient) found with the manifest amount";
      reasons.push(`line ${l.seq} (${l.lineId}): ${reason}`);
      lineResults.push({
        seq: l.seq,
        lineId: l.lineId,
        payee: l.payee,
        method: l.method,
        amount: l.amount,
        verdict: "FAIL",
        reasons: [reason],
        txHash: near?.txHash,
      });
      continue;
    }

    // Private line: recompute Poseidon4(amount, token, stealthAddress, timeStamp)
    let matchedOut: (typeof allPrivate)[number] | undefined;
    let lastRecomputed: bigint | undefined;
    let candidateSameSize: (typeof allPrivate)[number] | undefined;

    for (const out of allPrivate) {
      if (out.used) continue;
      const re = recomputeCommitmentPoseidon({
        amount: l.amount,
        token: l.token,
        recipientPrivateAddress: l.address,
        timeStamp: out.timeStamp,
      });
      lastRecomputed = re;
      if (out.commitment === re && out.decryptedNoteCommitment === re) {
        matchedOut = out;
        break;
      }
      if (out.amount === l.amount && sameAddr(out.token, l.token)) {
        candidateSameSize = out;
      }
    }

    const stealth = parsePrivateAddress(l.address).stealthAddress;

    if (matchedOut) {
      matchedOut.used = true;
      linePaid += l.amount;
      lineResults.push({
        seq: l.seq,
        lineId: l.lineId,
        payee: l.payee,
        method: l.method,
        amount: l.amount,
        verdict: "PASS",
        reasons: [],
        txHash: matchedOut.txHash,
        triCheck: {
          calldataCommitment: hexCommitment(matchedOut.commitment),
          decryptedCommitment: hexCommitment(matchedOut.decryptedNoteCommitment),
          recomputedCommitment: hexCommitment(lastRecomputed!),
          timeStamp: matchedOut.timeStamp.toString(),
          stealthAddress: stealth,
          matched: true,
        },
      });
      continue;
    }

    if (candidateSameSize) {
      const expectedAtCandidate = recomputeCommitmentPoseidon({
        amount: l.amount,
        token: l.token,
        recipientPrivateAddress: l.address,
        timeStamp: candidateSameSize.timeStamp,
      });
      const reason = `RECIPIENT_MISMATCH: a private output of ${formatTokenAmount(l.amount)} USDT exists, but Poseidon commitment does not match ${l.lineId}'s listed stealth address`;
      reasons.push(`line ${l.seq} (${l.lineId}): ${reason}`);
      lineResults.push({
        seq: l.seq,
        lineId: l.lineId,
        payee: l.payee,
        method: l.method,
        amount: l.amount,
        verdict: "FAIL",
        reasons: [reason],
        txHash: candidateSameSize.txHash,
        triCheck: {
          calldataCommitment: hexCommitment(candidateSameSize.commitment),
          decryptedCommitment: hexCommitment(candidateSameSize.decryptedNoteCommitment),
          recomputedCommitment: hexCommitment(expectedAtCandidate),
          timeStamp: candidateSameSize.timeStamp.toString(),
          stealthAddress: stealth,
          matched: false,
        },
      });
      continue;
    }

    const reason = "NOT_PAID: no transaction output hashes to this recipient stealth address and amount";
    reasons.push(`line ${l.seq} (${l.lineId}): ${reason}`);
    lineResults.push({
      seq: l.seq,
      lineId: l.lineId,
      payee: l.payee,
      method: l.method,
      amount: l.amount,
      verdict: "FAIL",
      reasons: [reason],
    });
  }

  // Unconsumed public transfers -> refunds (if to payer) or non-payroll outflows
  let refunds = 0n;
  for (const p of allPublic) {
    if (p.used) continue;
    if (sameAddr(p.to, world.payerAddress)) {
      refunds += p.amount;
      continue;
    }
    nonPayroll.push({
      txHash: p.txHash,
      kind: "public_payout",
      amount: p.amount,
      to: p.to,
      detail: `${formatTokenAmount(p.amount)} USDT transferred to ${p.to}, which is not authorized on the signed manifest`,
    });
    reasons.push(`UNLISTED_OUTFLOW: ${formatTokenAmount(p.amount)} USDT sent to ${p.to} outside manifest`);
  }

  // Unconsumed private outputs -> unexplained private outflow
  for (const o of allPrivate) {
    if (o.used) continue;
    nonPayroll.push({
      txHash: o.txHash,
      kind: "unexplained_private_output",
      amount: o.amount,
      detail: `${formatTokenAmount(o.amount)} USDT left the shielded account in a private output matching no manifest line`,
    });
    reasons.push(`UNLISTED_OUTFLOW: ${formatTokenAmount(o.amount)} USDT in unexplained private output`);
  }

  const nonPayrollTotal = nonPayroll.reduce((acc, x) => acc + x.amount, 0n);
  const difference =
    world.openingBalance +
    world.depositAmount -
    (linePaid + totalFees + refunds + nonPayrollTotal + world.closingBalance);

  if (difference !== 0n) {
    reasons.push(`CONSERVATION_ERROR: wei balance differs by ${difference.toString()}`);
  }

  const conservation: ConservationLedger = {
    token: world.token,
    opening: world.openingBalance,
    inflows: world.depositAmount,
    linePaid,
    fees: totalFees,
    refunds,
    nonPayroll: nonPayrollTotal,
    closing: world.closingBalance,
    difference,
  };

  const status: ReportStatus = reasons.length > 0 ? "FAIL" : "PASS";
  const body = {
    status,
    manifestRoot,
    reasons,
    lines: lineResults,
    nonPayroll,
    conservation,
  };
  const reportHash = sha256Hex(canonicalize(body));

  return {
    status,
    manifestRoot,
    reportHash,
    reasons,
    lines: lineResults,
    nonPayroll,
    conservation,
    networkCallsToHinkal: 0,
  };
}
