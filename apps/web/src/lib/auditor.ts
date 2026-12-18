import { getAddress, toUtf8Bytes } from "ethers";
import { poseidon2, poseidon4 } from "poseidon-lite";
import {
  HINKAL_BSC,
  USDT_BSC,
  buildManifestRoot,
  formatTokenAmount,
  parseManifestCsv,
  parsePrivateAddress,
  type ManifestLine,
} from "./manifest";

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

/**
 * Bit-for-bit identical to @hinkal/common Utxo.getCommitment():
 * Poseidon4(amount, token, stealthAddress, timeStamp) over BN254.
 */
export function recomputeCommitmentPoseidon(args: {
  amount: bigint;
  token: string;
  recipientPrivateAddress: string;
  timeStamp: bigint;
}): bigint {
  const parsed = parsePrivateAddress(args.recipientPrivateAddress);
  return poseidon4([args.amount, BigInt(args.token), BigInt(parsed.stealthAddress), args.timeStamp]);
}

/**
 * Bit-for-bit identical to @hinkal/common MerkleTree (dynamic height ceil(log2 N), empty = 0n).
 */
export function computePoseidonMerkleRoot(leaves: bigint[]): bigint {
  if (leaves.length === 0) return 0n;
  let r = 0;
  while (1n << BigInt(r) < BigInt(leaves.length)) r++;
  let level = leaves;
  for (let h = 0; h < r; h++) {
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(poseidon2([level[i]!, level[i + 1] ?? 0n]));
    }
    level = next;
  }
  return level[0]!;
}

export function hexCommitment(v: bigint): string {
  return "0x" + v.toString(16).padStart(64, "0");
}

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
    const wrongCommitment = poseidon4([usdt(1850), BigInt(USDT_BSC), BigInt(COLLUDING_STEALTH), T_PAY2]);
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

const sameAddr = (a: string, b: string): boolean => a.toLowerCase() === b.toLowerCase();

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

/** Pure-JS FIPS 180-4 SHA-256 (realm-safe across browsers and jsdom). */
export function sha256Hex(text: string): string {
  const bytes = toUtf8Bytes(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }
    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((x) => x.toString(16).padStart(8, "0")).join("");
}

function canonicalize(v: unknown): string {
  return JSON.stringify(v, (_k, val) => {
    if (typeof val === "bigint") return val.toString();
    if (val && typeof val === "object" && !Array.isArray(val)) {
      return Object.fromEntries(
        Object.entries(val as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      );
    }
    return val;
  });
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
